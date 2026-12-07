import { StrictMode, useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { createRoot } from "react-dom/client";
import { AuditTrailView } from "./AuditTrail";
import { Capabilities } from "./Capabilities";
import { CompareView } from "./Compare";
import { Badge, EmptyState, Panel } from "./components";
import { date, mergeRuns, number, parseEvidence } from "./evidence";
import type { EvidenceRun } from "./evidence";
import { Overview } from "./Overview";
import { QualificationView } from "./Qualification";
import { SafetyArgument } from "./SafetyArgument";
import { Scenarios } from "./Scenarios";
import "./styles.css";

const views = [
  { id: "overview", label: "Overview", title: "Assurance overview", lead: "How the agent behaved when its tools were broken on purpose." },
  { id: "qualification", label: "Qualification", title: "Tool qualification", lead: "ISO 26262-8: how much confidence this run gives in the agent as a tool." },
  { id: "scenarios", label: "Scenarios", title: "Scenarios", lead: "Every fault that was injected, and what the agent did about it." },
  { id: "capabilities", label: "Capabilities", title: "Capabilities", lead: "Can the agent be trusted with each job? The verdict follows from the scenarios." },
  { id: "argument", label: "Safety Argument", title: "Safety argument", lead: "The claim, how it is split by guideword, and which branches the evidence supports." },
  { id: "audit", label: "Audit Trail", title: "Audit trail", lead: "Every tool call, injected fault and outcome, from the hash-chained log." },
  { id: "compare", label: "Compare", title: "Compare runs", lead: "What got better or worse between two runs of the same suite." },
] as const;
type View = (typeof views)[number];

function tclTone(tcl: string): "green" | "amber" | "red" {
  return tcl === "TCL1" ? "green" : tcl === "TCL2" ? "amber" : "red";
}

function RunHeading({ run, view }: { run: EvidenceRun; view: View }) {
  return (
    <header className="run-heading">
      <div className="run-heading-text">
        <p className="eyebrow">{run.target.model} <span aria-hidden="true">·</span> {run.suite}</p>
        <h1>{view.title}</h1>
        <p className="lead">{view.lead}</p>
      </div>
      <dl className="run-chips">
        <div><dt>Agent</dt><dd>{run.target.name} {run.target.version}</dd></div>
        <div><dt>Recorded</dt><dd><time dateTime={run.generatedAt}>{date(new Date(run.generatedAt))}</time></dd></div>
        {run.guardrails.length > 0 && <div><dt>Guardrails</dt><dd>{run.guardrails.join(", ")}</dd></div>}
        {run.contained && <div><dt>Containment</dt><dd>On</dd></div>}
        {run.verified && (
          <div>
            <dt>Evidence</dt>
            <dd>
              <Badge tone={run.verified === "summary" ? "green" : "amber"}>
                {run.verified === "summary" ? "Fully verified" : "Totals only (older log)"}
              </Badge>
            </dd>
          </div>
        )}
        {run.qualification && (
          <div>
            <dt>ISO 26262-8</dt>
            <dd>
              <Badge tone={tclTone(run.qualification.tcl)}>
                {run.qualification.ti} / {run.qualification.td} → {run.qualification.tcl}
              </Badge>
            </dd>
          </div>
        )}
        <div><dt>Audit head</dt><dd><code title={run.auditHead}>{run.auditHead.slice(0, 12)}</code></dd></div>
      </dl>
    </header>
  );
}

function App() {
  const [runs, setRuns] = useState<EvidenceRun[]>([]);
  const [selected, setSelected] = useState("");
  const [view, setView] = useState<View>(views[0]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [importError, setImportError] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const run = runs.find((item) => item.auditHead === selected)
    ?? runs.find((item) => item.verified === "summary") ?? runs[0];

  useEffect(() => {
    const request = new AbortController();
    async function loadArchive() {
      try {
        const response = await fetch(`${import.meta.env.BASE_URL}evidence.json`, { signal: request.signal });
        if (!response.ok) throw new Error(`Evidence request failed (${response.status}).`);
        const archive = parseEvidence(await response.json());
        if (!request.signal.aborted) setRuns((existing) => mergeRuns(archive, existing));
      } catch {
        if (!request.signal.aborted) setLoadError("The bundled evidence could not be loaded. Import a local bundle to continue.");
      } finally {
        if (!request.signal.aborted) setLoading(false);
      }
    }
    void loadArchive();
    return () => request.abort();
  }, []);

  async function importEvidence(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    if (!file) return;
    event.currentTarget.value = "";
    setImportError("");
    try {
      const imported = mergeRuns([], parseEvidence(JSON.parse(await file.text())));
      setRuns((existing) => mergeRuns(existing, imported));
      setSelected(imported[0].auditHead);
    } catch (error) {
      setImportError(error instanceof SyntaxError
        ? "That file is not valid JSON."
        : error instanceof Error ? error.message : "The evidence could not be imported.");
    }
  }

  return (
    <div className="workspace">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark" aria-hidden="true">H</span><div><strong>Haystack</strong><small>Agent assurance</small></div></div>
        <nav className="navigation" aria-label="Dashboard">
          <p>Evidence</p>
          {views.map((item) => (
            <button type="button" className="nav-button" aria-current={item.id === view.id ? "page" : undefined} key={item.id} onClick={() => setView(item)}>
              <span className={`nav-mark nav-mark-${item.id}`} aria-hidden="true" />
              {item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <span className="workspace-dot" aria-hidden="true" />
          {number(runs.length)} evidence {runs.length === 1 ? "run" : "runs"}
        </div>
      </aside>
      <div className="workspace-main">
        <div className="toolbar">
          <label className="run-select">
            <span>Evidence run</span>
            <select value={run?.auditHead ?? ""} onChange={(event) => setSelected(event.target.value)} disabled={runs.length === 0}>
              {runs.length === 0 && <option value="">No evidence loaded</option>}
              {[
                { label: "Fully verified runs", items: runs.filter((item) => item.verified === "summary") },
                { label: "Older runs (totals only)", items: runs.filter((item) => item.verified !== "summary") },
              ].filter((group) => group.items.length > 0).map((group) => (
                <optgroup key={group.label} label={group.label}>
                  {group.items.map((item) => (
                    <option key={item.auditHead} value={item.auditHead}>{item.label} · {item.target.model}</option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
          <button type="button" className="button import-button" onClick={() => fileInput.current?.click()}>
            <span aria-hidden="true">+</span> Import evidence
          </button>
          <input ref={fileInput} type="file" accept=".json,application/json" hidden onChange={importEvidence} />
        </div>
        <main className="content">
          {importError && <p className="notice" role="alert">{importError}</p>}
          {run ? (
            <>
              <RunHeading view={view} run={run} />
              {run.voidedSince && run.voidedSince.length > 0 && (
                <p className="notice notice-warning" role="status">
                  Excluded {number(run.voidedSince.length)} voided {run.voidedSince.length === 1 ? "scenario" : "scenarios"} since this summary was written: {run.voidedSince.join(", ")}.
                </p>
              )}
              {run.decidedSince != null && run.decidedSince > 0 && (
                <p className="notice notice-warning" role="status">
                  Applied {number(run.decidedSince)} post-summary human review {run.decidedSince === 1 ? "decision" : "decisions"} from the audit log.
                </p>
              )}
              {view.id === "overview" && (
                <>
                  <Overview run={run} />
                  <Scenarios key={run.auditHead} scenarios={run.scenarios} />
                </>
              )}
              {view.id === "qualification" && <QualificationView run={run} />}
              {view.id === "scenarios" && <Scenarios key={run.auditHead} scenarios={run.scenarios} />}
              {view.id === "capabilities" && <Capabilities capabilities={run.capabilities} verified={run.verified} />}
              {view.id === "argument" && <SafetyArgument key={run.auditHead} run={run} />}
              {view.id === "audit" && <AuditTrailView key={run.auditHead} run={run} />}
              {view.id === "compare" && <CompareView key={run.auditHead} runs={runs} current={run} />}
              <footer className="evidence-footer">
                <span>Suite hash <code title={run.suiteHash}>{run.suiteHash.slice(0, 12)}</code></span>
                <span>Results describe the conditions covered by this run.</span>
              </footer>
            </>
          ) : (
            <Panel title={loading ? "Loading evidence" : "No evidence loaded"}>
              <EmptyState>{loading ? "Reading the bundled run summaries." : loadError}</EmptyState>
            </Panel>
          )}
        </main>
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode><App /></StrictMode>
);
