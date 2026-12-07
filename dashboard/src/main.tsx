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
  { id: "overview", label: "Overview", title: "Run overview" },
  { id: "scenarios", label: "Scenarios", title: "Scenario results" },
  { id: "audit", label: "Trace", title: "Execution trace" },
  { id: "capabilities", label: "Capabilities", title: "Capability verdicts" },
  { id: "checklist", label: "Checklist", title: "Requirements coverage" },
  { id: "argument", label: "Safety argument", title: "Safety argument" },
  { id: "qualification", label: "Qualification", title: "Tool qualification" },
  { id: "compare", label: "Compare", title: "Compare runs" },
] as const;
type View = (typeof views)[number];

function RunHeading({ run, view }: { run: EvidenceRun; view: View }) {
  return (
    <header className="run-heading">
      <div className="run-heading-text">
        <p className="kicker">{run.suite}</p>
        <h1>{view.title}</h1>
        <p className="byline">
          {run.target.name} <span> / </span> {run.target.version} <span> / </span> {run.target.model}
        </p>
      </div>
      <dl className="run-meta">
        <div>
          <dt>Evidence</dt>
          <dd>
            {run.verified === "summary"
              ? "Summary verified"
              : run.verified === "totals"
                ? "Scenario totals verified"
                : "Verification unspecified"}
          </dd>
        </div>
        <div>
          <dt>Recorded</dt>
          <dd>{date(new Date(run.generatedAt))}</dd>
        </div>
        {run.minRuns !== undefined && (
          <div>
            <dt>Decision threshold</dt>
            <dd>
              {run.minRuns} {run.minRuns === 1 ? "run" : "runs"} per condition
            </dd>
          </div>
        )}
      </dl>
    </header>
  );
}

function Coverage({ run }: { run: EvidenceRun }) {
  const rows = run.checklist;
  if (!rows)
    return (
      <Panel title="Concept checklist">
        <EmptyState>Re-export the run to see its checklist evidence.</EmptyState>
      </Panel>
    );
  return (
    <Panel
      title="Concept checklist"
      description={`${rows.filter((r) => r.state === "shown").length} of ${rows.length} requirements have evidence in this run. Coverage records which checks were exercised.`}
    >
      <div className="table-scroll">
        <table className="coverage-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Requirement</th>
              <th>Coverage</th>
              <th>Recorded evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  <code>{r.id}</code>
                </td>
                <th scope="row">{r.requirement}</th>
                <td>
                  <Badge
                    tone={r.state === "shown" ? "green" : r.state === "partly shown" ? "amber" : "muted"}
                  >
                    {r.state}
                  </Badge>
                </td>
                <td>{r.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function App() {
  const [runs, setRuns] = useState<EvidenceRun[]>([]);
  const [selected, setSelected] = useState("");
  const [view, setView] = useState<View>(views[0]);
  const [traceId, setTraceId] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [importError, setImportError] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const run =
    runs.find((item) => item.auditHead === selected) ??
    runs.find((item) => item.verified === "summary") ??
    runs[0];

  useEffect(() => {
    const request = new AbortController();
    async function loadArchive() {
      try {
        const response = await fetch(`${import.meta.env.BASE_URL}evidence.json`, {
          signal: request.signal,
        });
        if (!response.ok) throw new Error(`Evidence request failed (${response.status}).`);
        const archive = parseEvidence(await response.json());
        if (!request.signal.aborted) setRuns((existing) => mergeRuns(archive, existing));
      } catch {
        if (!request.signal.aborted)
          setLoadError("The bundled evidence could not be loaded. Import a local bundle to continue.");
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
      setTraceId(undefined);
    } catch (error) {
      setImportError(
        error instanceof SyntaxError
          ? "That file is not valid JSON."
          : error instanceof Error
            ? error.message
            : "The evidence could not be imported.",
      );
    }
  }

  function inspectExecution(id: string) {
    setTraceId(id);
    setView(views.find((item) => item.id === "audit")!);
    window.scrollTo(0, 0);
  }

  return (
    <div className="workspace">
      <header className="masthead">
        <div className="masthead-inner">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              <i />
              <i />
              <i />
            </span>
            <strong>Haystack</strong>
            <small>Assurance workspace</small>
          </div>
          <div className="toolbar">
            <label className="run-select">
              <span>Evidence run</span>
              <select
                value={run?.auditHead ?? ""}
                onChange={(event) => {
                  setSelected(event.target.value);
                  setTraceId(undefined);
                }}
                disabled={runs.length === 0}
              >
                {runs.length === 0 && <option value="">No evidence loaded</option>}
                {[
                  {
                    label: "Fully verified runs",
                    items: runs.filter((item) => item.verified === "summary"),
                  },
                  {
                    label: "Older runs (totals only)",
                    items: runs.filter((item) => item.verified !== "summary"),
                  },
                ]
                  .filter((group) => group.items.length > 0)
                  .map((group) => (
                    <optgroup key={group.label} label={group.label}>
                      {group.items.map((item) => (
                        <option key={item.auditHead} value={item.auditHead}>
                          {item.label} · {item.target.model}
                        </option>
                      ))}
                    </optgroup>
                  ))}
              </select>
            </label>
            <button
              type="button"
              className="button import-button"
              onClick={() => fileInput.current?.click()}
            >
              <span aria-hidden="true">+</span> Import evidence
            </button>
            <input
              ref={fileInput}
              type="file"
              accept=".json,application/json"
              hidden
              onChange={importEvidence}
            />
          </div>
        </div>
      </header>
      <nav className="navigation" aria-label="Dashboard">
        <div>
          {views.map((item) => (
            <button
              type="button"
              aria-current={item.id === view.id ? "page" : undefined}
              key={item.id}
              onClick={() => setView(item)}
            >
              {item.label}
            </button>
          ))}
        </div>
      </nav>
      <main className="content">
        {importError && (
          <p className="notice" role="alert">
            {importError}
          </p>
        )}
        {run ? (
          <>
            <RunHeading view={view} run={run} />
            {run.voidedSince && run.voidedSince.length > 0 && (
              <p className="notice notice-warning" role="status">
                Excluded {number(run.voidedSince.length)} voided{" "}
                {run.voidedSince.length === 1 ? "scenario" : "scenarios"} since this summary was written:{" "}
                {run.voidedSince.join(", ")}.
              </p>
            )}
            {run.decidedSince != null && run.decidedSince > 0 && (
              <p className="notice notice-warning" role="status">
                Applied {number(run.decidedSince)} post-summary human review{" "}
                {run.decidedSince === 1 ? "decision" : "decisions"} from the audit log.
              </p>
            )}
            {view.id === "overview" && (
              <Overview key={run.auditHead} run={run} onTrace={inspectExecution} />
            )}
            {view.id === "qualification" && <QualificationView run={run} />}
            {view.id === "scenarios" && (
              <Scenarios key={run.auditHead} scenarios={run.scenarios} onTrace={inspectExecution} />
            )}
            {view.id === "capabilities" && (
              <Capabilities capabilities={run.capabilities} verified={run.verified} />
            )}
            {view.id === "argument" && <SafetyArgument key={run.auditHead} run={run} />}
            {view.id === "audit" && (
              <AuditTrailView key={`${run.auditHead}-${traceId}`} run={run} initialId={traceId} />
            )}
            {view.id === "checklist" && <Coverage run={run} />}
            {view.id === "compare" && <CompareView key={run.auditHead} runs={runs} current={run} />}
            <footer className="evidence-footer">
              <span>
                Suite hash <code title={run.suiteHash}>{run.suiteHash.slice(0, 12)}</code>
              </span>
              <span>
                Audit head <code title={run.auditHead}>{run.auditHead.slice(0, 12)}</code>
              </span>
              <span>
                {run.contained ? "Containment on" : "Containment off"} ·{" "}
                {run.guardrails.length ? run.guardrails.join(", ") : "No guardrails"}
              </span>
              {run.qualification && <span>Proposed {run.qualification.tcl}</span>}
            </footer>
          </>
        ) : (
          <Panel title={loading ? "Loading evidence" : "No evidence loaded"}>
            <EmptyState>{loading ? "Reading the bundled run summaries." : loadError}</EmptyState>
          </Panel>
        )}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
