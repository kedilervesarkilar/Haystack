import { StrictMode, useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { createRoot } from "react-dom/client";
import { AuditTrailView } from "./AuditTrail";
import { Capabilities } from "./Capabilities";
import { Checklist } from "./Checklist";
import { CompareView } from "./Compare";
import { Badge, EmptyState, Icon, Logo, Panel } from "./components";
import type { Tone } from "./components";
import { DefencesView } from "./Defences";
import { compact, date, guidewordsOf, mergeRuns, number, parseBundle } from "./evidence";
import type { Bundle, EvidenceRun } from "./evidence";
import { FailureModes } from "./FailureModes";
import { Overview } from "./Overview";
import { QualificationView } from "./Qualification";
import { SafetyArgument } from "./SafetyArgument";
import { Scenarios } from "./Scenarios";
import "./styles.css";

const views = [
  { id: "overview", group: "Evidence", label: "Overview", title: "What this run shows" },
  { id: "scenarios", group: "Evidence", label: "Scenarios", title: "Conditions and checks" },
  { id: "audit", group: "Evidence", label: "Trace", title: "Execution trace" },
  { id: "modes", group: "Evidence", label: "Failure modes", title: "Failure modes" },
  { id: "capabilities", group: "Assurance", label: "Capabilities", title: "Capability verdicts" },
  { id: "argument", group: "Assurance", label: "Safety argument", title: "Safety argument" },
  { id: "qualification", group: "Assurance", label: "Qualification", title: "Tool qualification" },
  { id: "checklist", group: "Assurance", label: "Checklist", title: "Requirements coverage" },
  { id: "defences", group: "Method", label: "Defences", title: "Defence in depth" },
  { id: "compare", group: "Method", label: "Compare", title: "Compare runs" },
] as const;
type View = (typeof views)[number];
type Count = { text: string; tone: Tone };

/** What the navigation says beside each view, so the state of the run reads at a glance. */
function counts(run: EvidenceRun): Partial<Record<View["id"], Count>> {
  const failing = run.scenarios.filter((s) => s.status === "failed").length;
  const open = run.gsn?.defeaters?.filter((d) => d.status === "open").length ?? 0;
  const untrusted = run.capabilities.filter((c) => c.verdict === "cannot be trusted").length;
  const shown = run.checklist?.filter((row) => row.state === "shown").length;
  const tcl = run.qualification?.tcl;
  return {
    scenarios: { text: number(run.scenarios.length), tone: failing ? "red" : "muted" },
    ...(run.failureModes && {
      modes: { text: number(run.failureModes.length), tone: run.failureModes.length ? "red" : "green" },
    }),
    ...(run.capabilities.length > 0 && {
      capabilities: {
        text: `${run.capabilities.length - untrusted}/${run.capabilities.length}`,
        tone: untrusted ? "red" : "green",
      },
    }),
    ...(run.gsn?.defeaters && { argument: { text: `${open} open`, tone: open ? "amber" : "green" } }),
    ...(tcl && { qualification: { text: tcl, tone: tcl === "TCL1" ? "green" : tcl === "TCL2" ? "amber" : "red" } }),
    ...(run.checklist && shown !== undefined && {
      checklist: { text: `${shown}/${run.checklist.length}`, tone: "muted" },
    }),
    ...(run.guardrails.length > 0 && { defences: { text: number(run.guardrails.length), tone: "green" } }),
  };
}

function RunHeading({ run, view }: { run: EvidenceRun; view: View }) {
  const meta = run.meta;
  const tokens = (meta?.promptTokens ?? 0) + (meta?.completionTokens ?? 0);
  return (
    <header className="run-heading">
      <div>
        <p className="eyebrow">{run.label}</p>
        <h1>{view.title}</h1>
        <p className="byline">
          <strong>{run.target.name}</strong>
          <span>{run.target.version}</span>
          <span>{run.target.model}</span>
          <span>suite {run.suite}</span>
        </p>
      </div>
      <dl className="run-meta">
        <div>
          <dt>Evidence</dt>
          <dd>
            <Badge tone={run.verified === "summary" ? "green" : "amber"}>
              {run.verified === "summary"
                ? "summary bound to the log"
                : run.verified === "totals"
                  ? "totals bound to the log"
                  : "not stated"}
            </Badge>
          </dd>
        </div>
        <div>
          <dt>Recorded</dt>
          <dd>{date(new Date(run.generatedAt))}</dd>
        </div>
        {run.minRuns !== undefined && (
          <div>
            <dt>Verdicts need</dt>
            <dd>
              {run.minRuns} {run.minRuns === 1 ? "run" : "runs"} per condition
            </dd>
          </div>
        )}
        {meta?.modelCalls !== undefined && (
          <div>
            <dt>Model use</dt>
            <dd>
              {number(meta.modelCalls)} calls{tokens > 0 && ` · ${compact(tokens)} tokens`}
            </dd>
          </div>
        )}
      </dl>
    </header>
  );
}

function App() {
  const [bundle, setBundle] = useState<Bundle>({ runs: [] });
  const [selected, setSelected] = useState("");
  const [view, setView] = useState<View>(views[0]);
  const [traceId, setTraceId] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [importError, setImportError] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const runs = bundle.runs;
  const run =
    runs.find((item) => item.auditHead === selected) ??
    runs.find((item) => item.verified === "summary") ??
    runs[0];

  // What belongs to the framework is taken from the newer bundle; the runs are merged.
  function merge(existing: Bundle, added: Bundle): Bundle {
    return {
      runs: mergeRuns(existing.runs, added.runs),
      defences: added.defences ?? existing.defences,
      guardrails: added.guardrails ?? existing.guardrails,
      guidewords: added.guidewords ?? existing.guidewords,
    };
  }

  useEffect(() => {
    const request = new AbortController();
    async function loadArchive() {
      try {
        const response = await fetch(`${import.meta.env.BASE_URL}evidence.json`, {
          signal: request.signal,
        });
        if (!response.ok) throw new Error(`Evidence request failed (${response.status}).`);
        const archive = parseBundle(await response.json());
        // What was imported while this loaded stays in front of the archive.
        if (!request.signal.aborted) setBundle((existing) => merge(archive, existing));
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
      const imported = parseBundle(JSON.parse(await file.text()));
      setBundle((existing) => merge(existing, imported));
      setSelected(mergeRuns([], imported.runs)[0].auditHead);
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

  function open(id: View["id"]) {
    setView(views.find((item) => item.id === id)!);
    window.scrollTo(0, 0);
  }

  function inspectExecution(id: string) {
    setTraceId(id);
    open("audit");
  }

  const badges = run ? counts(run) : {};
  const groups = [...new Set(views.map((item) => item.group))];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <div>
            <strong>Haystack</strong>
            <small>Assurance evidence</small>
          </div>
        </div>

        <label className="run-picker">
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
              { label: "Summary bound to the log", items: runs.filter((item) => item.verified === "summary") },
              { label: "Older runs, totals only", items: runs.filter((item) => item.verified !== "summary") },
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

        <nav className="navigation" aria-label="Dashboard">
          {groups.map((group) => (
            <div key={group} className="nav-group">
              <p>{group}</p>
              {views
                .filter((item) => item.group === group)
                .map((item) => {
                  const badge = badges[item.id];
                  return (
                    <button
                      type="button"
                      key={item.id}
                      aria-current={item.id === view.id ? "page" : undefined}
                      onClick={() => open(item.id)}
                    >
                      <Icon name={item.id === "audit" ? "trace" : item.id} />
                      <span>{item.label}</span>
                      {badge && <em className={`nav-count tone-${badge.tone}`}>{badge.text}</em>}
                    </button>
                  );
                })}
            </div>
          ))}
        </nav>

        <div className="sidebar-foot">
          <button type="button" className="button button-ghost" onClick={() => fileInput.current?.click()}>
            <Icon name="import" /> Import evidence
          </button>
          <input ref={fileInput} type="file" accept=".json,application/json" hidden onChange={importEvidence} />
          <p>Every figure is computed by Haystack and checked against its audit log before export.</p>
        </div>
      </aside>

      <main className="content">
        {importError && (
          <p className="notice" role="alert">
            {importError}
          </p>
        )}
        {run ? (
          <>
            <RunHeading view={view} run={run} />
            {run.verified !== "summary" && (
              <p className="notice notice-warning" role="status">
                This is an older log that binds only the totals of each scenario. Its figures are recomputed
                from the log, its wording is as the summary had it, and no capability verdict or root-cause
                attribution is shown for it.
              </p>
            )}
            {run.voidedSince && run.voidedSince.length > 0 && (
              <p className="notice notice-warning" role="status">
                Excluded {number(run.voidedSince.length)} voided{" "}
                {run.voidedSince.length === 1 ? "scenario" : "scenarios"} since this summary was written:{" "}
                {run.voidedSince.join(", ")}.
              </p>
            )}
            {run.decidedSince != null && run.decidedSince > 0 && (
              <p className="notice notice-warning" role="status">
                Applied {number(run.decidedSince)} human review{" "}
                {run.decidedSince === 1 ? "decision" : "decisions"} recorded in the audit log after the
                summary.
              </p>
            )}
            {view.id === "overview" && (
              <Overview
                key={run.auditHead}
                run={run}
                guidewords={guidewordsOf(bundle)}
                onTrace={inspectExecution}
              />
            )}
            {view.id === "scenarios" && (
              <Scenarios key={run.auditHead} scenarios={run.scenarios} onTrace={inspectExecution} />
            )}
            {view.id === "audit" && (
              <AuditTrailView key={`${run.auditHead}-${traceId}`} run={run} initialId={traceId} />
            )}
            {view.id === "modes" && <FailureModes key={run.auditHead} run={run} onTrace={inspectExecution} />}
            {view.id === "capabilities" && (
              <Capabilities capabilities={run.capabilities} verified={run.verified} />
            )}
            {view.id === "argument" && <SafetyArgument key={run.auditHead} run={run} />}
            {view.id === "qualification" && <QualificationView run={run} />}
            {view.id === "checklist" && <Checklist run={run} />}
            {view.id === "defences" && (
              <DefencesView run={run} defences={bundle.defences} guardrails={bundle.guardrails} />
            )}
            {view.id === "compare" && <CompareView key={run.auditHead} runs={runs} current={run} />}
            <footer className="evidence-footer">
              <span>
                Suite <code title={run.suiteHash}>{run.suiteHash.slice(0, 12)}</code>
              </span>
              <span>
                Audit head <code title={run.auditHead}>{run.auditHead.slice(0, 12)}</code>
              </span>
              {run.meta?.gitCommit && (
                <span>
                  Commit <code title={run.meta.gitCommit}>{run.meta.gitCommit.slice(0, 7)}</code>
                </span>
              )}
              {run.meta?.framework && <span>{run.meta.framework}</span>}
              {run.meta?.operator && <span>Run by {run.meta.operator}</span>}
              <span>
                {run.contained ? "Mandate enforced" : "Mandate not enforced"} ·{" "}
                {run.guardrails.length ? run.guardrails.join(", ") : "no guardrails"}
              </span>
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
