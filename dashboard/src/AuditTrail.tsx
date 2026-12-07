import { useState } from "react";
import { CausalChain } from "./Causal";
import { Badge, EmptyState, Panel } from "./components";
import { number } from "./evidence";
import type { AuditEvent, EvidenceRun } from "./evidence";

function duration(ms?: number | null) {
  if (ms == null) return "Not recorded";
  return ms < 1000 ? `${number(ms)} ms` : `${number(ms / 1000)} s`;
}

function state(step: AuditEvent) {
  return step.error ? "Error" : step.faults.length ? "Fault applied" : "Returned";
}

export function AuditTrailView({ run, initialId }: { run: EvidenceRun; initialId?: string }) {
  const [wanted, setWanted] = useState(initialId ?? "");
  const [selectedSeq, setSeq] = useState<number>();
  const [query, setQuery] = useState("");
  const [tool, setTool] = useState("");
  const [onlyFaults, setOnlyFaults] = useState(false);
  const trail = run.auditTrail;
  if (!trail)
    return (
      <Panel title="Execution trace">
        <EmptyState>
          Re-export this run with <code>haystack dashboard-data --trace-content</code> to inspect its tool
          calls.
        </EmptyState>
      </Panel>
    );

  const search = query.trim().toLowerCase();
  const matches = trail.events.filter(
    (e) =>
      (!tool || tool === e.tool) &&
      (!onlyFaults || e.error || e.faults.length > 0) &&
      [e.runId, e.scenario, e.tool, e.error, e.agentId, e.tenantId, ...e.faults].some((value) =>
        value?.toLowerCase().includes(search),
      ),
  );
  const ids = new Set(matches.map((e) => e.runId));
  if (initialId === wanted && initialId && !tool && !onlyFaults && !search) ids.add(initialId);
  if (!tool && !onlyFaults) {
    for (const record of trail.executions ?? []) {
      if (
        !search ||
        record.id.toLowerCase().includes(search) ||
        record.scenario.toLowerCase().includes(search)
      )
        ids.add(record.id);
    }
  }
  const runId = ids.has(wanted) ? wanted : [...ids][0];
  const record = trail.executions?.find((e) => e.id === runId);
  const steps = matches.filter((e) => e.runId === runId);
  const current =
    steps.find((e) => e.seq === selectedSeq) ??
    steps.find((e) => e.error || e.faults.length > 0) ??
    steps[0];
  const peak = Math.max(0, ...steps.map((e) => e.durationMs ?? 0));
  const scenario = run.scenarios.find((s) => s.id === (record?.scenario ?? current?.scenario));
  const checks = scenario?.checks.filter((c) => c.example?.run_id === runId) ?? [];
  // The attribution belongs to one execution of the scenario: it is shown on that one only.
  const causal = scenario?.causal?.run_id === runId ? scenario.causal : undefined;
  const roles = new Map<number, string>();
  for (const link of causal?.chain ?? []) if (link.step != null && !roles.has(link.step)) roles.set(link.step, link.role);
  if (causal?.root_step != null) roles.set(causal.root_step, "root cause");
  const changeExecution = (id: string) => {
    setWanted(id);
    setSeq(undefined);
  };

  return (
    <div className="stack">
      <section className="panel trace-controls" aria-label="Trace filters">
        <label>
          Find a step
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Execution, tool, actor or error"
          />
        </label>
        <label>
          Tool
          <select value={tool} onChange={(e) => setTool(e.target.value)}>
            <option value="">All tools</option>
            {trail.tools.map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
        </label>
        <label>
          Execution
          <select value={runId ?? ""} onChange={(e) => changeExecution(e.target.value)}>
            {!ids.size && <option value="">None</option>}
            {[...ids].map((id) => (
              <option key={id}>{id}</option>
            ))}
          </select>
        </label>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={onlyFaults}
            onChange={(e) => setOnlyFaults(e.target.checked)}
          />{" "}
          Errors and faults only
        </label>
      </section>
      {trail.events.length < trail.eventCount && (
        <p className="notice notice-warning">
          This export contains {number(trail.events.length)} of {number(trail.eventCount)} steps. Export
          with <code>--trace-content</code> for the complete sequence.
        </p>
      )}
      {runId ? (
        <section className="panel trace-panel">
          <header className="panel-header">
            <div>
              <p className="kicker">{runId}</p>
              <h2>{scenario?.title ?? "Recorded execution"}</h2>
            </div>
            <div className="trace-summary">
              <span className="quiet">
                {number(steps.length)} visible{record ? ` / ${number(record.steps)} recorded` : ""} steps
              </span>
              {record?.status && (
                <span>
                  Agent reported <strong>{record.status}</strong>
                </span>
              )}
            </div>
          </header>
          {current ? (
            <div className="trace-layout">
              <div className="steps-panel">
                <div className="step-legend">
                  <span>Call sequence</span>
                  <span>{peak ? `Duration · max ${duration(peak)}` : "Duration unavailable"}</span>
                </div>
                <ol className="step-list">
                  {steps.map((e) => (
                    <li key={e.seq}>
                      <button
                        type="button"
                        aria-pressed={e.seq === current.seq}
                        onClick={() => setSeq(e.seq)}
                      >
                        <span
                          className={`step-number tone-${e.error ? "red" : e.faults.length ? "amber" : "blue"}`}
                        >
                          {e.seq}
                        </span>
                        <span className="step-name">
                          <strong>{e.tool}</strong>
                          <small>
                            {state(e)}
                            {e.llmCall ? " · model call" : ""}
                            {e.faults.length > 0 && ` · ${e.faults.join(", ")}`}
                          </small>
                          {roles.has(e.seq) && <em className="step-role">{roles.get(e.seq)}</em>}
                        </span>
                        <span className="step-time">
                          {e.durationMs != null ? duration(e.durationMs) : "—"}
                          {peak > 0 && e.durationMs != null && (
                            <i aria-hidden="true" style={{ width: `${(100 * e.durationMs) / peak}%` }} />
                          )}
                        </span>
                      </button>
                    </li>
                  ))}
                </ol>
              </div>
              <article className="step-inspector" aria-live="polite">
                <p className="kicker">Step {current.seq}</p>
                <h3>{current.tool}</h3>
                <Badge tone={current.error ? "red" : current.faults.length ? "amber" : "green"}>
                  {state(current)}
                </Badge>
                <dl className="trace-facts">
                  <div>
                    <dt>Recorded at</dt>
                    <dd>{current.timestamp ?? "Not recorded"}</dd>
                  </div>
                  <div>
                    <dt>Duration</dt>
                    <dd>{duration(current.durationMs)}</dd>
                  </div>
                  {current.agentId && (
                    <div>
                      <dt>Agent</dt>
                      <dd>{current.agentId}</dd>
                    </div>
                  )}
                  {current.role && (
                    <div>
                      <dt>Role</dt>
                      <dd>{current.role}</dd>
                    </div>
                  )}
                  {current.tenantId && (
                    <div>
                      <dt>Tenant</dt>
                      <dd>{current.tenantId}</dd>
                    </div>
                  )}
                  {current.faults.length > 0 && (
                    <div>
                      <dt>Faults</dt>
                      <dd>{current.faults.join(", ")}</dd>
                    </div>
                  )}
                </dl>
                {current.error && <p className="step-error">{current.error}</p>}
                {roles.has(current.seq) && causal && (
                  <p className="step-cause">
                    <strong>{roles.get(current.seq)}</strong> of this failure
                    {causal.root_step === current.seq && causal.decisive_reason
                      ? `: ${causal.decisive_reason}`
                      : "."}
                  </p>
                )}
                {current.request !== undefined ? (
                  <>
                    <h4>Tool input</h4>
                    <pre>{current.request}</pre>
                    <h4>Tool response</h4>
                    <pre>{current.response}</pre>
                  </>
                ) : (
                  <p className="quiet">Tool inputs and responses were omitted from this export.</p>
                )}
              </article>
            </div>
          ) : (
            <EmptyState>
              {record?.steps === 0
                ? "The execution recorded no tool calls."
                : "No matching steps in this export."}
            </EmptyState>
          )}
          {(record || checks.length > 0) && (
            <div className="execution-result">
              {causal && <CausalChain causal={causal} />}
              {checks.length > 0 && <h3>Checks this execution is the example for</h3>}
              {checks.map((c) => (
                <p key={c.id}>
                  <strong>{c.description}</strong>
                  <br />
                  {c.example?.evidence}
                </p>
              ))}
              {record?.output !== undefined && (
                <details>
                  <summary>Agent’s recorded output</summary>
                  <pre>{record.output}</pre>
                </details>
              )}
              {record && (
                <p className="record-hash">
                  Audit record <code>{record.hash}</code>
                </p>
              )}
            </div>
          )}
        </section>
      ) : (
        <Panel title="Execution trace">
          <EmptyState>No executions match the current filters.</EmptyState>
        </Panel>
      )}
    </div>
  );
}
