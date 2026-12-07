import { useState } from "react";
import { Badge, EmptyState, Panel } from "./components";
import { number } from "./evidence";
import type { EvidenceRun } from "./evidence";

export function AuditTrailView({ run }: { run: EvidenceRun }) {
  const trail = run.auditTrail;
  const [search, setSearch] = useState("");
  const [toolFilter, setToolFilter] = useState("all");
  const [onlyFaults, setOnlyFaults] = useState(false);

  if (!trail) {
    return (
      <Panel title="Audit & Trace Explorer">
        <EmptyState>
          No step-level audit trail was exported in this bundle. Re-export with{" "}
          <code>haystack dashboard-data</code>.
        </EmptyState>
      </Panel>
    );
  }

  const needle = search.trim().toLowerCase();
  const filtered = trail.events.filter((ev) => {
    if (toolFilter !== "all" && ev.tool !== toolFilter) return false;
    if (onlyFaults && !ev.error && ev.faults.length === 0) return false;
    if (
      needle &&
      ![ev.runId, ev.scenario, ev.tool, ev.error ?? "", ev.agentId ?? "", ev.tenantId ?? ""]
        .some((v) => v.toLowerCase().includes(needle))
    ) {
      return false;
    }
    return true;
  });

  return (
    <div className="stack">
      <dl className="metrics" aria-label="Audit trail statistics">
        <div className="metric tone-muted">
          <dt>Audit records</dt>
          <dd>{number(trail.recordCount)}<span>Hash-chained entries</span></dd>
        </div>
        <div className="metric tone-muted">
          <dt>Trace steps</dt>
          <dd>{number(trail.eventCount)}<span>Recorded tool &amp; model events</span></dd>
        </div>
        <div className="metric tone-blue">
          <dt>LLM calls tagged</dt>
          <dd>{number(trail.llmCallCount)}<span>Model-proxy tagged events</span></dd>
        </div>
        <div className="metric tone-green">
          <dt>Distinct tools</dt>
          <dd>{number(trail.tools.length)}<span>Observed at boundary</span></dd>
        </div>
      </dl>

      <Panel
        title="Step-Level Trace Events"
        description="Chronological tool calls, injected faults, errors, timestamps, durations, and actor attribution."
      >
        <div className="filters">
          <label className="search-field">
            <span className="visually-hidden">Search trace events</span>
            <input
              type="search"
              placeholder="Search run id, scenario, tool, error, actor, tenant"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </label>
          <label>
            <span className="visually-hidden">Filter by tool</span>
            <select value={toolFilter} onChange={(e) => setToolFilter(e.target.value)}>
              <option value="all">All tools</option>
              {trail.tools.map((tool) => <option key={tool} value={tool}>{tool}</option>)}
            </select>
          </label>
          <button
            type="button"
            className="button"
            onClick={() => setOnlyFaults((v) => !v)}
          >
            {onlyFaults ? "Showing errors/faults only" : "Errors & faults only"}
          </button>
        </div>
        {trail.events.length < trail.eventCount && (
          <p className="notice notice-warning" role="status">
            Bundle preview holds {number(trail.events.length)} of {number(trail.eventCount)} total
            trace events (prioritizing errors, injected faults, and most recent steps in chronological order).
            Use <code>haystack query</code> on <code>audit.jsonl</code> for the full history.
          </p>
        )}
        {filtered.length > 0 ? (
          <>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Run / Seq</th>
                    <th>Tool</th>
                    <th>Timing</th>
                    <th>Faults / Actor</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.slice(0, 100).map((ev, idx) => (
                    <tr key={`${ev.runId}-${ev.seq}-${idx}`}>
                      <td>
                        <code>{ev.runId}</code> <span className="quiet">#{ev.seq}</span>
                      </td>
                      <td>
                        <code>{ev.tool}</code>
                        {ev.llmCall && <> <Badge tone="blue">LLM</Badge></>}
                      </td>
                      <td className="numeral quiet">
                        {ev.durationMs != null ? `${ev.durationMs.toFixed(1)} ms` : "—"}
                        {ev.timestamp && <div><small>{ev.timestamp}</small></div>}
                      </td>
                      <td>
                        {ev.faults.length > 0 && <Badge tone="amber">{ev.faults.join(", ")}</Badge>}
                        {ev.agentId && <span className="quiet"> {ev.agentId}</span>}
                        {ev.tenantId && <Badge tone="muted">tenant:{ev.tenantId}</Badge>}
                      </td>
                      <td>
                        {ev.error
                          ? <Badge tone="red">{ev.error.slice(0, 80)}</Badge>
                          : <Badge tone="green">OK</Badge>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {filtered.length > 100 && (
              <div className="panel-footer">
                <span>
                  Showing first 100 of {number(filtered.length)} matching trace events. Narrow your search or tool filter to inspect earlier or later steps.
                </span>
              </div>
            )}
          </>
        ) : <EmptyState>No trace events match these filters.</EmptyState>}
      </Panel>
    </div>
  );
}
