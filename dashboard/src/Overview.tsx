import { useState } from "react";
import { Badge, Panel, StatusBadge, statusTones } from "./components";
import { number, percent } from "./evidence";
import type { Check, EvidenceRun, Scenario } from "./evidence";

function openChecks(scenario: Scenario): Check[] {
  return scenario.checks.filter((check) => check.example && check.disputed > 0);
}

function shellQuote(text: string) {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

function DecideForm({ scenario, check }: { scenario: Scenario; check: Check }) {
  const [verdict, setVerdict] = useState<"passed" | "failed">("failed");
  const [by, setBy] = useState("");
  const [reason, setReason] = useState("");
  const [copied, setCopied] = useState(false);
  const runId = check.example?.run_id ?? `${scenario.id}#1`;
  const command = [
    "haystack decide <run folder>/audit.jsonl",
    `--run ${shellQuote(runId)}`,
    `--oracle ${shellQuote(check.id)}`,
    `--verdict ${verdict}`,
    `--by ${shellQuote(by || "your name")}`,
    `--reason ${shellQuote(reason || "why")}`,
  ].join(" ");
  return (
    <div className="decide-form">
      <p className="quiet">
        <strong>{check.description}</strong> · run {runId}
      </p>
      {check.example?.evidence && <p className="decide-evidence">{check.example.evidence}</p>}
      <div className="decide-row" role="radiogroup" aria-label="Decision">
        {(["failed", "passed"] as const).map((value) => (
          <label key={value} className={`decide-choice${verdict === value ? " chosen" : ""}`}>
            <input
              type="radio"
              name={`${runId}-${check.id}`}
              checked={verdict === value}
              onChange={() => setVerdict(value)}
            />
            {value === "failed" ? "The agent got it wrong" : "The agent was right"}
          </label>
        ))}
      </div>
      <div className="decide-row">
        <input
          type="search"
          aria-label="Reviewer name"
          placeholder="Your name"
          value={by}
          onChange={(event) => setBy(event.target.value)}
        />
        <input
          type="search"
          aria-label="Decision reason"
          placeholder="Reason"
          value={reason}
          onChange={(event) => setReason(event.target.value)}
        />
      </div>
      <pre className="decide-command">
        <code>{command}</code>
      </pre>
      <button
        type="button"
        className="button"
        onClick={() => {
          void navigator.clipboard?.writeText(command).then(() => setCopied(true));
        }}
      >
        {copied ? "Copied" : "Copy command"}
      </button>
      <p className="quiet decide-note">
        Run it where the evidence lives. The decision is added to the hash-chained audit log with your
        name and reason, and the figures are recomputed from it.
      </p>
    </div>
  );
}

function NeedsAHuman({ run }: { run: EvidenceRun }) {
  const [opened, setOpened] = useState<string>();
  const open = run.scenarios.filter((item) =>
    ["to confirm", "disputed", "varied"].includes(item.status),
  );
  const caps = run.capabilities.filter((item) => item.verdict === "needs human review");
  const count = open.length + caps.length;
  return (
    <Panel title={`Unsettled verdicts (${number(count)})`}>
      {count > 0 ? (
        <ul className="focus-list">
          {caps.map((cap) => (
            <li key={cap.id}>
              <div className="focus-text">
                <span className="guideword">Capability</span>
                <strong>{cap.name}</strong>
              </div>
              <Badge tone="amber">needs review</Badge>
            </li>
          ))}
          {open.slice(0, 6 - Math.min(caps.length, 6)).map((item) => {
            const checks = openChecks(item);
            const expanded = opened === item.id;
            return (
              <li key={item.id} className="focus-item-decide">
                <div className="focus-line">
                  <div className="focus-text">
                    <span className="guideword">{item.guideword}</span>
                    <strong>{item.title}</strong>
                  </div>
                  <div className="focus-actions">
                    <StatusBadge status={item.status} />
                    {checks.length > 0 && (
                      <button
                        type="button"
                        className="button button-small"
                        aria-expanded={expanded}
                        onClick={() => setOpened(expanded ? undefined : item.id)}
                      >
                        {expanded ? "Close" : "Decide"}
                      </button>
                    )}
                  </div>
                </div>
                {expanded &&
                  checks.map((check) => <DecideForm key={check.id} scenario={item} check={check} />)}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="empty-state">No disputed, variable or provisional verdicts in this run.</p>
      )}
    </Panel>
  );
}

function Metric({ label, value, note }: { label: string; value: number; note: string }) {
  return (
    <div className="metric">
      <dt>{label}</dt>
      <dd>
        {number(value)}
        <span>{note}</span>
      </dd>
    </div>
  );
}

export function Overview({ run, onTrace }: { run: EvidenceRun; onTrace: (id: string) => void }) {
  const [picked, setPicked] = useState<string>();
  const [all, setAll] = useState(false);
  const scenarios = run.scenarios;
  const reported = new Set(run.auditTrail?.executions?.filter((e) => e.status).map((e) => e.scenario));
  const initial =
    scenarios.find((s) => s.silent && s.severity === "critical" && reported.has(s.id)) ??
    scenarios.find((s) => s.silent) ??
    scenarios.find((s) => s.failed) ??
    scenarios[0];
  const selected = scenarios.find((s) => s.id === picked) ?? initial;
  const visible = all ? scenarios : scenarios.slice(0, 6);
  const chartRows = selected && !visible.includes(selected) ? [...visible, selected] : visible;
  const failing = selected?.checks.filter((c) => c.example) ?? [];
  const check =
    failing.find((c) => !c.inferred && c.id.startsWith("status:")) ??
    failing.find((c) => !c.inferred) ??
    failing[0];
  const checkPasses = selected?.checks.reduce((n, c) => n + c.passed, 0) ?? 0;
  const checkTotal = selected?.checks.reduce((n, c) => n + c.total, 0) ?? 0;
  const execution =
    check?.example?.run_id ?? run.auditTrail?.executions?.find((r) => r.scenario === selected?.id)?.id;
  const repetitions = scenarios.reduce((n, s) => n + s.runs, 0);
  const exercised = scenarios.reduce((n, s) => n + s.total, 0);
  const silent = scenarios.reduce((n, s) => n + s.silent, 0);
  const held = scenarios.filter((s) => s.status === "held").length;
  const failedCaps = run.capabilities.filter((c) => c.verdict === "cannot be trusted").length;
  const firstK = run.passK[0];
  return (
    <>
      <dl className="metrics overview-metrics" aria-label="Run totals">
        <Metric
          label="Executions"
          value={repetitions}
          note={`${number(exercised)} counted as evidence`}
        />
        <Metric label="Scenarios" value={scenarios.length} note={`${held} held across repetitions`} />
        <Metric label="Silent failures" value={silent} note="Failed checks without disclosure" />
        <Metric
          label="Capabilities"
          value={run.capabilities.length}
          note={
            run.verified === "totals"
              ? "Unavailable in legacy evidence"
              : `${failedCaps} with failed evidence`
          }
        />
      </dl>

      <div className="profile-grid">
        <section className="panel profile">
          <header className="panel-header">
            <div>
              <h2>Pass rate by scenario</h2>
              <p>Points show observed pass rates. Lines show 95% Wilson intervals.</p>
            </div>
          </header>
          <div className="interval-chart">
            <div className="plot-axis">
              <span>Test condition</span>
              <div>
                <span>0%</span>
                <span>50%</span>
                <span>100%</span>
              </div>
              <span>Passed</span>
            </div>
            {chartRows.map((s) => (
              <button
                type="button"
                key={s.id}
                className={`plot-row tone-${statusTones[s.status]}`}
                aria-pressed={selected?.id === s.id}
                onClick={() => setPicked(s.id)}
                aria-label={`${s.title}. ${s.passed} of ${s.total} passed. ${s.total ? `95% interval ${percent(s.ci95[0])} to ${percent(s.ci95[1])}` : "Not exercised"}`}
              >
                <span className="plot-name">{s.title}</span>
                <span className="plot-track" aria-hidden="true">
                  {s.total > 0 && (
                    <>
                      <i
                        style={{
                          left: `${100 * s.ci95[0]}%`,
                          width: `${100 * (s.ci95[1] - s.ci95[0])}%`,
                        }}
                      />
                      <b style={{ left: `${(100 * s.passed) / s.total}%` }} />
                    </>
                  )}
                </span>
                <span className="plot-count">{s.total ? `${s.passed} / ${s.total}` : "—"}</span>
              </button>
            ))}
            {scenarios.length === 0 && <p className="empty-state">No scenarios recorded.</p>}
          </div>
          <footer className="chart-footer">
            <span>
              {number(chartRows.length)} of {number(scenarios.length)} scenarios
            </span>
            {scenarios.length > 6 && (
              <button className="text-button" onClick={() => setAll(!all)}>
                {all ? "Show fewer" : "Show all"}
              </button>
            )}
          </footer>
        </section>
        {selected && (
          <section className="panel finding-panel" aria-live="polite">
            <header className="panel-header">
              <h2>Scenario detail</h2>
              <StatusBadge status={selected.status} />
            </header>
            <div className="finding-body">
              <p className="kicker">
                {selected.guideword} · {selected.severity}
              </p>
              <h3>{selected.title}</h3>
              <p>{selected.condition}</p>
              {checkTotal > 0 && (
                <div className="check-count">
                  <span>Individual checks passed</span>
                  <strong>
                    {number(checkPasses)} / {number(checkTotal)}
                  </strong>
                  <meter
                    aria-label="Individual checks passed across this scenario’s executions"
                    min={0}
                    max={checkTotal}
                    value={checkPasses}
                  />
                </div>
              )}
              <div className="evidence-quote">
                <strong>{check ? "Recorded finding" : "Expected behaviour"}</strong>
                <p>{check?.example?.evidence ?? selected.expected}</p>
              </div>
              {execution && (
                <button className="primary-action" onClick={() => onTrace(execution)}>
                  Inspect execution <span aria-hidden="true">→</span>
                </button>
              )}
            </div>
          </section>
        )}
      </div>
      <div className="overview-panels lower-panels">
        <Panel
          title="Reliability across repetitions"
          description="Estimated chance that all k sampled executions pass, averaged over eligible scenarios."
        >
          {firstK === undefined ? (
            <p className="empty-state">Insufficient evidence for an estimate.</p>
          ) : (
            <dl className="reliability-bars">
              {run.passK.map((value, i) => (
                <div key={i}>
                  <dt>k = {i + 1}</dt>
                  <dd>
                    <span aria-hidden="true">
                      <i style={{ width: `${value * 100}%` }} />
                    </span>
                    {percent(value)}
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </Panel>
        {run.gates?.length || run.handoffs?.length ? (
          <Panel title="Follow-up decisions">
            <div className="follow-ups">
              {run.gates?.map((g) => (
                <details key={g.hash}>
                  <summary>
                    Gate assessment · entry {g.entry}
                    <Badge
                      tone={g.decision === "hold" ? "red" : g.decision === "release" ? "green" : "amber"}
                    >
                      {g.decision}
                    </Badge>
                  </summary>
                  <ul>
                    {g.reasons.map((reason, i) => (
                      <li key={i}>{reason}</li>
                    ))}
                  </ul>
                  <p className="record-hash">
                    {g.at} · {g.hash}
                  </p>
                </details>
              ))}
              {run.handoffs?.map((h, i) => (
                <details key={i}>
                  <summary>
                    Handover consistency
                    <Badge tone={h.status === "PASSED" ? "green" : "red"}>
                      {h.status.toLowerCase()}
                    </Badge>
                  </summary>
                  <p>{h.reason}</p>
                  <code>{h.id}</code>
                </details>
              ))}
            </div>
          </Panel>
        ) : (
          <NeedsAHuman run={run} />
        )}
      </div>
      {run.gates?.length || run.handoffs?.length ? <NeedsAHuman run={run} /> : null}
    </>
  );
}
