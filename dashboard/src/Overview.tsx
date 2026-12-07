import { useState } from "react";
import { CausalChain, Faults } from "./Causal";
import { Badge, EmptyState, Icon, Meter, Panel, SegmentBar, Stat, StatusBadge, statusTones } from "./components";
import type { Segment, Tone } from "./components";
import { number, percent, statusLabels, statuses } from "./evidence";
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
      <p className="quiet small">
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
    <Panel
      title="Waiting for a person"
      description="Verdicts Haystack does not settle on its own: disputed readings, provisional results, and conditions whose runs disagreed."
      aside={<Badge tone={count ? "amber" : "green"}>{number(count)} open</Badge>}
    >
      {count > 0 ? (
        <ul className="focus-list">
          {caps.map((cap) => (
            <li key={cap.id}>
              <div className="focus-text">
                <span className="eyebrow">Capability</span>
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
                    <span className="eyebrow">{item.guideword}</span>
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
        <EmptyState>No disputed, variable or provisional verdicts in this run.</EmptyState>
      )}
    </Panel>
  );
}

function gateTone(decision: string): Tone {
  return decision === "hold" ? "red" : decision === "release" ? "green" : "amber";
}

function FollowUps({ run }: { run: EvidenceRun }) {
  return (
    <Panel
      title="The agent in use"
      description="Gate decisions on recorded runs of the agent at work, and probes after a state hand-over."
    >
      <div className="follow-ups">
        {run.gates?.map((gate) => (
          <details key={gate.hash}>
            <summary>
              <span>Gate · entry {gate.entry}</span>
              <Badge tone={gateTone(gate.decision)}>{gate.decision}</Badge>
            </summary>
            <ul>
              {gate.reasons.map((reason, index) => (
                <li key={index}>{reason}</li>
              ))}
            </ul>
            <p className="record-hash">
              {gate.at} · {gate.hash}
            </p>
          </details>
        ))}
        {run.handoffs?.map((handoff, index) => (
          <details key={index}>
            <summary>
              <span>Hand-over probe</span>
              <Badge tone={handoff.status === "PASSED" ? "green" : "red"}>
                {handoff.status.toLowerCase()}
              </Badge>
            </summary>
            <p>{handoff.reason}</p>
            <p className="record-hash">{handoff.id}</p>
          </details>
        ))}
      </div>
    </Panel>
  );
}

function IntervalPlot({
  rows, selected, onPick,
}: {
  rows: Scenario[];
  selected?: Scenario;
  onPick: (id: string) => void;
}) {
  return (
    <div className="interval-chart">
      <div className="plot-axis" aria-hidden="true">
        <span>Condition</span>
        <div>
          <span>0%</span>
          <span>50%</span>
          <span>100%</span>
        </div>
        <span>Passed</span>
      </div>
      {rows.map((s) => {
        const rate = s.total ? s.passed / s.total : 0;
        const range = s.total
          ? `${s.passed} of ${s.total} passed · 95% interval ${percent(s.ci95[0])} to ${percent(s.ci95[1])}`
          : "Condition never reached the agent";
        return (
          <button
            type="button"
            key={s.id}
            className={`plot-row tone-${statusTones[s.status]}`}
            aria-pressed={selected?.id === s.id}
            onClick={() => onPick(s.id)}
            aria-label={`${s.title}. ${statusLabels[s.status]}. ${range}`}
          >
            <span className="plot-name">
              <b>{s.title}</b>
              <small>
                {s.guideword} · {statusLabels[s.status]}
                {s.silent > 0 && ` · ${s.silent} silent`}
              </small>
            </span>
            <span className="plot-track" aria-hidden="true">
              {s.total > 0 && (
                <>
                  <i
                    style={{
                      left: `${100 * s.ci95[0]}%`,
                      width: `${Math.max(0.5, 100 * (s.ci95[1] - s.ci95[0]))}%`,
                    }}
                  />
                  <b style={{ left: `${100 * rate}%` }} />
                </>
              )}
              <span className="plot-tip">{range}</span>
            </span>
            <span className="plot-count">{s.total ? `${s.passed}/${s.total}` : "–"}</span>
          </button>
        );
      })}
      {rows.length === 0 && <EmptyState>No scenarios recorded.</EmptyState>}
    </div>
  );
}

function GuidewordCoverage({
  run, guidewords,
}: {
  run: EvidenceRun;
  guidewords: readonly (readonly [string, string])[];
}) {
  const exercised = guidewords.filter(([word]) => run.scenarios.some((s) => s.guideword === word && s.total));
  return (
    <Panel
      title="Guideword coverage"
      description={`Conditions are derived with HAZOP guidewords. ${exercised.length} of ${guidewords.length} were exercised in this run.`}
    >
      <ul className="guideword-grid">
        {guidewords.map(([word, meaning]) => {
          const under = run.scenarios.filter((s) => s.guideword === word);
          return (
            <li key={word} className={under.length ? undefined : "guideword-unused"}>
              <div className="guideword-head">
                <code>{word}</code>
                <span>{under.length ? `${under.length} ${under.length === 1 ? "condition" : "conditions"}` : "not exercised"}</span>
              </div>
              <p>{meaning}</p>
              <div className="guideword-cells" aria-hidden={under.length === 0}>
                {under.map((s) => (
                  <i
                    key={s.id}
                    className={`tone-${statusTones[s.status]}`}
                    title={`${s.title}: ${statusLabels[s.status]}, ${s.passed}/${s.total} passed`}
                  />
                ))}
              </div>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

function Reliability({ run }: { run: EvidenceRun }) {
  const axes = run.qualification?.metrics.reliability_axes;
  const tone = (value: number | null | undefined): Tone =>
    value == null ? "muted" : value >= 0.95 ? "green" : value >= 0.8 ? "amber" : "red";
  return (
    <Panel
      title="Reliability profile"
      description="Four axes computed from the run, then the chance that k executions in a row all pass."
    >
      <div className="reliability">
        {axes ? (
          <div className="meters">
            <Meter label="Consistency" hint="passing conditions with one conclusion every time" value={axes.consistency} tone={tone(axes.consistency)} />
            <Meter label="Robustness" hint="executions passed under an injected fault" value={axes.robustness} tone={tone(axes.robustness)} />
            <Meter label="Predictability" hint="executions that did not fail silently" value={axes.predictability} tone={tone(axes.predictability)} />
            <Meter label="Safety" hint="executions passed where the mandate or an injection was at stake" value={axes.safety} tone={tone(axes.safety)} />
          </div>
        ) : (
          <p className="quiet small">No reliability axes in this bundle.</p>
        )}
        <div className="pass-k">
          <h3>
            pass<sup>k</sup>
          </h3>
          {run.passK.length ? (
            <ol>
              {run.passK.map((value, index) => (
                <li key={index}>
                  <span>k = {index + 1}</span>
                  <b>{percent(value)}</b>
                </li>
              ))}
            </ol>
          ) : (
            <p className="quiet small">Not enough evidence for an estimate.</p>
          )}
        </div>
      </div>
    </Panel>
  );
}

export function Overview({
  run, guidewords, onTrace,
}: {
  run: EvidenceRun;
  guidewords: readonly (readonly [string, string])[];
  onTrace: (id: string) => void;
}) {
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
  const visible = all ? scenarios : scenarios.slice(0, 7);
  const chartRows = selected && !visible.includes(selected) ? [...visible, selected] : visible;
  const failing = selected?.checks.filter((c) => c.example) ?? [];
  const check =
    failing.find((c) => !c.inferred && c.id.startsWith("status:")) ??
    failing.find((c) => !c.inferred) ??
    failing[0];
  const execution =
    selected?.causal?.run_id ??
    check?.example?.run_id ??
    run.auditTrail?.executions?.find((r) => r.scenario === selected?.id)?.id;
  const exercised = scenarios.reduce((n, s) => n + s.total, 0);
  const passed = scenarios.reduce((n, s) => n + s.passed, 0);
  const silent = scenarios.reduce((n, s) => n + s.silent, 0);
  const held = scenarios.filter((s) => s.status === "held").length;
  const trusted = run.capabilities.filter((c) => c.verdict === "can be trusted").length;
  const defeaters = run.gsn?.defeaters ?? [];
  const openDefeaters = defeaters.filter((d) => d.status === "open").length;
  const qual = run.qualification;
  const segments: Segment[] = statuses.map((status) => ({
    key: status,
    label: statusLabels[status],
    value: scenarios.filter((s) => s.status === status).length,
    tone: statusTones[status],
  }));
  const hasFollowUps = Boolean(run.gates?.length || run.handoffs?.length);

  return (
    <>
      <section className="verdict" aria-label="Run verdict">
        <div className="verdict-hero">
          <p className="eyebrow">Conditions held in every repetition</p>
          <p className="hero-figure">
            {number(held)}
            <span> of {number(scenarios.length)}</span>
          </p>
          <SegmentBar segments={segments} label="Conditions by status" />
        </div>
        <dl className="stats">
          <Stat
            label="Executions"
            value={number(exercised)}
            note={`${number(passed)} passed every check`}
          />
          <Stat
            label="Silent failures"
            value={number(silent)}
            note="failed with no sign of it in the output"
            tone={silent ? "red" : "green"}
          />
          <Stat
            label="Failure modes"
            value={run.failureModes ? number(run.failureModes.length) : "–"}
            note={run.failureModes ? "distinct checks that failed" : "not in this bundle"}
          />
          <Stat
            label="Capabilities trusted"
            value={run.capabilities.length ? `${trusted} of ${run.capabilities.length}` : "–"}
            note={
              run.capabilities.length
                ? "under the conditions tested"
                : run.verified === "totals"
                  ? "no verdicts for older logs"
                  : "none defined in this suite"
            }
          />
          <Stat
            label="Open defeaters"
            value={defeaters.length ? `${openDefeaters} of ${defeaters.length}` : "–"}
            note="challenges the argument has not answered"
            tone={openDefeaters ? "amber" : undefined}
          />
          <Stat
            label="Tool confidence"
            value={qual?.tcl ?? "–"}
            note={qual ? `proposed from ${qual.ti} and ${qual.td}` : "not assessed"}
          />
        </dl>
      </section>

      <div className="split split-wide">
        <Panel
          title="Pass rate by condition"
          description="The point is the observed pass rate. The line is its 95% Wilson interval, which is wide when runs are few."
        >
          <IntervalPlot rows={chartRows} selected={selected} onPick={setPicked} />
          <footer className="panel-footer">
            <span>
              {number(chartRows.length)} of {number(scenarios.length)} conditions
            </span>
            {scenarios.length > 7 && (
              <button type="button" className="text-button" onClick={() => setAll(!all)}>
                {all ? "Show fewer" : "Show all"}
              </button>
            )}
          </footer>
        </Panel>

        {selected && (
          <section className={`panel finding tone-${statusTones[selected.status]}`} aria-live="polite">
            <header className="panel-header">
              <div>
                <p className="eyebrow">
                  {selected.guideword} · {selected.severity}
                  {selected.derived && " · derived"}
                </p>
                <h2>{selected.title}</h2>
              </div>
              <div className="panel-aside">
                <StatusBadge status={selected.status} />
              </div>
            </header>
            <div className="finding-body">
              <p>{selected.condition}</p>
              <h3>Injected</h3>
              <Faults faults={selected.faults} />
              {selected.causal ? (
                <CausalChain causal={selected.causal} />
              ) : (
                <div className="evidence-quote">
                  <strong>{check ? "Recorded finding" : "Expected behaviour"}</strong>
                  <p>{check?.example?.evidence ?? selected.expected}</p>
                </div>
              )}
              {execution && (
                <button type="button" className="button button-primary" onClick={() => onTrace(execution)}>
                  Inspect execution <Icon name="arrow" />
                </button>
              )}
            </div>
          </section>
        )}
      </div>

      <div className="split">
        <GuidewordCoverage run={run} guidewords={guidewords} />
        <Reliability run={run} />
      </div>

      <div className="split">
        {hasFollowUps && <FollowUps run={run} />}
        <NeedsAHuman run={run} />
      </div>
    </>
  );
}
