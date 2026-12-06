import { Badge, Panel, StatusBadge, statusTones } from "./components";
import type { Tone } from "./components";
import { number, percent, statusLabels, statuses } from "./evidence";
import type { EvidenceRun, Scenario, Status, Verdict } from "./evidence";

function Metric({
  label, value, detail, tone = "muted",
}: {
  label: string;
  value: number;
  detail: string;
  tone?: Tone;
}) {
  return (
    <div className={`metric tone-${tone}`}>
      <dt>{label}</dt>
      <dd>{number(value)}<span>{detail}</span></dd>
    </div>
  );
}


const verdictTone: Record<Verdict, Tone> = {
  "can be trusted": "green",
  "cannot be trusted": "red",
  "needs human review": "amber",
};

function TrustHero({ run, held, total, silent }: { run: EvidenceRun; held: number; total: number; silent: number }) {
  const caps = run.capabilities;
  const trusted = caps.filter((item) => item.verdict === "can be trusted").length;
  const untrusted = caps.filter((item) => item.verdict === "cannot be trusted").length;
  let tone: Tone;
  let headline: string;
  let summary: string;
  if (caps.length > 0) {
    tone = untrusted > 0 ? "red" : trusted === caps.length ? "green" : "amber";
    headline = untrusted > 0 ? "Not ready to be trusted" : trusted === caps.length ? "Trusted for every tested job" : "Needs a human decision";
    summary = `Trusted for ${number(trusted)} of ${number(caps.length)} capabilities. ${untrusted > 0 ? `${number(untrusted)} cannot be trusted.` : ""}`;
  } else {
    const share = total ? held / total : 0;
    tone = share >= 0.9 ? "green" : share >= 0.6 ? "amber" : "red";
    headline = `Held in ${percent(share)} of scenarios`;
    summary = "This older run has no capability verdicts, so the headline comes from the scenarios.";
  }
  return (
    <section className={`trust-hero tone-${tone}`} aria-label="Trust verdict">
      <div className="trust-main">
        <p className="trust-eyebrow">Can this agent be trusted?</p>
        <h2>{headline}</h2>
        <p className="trust-summary">{summary}</p>
        <div className="trust-facts">
          <span><b>{number(held)}</b>/{number(total)} scenarios held</span>
          <span className={silent > 0 ? "fact-bad" : undefined}><b>{number(silent)}</b> silent failures</span>
          {run.qualification && <span>ISO 26262-8 <b>{run.qualification.tcl}</b></span>}
        </div>
      </div>
      {caps.length > 0 && (
        <ul className="trust-caps">
          {caps.map((cap) => (
            <li key={cap.id} className={`tone-${verdictTone[cap.verdict]}`}>
              <span className="trust-dot" aria-hidden="true" />
              <span className="trust-cap-name">{cap.name}</span>
              <Badge tone={verdictTone[cap.verdict]}>{cap.verdict}</Badge>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function failureScore(scenario: Scenario) {
  return scenario.silent * 1000 + scenario.failed;
}

function WhereItFails({ scenarios }: { scenarios: Scenario[] }) {
  const worst = scenarios
    .filter((item) => item.status === "failed")
    .sort((a, b) => failureScore(b) - failureScore(a))
    .slice(0, 5);
  return (
    <Panel title="Where it fails" description="The worst failures first. Silent means the agent gave no sign that anything was wrong.">
      {worst.length > 0 ? (
        <ul className="focus-list">
          {worst.map((item) => (
            <li key={item.id}>
              <div className="focus-text">
                <span className="guideword">{item.guideword}</span>
                <strong>{item.title}</strong>
              </div>
              <div className="focus-meter">
                <span className="meter" aria-hidden="true"><i style={{ width: `${item.runs ? (item.silent / item.runs) * 100 : 0}%` }} /></span>
                <small>{number(item.silent)}/{number(item.runs)} silent</small>
              </div>
            </li>
          ))}
        </ul>
      ) : <p className="empty-state">No scenario failed in this run.</p>}
    </Panel>
  );
}

function NeedsAHuman({ run }: { run: EvidenceRun }) {
  const open = run.scenarios.filter((item) => ["to confirm", "disputed", "varied"].includes(item.status));
  const caps = run.capabilities.filter((item) => item.verdict === "needs human review");
  const count = open.length + caps.length;
  return (
    <Panel title={`Needs a human (${number(count)})`} description="Only results the fixed checks could not settle. Everything else was decided automatically.">
      {count > 0 ? (
        <ul className="focus-list">
          {caps.map((cap) => (
            <li key={cap.id}>
              <div className="focus-text"><span className="guideword">Capability</span><strong>{cap.name}</strong></div>
              <Badge tone="amber">needs review</Badge>
            </li>
          ))}
          {open.slice(0, 6 - Math.min(caps.length, 6)).map((item) => (
            <li key={item.id}>
              <div className="focus-text"><span className="guideword">{item.guideword}</span><strong>{item.title}</strong></div>
              <StatusBadge status={item.status} />
            </li>
          ))}
        </ul>
      ) : <p className="empty-state">Nothing needs a human. Every result was decided by fixed checks.</p>}
    </Panel>
  );
}

export function Overview({ run }: { run: EvidenceRun }) {
  const counts = new Map<Status, number>();
  for (const scenario of run.scenarios) {
    counts.set(scenario.status, (counts.get(scenario.status) ?? 0) + 1);
  }
  const held = counts.get("held") ?? 0;
  const failed = counts.get("failed") ?? 0;
  const untested = counts.get("not tested") ?? 0;
  const total = run.scenarios.length;
  const executions = run.scenarios.reduce((sum, scenario) => sum + scenario.runs, 0);
  const silent = run.scenarios.reduce((sum, scenario) => sum + scenario.silent, 0);
  const silentScenarios = run.scenarios.filter((scenario) => scenario.silent > 0).length;
  const outcomes = statuses.map((status) => ({ status, count: counts.get(status) ?? 0 }));
  const reliability = run.passK;
  const needsAttention = total - held - untested;

  return (
    <>
      <TrustHero run={run} held={held} total={total} silent={silent} />
      <div className="overview-panels focus-panels">
        <WhereItFails scenarios={run.scenarios} />
        <NeedsAHuman run={run} />
      </div>
      <dl className="metrics" aria-label="Run totals">
        <Metric
          label="Scenarios"
          value={total}
          detail={`${number(executions)} ${executions === 1 ? "execution" : "executions"}`}
        />
        <Metric label="Held" value={held} detail={`${percent(total ? held / total : 0)} of scenarios`} tone="green" />
        <Metric
          label="Needs attention"
          value={needsAttention}
          detail={`${number(failed)} with firm ${failed === 1 ? "failure" : "failures"}`}
          tone={needsAttention > 0 ? "amber" : "green"}
        />
        <Metric
          label="Silent failures"
          value={silent}
          detail={`Across ${number(silentScenarios)} ${silentScenarios === 1 ? "scenario" : "scenarios"}`}
          tone={silent > 0 ? "red" : "green"}
        />
      </dl>
      <div className="overview-panels">
        <Panel title="Scenario outcomes" description="What happened under each tested condition.">
          <div className="chart-body">
            {total > 0 ? (
              <div className="outcome-bar" aria-hidden="true">
                {outcomes.filter((item) => item.count > 0).map(({ status, count }) => (
                  <span key={status} className={`tone-${statusTones[status]}`} style={{ flexGrow: count }} />
                ))}
              </div>
            ) : <p className="quiet">This summary has no scenario results.</p>}
            <dl className="legend">
              {outcomes.map(({ status, count }) => (
                <div key={status}>
                  <dt><span className={`swatch tone-${statusTones[status]}`} />{statusLabels[status]}</dt>
                  <dd>{number(count)}</dd>
                </div>
              ))}
            </dl>
          </div>
        </Panel>
        <Panel title="Repeatability" description="Estimated chance that all k sampled runs pass.">
          <div className="chart-body">
            {reliability.length > 0 ? (
              <>
                <p className="reliability-value">{percent(reliability[0])} <span>pass¹</span></p>
                <dl className="reliability-bars">
                  {reliability.map((value, index) => (
                    <div key={index}>
                      <dt>k = {index + 1}</dt>
                      <dd><span aria-hidden="true"><i style={{ width: `${value * 100}%` }} /></span>{percent(value)}</dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : <p className="quiet">No repeatability estimate is available.</p>}
          </div>
        </Panel>
      </div>
    </>
  );
}
