import { Panel, statusTones } from "./components";
import type { Tone } from "./components";
import { number, percent, statusLabels, statuses } from "./evidence";
import type { EvidenceRun, Status } from "./evidence";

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
