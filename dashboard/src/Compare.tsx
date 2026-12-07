import { useState } from "react";
import { Badge, EmptyState, Panel, StatusBadge } from "./components";
import type { Tone } from "./components";
import { ADDED, BETTER, REMOVED, WORSE, compareRuns, tally } from "./comparison";
import type { Change } from "./comparison";
import type { EvidenceRun, Scenario } from "./evidence";

function tone(change: Change): Tone {
  if (WORSE.includes(change)) return "red";
  if (BETTER.includes(change)) return "green";
  if (change === ADDED || change === REMOVED) return "blue";
  return "muted";
}

function Side({ scenario }: { scenario: Scenario | undefined }) {
  if (!scenario) return <span className="quiet">—</span>;
  return (
    <>
      <StatusBadge status={scenario.status} />{" "}
      <span className="numeral quiet">{tally(scenario)}</span>
    </>
  );
}

export function CompareView({ runs, current }: { runs: EvidenceRun[]; current: EvidenceRun }) {
  const other = runs.find((r) => r.auditHead !== current.auditHead) ?? current;
  const [beforeHead, setBeforeHead] = useState(other.auditHead);
  const [afterHead, setAfterHead] = useState(current.auditHead);

  if (runs.length < 2) {
    return (
      <Panel title="Run Comparison">
        <EmptyState>
          Load or import at least two evidence runs to compare regressions and improvements side by side.
        </EmptyState>
      </Panel>
    );
  }

  const before = runs.find((r) => r.auditHead === beforeHead) ?? runs[0];
  const after = runs.find((r) => r.auditHead === afterHead) ?? runs[1];
  const rows = compareRuns(before.scenarios, after.scenarios);
  const worse = rows.filter((r) => WORSE.includes(r.change)).length;
  const better = rows.filter((r) => BETTER.includes(r.change)).length;

  return (
    <div className="stack">
      <Panel
        title="Side-by-Side Run Comparison"
        description={
          "The rule of haystack compare: a pass rate changed when Fisher's exact test gives " +
          "p < 0.05, or when every run passed before and none after, or when silent failures " +
          "appear with a lower rate; anything less is within noise. Where runs passed on both " +
          "sides, a change from one outcome to several is “now inconsistent”. Runs are " +
          "passed/counted; ~n means n different outcomes."
        }
      >
        <div className="filters">
          <label className="run-select">
            <span>Before</span>
            <select value={before.auditHead} onChange={(e) => setBeforeHead(e.target.value)}>
              {runs.map((r) => <option key={r.auditHead} value={r.auditHead}>{r.label}</option>)}
            </select>
          </label>
          <label className="run-select">
            <span>After</span>
            <select value={after.auditHead} onChange={(e) => setAfterHead(e.target.value)}>
              {runs.map((r) => <option key={r.auditHead} value={r.auditHead}>{r.label}</option>)}
            </select>
          </label>
          <Badge tone={worse > 0 ? "red" : "green"}>{worse} worse</Badge>
          <Badge tone={better > 0 ? "green" : "muted"}>{better} better</Badge>
        </div>

        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Before ({before.label})</th>
                <th>After ({after.label})</th>
                <th>Change</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ id, before: b, after: a, change }) => (
                <tr key={id}>
                  <td>
                    <strong>{(a ?? b)?.title ?? id}</strong>
                    <div><small className="quiet">{id}</small></div>
                  </td>
                  <td><Side scenario={b} /></td>
                  <td><Side scenario={a} /></td>
                  <td><Badge tone={tone(change)}>{change}</Badge></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
