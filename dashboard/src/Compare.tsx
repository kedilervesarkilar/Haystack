import { useState } from "react";
import { Badge, EmptyState, Panel, StatusBadge } from "./components";
import type { EvidenceRun } from "./evidence";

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
  const beforeMap = new Map(before.scenarios.map((s) => [s.id, s]));
  const afterMap = new Map(after.scenarios.map((s) => [s.id, s]));
  const allIds = [...new Set([...beforeMap.keys(), ...afterMap.keys()])].sort();

  const rows = allIds.map((id) => {
    const b = beforeMap.get(id);
    const a = afterMap.get(id);
    let delta: "regressed" | "improved" | "same" | "added" | "removed" = "same";
    if (!b) delta = "added";
    else if (!a) delta = "removed";
    else if (b.status === "held" && a.status !== "held") delta = "regressed";
    else if (b.status !== "held" && a.status === "held") delta = "improved";
    else if (b.failed < a.failed || b.silent < a.silent) delta = "regressed";
    else if (b.failed > a.failed || b.silent > a.silent) delta = "improved";
    return { id, b, a, delta };
  });

  const regressed = rows.filter((r) => r.delta === "regressed").length;
  const improved = rows.filter((r) => r.delta === "improved").length;

  return (
    <div className="stack">
      <Panel
        title="Side-by-Side Run Comparison"
        description="Compare any two verified runs for regressions, improvements, and silent-failure shifts."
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
          <Badge tone={regressed > 0 ? "red" : "green"}>{regressed} regressed</Badge>
          <Badge tone={improved > 0 ? "green" : "muted"}>{improved} improved</Badge>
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
              {rows.map(({ id, b, a, delta }) => (
                <tr key={id}>
                  <td>
                    <strong>{(a ?? b)?.title ?? id}</strong>
                    <div><small className="quiet">{id}</small></div>
                  </td>
                  <td>
                    {b ? (
                      <>
                        <StatusBadge status={b.status} />{" "}
                        <span className="numeral quiet">{b.passed}/{b.total}</span>
                      </>
                    ) : <span className="quiet">—</span>}
                  </td>
                  <td>
                    {a ? (
                      <>
                        <StatusBadge status={a.status} />{" "}
                        <span className="numeral quiet">{a.passed}/{a.total}</span>
                      </>
                    ) : <span className="quiet">—</span>}
                  </td>
                  <td>
                    <Badge
                      tone={
                        delta === "regressed"
                          ? "red"
                          : delta === "improved"
                            ? "green"
                            : delta === "same"
                              ? "muted"
                              : "blue"
                      }
                    >
                      {delta}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
