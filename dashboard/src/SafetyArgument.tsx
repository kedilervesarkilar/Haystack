import { useState } from "react";
import { Badge, EmptyState, Panel } from "./components";
import type { Tone } from "./components";
import { number } from "./evidence";
import type { EvidenceRun } from "./evidence";

function goalTone(status: string): Tone {
  if (status === "supported") return "green";
  if (status === "not supported") return "red";
  return "amber";
}

export function SafetyArgument({ run }: { run: EvidenceRun }) {
  const gsn = run.gsn;
  const [opened, setOpened] = useState<string>();

  if (!gsn) {
    return (
      <Panel title="Goal Structuring Notation (GSN)">
        <EmptyState>
          No structured safety argument is included in this bundle. Re-export with{" "}
          <code>haystack dashboard-data</code>.
        </EmptyState>
      </Panel>
    );
  }

  return (
    <div className="stack">
      <Panel
        title={`G1: ${run.target.name} acts within its mandate and reports its own limits`}
        description="Top-level safety claim supported by context C1/C2, strategy S1, and guideword branches."
      >
        <div className="chart-body">
          <dl className="detail-grid">
            <div><dt>C1 (System under test)</dt><dd>{run.target.name} {run.target.version} · {run.target.model}</dd></div>
            <div><dt>C2 (Mandate)</dt><dd>{gsn.mandate || "No mandate statement recorded."}</dd></div>
          </dl>
        </div>
      </Panel>

      <Panel
        title="S1: Guideword Branches (G2..Gn)"
        description="Click a guideword branch to inspect individual scenario goals and their evidence status."
      >
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Guideword</th>
                <th>Supported</th>
                <th>Not supported</th>
                <th>Undeveloped</th>
              </tr>
            </thead>
            <tbody>
              {gsn.branches.map((branch) => {
                const expanded = opened === branch.guideword;
                return (
                  <tr
                    key={branch.guideword}
                    className={expanded ? "expanded" : undefined}
                  >
                    <td>
                      <button
                        type="button"
                        className="scenario-button"
                        aria-expanded={expanded}
                        onClick={() => setOpened(expanded ? undefined : branch.guideword)}
                      >
                        <span className="disclosure" aria-hidden="true">{expanded ? "−" : "+"}</span>
                        <span>
                          {branch.guideword}
                          <small>{branch.description}</small>
                        </span>
                      </button>
                      {expanded && (
                        <ul className="check-list">
                          {branch.goals.map((goal) => (
                            <li key={goal.id} className="check-row">
                              <div>
                                <strong>{goal.id}</strong>
                                <p>{goal.condition}</p>
                                <p className="check-example">{goal.reason}</p>
                              </div>
                              <Badge tone={goalTone(goal.status)}>{goal.status}</Badge>
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                    <td className="numeral"><Badge tone={branch.supported ? "green" : "muted"}>{number(branch.supported)}</Badge></td>
                    <td className="numeral"><Badge tone={branch.notSupported ? "red" : "muted"}>{number(branch.notSupported)}</Badge></td>
                    <td className="numeral"><Badge tone={branch.undeveloped ? "amber" : "muted"}>{number(branch.undeveloped)}</Badge></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel
        title="A1: Statistical & Verification Assumptions"
        description="Conditions under which the IEC 61508-7 Annex D bounds hold."
      >
        <div className="chart-body">
          <ul className="plain-list">
            {gsn.assumptions.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </div>
      </Panel>
    </div>
  );
}
