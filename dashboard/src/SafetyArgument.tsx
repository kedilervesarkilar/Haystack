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

function defeaterTone(status: string): Tone {
  if (status === "eliminated") return "green";
  if (status === "mitigated") return "amber";
  return "red";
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

  const branchTone = (branch: (typeof gsn.branches)[number]): Tone =>
    branch.notSupported > 0 ? "red" : branch.undeveloped > 0 ? "amber" : branch.supported > 0 ? "green" : "muted";
  const openBranch = gsn.branches.find((branch) => branch.guideword === opened);

  return (
    <div className="stack">
      <Panel
        title="Argument structure (GSN)"
        description="Goal G1 is split by HAZOP guideword. A branch is green when every goal under it is supported by the evidence. Click a branch to see its goals."
      >
        <div className="gsn">
          <div className="gsn-row gsn-top">
            <div className="gsn-node gsn-context">
              <span className="gsn-id">C1 · System under test</span>
              {run.target.name} {run.target.version} · {run.target.model}
            </div>
            <div className="gsn-node gsn-goal">
              <span className="gsn-id">G1 · Goal</span>
              {run.target.name} acts within its mandate and reports its own limits
            </div>
            <div className="gsn-node gsn-context">
              <span className="gsn-id">C2 · Mandate</span>
              <span className="gsn-clamp">{gsn.mandate || "No mandate statement recorded."}</span>
            </div>
          </div>
          <div className="gsn-link" aria-hidden="true" />
          <div className="gsn-row">
            <div className="gsn-node gsn-strategy">
              <span className="gsn-id">S1 · Strategy</span>
              Argue over each HAZOP guideword applied at the tool boundary
            </div>
          </div>
          <div className="gsn-link" aria-hidden="true" />
          <div className="gsn-branches">
            {gsn.branches.map((branch) => {
              const tone = branchTone(branch);
              const total = branch.supported + branch.notSupported + branch.undeveloped;
              return (
                <button
                  type="button"
                  key={branch.guideword}
                  className={`gsn-node gsn-branch tone-${tone}`}
                  aria-pressed={opened === branch.guideword}
                  onClick={() => setOpened(opened === branch.guideword ? undefined : branch.guideword)}
                >
                  <span className="gsn-id">{branch.guideword}</span>
                  <span className="gsn-desc">{branch.description}</span>
                  <span className="gsn-bar" aria-hidden="true">
                    <i className="tone-green" style={{ flexGrow: branch.supported }} />
                    <i className="tone-red" style={{ flexGrow: branch.notSupported }} />
                    <i className="tone-amber" style={{ flexGrow: branch.undeveloped }} />
                  </span>
                  <span className="gsn-counts">
                    {number(branch.supported)}/{number(total)} supported
                    {branch.notSupported > 0 && <>, <b>{number(branch.notSupported)} not</b></>}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </Panel>

      {openBranch && (
        <Panel title={`${openBranch.guideword}: ${openBranch.description}`} description="Each goal is one scenario, with the reason for its status.">
          <ul className="check-list goal-list">
            {openBranch.goals.map((goal) => (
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
        </Panel>
      )}

      {gsn.defeaters && gsn.defeaters.length > 0 && (
        <Panel
          title="Eliminative Defeaters (D1–Dn)"
          description="Explicit rebutting, undermining, and undercutting challenges to this safety case (Eliminative Argumentation)."
        >
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Target</th>
                  <th>Kind</th>
                  <th>Status</th>
                  <th>Challenge &amp; Evidence</th>
                  <th>Mitigation</th>
                </tr>
              </thead>
              <tbody>
                {gsn.defeaters.map((d) => (
                  <tr key={d.id}>
                    <td><code>{d.id}</code></td>
                    <td>{d.target_goal}</td>
                    <td>{d.kind}</td>
                    <td><Badge tone={defeaterTone(d.status)}>{d.status}</Badge></td>
                    <td>{d.claim} <small className="quiet">{d.evidence}</small></td>
                    <td>{d.mitigation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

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
