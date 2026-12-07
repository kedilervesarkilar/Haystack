import { useState } from "react";
import { Badge, EmptyState, Panel, SegmentBar } from "./components";
import type { Tone } from "./components";
import { number } from "./evidence";
import type { EvidenceRun, GsnDefeater } from "./evidence";

function goalTone(status: string): Tone {
  if (status === "supported") return "green";
  if (status === "not supported") return "red";
  return "amber";
}

function defeaterTone(status: string): Tone {
  if (status === "eliminated") return "green";
  if (status === "mitigated") return "blue";
  return "red";
}

const kinds: Record<string, string> = {
  rebutting: "Rebuts the claim: evidence that it is false",
  undermining: "Undermines the evidence: it may be weaker than it looks",
  undercutting: "Undercuts the inference: the evidence may not support the claim",
};

/** Inline code in a defeater's text is written with backticks. */
function Marked({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, index) => (index % 2 ? <code key={index}>{part}</code> : part))}
    </>
  );
}

function Defeater({ defeater }: { defeater: GsnDefeater }) {
  const tone = defeaterTone(defeater.status);
  return (
    <li className={`defeater tone-${tone}`}>
      <header>
        <code>{defeater.id}</code>
        <span className="defeater-kind" title={kinds[defeater.kind]}>
          {defeater.kind} · against {defeater.target_goal}
        </span>
        <Badge tone={tone}>{defeater.status}</Badge>
      </header>
      <p className="defeater-claim">
        <Marked text={defeater.claim} />
      </p>
      <dl>
        <div>
          <dt>Evidence</dt>
          <dd>
            <Marked text={defeater.evidence} />
          </dd>
        </div>
        <div>
          <dt>{defeater.status === "open" ? "To close it" : "Mitigation"}</dt>
          <dd>
            <Marked text={defeater.mitigation} />
          </dd>
        </div>
      </dl>
    </li>
  );
}

export function SafetyArgument({ run }: { run: EvidenceRun }) {
  const gsn = run.gsn;
  const [opened, setOpened] = useState<string>();

  if (!gsn) {
    return (
      <Panel title="Safety argument">
        <EmptyState>
          No structured safety argument is included in this bundle. Re-export with{" "}
          <code>haystack dashboard-data</code>.
        </EmptyState>
      </Panel>
    );
  }

  const branchTone = (branch: (typeof gsn.branches)[number]): Tone =>
    branch.notSupported > 0 ? "red" : branch.undeveloped > 0 ? "amber" : branch.supported > 0 ? "green" : "muted";
  const openBranch =
    gsn.branches.find((branch) => branch.guideword === opened) ??
    gsn.branches.find((branch) => branch.notSupported > 0) ??
    gsn.branches[0];
  const defeaters = gsn.defeaters ?? [];
  const tally = (status: string) => defeaters.filter((d) => d.status === status).length;

  return (
    <div className="stack">
      <Panel
        title="Argument structure"
        description="Goal Structuring Notation. The top goal is argued over each HAZOP guideword; a branch is supported only when every goal under it is."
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
                  aria-pressed={openBranch?.guideword === branch.guideword}
                  onClick={() => setOpened(branch.guideword)}
                >
                  <span className="gsn-id">{branch.guideword}</span>
                  <span className="gsn-desc">{branch.description}</span>
                  <span className="gsn-bar" aria-hidden="true">
                    <i className="tone-green" style={{ flexGrow: branch.supported }} />
                    <i className="tone-red" style={{ flexGrow: branch.notSupported }} />
                    <i className="tone-amber" style={{ flexGrow: branch.undeveloped }} />
                  </span>
                  <span className="gsn-counts">
                    {number(branch.supported)} of {number(total)} supported
                    {branch.notSupported > 0 && `, ${number(branch.notSupported)} not`}
                    {branch.undeveloped > 0 && `, ${number(branch.undeveloped)} undeveloped`}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
        {openBranch && (
          <div className="goal-list">
            <h3>
              <code>{openBranch.guideword}</code> {openBranch.description}
            </h3>
            <ul className="check-list">
              {openBranch.goals.map((goal) => (
                <li key={goal.id} className="check-row">
                  <div>
                    <strong>{goal.condition}</strong>
                    <p>
                      <code>{goal.id}</code> · {goal.reason}
                    </p>
                  </div>
                  <Badge tone={goalTone(goal.status)}>{goal.status}</Badge>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      {defeaters.length > 0 && (
        <Panel
          title="Defeaters"
          description="Eliminative argumentation: the reasons this argument could be wrong, derived from the run itself. An argument is as strong as the defeaters it has closed."
          aside={
            <SegmentBar
              label="Defeaters by status"
              segments={[
                { key: "open", label: "Open", value: tally("open"), tone: "red" },
                { key: "mitigated", label: "Mitigated", value: tally("mitigated"), tone: "blue" },
                { key: "eliminated", label: "Eliminated", value: tally("eliminated"), tone: "green" },
              ]}
            />
          }
        >
          <ul className="defeaters">
            {defeaters.map((defeater, index) => (
              <Defeater key={`${defeater.id}-${index}`} defeater={defeater} />
            ))}
          </ul>
        </Panel>
      )}

      <Panel
        title="Assumptions"
        description="What the statistical statements rest on (IEC 61508-7 Annex D). If one does not hold for your use, neither does the bound."
      >
        <ul className="plain-list">
          {gsn.assumptions.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}
