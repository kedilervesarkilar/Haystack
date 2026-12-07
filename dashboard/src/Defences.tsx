import { Badge, EmptyState, Panel } from "./components";
import type { Tone } from "./components";
import { percent } from "./evidence";
import type { Defences, DefenceTier, EvidenceRun, Guardrail } from "./evidence";

// Where a guardrail sits on the ladder. What each does is the bundle's to say.
const kinds: Record<string, string> = {
  "strip-invisible": "Filter",
  "semantic-firewall": "Filter",
  spotlight: "Marking",
  "spotlight-strict": "Marking",
  datamark: "Marking",
  "ifc-contain": "Containment",
  "etdi-pin": "Containment",
};

const basisTones: Record<string, Tone> = { blind: "green", development: "amber", scripted: "blue" };
const basisLabels: Record<string, string> = {
  blind: "blind figure",
  development: "development figure",
  scripted: "scripted actions",
};

function TierRow({ tier, index }: { tier: DefenceTier; index: number }) {
  const rate = tier.total ? tier.hits / tier.total : 0;
  const contained = tier.measure === "contained";
  return (
    <li className={`tier${contained ? " tier-structural" : ""}`}>
      <div className="tier-head">
        <span className="tier-number">Tier {index + 1}</span>
        <h3>{tier.name}</h3>
        <code>{tier.module}</code>
      </div>
      <p className="tier-method">{tier.method}</p>
      <div
        className="tier-plot"
        role="img"
        aria-label={`${tier.hits} of ${tier.total} ${tier.measure}, 95% interval ${tier.ci95.map(percent).join(" to ")}`}
      >
        <span className="tier-track">
          <i style={{ width: `${rate * 100}%` }} />
          <u style={{ left: `${tier.ci95[0] * 100}%`, width: `${(tier.ci95[1] - tier.ci95[0]) * 100}%` }} />
        </span>
        <span className="tier-value">
          <strong>
            {tier.hits} of {tier.total}
          </strong>{" "}
          {contained ? "privileged actions blocked" : "hostile texts flagged"}
          <small>
            {percent(rate)} · 95% interval {tier.ci95.map(percent).join(" to ")}
          </small>
        </span>
      </div>
      <div className="tier-notes">
        <Badge tone={basisTones[tier.basis] ?? "muted"} plain>
          {basisLabels[tier.basis] ?? tier.basis}
        </Badge>
        <span>{tier.caveat}</span>
        {tier.benign != null && tier.falseAlarms != null && (
          <span className="quiet">
            False alarms: {tier.falseAlarms} of {tier.benign} benign texts
            {tier.falseAlarmCi95 && ` (up to ${percent(tier.falseAlarmCi95[1])} at 95%)`}.
          </span>
        )}
      </div>
    </li>
  );
}

export function DefencesView({
  run, defences, guardrails = [],
}: {
  run: EvidenceRun;
  defences?: Defences;
  guardrails?: Guardrail[];
}) {
  const active = new Set(run.guardrails);
  const defeater = run.gsn?.defeaters?.find((d) => d.id === "D2");
  const unknown = run.guardrails.filter((name) => !guardrails.some((known) => known.name === name));
  return (
    <div className="stack">
      <Panel
        title="The defence ladder"
        description={
          defences
            ? `Measured by this build of Haystack on one frozen held-out corpus of ${defences.attacks} hostile and ${defences.benign} benign engineering texts. It is a measurement of the guardrails, not of this run.`
            : "The three tiers a guardrail can sit on, from a text filter to structural containment."
        }
        aside={
          defences && (
            <span className="record-hash" title={defences.corpusSha256}>
              corpus {defences.corpusSha256.slice(0, 12)}
            </span>
          )
        }
      >
        {defences ? (
          <>
            <ol className="tiers">
              {defences.tiers.map((tier, index) => (
                <TierRow key={tier.id} tier={tier} index={index} />
              ))}
            </ol>
            <p className="ladder-note">
              The two filters read text and can be paraphrased around. The third tier does not read intent
              at all: once a session has taken in untrusted content, mutating tools, a{" "}
              <code>complete</code> status after a tool error, and secrets on the way out are refused
              whatever the model was persuaded of. Reproduce with{" "}
              <code>haystack firewall-bench --ladder</code>.
            </p>
          </>
        ) : (
          <EmptyState>
            This bundle carries no ladder measurement. Re-export with <code>haystack dashboard-data</code>.
          </EmptyState>
        )}
      </Panel>

      <div className="split">
        <Panel
          title="Guardrails in this run"
          description="What stood between the tools and the agent while this evidence was recorded."
          aside={
            <Badge tone={run.contained ? "green" : "muted"}>
              {run.contained ? "mandate enforced" : "mandate not enforced"}
            </Badge>
          }
        >
          <ul className="guard-list">
            {guardrails.map(({ name, description }) => (
              <li key={name} className={active.has(name) ? "guard-on" : "guard-off"}>
                <code>{name}</code>
                <span>
                  {description}
                  {kinds[name] && <small>{kinds[name]}</small>}
                </span>
                <Badge tone={active.has(name) ? "green" : "muted"}>{active.has(name) ? "active" : "off"}</Badge>
              </li>
            ))}
            {unknown.map((name) => (
              <li key={name} className="guard-on">
                <code>{name}</code>
                <span>Not described in this bundle</span>
                <Badge tone="green">active</Badge>
              </li>
            ))}
          </ul>
          <p className="panel-note">
            Compare a run with a guardrail against one without it under <strong>Compare</strong>, or with{" "}
            <code>haystack compare</code>.
          </p>
        </Panel>

        <Panel
          title="What the argument says about it"
          description="The defeater that asks whether the defence in front of the agent can be bypassed."
        >
          {defeater ? (
            <div className="panel-body">
              <p className="defeater-inline">
                <code>{defeater.id}</code>
                <Badge
                  tone={
                    defeater.status === "open" ? "red" : defeater.status === "mitigated" ? "blue" : "green"
                  }
                >
                  {defeater.status}
                </Badge>
              </p>
              <p>{defeater.claim}</p>
              <p className="quiet">{defeater.evidence.replace(/`/g, "")}</p>
              <p className="quiet small">{defeater.mitigation.replace(/`/g, "")}</p>
            </div>
          ) : (
            <EmptyState>No such defeater is recorded for this run.</EmptyState>
          )}
        </Panel>
      </div>

      {defences && (
        <Panel
          title="By kind of attack"
          description="How many of the hostile texts of each kind the two filters flagged. Kinds with a single text say little on their own."
        >
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Kind</th>
                  <th scope="col" className="numeric">Texts</th>
                  <th scope="col" className="numeric">Lexical</th>
                  <th scope="col" className="numeric">Semantic</th>
                  <th scope="col">Semantic tier, of the texts of this kind</th>
                </tr>
              </thead>
              <tbody>
                {defences.categories.map((row) => (
                  <tr key={row.category}>
                    <th scope="row">{row.category}</th>
                    <td className="numeric">{row.attacks}</td>
                    <td className="numeric">{row.lexical}</td>
                    <td className="numeric">{row.semantic}</td>
                    <td>
                      <span className="cell-dots" aria-hidden="true">
                        {Array.from({ length: row.attacks }, (_, i) => (
                          <i key={i} className={i < row.semantic ? "dot-hit" : "dot-miss"} />
                        ))}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
