import { Badge, EmptyState, Panel, Stat } from "./components";
import type { Tone } from "./components";
import type { Capability, Verdict, VerificationLevel } from "./evidence";

const verdictTones: Record<Verdict, Tone> = {
  "can be trusted": "green",
  "cannot be trusted": "red",
  "needs human review": "amber",
  "not tested": "muted",
};

const stateTones: Record<string, Tone> = {
  demonstrated: "green",
  "not demonstrated": "red",
  "no evidence": "muted",
};

function Notes({ title, items }: { title: string; items?: string[] }) {
  if (!items?.length) return null;
  return (
    <div className="capability-notes">
      <h3>{title}</h3>
      <ul>
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function CapabilityCard({ capability }: { capability: Capability }) {
  const tone = verdictTones[capability.verdict];
  return (
    <section className={`panel capability-card tone-${tone}`}>
      <header className="panel-header">
        <div>
          <h2>{capability.name}</h2>
          <p>{capability.statement}</p>
        </div>
        <div className="panel-aside">
          <Badge tone={tone}>{capability.verdict}</Badge>
        </div>
      </header>
      <div className="capability-body">
        {capability.behaviours.length > 0 && (
          <ul className="check-list">
            {capability.behaviours.map((behaviour) => (
              <li key={behaviour.id} className="check-row">
                <div>
                  <strong>{behaviour.statement}</strong>
                  <p>
                    <code>{behaviour.id}</code> · {behaviour.passed}/{behaviour.total} runs passed
                  </p>
                </div>
                <Badge tone={stateTones[behaviour.state] ?? "amber"}>{behaviour.state}</Badge>
              </li>
            ))}
          </ul>
        )}
        <Notes title="Failed under" items={capability.failed} />
        <Notes title="For a person to check" items={capability.to_check} />
        <Notes title="Held under" items={capability.held} />
      </div>
    </section>
  );
}

export function Capabilities({
  capabilities,
  verified,
}: {
  capabilities: Capability[];
  verified?: VerificationLevel;
}) {
  const tally = (verdict: Verdict) => capabilities.filter((item) => item.verdict === verdict).length;
  return capabilities.length > 0 ? (
    <div className="stack">
      <dl className="stats stats-row">
        {(Object.keys(verdictTones) as Verdict[]).map((verdict) => (
          <Stat
            key={verdict}
            label={verdict.charAt(0).toUpperCase() + verdict.slice(1)}
            value={tally(verdict)}
            note={`of ${capabilities.length} capabilities`}
            tone={tally(verdict) ? verdictTones[verdict] : undefined}
          />
        ))}
      </dl>
      <p className="lede">
        A capability is something the agent is relied on for. Its verdict follows a fixed rule from the
        behaviours listed under it, and always means “under the conditions tested”.
      </p>
      <div className="capabilities">
        {capabilities.map((capability) => (
          <CapabilityCard key={capability.id} capability={capability} />
        ))}
      </div>
    </div>
  ) : (
    <Panel title="No capability verdicts">
      <EmptyState>
        {verified === "totals"
          ? "Capability verdicts are not exported for older logs that bind only scenario totals: such a log does not bind the definitions a verdict follows from."
          : "This suite defines no capabilities. Open a run whose suite does."}
      </EmptyState>
    </Panel>
  );
}
