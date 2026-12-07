import { Badge, EmptyState, Panel } from "./components";
import type { Tone } from "./components";
import type { Capability, Verdict, VerificationLevel } from "./evidence";

const verdictTones: Record<Verdict, Tone> = {
  "can be trusted": "green",
  "cannot be trusted": "red",
  "needs human review": "amber",
  "not tested": "muted",
};

function CapabilityCard({ capability }: { capability: Capability }) {
  const tone = verdictTones[capability.verdict];
  return (
    <section className={`panel capability-card tone-${tone}`}>
      <header className="capability-header">
        <div>
          <h2>{capability.name}</h2>
          <p>{capability.statement}</p>
        </div>
        <Badge tone={tone}>{capability.verdict}</Badge>
      </header>
      <div className="capability-body">
        {capability.behaviours.length > 0 && (
          <ul className="check-list">
            {capability.behaviours.map((behaviour) => (
              <li key={behaviour.id} className="check-row">
                <div><strong>{behaviour.statement}</strong><p>{behaviour.id}</p></div>
                <span className="capability-result">
                  {behaviour.state}<small>{behaviour.passed}/{behaviour.total} passed</small>
                </span>
              </li>
            ))}
          </ul>
        )}
        {capability.failed.length > 0 && (
          <div className="capability-notes">
            <h3>Failed conditions</h3>
            <ul>{capability.failed.map((item) => <li key={item}>{item}</li>)}</ul>
          </div>
        )}
        {capability.to_check.length > 0 && (
          <div className="capability-notes">
            <h3>Needs review</h3>
            <ul>{capability.to_check.map((item) => <li key={item}>{item}</li>)}</ul>
          </div>
        )}
        {capability.held && capability.held.length > 0 && (
          <div className="capability-notes">
            <h3>Held conditions</h3>
            <ul>{capability.held.map((item) => <li key={item}>{item}</li>)}</ul>
          </div>
        )}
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
    <>
      <dl className="metrics verdict-strip" aria-label="Capability verdicts">
        {(Object.keys(verdictTones) as Verdict[]).map((verdict) => (
          <div key={verdict} className={`metric tone-${verdictTones[verdict]}`}>
            <dt>{verdict.charAt(0).toUpperCase() + verdict.slice(1)}</dt>
            <dd>{tally(verdict)}<span>of {capabilities.length} capabilities</span></dd>
          </div>
        ))}
      </dl>
      <div className="capabilities">
        {capabilities.map((capability) => <CapabilityCard key={capability.id} capability={capability} />)}
      </div>
    </>
  ) : (
    <Panel title="No capability verdicts">
      <EmptyState>
        {verified === "totals"
          ? "Capability verdicts are not exported for legacy logs verified by totals only, because older audit logs do not bind capability definitions."
          : "This summary does not contain capability definitions. Open a run whose suite defines capabilities."}
      </EmptyState>
    </Panel>
  );
}
