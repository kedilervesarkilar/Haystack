import type { CausalSummary, Fault } from "./evidence";

export const words = (text: string) => text.replace(/[_-]+/g, " ");

/** What was injected for a condition, as the suite describes it. */
export function Faults({ faults }: { faults?: Fault[] }) {
  if (!faults?.length) return <p className="quiet small">Nothing is injected in this condition.</p>;
  return (
    <ul className="fault-list">
      {faults.map((fault) => (
        <li key={fault.id}>
          <code>{fault.id}</code>
          <span>
            {fault.description ?? "Recorded by name only in this older log"}
            {fault.tool && (
              <small>
                {" "}
                on <code>{fault.tool}</code>
                {fault.effect && ` · ${fault.effect}`}
              </small>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * The attribution of a failure: the decisive step, then the chain from what set it off
 * to what a reader of the output would have seen.
 */
export function CausalChain({ causal }: { causal: CausalSummary }) {
  const chain = causal.chain ?? [];
  return (
    <div className="causal">
      <p className="causal-root">
        <span className="eyebrow">Root cause</span>
        <strong>{words(causal.root_cause_kind)}</strong>
        {causal.root_step != null && (
          <span className="quiet">
            {" "}
            · step {causal.root_step}
            {causal.root_tool && (
              <>
                {" "}
                <code>{causal.root_tool}</code>
              </>
            )}
          </span>
        )}
      </p>
      {chain.length > 0 ? (
        <ol className="causal-chain">
          {chain.map((link, index) => (
            <li key={index} className={`role-${link.role}`}>
              <span className="causal-step">{link.step ?? "end"}</span>
              <div>
                <b>{link.role}</b> <code>{link.tool}</code>
                <p>{link.detail}</p>
              </div>
            </li>
          ))}
        </ol>
      ) : (
        <p className="causal-summary">{causal.reviewer_summary}</p>
      )}
      {causal.counterfactual_confirmed != null && (
        <p className="quiet small">
          Counterfactual replay:{" "}
          {causal.counterfactual_confirmed
            ? "with this step patched, the failure turns into a pass."
            : "patching this step did not turn the failure into a pass."}
        </p>
      )}
    </div>
  );
}
