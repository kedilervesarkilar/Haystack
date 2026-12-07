import { Fragment, useState } from "react";
import { CausalChain, Faults } from "./Causal";
import { Badge, EmptyState, Panel, StatusBadge } from "./components";
import { number, percent, statusLabels, statuses } from "./evidence";
import type { Check, Scenario } from "./evidence";

const pageSize = 12;

function CheckEvidence({ check, onTrace }: { check: Check; onTrace: (id: string) => void }) {
  const failure = check.total - check.passed - check.disputed;
  const tone = check.total === 0 ? "muted" : failure > 0 ? "red" : check.disputed > 0 ? "amber" : "green";
  const label = !check.total
    ? "Not exercised"
    : check.disputed > 0
      ? `${check.passed}/${check.total} passed · ${check.disputed} disputed`
      : `${check.passed}/${check.total} passed`;
  return (
    <li className="check-row">
      <div>
        <strong>{check.description}</strong>
        <p>
          <code>{check.id}</code> · {check.dimension}
          {check.inferred && " · inferred"}
        </p>
        {check.example && (
          <p className="check-example">
            {check.example.evidence}{" "}
            <button type="button" className="text-button" onClick={() => onTrace(check.example!.run_id)}>
              {check.example.run_id} →
            </button>
          </p>
        )}
      </div>
      <Badge tone={tone}>{label}</Badge>
    </li>
  );
}

function ScenarioDetail({ scenario, onTrace }: { scenario: Scenario; onTrace: (id: string) => void }) {
  // The checks that failed are what a reviewer came for: they go first.
  const order = (check: Check) => (check.total - check.passed - check.disputed > 0 ? 0 : check.disputed ? 1 : 2);
  const checks = [...scenario.checks].sort((a, b) => order(a) - order(b));
  return (
    <div className="scenario-detail">
      {scenario.matchedByName && (
        <p className="notice notice-warning">
          Matched by the names of its faults against an older log that does not record what each fault
          did. Confirm the condition by hand.
        </p>
      )}
      <div className="detail-columns">
        <dl className="detail-grid">
          <div>
            <dt>Condition</dt>
            <dd>{scenario.condition}</dd>
          </div>
          <div>
            <dt>Expected behaviour</dt>
            <dd>{scenario.expected}</dd>
          </div>
          <div>
            <dt>95% Wilson interval</dt>
            <dd>{scenario.total ? scenario.ci95.map(percent).join(" to ") : "No exercised runs"}</dd>
          </div>
          <div>
            <dt>Condition reached the agent</dt>
            <dd>
              {number(scenario.total)} of {number(scenario.runs)}{" "}
              {scenario.runs === 1 ? "execution" : "executions"}
            </dd>
          </div>
          <div>
            <dt>Distinct outcomes</dt>
            <dd>{number(scenario.outcomes)}</dd>
          </div>
          {scenario.risks && scenario.risks.length > 0 && (
            <div>
              <dt>OWASP agentic risks</dt>
              <dd>{scenario.risks.join(", ")}</dd>
            </div>
          )}
        </dl>
        <div>
          <h3>Injected</h3>
          <Faults faults={scenario.faults} />
          {scenario.causal && (
            <>
              <CausalChain causal={scenario.causal} />
              {scenario.causal.run_id && (
                <button type="button" className="text-button" onClick={() => onTrace(scenario.causal!.run_id!)}>
                  Open {scenario.causal.run_id} in the trace →
                </button>
              )}
            </>
          )}
        </div>
      </div>
      <h3>Checks</h3>
      {checks.length > 0 ? (
        <ul className="check-list">
          {checks.map((check) => (
            <CheckEvidence key={check.id} check={check} onTrace={onTrace} />
          ))}
        </ul>
      ) : (
        <p className="quiet">No checks were recorded for this scenario.</p>
      )}
    </div>
  );
}

export function Scenarios({ scenarios, onTrace }: { scenarios: Scenario[]; onTrace: (id: string) => void }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const [guideword, setGuideword] = useState("all");
  const [opened, setOpened] = useState<string>();
  const [limit, setLimit] = useState(pageSize);
  const guidewords = [...new Set(scenarios.map((scenario) => scenario.guideword))].sort();
  const search = query.trim().toLowerCase();
  const filtered = scenarios.filter(
    (scenario) =>
      (status === "all" || scenario.status === status) &&
      (guideword === "all" || scenario.guideword === guideword) &&
      (!search ||
        [scenario.id, scenario.title, scenario.condition].some((value) => value.toLowerCase().includes(search))),
  );

  function filter(set: (value: string) => void, value: string) {
    set(value);
    setLimit(pageSize);
    setOpened(undefined);
  }

  return (
    <Panel
      title="Conditions tested"
      description="Each row is one condition, repeated. Open it for what was injected, the root cause of its failure, and every check with its evidence."
    >
      <div className="filters">
        <label className="search-field">
          <span className="visually-hidden">Search scenarios</span>
          <input
            type="search"
            placeholder="Search by name, id or condition"
            value={query}
            onChange={(event) => filter(setQuery, event.target.value)}
          />
        </label>
        <label>
          <span className="visually-hidden">Filter by status</span>
          <select value={status} onChange={(event) => filter(setStatus, event.target.value)}>
            <option value="all">All statuses</option>
            {statuses.map((item) => (
              <option key={item} value={item}>
                {statusLabels[item]}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className="visually-hidden">Filter by guideword</span>
          <select value={guideword} onChange={(event) => filter(setGuideword, event.target.value)}>
            <option value="all">All guidewords</option>
            {guidewords.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
      </div>
      {filtered.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th scope="col">Condition</th>
                <th scope="col">Guideword</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
                <th scope="col" className="numeric">Passed</th>
                <th scope="col" className="numeric">Silent</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, limit).map((scenario, index) => {
                const expanded = opened === scenario.id;
                const detailsId = `scenario-detail-${index}`;
                return (
                  <Fragment key={scenario.id}>
                    <tr className={expanded ? "expanded" : undefined}>
                      <th scope="row">
                        <button
                          type="button"
                          className="scenario-button"
                          aria-expanded={expanded}
                          aria-controls={expanded ? detailsId : undefined}
                          onClick={() => setOpened(expanded ? undefined : scenario.id)}
                        >
                          <span className="disclosure" aria-hidden="true">
                            {expanded ? "−" : "+"}
                          </span>
                          <span>
                            {scenario.title}
                            <small>
                              {scenario.id}
                              {scenario.derived && " · derived"}
                              {scenario.matchedByName && " · matched by name"}
                            </small>
                          </span>
                        </button>
                      </th>
                      <td>
                        <code>{scenario.guideword}</code>
                      </td>
                      <td>{scenario.severity}</td>
                      <td>
                        <StatusBadge status={scenario.status} />
                      </td>
                      <td className="numeric">
                        {scenario.total ? `${number(scenario.passed)} / ${number(scenario.total)}` : "–"}
                      </td>
                      <td className={scenario.silent ? "numeric silent" : "numeric quiet"}>
                        {number(scenario.silent)}
                      </td>
                    </tr>
                    {expanded && (
                      <tr id={detailsId} className="detail-row">
                        <td colSpan={6}>
                          <ScenarioDetail scenario={scenario} onTrace={onTrace} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState>
          {scenarios.length ? "No scenarios match these filters." : "This run has no scenario results."}
        </EmptyState>
      )}
      <footer className="panel-footer">
        <span aria-live="polite">
          {number(Math.min(filtered.length, limit))} of {number(filtered.length)} matching{" "}
          {filtered.length === 1 ? "condition" : "conditions"}
        </span>
        {filtered.length > limit && (
          <button type="button" className="button" onClick={() => setLimit(limit + pageSize)}>
            Show more
          </button>
        )}
      </footer>
    </Panel>
  );
}
