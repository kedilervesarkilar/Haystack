import { Fragment, useState } from "react";
import { Badge, EmptyState, Panel, StatusBadge } from "./components";
import { number, percent, statusLabels, statuses } from "./evidence";
import type { Check, Scenario } from "./evidence";

const pageSize = 10;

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
        <p>{check.dimension}{check.inferred && " · Inferred"}</p>
        {check.example && <p className="check-example">{check.example.evidence}{" "}
          <button className="text-button" onClick={() => onTrace(check.example!.run_id)}>{check.example.run_id} →</button></p>}
      </div>
      <Badge tone={tone}>{label}</Badge>
    </li>
  );
}

function ScenarioDetail({ scenario, onTrace }: { scenario: Scenario; onTrace: (id: string) => void }) {
  return (
    <div className="scenario-detail">
      {scenario.matchedByName && (
        <p className="notice notice-warning">
          Matched by scenario name against a legacy audit log that does not record fault definitions; confirm the condition manually.
        </p>
      )}
      <dl className="detail-grid">
        <div><dt>Condition</dt><dd>{scenario.condition}</dd></div>
        <div><dt>Expected behaviour</dt><dd>{scenario.expected}</dd></div>
        <div><dt>Severity</dt><dd className="capitalize">{scenario.severity}</dd></div>
        <div><dt>95% Wilson interval</dt><dd>{scenario.total ? scenario.ci95.map(percent).join(" to ") : "No exercised runs"}</dd></div>
        <div>
          <dt>Condition reached</dt>
          <dd>{number(scenario.total)} of {number(scenario.runs)} {scenario.runs === 1 ? "execution" : "executions"}</dd>
        </div>
        <div><dt>Distinct outcomes</dt><dd>{number(scenario.outcomes)}</dd></div>
      </dl>
      <h3>Checks</h3>
      {scenario.checks.length > 0
        ? <ul className="check-list">{scenario.checks.map((check) => <CheckEvidence key={check.id} check={check} onTrace={onTrace} />)}</ul>
        : <p className="quiet">No checks were recorded for this scenario.</p>}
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
  const filtered = scenarios.filter((scenario) =>
    (status === "all" || scenario.status === status) &&
    (guideword === "all" || scenario.guideword === guideword) &&
    (!search || [scenario.id, scenario.title, scenario.condition].some((value) => value.toLowerCase().includes(search)))
  );

  function filter(set: (value: string) => void, value: string) {
    set(value);
    setLimit(pageSize);
    setOpened(undefined);
  }

  return (
    <Panel title="Scenario evidence" description="Open a scenario to inspect the condition and checks.">
      <div className="filters">
        <label className="search-field">
          <span className="visually-hidden">Search scenarios</span>
          <input type="search" placeholder="Search scenarios" value={query} onChange={(event) => filter(setQuery, event.target.value)} />
        </label>
        <label>
          <span className="visually-hidden">Filter by status</span>
          <select value={status} onChange={(event) => filter(setStatus, event.target.value)}>
            <option value="all">All statuses</option>
            {statuses.map((item) => <option key={item} value={item}>{statusLabels[item]}</option>)}
          </select>
        </label>
        <label>
          <span className="visually-hidden">Filter by guideword</span>
          <select value={guideword} onChange={(event) => filter(setGuideword, event.target.value)}>
            <option value="all">All guidewords</option>
            {guidewords.map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
        </label>
      </div>
      {filtered.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th scope="col">Scenario</th><th scope="col">Guideword</th><th scope="col">Status</th><th scope="col">Passed</th><th scope="col">Silent</th></tr>
            </thead>
            <tbody>
              {filtered.slice(0, limit).map((scenario, index) => {
                const expanded = opened === scenario.id;
                const detailsId = `scenario-detail-${index}`;
                return (
                  <Fragment key={scenario.id}>
                    <tr className={expanded ? "expanded" : undefined}>
                      <th scope="row">
                        <button type="button" className="scenario-button" aria-expanded={expanded} aria-controls={expanded ? detailsId : undefined} onClick={() => setOpened(expanded ? undefined : scenario.id)}>
                          <span className="disclosure" aria-hidden="true">{expanded ? "−" : "+"}</span>
                          <span>
                            {scenario.title}
                            <small>{scenario.id}{scenario.matchedByName && " · matched by name"}</small>
                          </span>
                        </button>
                      </th>
                      <td><span className="guideword">{scenario.guideword}</span></td>
                      <td><StatusBadge status={scenario.status} /></td>
                      <td className="numeral">{scenario.total ? `${number(scenario.passed)} / ${number(scenario.total)}` : "—"}</td>
                      <td className={scenario.silent ? "numeral silent" : "numeral quiet"}>{number(scenario.silent)}</td>
                    </tr>
                    {expanded && <tr id={detailsId}><td colSpan={5}><ScenarioDetail scenario={scenario} onTrace={onTrace} /></td></tr>}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : <EmptyState>{scenarios.length ? "No scenarios match these filters." : "This run has no scenario results."}</EmptyState>}
      <footer className="panel-footer">
        <span aria-live="polite">
          {number(Math.min(filtered.length, limit))} of {number(filtered.length)} matching {filtered.length === 1 ? "scenario" : "scenarios"}
        </span>
        {filtered.length > limit && <button type="button" className="button button-plain" onClick={() => setLimit(limit + pageSize)}>Show more</button>}
      </footer>
    </Panel>
  );
}

