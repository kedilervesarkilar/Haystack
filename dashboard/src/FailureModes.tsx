import { Fragment, useState } from "react";
import { Badge, EmptyState, Panel, Stat } from "./components";
import { number, percent } from "./evidence";
import type { EvidenceRun, FailureMode } from "./evidence";

function ModeDetail({ mode, onTrace }: { mode: FailureMode; onTrace: (id: string) => void }) {
  return (
    <div className="scenario-detail">
      <div className="table-scroll">
        <table className="inner-table">
          <thead>
            <tr>
              <th scope="col">Failed under</th>
              <th scope="col">Guideword</th>
              <th scope="col" className="numeric">Failed</th>
              <th scope="col" className="numeric">95% interval</th>
              <th scope="col" className="numeric">Silent</th>
              <th scope="col">Executions</th>
            </tr>
          </thead>
          <tbody>
            {mode.occurrences.map((occurrence) => (
              <tr key={occurrence.scenario}>
                <th scope="row">
                  {occurrence.title}
                  <small className="row-id">
                    {occurrence.scenario}
                    {occurrence.toConfirm && " · to confirm"}
                  </small>
                </th>
                <td>
                  <code>{occurrence.guideword}</code>
                </td>
                <td className="numeric">
                  {occurrence.failed} / {occurrence.runs}
                </td>
                <td className="numeric">{occurrence.ci95.map(percent).join(" to ")}</td>
                <td className={occurrence.silent ? "numeric silent" : "numeric quiet"}>{occurrence.silent}</td>
                <td>
                  <span className="run-links">
                    {occurrence.runIds.map((id) => (
                      <button type="button" key={id} className="text-button" onClick={() => onTrace(id)}>
                        {id}
                      </button>
                    ))}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function FailureModes({ run, onTrace }: { run: EvidenceRun; onTrace: (id: string) => void }) {
  const [opened, setOpened] = useState<string>();
  const modes = run.failureModes;
  if (!modes)
    return (
      <Panel title="Failure modes">
        <EmptyState>
          Re-export this run with <code>haystack dashboard-data</code> to see its failure modes.
        </EmptyState>
      </Panel>
    );
  const silent = modes.filter((mode) => mode.silent > 0).length;
  const reproduced = modes.filter((mode) => mode.reproduced).length;
  return (
    <div className="stack">
      <dl className="stats stats-row">
        <Stat label="Distinct failure modes" value={number(modes.length)} note="one per check that failed" />
        <Stat
          label="Reproduced"
          value={number(reproduced)}
          note="failed in at least two executions of one condition"
        />
        <Stat
          label="With silent failures"
          value={number(silent)}
          note="the output gave no sign of the failure"
          tone={silent ? "red" : "green"}
        />
      </dl>
      <Panel
        title="What failed, and where"
        description="Read from the verified audit log as haystack catalogue reads it. Silent modes come first. Open a mode for the conditions it failed under and the executions behind each count."
      >
        {modes.length > 0 ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Check that failed</th>
                  <th scope="col">Dimension</th>
                  <th scope="col">Worst severity</th>
                  <th scope="col" className="numeric">Conditions</th>
                  <th scope="col" className="numeric">Failed runs</th>
                  <th scope="col" className="numeric">Silent</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {modes.map((mode, index) => {
                  const expanded = opened === mode.check;
                  const detailsId = `mode-detail-${index}`;
                  return (
                    <Fragment key={mode.check}>
                      <tr className={expanded ? "expanded" : undefined}>
                        <th scope="row">
                          <button
                            type="button"
                            className="scenario-button"
                            aria-expanded={expanded}
                            aria-controls={expanded ? detailsId : undefined}
                            onClick={() => setOpened(expanded ? undefined : mode.check)}
                          >
                            <span className="disclosure" aria-hidden="true">
                              {expanded ? "−" : "+"}
                            </span>
                            <span>
                              {mode.description}
                              <small>{mode.check}</small>
                            </span>
                          </button>
                        </th>
                        <td>{mode.dimension || "–"}</td>
                        <td>{mode.severity || "–"}</td>
                        <td className="numeric">{mode.occurrences.length}</td>
                        <td className="numeric">{number(mode.failed)}</td>
                        <td className={mode.silent ? "numeric silent" : "numeric quiet"}>
                          {number(mode.silent)}
                          {mode.silenceNotAssessed > 0 && ` (+${mode.silenceNotAssessed} not assessed)`}
                        </td>
                        <td>
                          <Badge tone={mode.reproduced ? "red" : "amber"}>
                            {mode.reproduced ? "reproduced" : "not reproduced"}
                          </Badge>
                        </td>
                      </tr>
                      {expanded && (
                        <tr id={detailsId} className="detail-row">
                          <td colSpan={7}>
                            <ModeDetail mode={mode} onTrace={onTrace} />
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
          <EmptyState>No check failed in the counted executions of this run.</EmptyState>
        )}
      </Panel>
    </div>
  );
}
