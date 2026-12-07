import { Badge, EmptyState, Panel, SegmentBar } from "./components";
import type { EvidenceRun } from "./evidence";

export function Checklist({ run }: { run: EvidenceRun }) {
  const rows = run.checklist;
  if (!rows)
    return (
      <Panel title="Minimum requirements">
        <EmptyState>
          Re-export this run with <code>haystack dashboard-data</code> to see its checklist evidence.
        </EmptyState>
      </Panel>
    );
  const tally = (state: string) => rows.filter((row) => row.state === state).length;
  return (
    <Panel
      title="Minimum requirements"
      description="The ten minimum requirements of the concept paper, each against what this run holds as evidence for it. A row says whether the evidence exists, not whether the agent did well."
      aside={
        <SegmentBar
          label="Requirements by coverage"
          segments={[
            { key: "shown", label: "Shown", value: tally("shown"), tone: "green" },
            { key: "partly", label: "Partly shown", value: tally("partly shown"), tone: "amber" },
            { key: "not", label: "Not shown", value: tally("not shown"), tone: "muted" },
          ]}
        />
      }
    >
      <div className="table-scroll">
        <table className="coverage-table">
          <thead>
            <tr>
              <th scope="col">Id</th>
              <th scope="col">Requirement</th>
              <th scope="col">Coverage</th>
              <th scope="col">Evidence in this run</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td>
                  <code>{row.id}</code>
                </td>
                <th scope="row">{row.requirement}</th>
                <td>
                  <Badge
                    tone={row.state === "shown" ? "green" : row.state === "partly shown" ? "amber" : "muted"}
                  >
                    {row.state}
                  </Badge>
                </td>
                <td>{row.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
