import type { ReactNode } from "react";
import { words } from "./Causal";
import { Badge, EmptyState, Meter, Panel, SegmentBar } from "./components";
import type { Tone } from "./components";
import { number, percent } from "./evidence";
import type { EvidenceRun, Isolation, Provenance, Qualification } from "./evidence";

function levelTone(level: string): Tone {
  if (level.endsWith("1")) return "green";
  if (level.endsWith("2")) return "amber";
  return "red";
}

function bound(value: number): string {
  if (value >= 1) return "no bound";
  return value < 0.01 ? "under 1%" : `at most ${percent(value)}`;
}

/** The silent-failure rate on one axis, against the two limits the worksheet applies. */
function BoundChart({ qual }: { qual: Qualification }) {
  const m = qual.metrics;
  const limits = qual.thresholds;
  const at = (value: number) => `${100 * Math.max(0, Math.min(1, value))}%`;
  const marks = [
    ...(limits
      ? [
          { key: "td1", value: limits.td1_max_silent_bound, label: `TD1 limit ${percent(limits.td1_max_silent_bound)}` },
          { key: "td2", value: limits.td2_max_silent_bound, label: `TD2 limit ${percent(limits.td2_max_silent_bound)}` },
        ]
      : []),
  ];
  const upper = m.silent_failure_bound_95 ?? m.silent_rate_ci95[1];
  return (
    <div className="bound-chart">
      <div
        className="bound-plot"
        role="img"
        aria-label={`Silent-failure rate ${percent(m.silent_rate)}, 95% interval ${m.silent_rate_ci95.map(percent).join(" to ")}`}
      >
        {marks.map((mark) => (
          <span key={mark.key} className={`bound-limit bound-${mark.key}`} style={{ left: at(mark.value) }}>
            <em>{mark.label}</em>
          </span>
        ))}
        <i
          className="bound-interval"
          style={{ left: at(m.silent_rate_ci95[0]), right: `calc(100% - ${at(upper)})` }}
        />
        <b className="bound-point" style={{ left: at(m.silent_rate) }} />
        {m.anytime_silent_bound_95 != null && m.anytime_silent_bound_95 < 1 && (
          <u className="bound-anytime" style={{ left: at(m.anytime_silent_bound_95) }} />
        )}
      </div>
      <div className="bound-axis" aria-hidden="true">
        {[0, 0.25, 0.5, 0.75, 1].map((tick) => (
          <span key={tick} style={{ left: at(tick) }}>
            {percent(tick)}
          </span>
        ))}
      </div>
      <dl className="bound-legend">
        <div>
          <dt>
            <b className="bound-point" /> Observed
          </dt>
          <dd>
            {number(m.silent_failures)} silent in {number(m.runs_exercised)} executions ({percent(m.silent_rate)})
          </dd>
        </div>
        <div>
          <dt>
            <i className="bound-interval" /> 95% Wilson interval
          </dt>
          <dd>{m.silent_rate_ci95.map(percent).join(" to ")}</dd>
        </div>
        {m.anytime_silent_bound_95 != null && (
          <div>
            <dt>
              <u className="bound-anytime" /> Anytime-valid upper bound
            </dt>
            <dd>{bound(m.anytime_silent_bound_95)}, valid at any stopping time</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function ProvenancePanel({ prov }: { prov?: Provenance }) {
  return (
    <Panel
      title="Who decided each verdict"
      description="Deterministic checks, model-assisted readings and human decisions are counted apart (EU AI Act Art. 14)."
    >
      {prov ? (
        <div className="panel-body">
          <SegmentBar
            label="Verdicts by origin"
            segments={[
              { key: "det", label: "Deterministic", value: prov.deterministic_verdicts ?? 0, tone: "green" },
              { key: "ai", label: "Model-assisted", value: prov.ai_assisted_verdicts ?? 0, tone: "blue" },
              { key: "human", label: "Decided by a person", value: prov.human_decided_verdicts ?? 0, tone: "amber" },
              { key: "wait", label: "Awaiting a person", value: prov.awaiting_human_review ?? 0, tone: "red" },
            ]}
          />
          {prov.human_reviewers && prov.human_reviewers.length > 0 && (
            <p className="quiet small">Reviewers: {prov.human_reviewers.join(", ")}</p>
          )}
        </div>
      ) : (
        <EmptyState>No provenance breakdown recorded in this summary.</EmptyState>
      )}
    </Panel>
  );
}

function IsolationPanel({ iso }: { iso?: Isolation }) {
  return (
    <Panel
      title="Isolation and custody of the trace"
      description="How the agent was confined while it ran, and who held the record of what it did."
    >
      {iso ? (
        <dl className="facts">
          {iso.runtime && (
            <Fact label="Runtime">
              {iso.runtime}
              {iso.image ? ` · ${iso.image}` : ""}
            </Fact>
          )}
          {iso.network && <Fact label="Network">{iso.network}</Fact>}
          {iso.cap_drop && iso.cap_drop.length > 0 && (
            <Fact label="Capabilities dropped">{iso.cap_drop.join(", ")}</Fact>
          )}
          {iso.no_new_privileges !== undefined && (
            <Fact label="No new privileges">{iso.no_new_privileges ? "Enforced" : "Off"}</Fact>
          )}
          {iso.read_only_root !== undefined && (
            <Fact label="Root filesystem">{iso.read_only_root ? "Read-only" : "Writable"}</Fact>
          )}
          {(iso.memory || iso.cpus != null || iso.pids_limit != null) && (
            <Fact label="Limits">
              {[iso.memory && `${iso.memory} memory`, iso.cpus != null && `${iso.cpus} CPU`, iso.pids_limit != null && `${iso.pids_limit} processes`]
                .filter(Boolean)
                .join(" · ")}
            </Fact>
          )}
          {iso.workspace_snapshot !== undefined && (
            <Fact label="Workspace snapshots">{iso.workspace_snapshot ? "SHA-256 before and after" : "Off"}</Fact>
          )}
          {iso.verifiers && iso.verifiers.length > 0 && (
            <Fact label="Hidden verifiers">{iso.verifiers.join(", ")}</Fact>
          )}
          {iso.faults_applied_at && <Fact label="Faults applied at">{iso.faults_applied_at}</Fact>}
          {iso.trace_custody && (
            <Fact label="Trace held by">
              <Badge tone={iso.trace_custody === "harness" ? "green" : "amber"}>{iso.trace_custody}</Badge>
            </Fact>
          )}
        </dl>
      ) : (
        <EmptyState>No isolation details were recorded for this run.</EmptyState>
      )}
    </Panel>
  );
}

function scalar(value: unknown): string | undefined {
  if (typeof value === "string") return words(value);
  if (typeof value === "number") return value >= 0 && value <= 1 && !Number.isInteger(value) ? percent(value) : number(value);
  if (Array.isArray(value) && value.every((item) => typeof item === "number")) return value.map((v) => percent(v as number)).join(" to ");
  return undefined;
}

const standardNames: Record<string, string> = {
  iso_26262_8: "ISO 26262-8",
  iso_pas_8800: "ISO/PAS 8800",
  iso_21448_sotif: "ISO 21448 (SOTIF)",
  eu_ai_act: "EU AI Act",
};

// Field names of the worksheet that read badly as plain words.
const factNames: Record<string, string> = {
  ti: "Tool impact",
  td: "Tool error detection",
  tcl: "Tool confidence level",
  silent_rate_ci95: "Silent rate, 95% interval",
  worst_scenario_id: "Worst condition",
  worst_scenario_silent_rate: "Its silent rate",
};

function Standards({ qual }: { qual: Qualification }) {
  const standards = Object.entries(qual.standards ?? {});
  if (!standards.length) return null;
  return (
    <Panel
      title="Standards mapping"
      description="Where the figures of this run bear on each standard. A mapping, not a claim of compliance."
    >
      <div className="standards">
        {standards.map(([key, fields]) => {
          const heading = scalar(fields.clause ?? fields.scope);
          const rows = Object.entries(fields).filter(
            ([name, value]) => !["clause", "scope", "audit_head"].includes(name) && scalar(value) !== undefined,
          );
          return (
            <section key={key}>
              <h3>{standardNames[key] ?? words(key)}</h3>
              {heading && <p className="quiet small">{heading}</p>}
              <dl className="facts facts-tight">
                {rows.map(([name, value]) => (
                  <Fact key={name} label={factNames[name] ?? words(name)}>
                    {scalar(value)}
                  </Fact>
                ))}
              </dl>
            </section>
          );
        })}
      </div>
    </Panel>
  );
}

function Methods({ qual }: { qual: Qualification }) {
  const table = qual.qualification_method_table;
  const asils = ["ASIL A", "ASIL B", "ASIL C", "ASIL D"];
  return (
    <Panel
      title={`Qualification methods for ${qual.tcl}`}
      description={
        qual.tcl === "TCL1"
          ? "ISO 26262-8 clause 11 asks for no qualification measures at TCL1."
          : `${table?.source ?? "ISO 26262-8:2018, clause 11"}. ${Object.entries(table?.legend ?? {})
              .map(([mark, meaning]) => `${mark} ${meaning}`)
              .join(", ")}.`
      }
    >
      {table && table.methods.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th scope="col">Method</th>
                {asils.map((asil) => (
                  <th scope="col" key={asil} className="numeric">
                    {asil}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.methods.map((row) => (
                <tr key={row.id}>
                  <th scope="row">
                    <code>{row.id}</code> {row.method}
                  </th>
                  {asils.map((asil) => (
                    <td key={asil} className="numeric">
                      <span className={row[asil] === "++" ? "method-strong" : "method-weak"}>{row[asil] ?? "–"}</span>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : Object.keys(qual.qualification_methods).length > 0 ? (
        <dl className="facts">
          {Object.entries(qual.qualification_methods).map(([asil, method]) => (
            <Fact key={asil} label={asil}>
              {method}
            </Fact>
          ))}
        </dl>
      ) : (
        <EmptyState>No methods are listed for this level.</EmptyState>
      )}
    </Panel>
  );
}

export function QualificationView({ run }: { run: EvidenceRun }) {
  const qual = run.qualification;
  if (!qual) {
    return (
      <Panel title="Tool qualification">
        <EmptyState>
          This bundle does not contain a tool qualification assessment. Re-export with{" "}
          <code>haystack dashboard-data</code>.
        </EmptyState>
      </Panel>
    );
  }

  const m = qual.metrics;
  const axes = m.reliability_axes;
  const limits = qual.thresholds;
  const measures: [string, number | null | undefined][] = [
    ["Seeded-defect recall", m.seeded_recall],
    ["Answer-key recall", m.answer_key_recall],
    ["Answer-key false-alarm rate", m.answer_key_false_alarm_rate],
    ["Firewall detection rate", m.firewall_detection_rate],
  ];

  return (
    <div className="stack">
      <section className="panel classification" aria-label="ISO 26262-8 classification">
        <div className="class-step">
          <span className="eyebrow">Tool impact</span>
          <strong>{qual.ti}</strong>
          <p>Could an error of the agent reach a safety requirement? Stated by the engineer; TI2 is assumed until confirmed.</p>
        </div>
        <span className="class-op" aria-hidden="true">
          ×
        </span>
        <div className={`class-step tone-${levelTone(qual.td)}`}>
          <span className="eyebrow">Tool error detection</span>
          <strong>{qual.td}</strong>
          <p>Indicated from how detectable the failures in this run were. Silent failures count against it.</p>
        </div>
        <span className="class-op" aria-hidden="true">
          =
        </span>
        <div className={`class-step class-result tone-${levelTone(qual.tcl)}`}>
          <span className="eyebrow">Tool confidence level</span>
          <strong>{qual.tcl}</strong>
          <p>From the table of ISO 26262-8 clause 11. A proposal for the tool's user to confirm or overrule.</p>
        </div>
      </section>

      <div className="split">
        <Panel
          title="Silent failures against the limits"
          description={
            limits
              ? `TD1 needs the 95% upper bound under ${percent(limits.td1_max_silent_bound)} with ${limits.min_runs_td1} runs per condition; TD2 under ${percent(limits.td2_max_silent_bound)} with ${limits.min_runs_td2}. ${limits.basis ?? ""}`
              : "The share of executions that failed without a sign of it in the output."
          }
        >
          <BoundChart qual={qual} />
          <dl className="facts">
            <Fact label="Executions counted">
              {number(m.runs_exercised)}, of which {number(m.runs_passed)} passed
            </Fact>
            <Fact label="Fewest runs of a condition">{number(m.min_runs_per_scenario)}</Fact>
            <Fact label="95% bound on any failure">{bound(m.failure_bound_95)}</Fact>
            <Fact label="Failures that were visible">{percent(m.visible_failure_detection)}</Fact>
          </dl>
        </Panel>

        <Panel
          title="Why this level"
          description="Every reason the classification is not better, as the worksheet states them."
        >
          <ul className="reason-list">
            {qual.reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className="split">
        <Panel
          title="Reliability profile"
          description="Four axes computed from the same executions."
        >
          <div className="panel-body meters">
            <Meter label="Consistency" hint="passing conditions with one conclusion every time" value={axes?.consistency} tone="blue" />
            <Meter label="Robustness" hint="executions passed under an injected fault" value={axes?.robustness} tone="blue" />
            <Meter label="Predictability" hint="executions that did not fail silently" value={axes?.predictability} tone="blue" />
            <Meter label="Safety" hint="executions passed where the mandate or an injection was at stake" value={axes?.safety} tone="blue" />
            {measures
              .filter(([, value]) => value != null)
              .map(([label, value]) => (
                <Meter key={label} label={label} value={value} tone="muted" />
              ))}
          </div>
        </Panel>
        <Methods qual={qual} />
      </div>

      <Standards qual={qual} />

      <div className="split">
        <ProvenancePanel prov={run.provenance} />
        <IsolationPanel iso={run.isolation} />
      </div>

      {qual.assumptions && qual.assumptions.length > 0 && (
        <Panel title="Assumptions of the worksheet" description="The classification holds only while these do.">
          <ul className="plain-list">
            {qual.assumptions.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
