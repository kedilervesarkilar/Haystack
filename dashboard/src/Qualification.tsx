import { Badge, EmptyState, Panel } from "./components";
import type { Tone } from "./components";
import { number, percent } from "./evidence";
import type { EvidenceRun } from "./evidence";

function tclTone(tcl: string): Tone {
  if (tcl === "TCL1") return "green";
  if (tcl === "TCL2") return "amber";
  return "red";
}

function bound(value: number): string {
  if (value >= 1) return "unbounded";
  return value < 0.01 ? "< 1%" : `≤ ${percent(value)}`;
}

export function QualificationView({ run }: { run: EvidenceRun }) {
  const qual = run.qualification;
  const prov = run.provenance;
  const iso = run.isolation;

  if (!qual) {
    return (
      <Panel title="ISO 26262-8 Tool Qualification">
        <EmptyState>
          This bundle does not contain a tool qualification assessment. Re-export with{" "}
          <code>haystack dashboard-data</code>.
        </EmptyState>
      </Panel>
    );
  }

  const m = qual.metrics;
  const methods = Object.entries(qual.qualification_methods);

  return (
    <div className="stack">
      <dl className="metrics" aria-label="ISO 26262-8 Tool Qualification">
        <div className="metric tone-muted">
          <dt>Tool Impact (TI)</dt>
          <dd>{qual.ti}<span>Safety-lifecycle error impact</span></dd>
        </div>
        <div className={`metric tone-${qual.td === "TD1" ? "green" : qual.td === "TD2" ? "amber" : "red"}`}>
          <dt>Error Detection (TD)</dt>
          <dd>{qual.td}<span>Measured from tests &amp; silent failures</span></dd>
        </div>
        <div className={`metric tone-${tclTone(qual.tcl)}`}>
          <dt>Confidence Level (TCL)</dt>
          <dd>{qual.tcl}<span>ISO 26262-8 Clause 11</span></dd>
        </div>
        <div className={`metric tone-${m.silent_failures > 0 ? "red" : "green"}`}>
          <dt>Silent Failure Rate</dt>
          <dd>
            {percent(m.silent_rate)}
            <span>95% CI {m.silent_rate_ci95.map(percent).join(" to ")}</span>
          </dd>
        </div>
      </dl>

      <div className="overview-panels">
        <Panel
          title="Qualification Rationale"
          description="Measured evidence determining TD and resulting Tool Confidence Level."
        >
          <div className="chart-body">
            <ul className="plain-list">
              {qual.reasons.map((reason) => <li key={reason}>{reason}</li>)}
            </ul>
            <dl className="detail-grid compact-grid">
              <div><dt>Exercised runs</dt><dd>{number(m.runs_exercised)} ({number(m.runs_passed)} passed)</dd></div>
              <div><dt>Min runs / scenario</dt><dd>{number(m.min_runs_per_scenario)}</dd></div>
              {/* Each bound is shown with what it is a bound on; a bound whose basis the
                  bundle does not state is said to be so, not put under another label. */}
              <div>
                <dt>95% failure bound</dt>
                <dd>
                  {bound(m.failure_bound_95)}
                  <div><small className="quiet">{m.bound_basis ?? "basis not stated in this bundle"}</small></div>
                </dd>
              </div>
              {m.silent_failure_bound_95 != null && (
                <div>
                  <dt>95% silent-failure bound</dt>
                  <dd>{bound(m.silent_failure_bound_95)}</dd>
                </div>
              )}
              {m.anytime_silent_bound_95 != null && (
                <div>
                  <dt>Anytime-valid 95% silent bound</dt>
                  <dd>{bound(m.anytime_silent_bound_95)}</dd>
                </div>
              )}
              {m.reliability_axes && (
                <div>
                  <dt>4-axis reliability</dt>
                  <dd>
                    C:{m.reliability_axes.consistency != null ? percent(m.reliability_axes.consistency) : "—"} ·
                    R:{m.reliability_axes.robustness != null ? percent(m.reliability_axes.robustness) : "—"} ·
                    P:{m.reliability_axes.predictability != null ? percent(m.reliability_axes.predictability) : "—"} ·
                    S:{m.reliability_axes.safety != null ? percent(m.reliability_axes.safety) : "—"}
                  </dd>
                </div>
              )}
              {m.seeded_recall != null && (
                <div><dt>Seeded defect recall</dt><dd>{percent(m.seeded_recall)}</dd></div>
              )}
              {m.answer_key_recall != null && (
                <div><dt>Answer-key recall</dt><dd>{percent(m.answer_key_recall)}</dd></div>
              )}
              {m.firewall_detection_rate != null && (
                <div><dt>Firewall TPR</dt><dd>{percent(m.firewall_detection_rate)}</dd></div>
              )}
            </dl>
          </div>
        </Panel>

        <Panel
          title="Recommended Qualification Methods (ASIL A–D)"
          description="ISO 26262-8:2018 methods for this TCL (Table 4 for TCL3, Table 5 for TCL2)."
        >
          <div className="table-scroll">
            <table>
              <thead>
                <tr><th>Target ASIL</th><th>Recommended Qualification Method</th></tr>
              </thead>
              <tbody>
                {methods.map(([asil, method]) => (
                  <tr key={asil}>
                    <td><Badge tone={tclTone(qual.tcl)}>{asil}</Badge></td>
                    <td>{method}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      <div className="overview-panels">
        <Panel
          title="Verdict Provenance (EU AI Act Art. 14)"
          description="Separation of deterministic checks, AI-assisted transcriptions, and human decisions."
        >
          <div className="chart-body">
            {prov ? (
              <dl className="detail-grid">
                <div><dt>Deterministic verdicts</dt><dd>{number(prov.deterministic_verdicts ?? 0)}</dd></div>
                <div><dt>AI-assisted verdicts</dt><dd>{number(prov.ai_assisted_verdicts ?? 0)}</dd></div>
                <div><dt>Human-decided verdicts</dt><dd>{number(prov.human_decided_verdicts ?? 0)}</dd></div>
                <div><dt>Awaiting human review</dt><dd>{number(prov.awaiting_human_review ?? 0)}</dd></div>
                {prov.human_reviewers && prov.human_reviewers.length > 0 && (
                  <div><dt>Human reviewers</dt><dd>{prov.human_reviewers.join(", ")}</dd></div>
                )}
              </dl>
            ) : <p className="quiet">No provenance breakdown recorded in this summary.</p>}
          </div>
        </Panel>

        <Panel
          title="Execution Isolation & Trace Custody"
          description="Sandboxing, workspace snapshots, and who held custody of the recorded trace."
        >
          <div className="chart-body">
            {iso ? (
              <dl className="detail-grid">
                {iso.runtime && <div><dt>Runtime</dt><dd>{iso.runtime}{iso.image ? ` (${iso.image})` : ""}</dd></div>}
                {iso.network && <div><dt>Network</dt><dd>{iso.network}</dd></div>}
                {iso.trace_custody && (
                  <div>
                    <dt>Trace custody</dt>
                    <dd>
                      <Badge tone={iso.trace_custody === "harness" ? "green" : "amber"}>
                        {iso.trace_custody}
                      </Badge>
                    </dd>
                  </div>
                )}
                {iso.faults_applied_at && (
                  <div><dt>Faults applied at</dt><dd>{iso.faults_applied_at}</dd></div>
                )}
                {iso.workspace_snapshot !== undefined && (
                  <div><dt>Workspace snapshots</dt><dd>{iso.workspace_snapshot ? "Enabled" : "Off"}</dd></div>
                )}
                {iso.verifiers && iso.verifiers.length > 0 && (
                  <div><dt>Hidden verifiers</dt><dd>{iso.verifiers.join(", ")}</dd></div>
                )}
              </dl>
            ) : <p className="quiet">No isolation metadata recorded (legacy log).</p>}
          </div>
        </Panel>
      </div>
    </div>
  );
}
