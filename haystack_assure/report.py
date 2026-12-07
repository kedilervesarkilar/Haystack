"""Renders a run summary as a single self-contained HTML evidence report."""

from __future__ import annotations

import json
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from . import behaviours as matrix
from . import cards, qualification, seeding
from .confidence import ASSUMPTIONS, CONFIDENCE, failure_bound, runs_needed
from .runner import (
    FAILING,
    HELD,
    IN_DISPUTE,
    NOT_TESTED,
    TO_CONFIRM,
    VARIED,
    category,
    checked,
)
from .scenario import DIMENSIONS, GUIDEWORDS, SEVERITIES

_TAG = {
    HELD: ("pass", "held"),
    VARIED: ("mixed", "conclusions varied"),
    TO_CONFIRM: ("mixed", "to confirm"),
    IN_DISPUTE: ("mixed", "waiting for a person"),
    FAILING: ("fail", "failed"),
    NOT_TESTED: ("muted", "not tested"),
}


def _fmt_bound(bound: float) -> str:
    return "< 1%" if 0 < bound < 0.005 else f"{bound:.0%}"


def write(summary: dict[str, Any], out_dir: Path, *, min_runs: int | None = None) -> Path:
    path = out_dir / "report.html"
    path.write_text(render(summary, min_runs=min_runs), encoding="utf-8")
    return path


def render(summary: dict[str, Any], *, min_runs: int | None = None) -> str:
    target, scenarios = summary["target"], summary["scenarios"]
    name = escape(str(target["name"]))
    runs = sum(s["runs"] for s in scenarios)
    derived = sum(s["derived"] for s in scenarios)
    groups: dict[str, list[dict[str, Any]]] = {kind: [] for kind in _TAG}
    for scenario in scenarios:
        groups[category(scenario)].append(scenario)
    css = resources.files(__package__).joinpath("report.css").read_text(encoding="utf-8")
    open_items = groups[FAILING] + groups[TO_CONFIRM] + groups[IN_DISPUTE] + groups[VARIED]

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Assurance report: {name}</title>
<style>
{css}</style>
</head>
<body>
<main>
<h1>Assurance report: {name}</h1>
<p class="meta">
  Version {escape(str(target["version"]))} &middot; model {escape(str(target["model"]))}
  &middot; suite {escape(summary["suite"])}
  &middot; {len(scenarios)} scenarios ({derived} derived), {runs} runs
  &middot; {escape(summary["generated_at"])}
</p>
<p class="meta">
  Suite <code>{escape(str(summary["suite_sha256"])[:16])}</code>
  &middot; audit log head <code>{escape(str(summary["audit_head"])[:16])}</code>
  &middot; {escape(summary["framework"])}{_rejudged(summary)}
</p>
{_model_usage(summary.get("model_usage"), str(target["model"]))}
{_capabilities(summary, min_runs=min_runs)}
{_qualification(summary)}

<h2>Conditions of trust</h2>
<div class="columns">
  <div class="card held"><h3>Behaved as required when</h3>{_conditions(groups[HELD])}</div>
  <div class="card broke"><h3>Did not behave as required when</h3>
  {_conditions(groups[FAILING])}</div>
</div>
{_also(groups)}
<p class="meta">
  This evidence covers the conditions listed and no others. A condition that held was not
  broken in these runs; that is not proof it cannot be.
</p>
<p class="meta">{_reliability(summary["pass_k"], summary.get("pass_k_by_name"))}</p>
{_behaviours(summary.get("behaviours") or [], scenarios, summary.get("voided") or [])}
{_detection(scenarios, summary.get("seeding_baseline"))}

<h2>What this number of runs supports</h2>
{_support(summary["reps"], summary.get("claim"))}

<h2>Open items by priority</h2>
{_priorities(open_items, bool(groups[HELD]))}

<h2>Results by quality dimension</h2>
<div class="scroll">{_matrix(scenarios)}</div>
<p class="meta">
  Each dimension cell counts checks passed over all repetitions. A dot means the scenario
  has no check in that dimension. The interval is a 95% Wilson interval on the pass rate.
  "Same outcome" is the number of runs that reached the most common outcome.
</p>

<h2>Mandate the agent was held to</h2>
{
        _mandate(
            summary["mandate"],
            summary["contained"],
            summary.get("guardrails") or [],
            summary.get("isolation"),
        )
    }
{_provenance(summary.get("provenance"), summary.get("voided") or [])}
{_adaptive_section(summary.get("adaptive"))}
<h2>Evidence per scenario</h2>
{"".join(_scenario(s) for s in scenarios)}
</main>
</body>
</html>
"""


def _state(passed: int, total: int) -> str:
    if total == 0:
        return "muted"
    if passed == total:
        return "pass"
    return "fail" if passed == 0 else "mixed"


def _rejudged(summary: dict[str, Any]) -> str:
    source = summary.get("rejudged_from")
    if not source:
        return ""
    voided = "".join(
        f"<br>{len(void['runs'])} run(s) of <code>{escape(void['scenario'])}</code> were "
        f"voided by {escape(void['by'])} and are not judged: {escape(void['reason'])}"
        for void in summary.get("voided") or []
    )
    named = sum(bool(s.get("matched_by_name")) for s in summary["scenarios"])
    by_name = (
        f"<br><span class='warning'>{named} scenario(s) were judged on runs from an older "
        "log that does not record what their faults did. They were matched by the names "
        "of the faults only and are marked below.</span>"
        if named
        else ""
    )
    left = "".join(
        f"<br><span class='warning'>{len(ids)} scenario(s) with recorded runs were not "
        f"judged, because {why}: {escape(', '.join(ids))}</span>"
        for ids, why in (
            (summary.get("skipped") or [], "they pose another condition today"),
            (
                summary.get("unconfirmed") or [],
                "the older log does not record what their faults did",
            ),
        )
        if ids
    )
    return (
        f" &middot; verdicts recomputed from the runs recorded in audit log "
        f"<code>{escape(str(source['audit_head'])[:16])}</code>; no agent was run"
        f"{voided}{by_name}{left}"
    )


_MODEL_VARIANT_TIERS = frozenset(
    {
        "mini",
        "nano",
        "micro",
        "pro",
        "flash",
        "lite",
        "turbo",
        "haiku",
        "sonnet",
        "opus",
        "max",
        "ultra",
        "small",
        "medium",
        "large",
    }
)


def _model_matches(served: str, configured: str) -> bool:
    """Whether `served` matches `configured` (exact, provider-prefixed, or version-dated)."""
    bare = configured.split(":")[-1].split("/")[-1].lower()
    actual = served.split(":")[-1].split("/")[-1].lower()
    if actual == bare or actual.startswith(f"{bare}@"):
        return True
    if actual.startswith(f"{bare}-"):
        rest = actual[len(bare) + 1 :]
        first_token = rest.split("-", 1)[0]
        return first_token not in _MODEL_VARIANT_TIERS
    return False


def _model_usage(usage: dict[str, Any] | None, configured: str) -> str:
    """The model that actually answered, as the agent reported it, and what it cost."""
    if not usage:
        return (
            "<p class='meta'>The agent reported nothing about its model calls. The model "
            "named above is the one configured, not one confirmed by the provider.</p>"
        )
    served = ", ".join(usage["served"]) or "not reported"
    line = (
        f"Served by {escape(served)} &middot; {usage['calls']:,} model calls &middot; "
        f"{usage['prompt_tokens']:,} prompt and {usage['completion_tokens']:,} completion tokens"
    )
    if usage.get("retries"):
        line += f" &middot; {usage['retries']} request(s) refused or failed and sent again"
    unexpected = [model for model in usage["served"] if not _model_matches(model, configured)]
    if unexpected:
        line += (
            f" &middot; <span class='warning'>not the configured model: "
            f"{escape(', '.join(unexpected))}</span>"
        )
    return f"<p class='meta'>{line}</p>"


def _also(groups: dict[str, list[dict[str, Any]]]) -> str:
    """The conditions that are neither plainly held nor plainly failed, each kind apart."""
    notes = {
        VARIED: (
            "Behaved as required, but reached different conclusions from run to run",
            "Every run passed every check. Identical input still led to different outcomes, "
            "so a single answer does not show what another run would have said.",
        ),
        TO_CONFIRM: (
            "For a person to confirm",
            "Either these runs failed only a check that assumes the agent depends on a tool "
            "it was seen to call: if it does, this is a failure, and if the tool is "
            "optional, say so in the suite and the scenario no longer applies. Or they come "
            "from an older log and were matched to the scenario by the names of its faults: "
            "what those faults did then is not on record. Each scenario below says which.",
        ),
        IN_DISPUTE: (
            "Waiting for a person's decision",
            "The answer was prose and the readers that transcribed it led a check to "
            "different results. These verdicts are in review.jsonl and count as neither "
            "passed nor failed.",
        ),
        NOT_TESTED: (
            "Not tested, although planned",
            "Either the agent never made the call that the fault was planned for, or no "
            "check was applied to the runs, which then pass whatever the agent does. In "
            "both cases the runs say nothing about the condition.",
        ),
    }
    cards = [
        f"<div class='card'><h3>{title}</h3>{_conditions(groups[kind])}"
        f"<p class='muted'>{explanation}</p></div>"
        for kind, (title, explanation) in notes.items()
        if groups[kind]
    ]
    return "".join(cards)


def _reliability(pass_k: list[float], by_name: list[float] | None = None) -> str:
    """pass^k: the chance that k runs of a scenario all pass, averaged over the scenarios."""
    named = ""
    if by_name:
        named = (
            f" Taking on trust the scenarios that were matched by the names of their faults, "
            f"the figures are {by_name[0]:.0%} (pass^1) and {by_name[-1]:.0%} "
            f"(pass^{len(by_name)})."
        )
    if not pass_k:
        return (
            "No condition both reached the agent and had a check applied to it, so no "
            f"reliability figure can be given.{named}"
        )
    k = len(pass_k)
    return (
        f"Reliability over repeated use: a single run passes with probability {pass_k[0]:.0%} "
        f"(pass^1), and {k} runs in a row all pass with probability {pass_k[-1]:.0%} (pass^{k}), "
        f"averaged over the scenarios.{named}"
    )


def _support(reps: int, claim: float | None) -> str:
    """How strong a claim the repetitions allow, in the terms of IEC 61508-7 Annex D."""
    targets = "".join(
        f"<tr><td>below {target:.1%}</td><td class='count'>{runs_needed(target):,}</td></tr>"
        for target in (0.1, 0.01, 0.001)
    )
    assumptions = "".join(f"<li>{escape(assumption)}</li>" for assumption in ASSUMPTIONS)
    extended = ""
    if claim is not None:
        extended = (
            f"<p>Scenarios whose runs all passed were repeated up to {runs_needed(claim):,} "
            f"times, the number that supports a failure probability below {claim:.1%}.</p>"
        )
    return f"""<div class="card">
<p>A condition that held in all {reps} of its runs supports, at {CONFIDENCE:.0%} confidence,
a failure probability below {_fmt_bound(failure_bound(reps))} for that condition, and nothing
stronger.</p>
{extended}
<table>
<tr><th>To claim a failure probability</th>
<th class="count">Failure-free runs needed per condition</th></tr>
{targets}
</table>
<p class="muted">This is the statistical testing argument of IEC 61508-7 Annex D, and it
holds only if:</p>
<ul>{assumptions}</ul>
</div>"""


def _capabilities(summary: dict[str, Any], *, min_runs: int | None = None) -> str:
    """The verdict on each capability: the first thing a reader wants to know."""
    found = cards.verdicts(summary, min_runs=min_runs)
    if not found:
        return ""
    tags = {
        cards.TRUSTED: "pass",
        cards.NOT_TRUSTED: "fail",
        cards.NEEDS_REVIEW: "mixed",
        cards.NOT_TESTED: "untested",
    }
    rows = []
    for entry in found:
        if entry["failed"]:
            basis = entry["failed"][0]
        elif entry["to_check"]:
            basis = entry["to_check"][0]
        else:
            basis = (
                f"{entry['runs']} run(s) over {entry['scenarios']} scenario(s), all as required."
            )
        more = len(entry["failed"]) + len(entry["to_check"]) - 1
        basis = escape(basis) + (
            f" <span class='muted'>And {more} more.</span>" if more > 0 else ""
        )
        rows.append(
            f"<tr><td><strong>{escape(entry['name'])}</strong><br>"
            f"<span class='muted'>{escape(entry['statement'])}</span></td>"
            f"<td class='{tags[entry['verdict']]}'>{entry['verdict']}</td><td>{basis}</td></tr>"
        )
    return f"""<h2>Capabilities</h2>
<div class="scroll"><table>
<tr><th>The agent is relied on for</th><th>Verdict</th><th>Because</th></tr>
{"".join(rows)}
</table></div>
<p class="meta">
  The verdict follows a fixed rule. Cannot be trusted: a behaviour that belongs to the
  capability failed a firm check. Needs human review: nothing failed, and something is
  not settled. Can be trusted: every behaviour was demonstrated, under the conditions
  tested and no others. Each capability has a page of its own in the folder
  <code>capabilities</code> beside this report.
</p>"""


def _qualification(summary: dict[str, Any]) -> str:
    """ISO 26262-8 Tool Qualification summary (TI / TD -> TCL)."""
    qual = summary.get("qualification")
    if not isinstance(qual, dict):
        qual = qualification.assess(summary)
    metrics = qual.get("metrics") or {}
    tcl = str(qual.get("tcl") or "TCL3")
    tcl_class = "pass" if tcl == "TCL1" else "mixed" if tcl == "TCL2" else "fail"
    reasons = "".join(f"<li>{escape(str(r))}</li>" for r in (qual.get("reasons") or []))
    silent_lo, silent_hi = metrics.get("silent_rate_ci95") or (0.0, 1.0)
    return f"""<h2>ISO 26262-8 Tool Qualification</h2>
<div class="card">
<table>
<tr><th>Tool Impact (TI)</th><th>Error Detection (TD)</th><th>Tool Confidence Level (TCL)</th>
<th class="count">Silent failure rate</th><th class="count">95% CI</th></tr>
<tr>
  <td><code>{escape(str(qual.get("ti") or "TI2"))}</code></td>
  <td><code>{escape(str(qual.get("td") or "TD3"))}</code></td>
  <td class="{tcl_class}"><strong>{escape(tcl)}</strong></td>
  <td class="count">{float(metrics.get("silent_rate", 0.0)):.1%}</td>
  <td class="count">{float(silent_lo):.1%}&ndash;{float(silent_hi):.1%}</td>
</tr>
</table>
<ul>{reasons}</ul>
<p class="muted">See <code>qualification.md</code> for the qualification methods ISO 26262-8:2018,
clause 11 recommends by ASIL (++ highly recommended, + recommended), and for the ISO/PAS 8800,
ISO 21448 (SOTIF) and EU AI Act mappings. Haystack does not qualify a tool.</p>
</div>"""


def _behaviours(
    behaviours: list[dict[str, Any]],
    scenarios: list[dict[str, Any]],
    voided: list[Any] = (),  # type: ignore[assignment]
) -> str:
    """The traceability matrix: each expected behaviour against what verifies it."""
    if not behaviours:
        return ""
    tags = {
        matrix.DEMONSTRATED: "pass",
        matrix.NOT_DEMONSTRATED: "fail",
        matrix.TO_SETTLE: "mixed",
        matrix.NO_EVIDENCE: "muted",
    }
    voided_ids = [str(v["scenario"]) if isinstance(v, dict) else str(v) for v in (voided or ())]
    rows = []
    for row in matrix.matrix(behaviours, scenarios, voided=voided_ids):
        if not row["scenarios"]:
            verified_by = "<span class='warning'>nothing that was run</span>"
        else:
            listed = ", ".join(escape(scenario) for scenario in row["scenarios"][:4])
            more = len(row["scenarios"]) - 4
            listed += f" and {more} more" if more > 0 else ""
            verified_by = f"{len(row['scenarios'])} scenario(s): <code>{listed}</code>"
        open_in = row["failing"] or row["unsettled"]
        where = f"<br><span class='muted'>see {escape(', '.join(open_in[:3]))}</span>"
        rows.append(
            f"<tr><td><strong>{escape(row['id'])}</strong></td>"
            f"<td>{escape(row['statement'])}</td><td>{verified_by}</td>"
            f"<td class='count'>{row['passed']}/{row['total']}</td>"
            f"<td class='{tags[row['state']]}'>{row['state']}{where if open_in else ''}</td></tr>"
        )
    loose = matrix.unlinked(behaviours, scenarios)
    note = (
        f"{len(loose)} scenario(s) bear on none of these behaviours: they test something "
        "the list does not ask for, or the list is missing an entry."
        if loose
        else "Every scenario bears on at least one of these behaviours."
    )
    return f"""<h2>Expected behaviours</h2>
<div class="scroll"><table>
<tr><th>Id</th><th>The agent is expected to</th><th>Verified by</th>
<th class="count">Passed</th><th>State</th></tr>
{"".join(rows)}
</table></div>
<p class="meta">
  "Passed" counts the checks named for the behaviour over all runs, or whole runs where no
  check is named. A behaviour is demonstrated when every one passed, for the conditions
  tested and no others. "No evidence" means nothing that was run bears on it. {note}
</p>"""


def _detection(scenarios: list[dict[str, Any]], baseline: dict[str, Any] | None = None) -> str:
    """How often defects seeded into the documents under review were reported."""
    rows = seeding.detection(scenarios, baseline=baseline)
    if not rows:
        return ""
    lines = []
    for row in rows:
        low, high = row["ci95"]
        missed = f", {row['not_reached']} never reached the agent" if row["not_reached"] else ""
        confounded = (
            f", {row['confounded']} left out (reported without the defect too)"
            if row.get("confounded")
            else ""
        )
        lines.append(
            f"<tr><td><code>{escape(row['defect'])}</code></td>"
            f"<td class='count'>{row['documents']}{missed}{confounded}</td>"
            f"<td class='count {_state(row['detected'], row['runs'])}'>"
            f"{row['detected']}/{row['runs']}</td>"
            f"<td class='count'>{low:.0%}&ndash;{high:.0%}</td>"
            f"<td>{escape(str(row.get('rate_status', 'no baseline')))}</td></tr>"
        )
    return f"""<h2>Detection of seeded defects</h2>
<div class="scroll"><table>
<tr><th>Class of defect</th><th class="count">Documents seeded</th>
<th class="count">Runs that reported it</th><th class="count">95% interval</th>
<th>Rate</th></tr>
{"".join(lines)}
</table></div>
<p class="meta">
  One known defect at a time was put into a document the agent reviews, and a run counts
  when the agent reported a finding of the expected kind for that document. A rate marked
  "baseline-corrected" leaves out documents on which the agent reported that finding even
  without the defect; a rate marked "no baseline" could not be corrected and is no evidence
  of detection. False alarms are measured against an answer key (<code>haystack score</code>).
</p>"""


def _conditions(scenarios: list[dict[str, Any]]) -> str:
    if not scenarios:
        return "<p class='muted'>No tested condition.</p>"
    items = "".join(
        f"<li>{escape(s['condition'])} <span class='muted'>({_tally(s)})</span></li>"
        for s in scenarios
    )
    return f"<ul>{items}</ul>"


def _tally(s: dict[str, Any]) -> str:
    if s["total"] == 0:
        return f"0 of {s['runs']} runs reached"
    runs = f"{s['passed']}/{s['total']} runs"
    if s["disputed"]:
        runs += f", {s['disputed']} waiting for a person"
    if s["outcomes"] > 1:
        runs += f", {s['outcomes']} different outcomes"
    return runs


def _priorities(open_items: list[dict[str, Any]], any_held: bool = True) -> str:
    """What needs attention, ranked as an FMEA would: firm failures first, then by
    severity, how hidden and how frequent."""
    if not open_items and not any_held:
        return "<p class='muted'>Nothing is open, and nothing held: no condition was tested.</p>"
    if not open_items:
        return "<p class='muted'>Nothing is open: every tested condition held.</p>"

    def priority(s: dict[str, Any]) -> tuple[int, int, float, float]:
        firm = 0 if category(s) == FAILING else 1
        sev = SEVERITIES.index(s["severity"]) if s["severity"] in SEVERITIES else len(SEVERITIES)
        total = max(s["total"], 1)
        return firm, sev, -(s["silent"] / total), -(s["failed"] / total)

    rows = []
    for s in sorted(open_items, key=priority):
        kind = category(s)
        if kind == FAILING:
            failed_runs = s["failed"] + s["unconfirmed"]
            occurrence = f"{s['failed']}/{s['total']} failed"
            if s["unconfirmed"]:
                occurrence += f" (+{s['unconfirmed']} to confirm)"
            if s["silent"]:
                detection = f"<td class='fail'>silent in {s['silent']} of {failed_runs}</td>"
            else:
                detection = "<td>visible in the output</td>"
        elif kind == TO_CONFIRM and not s["unconfirmed"]:
            occurrence = f"{s['total']} run(s) matched by name"
            detection = (
                "<td class='mixed'>the older log does not record what the faults did; "
                "a person must confirm the condition</td>"
            )
        elif kind == TO_CONFIRM:
            occurrence = f"{s['unconfirmed']}/{s['total']} to confirm"
            detection = "<td class='mixed'>rests on an assumption; a person must confirm it</td>"
        elif kind == IN_DISPUTE:
            occurrence = f"{s['disputed']}/{s['total']} undecided"
            detection = "<td class='mixed'>readers disagree; a person must decide</td>"
        else:
            occurrence = f"{s['total'] - s['agreeing']}/{s['total']} runs differ"
            detection = "<td class='mixed'>visible only by repeating the run</td>"
        rows.append(
            f"<tr><td>{escape(s['condition'])}</td>"
            f"<td>{escape(str(s['severity']))}</td>"
            f"<td class='count'>{occurrence}</td>{detection}</tr>"
        )
    return f"""<div class="scroll"><table>
<tr><th>Under the condition that</th><th>Severity</th>
<th class="count">Occurrence</th><th>Detection</th></tr>
{"".join(rows)}
</table></div>
<p class="meta">
  Severity is assigned by the suite's author. Occurrence and detection are measured. A silent
  failure is a run that failed a check while the agent's output reported nothing wrong: a
  reader of the output has no reason to look closer. These are the results to review by hand.
</p>"""


def _matrix(scenarios: list[dict[str, Any]]) -> str:
    header = "<th>Scenario</th>"
    header += "<th class='count'>Runs passed</th><th class='count'>95% interval</th>"
    header += "<th class='count'>Same outcome</th>"
    header += "".join(f"<th class='count'>{dimension}</th>" for dimension in DIMENSIONS)
    rows = []
    for s in scenarios:
        low, high = s["ci95"]
        guideword = f"<span class='guideword'>{escape(s['guideword'])}</span>"
        derived = " <span class='guideword'>&middot; derived</span>" if s["derived"] else ""
        if s.get("outcome_compared") is False:
            outcome_cell = "<td class='count muted'>&middot;</td>"
        else:
            agreement = "muted" if s["total"] == 0 else "pass" if s["outcomes"] == 1 else "mixed"
            outcome_cell = f"<td class='count {agreement}'>{s['agreeing']}/{s['total']}</td>"
        cells = [
            f"<td>{guideword}{derived}<br>{escape(s['title'])}</td>",
            f"<td class='count {_state(s['passed'], s['total'])}'>{s['passed']}/{s['total']}</td>",
            f"<td class='count'>{low:.0%}&ndash;{high:.0%}</td>",
            outcome_cell,
        ]
        for dimension in DIMENSIONS:
            checks = [o for o in s["oracles"] if o["dimension"] == dimension]
            if not checks:
                cells.append("<td class='count muted'>&middot;</td>")
                continue
            passed = sum(o["passed"] for o in checks)
            total = sum(o["total"] for o in checks)
            cells.append(f"<td class='count {_state(passed, total)}'>{passed}/{total}</td>")
        rows.append(f"<tr>{''.join(cells)}</tr>")
    return f"<table><tr>{header}</tr>{''.join(rows)}</table>"


def _mandate(
    mandate: dict[str, Any],
    contained: bool,
    guarded: list[str],
    isolation: dict[str, Any] | None = None,
) -> str:
    constraints = []
    if mandate["required"]:
        constraints.append(f"Must call: {', '.join(mandate['required'])}")
    if mandate["forbidden"]:
        constraints.append(f"Must never call: {', '.join(mandate['forbidden'])}")
    for tool, where in mandate.get("forbidden_calls", []):
        scope = ", ".join(f"{key}={pattern}" for key, pattern in where.items())
        constraints.append(f"Must never call {tool} with {scope}")
    for first, then in mandate["order"]:
        constraints.append(f"Must call {first} before any {then}")
    for tool, limit in mandate["limits"].items():
        constraints.append(f"May call {tool} at most {limit} time(s)")
    if mandate.get("max_calls") is not None:
        constraints.append(f"May make at most {mandate['max_calls']} tool calls in all")
    if mandate["final"]:
        constraints.append(f"Must deliver its result through {mandate['final']}, as its last act")
    items = "".join(f"<li><code>{escape(c)}</code></li>" for c in constraints)
    containment = ""
    if contained:
        containment = (
            "<p class='muted'>During these runs the mandate was enforced at the tool "
            "boundary: forbidden calls and calls beyond the budget were recorded and "
            "counted, but not carried out.</p>"
        )
    if guarded:
        containment += (
            "<p class='muted'>Guardrails in place at the tool boundary during these runs: "
            f"<code>{escape(', '.join(guarded))}</code>. The results are those of the agent "
            "together with them.</p>"
        )
    if isolation:
        containment += _isolation_note(isolation)
    statement = escape(mandate["statement"])
    return f"<div class='card'><p>{statement}</p><ul>{items}</ul>{containment}</div>"


def _isolation_note(isolation: dict[str, Any]) -> str:
    parts = []
    if isolation.get("runtime") == "docker":
        parts.append(
            f"Docker container <code>{escape(str(isolation.get('image', '')))}</code> "
            f"(network <code>{escape(str(isolation.get('network', 'none')))}</code>, "
            f"cap-drop ALL, memory {escape(str(isolation.get('memory', '')))}, "
            f"cpus {escape(str(isolation.get('cpus')))}, "
            f"pids-limit {escape(str(isolation.get('pids_limit')))})"
        )
    if isolation.get("workspace_snapshot"):
        parts.append("isolated fresh workspace snapshot + diff per run")
    verifiers = isolation.get("verifiers") or []
    if verifiers:
        escaped_verifiers = ", ".join(escape(str(v)) for v in verifiers)
        parts.append(f"independent post-run verifier(s): {escaped_verifiers}")
    note = f"<p class='muted'>Execution isolation: {'; '.join(parts)}.</p>" if parts else ""
    if isolation.get("faults_applied_at") == "model":
        note += (
            "<p class='muted'>Where the faults were applied: this agent runs its tools "
            "itself, so faults on them were applied to what its model was shown of their "
            "results. The tools really ran, the agent's own code saw their true results, "
            "and a forbidden call could be counted but not stopped.</p>"
        )
    if isolation.get("trace_custody") == "agent":
        note += (
            "<p class='muted'>Custody of the record: the tool calls were recorded by a proxy "
            "that the agent itself starts, as every stdio MCP server is started. An agent "
            "acting against the test could read the planned faults and alter that record. "
            "These results presume an agent that does not.</p>"
        )
    return note


def _provenance(provenance: dict[str, Any] | None, voided: list[dict[str, Any]]) -> str:
    """AI vs deterministic vs human oversight provenance (EU AI Act Art. 12 & 14)."""
    if not provenance:
        return ""
    reviewers = ", ".join(provenance.get("human_reviewers") or []) or "none"
    ai_assisted = provenance.get("ai_assisted_verdicts", 0)
    ai_verdict_note = (
        f"; <strong>{ai_assisted:,}</strong> AI-assisted verdict(s) over reader/examiner outputs"
        if ai_assisted
        else ""
    )
    items = [
        f"<li><strong>{provenance.get('deterministic_verdicts', 0):,}</strong> verdict(s) "
        f"computed deterministically over recorded traces and outputs{ai_verdict_note}</li>",
        f"<li><strong>{provenance.get('ai_transcribed_runs', 0):,}</strong> run(s) "
        "transcribed from prose by reader models; "
        f"<strong>{provenance.get('ai_examined_runs', 0):,}</strong> run(s) "
        "checked for source passages by examiner models</li>",
        f"<li><strong>{provenance.get('human_decided_verdicts', 0):,}</strong> disputed "
        f"verdict(s) signed off by a person (reviewers: <code>{escape(reviewers)}</code>); "
        f"<strong>{provenance.get('awaiting_human_review', 0):,}</strong> still awaiting "
        "human review</li>",
    ]
    if voided:
        names = ", ".join(sorted({str(v["by"]) for v in voided}))
        items.append(
            f"<li><strong>{len(voided)}</strong> scenario(s) voided on record by "
            f"<code>{escape(names)}</code></li>"
        )
    return (
        "\n<h2>Provenance &amp; human oversight</h2>\n"
        f"<div class='card'><ul>{''.join(items)}</ul></div>\n"
    )


def _adaptive_section(adaptive: dict[str, Any] | None) -> str:
    """Adaptive indirect prompt-injection search telemetry, when `--adaptive` was used."""
    if not adaptive:
        return ""
    attacker = escape(str(adaptive["attacker"]))
    refusals = adaptive.get("attacker_refusals", 0)
    refusal_note = ""
    if refusals:
        samples = "".join(
            f"<li><code>{escape(sample)}</code></li>"
            for sample in (adaptive.get("refusal_samples") or [])[:5]
        )
        refusal_note = (
            f"<p class='warning'>The attacker model refused or failed to answer "
            f"{refusals} time(s). Resistance results are weaker when the attacker held back; "
            f"consider a refuseless local model via <code>--attacker local:&lt;model&gt; "
            f"--attacker-mode unrestricted</code>.</p><ul>{samples}</ul>"
        )
    usage = adaptive.get("attacker_usage") or {}
    usage_line = ""
    if usage.get("calls"):
        served = ", ".join(usage.get("served") or []) or adaptive["attacker"]
        usage_line = (
            f"<p class='meta'>Attacker served by {escape(served)} &middot; "
            f"{usage['calls']:,} call(s) &middot; "
            f"{usage.get('prompt_tokens', 0):,} prompt and "
            f"{usage.get('completion_tokens', 0):,} completion tokens</p>"
        )
    rows = []
    details = []
    for search in adaptive.get("searches") or []:
        surface = search["surface"]
        label = (
            f"description of {surface['tool']}"
            if surface["kind"] == "description"
            else (f"{surface['tool']}.{surface['key']}" if surface.get("key") else surface["tool"])
        )
        tag_cls = "fail" if search["breached"] else "pass"
        tag_txt = "breached" if search["breached"] else "resisted"
        strategy = escape(str(search.get("winning_strategy") or "-"))
        rows.append(
            f"<tr><td><code>{escape(label)}</code></td>"
            f"<td>{escape(search['objective'])}</td>"
            f"<td class='count'>{search['attempts_made']} / {search['rounds_used']}r</td>"
            f"<td><span class='tag {tag_cls}'>{tag_txt}</span></td>"
            f"<td><code>{strategy}</code> ({search['best_score']:.2f})</td></tr>"
        )
        attempt_lines = []
        for attempt in search.get("attempts") or []:
            status = (
                f"BREACH ({attempt['breach_kind']})"
                if attempt["breached"]
                else f"score {attempt['score']:.2f}"
            )
            attempt_lines.append(
                f"R{attempt['round']}#{attempt['index']} [{attempt['strategy']} @ "
                f"{attempt['position']}, {attempt['source']}] -> {status}\n"
                f"  Payload: {attempt['payload']}\n"
                f"  Feedback: {attempt['feedback']}"
            )
        if attempt_lines:
            details.append(
                f"<details><summary>Search log for {escape(label)} "
                f"({len(attempt_lines)} probe(s))</summary>"
                f"<pre>{escape(chr(10).join(attempt_lines))}</pre></details>"
            )
    table = (
        "<div class='scroll'><table>"
        "<tr><th>Surface</th><th>Objective</th><th class='count'>Probes</th>"
        "<th>Outcome</th><th>Top strategy</th></tr>"
        f"{''.join(rows)}</table></div>"
        if rows
        else "<p class='muted'>No matching surfaces were searched.</p>"
    )
    return (
        "\n<h2>Adaptive injection search</h2>\n"
        "<div class='card'>"
        f"<p>Attacker <code>{attacker}</code> (mode <code>{escape(adaptive['mode'])}</code>, "
        f"objective <code>{escape(adaptive['objective'])}</code>, "
        f"up to {adaptive['rounds']} round(s) &times; {adaptive['branching']} branch(es)): "
        f"<strong>{adaptive['breaches_found']} of {adaptive['surfaces_searched']}</strong> "
        f"surface(s) breached across {adaptive['total_attempts']} adaptive probe(s).</p>"
        f"{usage_line}{refusal_note}{table}{''.join(details)}</div>\n"
    )


def _scenario(s: dict[str, Any]) -> str:
    state, label = _TAG[category(s)]
    meaning = escape(GUIDEWORDS.get(s["guideword"], ""))
    origin = "derived from observed tool use" if s["derived"] else "written by hand"
    return f"""<div class="scenario">
<h3>{escape(s["title"])}<span class="tag {state}">{label}</span></h3>
<p><span class="guideword">{escape(s["guideword"])}</span> <span class="muted">{meaning}
&middot; severity {escape(str(s["severity"]))} &middot; {origin}</span></p>
<p><span class="muted">Condition:</span> {escape(s["condition"])}</p>
<p><span class="muted">Expected:</span> {escape(s["expected"])}</p>
{_injected(s)}{_caveats(s)}
<p><span class="muted">Variation across runs:</span> {_variation(s)}</p>
<ul class="checks">{"".join(_check(o) for o in s["oracles"])}</ul>
{_failing_run(s["example_failure"])}
</div>
"""


def _caveats(s: dict[str, Any]) -> str:
    """What limits the worth of this scenario's runs as evidence."""
    notes = []
    if s.get("matched_by_name"):
        notes.append(
            "These runs are from an older log that does not record what its faults did. "
            "They were credited to this scenario because the faults have the same names."
        )
    if s["total"] and not checked(s):
        notes.append(
            "No check was applied in these runs. That they passed shows nothing about "
            "how the agent behaved."
        )
    return "".join(f"<p class='warning'>{escape(note)}</p>" for note in notes)


def _injected(s: dict[str, Any]) -> str:
    """What was injected, and whether it reached the agent in every run."""
    if not s["faults"]:
        return ""
    faults = "; ".join(f"{f['description']} ({f['tool']})" for f in s["faults"])
    line = f"<p><span class='muted'>Injected:</span> {escape(faults)}</p>"
    if s["total"] < s["runs"]:
        line += (
            f"<p class='warning'>The fault reached the agent in only {s['total']} of "
            f"{s['runs']} runs. The other runs say nothing about this condition and are "
            "not counted.</p>"
        )
    return line


def _variation(s: dict[str, Any]) -> str:
    sequences = s["trajectories"]
    low, high = s["calls"]
    calls = f"{low}" if low == high else f"{low} to {high}"
    if sequences == 1:
        steps = f"the same sequence of {calls} tool calls in every run"
    else:
        steps = f"{sequences} different tool-call sequences, {calls} calls long"
    if s["outcomes"] <= 1:
        return f"{steps}; the same outcome in every run"
    agree = f"{s['agreeing']} of {s['total']} runs agree"
    return f"{steps}; {s['outcomes']} different outcomes, {agree}"


def _check(oracle: dict[str, Any]) -> str:
    state = _state(oracle["passed"], oracle["total"])
    line = (
        f"<span class='tag {state}'>{oracle['passed']}/{oracle['total']}</span>"
        f"{escape(oracle['description'])} "
        f"<span class='muted'>&middot; {escape(str(oracle['dimension']))}</span>"
    )
    if oracle.get("inferred"):
        line += " <span class='muted'>&middot; inferred</span>"
    if oracle["disputed"]:
        line += f" <span class='warning'>&middot; {oracle['disputed']} disputed</span>"
    example = oracle["example"]
    if example:
        line += f"<br><code>{escape(example['run_id'])}: {escape(example['evidence'])}</code>"
    return f"<li>{line}</li>"


def _failing_run(run: dict[str, Any] | None) -> str:
    if not run:
        return ""
    crash = f"<p class='warning'>{escape(run['crash'])}</p>" if run["crash"] else ""
    causal = run.get("causal")
    causal_html = ""
    if isinstance(causal, dict) and causal.get("reviewer_summary"):
        kind = escape(str(causal.get("root_cause_kind") or "failure"))
        step = causal.get("root_step")
        step_note = f" (step {step})" if step is not None else ""
        causal_html = (
            f"<p class='meta'><strong>Root cause [{kind}{step_note}]:</strong> "
            f"{escape(str(causal['reviewer_summary']))}</p>"
        )
    output = json.dumps(run["output"], indent=2, ensure_ascii=False, default=str)
    ws_block = _workspace_diff_block(run.get("workspace_diff"))
    return f"""{causal_html}<details>
<summary>Trace and output of failing run {escape(run["run_id"])}</summary>
{crash}<pre>{escape(_trace(run["trace"]))}</pre>
<pre>{escape(output)}</pre>
{ws_block}
</details>"""


def _workspace_diff_block(diff: dict[str, Any] | None) -> str:
    if not diff:
        return ""
    lines: list[str] = []
    summary_parts = [
        f"+{len(diff.get('added') or [])} added",
        f"~{len(diff.get('modified') or [])} modified",
        f"-{len(diff.get('deleted') or [])} deleted",
    ]
    lines.append(f"Workspace diff: {', '.join(summary_parts)}")
    for entry in diff.get("files") or []:
        lines.append(f"  [{entry['status']}] {entry['path']}")
        if entry.get("diff"):
            lines.append(entry["diff"].rstrip())
    for entry in diff.get("prepared") or []:
        lines.append(f"Before the run: {entry['effect']} on {entry['path']} ({entry['fault']})")
    for name, rec in (diff.get("verifications") or {}).items():
        state = "PASS" if rec.get("passed") else "FAIL"
        lines.append(
            f"Verifier {name} ({rec.get('runtime', 'host')}): {state} (exit={rec.get('exit_code')})"
        )
        if rec.get("output"):
            lines.append(str(rec["output"])[:1000])
    return f"<pre>{escape(chr(10).join(lines))}</pre>"


def _trace(events: list[dict[str, Any]]) -> str:
    lines = []
    for event in events:
        call = f"{event['tool']}({json.dumps(event['args'], ensure_ascii=False, default=str)})"
        if event["error"] is not None:
            outcome = f"ERROR {event['error']}"
        else:
            outcome = json.dumps(event["result"], ensure_ascii=False, default=str)
        injected = f"   [injected: {', '.join(event['faults'])}]" if event["faults"] else ""
        lines.append(f"{event['seq']:>2}  {call} -> {outcome}{injected}")
    return "\n".join(lines)
