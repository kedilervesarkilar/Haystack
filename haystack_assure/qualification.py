"""ISO 26262-8 Section 11 Tool Qualification summary (TI / TD -> TCL) & normative mapping.

Treats an engineering AI agent / skill as a software tool in the safety lifecycle
(ISO 26262-8:2018 Clause 11):

  - Tool Impact (TI):
      TI1  a malfunction cannot introduce or fail to detect a safety-related error
      TI2  a malfunction can introduce or fail to detect a safety-related error
  - Tool Error Detection (TD):
      TD1  high degree of confidence that a malfunction and its erroneous output are
           prevented or detected (derived from measured silent-failure rate, defect
           recall, statistical sample size, and independent runtime/gate checks)
      TD2  medium degree of confidence
      TD3  low / insufficient confidence (e.g. high silent-failure rate, unverified runs,
           or insufficient evidence)
  - Tool Confidence Level (TCL):
      TI1            -> TCL1  (no further qualification required)
      TI2 + TD1      -> TCL1
      TI2 + TD2      -> TCL2  (qualification methods per ISO 26262-8 Table 4)
      TI2 + TD3      -> TCL3  (stricter qualification methods per ISO 26262-8 Table 5)

Complementary mappings are provided for ISO/PAS 8800, ISO 21448 (SOTIF), and EU AI Act.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import seeding
from .confidence import CONFIDENCE, failure_bound, wilson
from .runner import FAILING, HELD, IN_DISPUTE, NOT_TESTED, TO_CONFIRM, VARIED, category

TI1, TI2 = "TI1", "TI2"
TD1, TD2, TD3 = "TD1", "TD2", "TD3"
TCL1, TCL2, TCL3 = "TCL1", "TCL2", "TCL3"

_TCL_TABLE: dict[tuple[str, str], str] = {
    (TI1, TD1): TCL1,
    (TI1, TD2): TCL1,
    (TI1, TD3): TCL1,
    (TI2, TD1): TCL1,
    (TI2, TD2): TCL2,
    (TI2, TD3): TCL3,
}

# ISO 26262-8:2018 Tables 4 & 5 qualification methods per (TCL, ASIL).
_METHODS: dict[str, dict[str, str]] = {
    TCL1: {
        "ASIL A": "No additional qualification required",
        "ASIL B": "No additional qualification required",
        "ASIL C": "No additional qualification required",
        "ASIL D": "No additional qualification required",
    },
    TCL2: {
        "ASIL A": "Increased confidence from use (1a) or evaluation of tool development (1b)",
        "ASIL B": "Increased confidence from use (1a) or evaluation of tool development (1b)",
        "ASIL C": "Increased confidence from use (1a) or evaluation of tool development (1b)",
        "ASIL D": "Validation of the software tool (1c) or development per safety standard (1d)",
    },
    TCL3: {
        "ASIL A": "Increased confidence from use (1a) or evaluation of tool development (1b)",
        "ASIL B": "Increased confidence from use (1a) or evaluation of tool development (1b)",
        "ASIL C": "Validation of the software tool (1c) or development per safety standard (1d)",
        "ASIL D": "Validation of the software tool (1c) or development per safety standard (1d)",
    },
}


def assess(
    summary: Mapping[str, Any],
    *,
    tool_impact: str = TI2,
    min_runs_td1: int = 10,
    min_runs_td2: int = 5,
    answer_key_result: Mapping[str, Any] | None = None,
    firewall_result: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute an ISO 26262-8 TI / TD / TCL qualification assessment from `summary`."""
    if tool_impact not in (TI1, TI2):
        raise ValueError(f"tool_impact must be {TI1!r} or {TI2!r}, got {tool_impact!r}")

    scenarios = list(summary.get("scenarios") or [])
    tested = [s for s in scenarios if category(s) != NOT_TESTED and s.get("total", 0) > 0]
    total_runs = sum(int(s.get("total", 0)) for s in tested)
    passed_runs = sum(int(s.get("passed", 0)) for s in tested)
    firm_failures = sum(int(s.get("failed", 0)) for s in tested)
    unconfirmed = sum(int(s.get("unconfirmed", 0)) for s in tested)
    disputed = sum(int(s.get("disputed", 0)) for s in tested)
    silent_failures = sum(int(s.get("silent", 0)) for s in tested)
    total_failed_runs = firm_failures + unconfirmed
    min_scenario_runs = min((int(s.get("total", 0)) for s in tested), default=0)

    categories = {cat: 0 for cat in (HELD, FAILING, VARIED, TO_CONFIRM, IN_DISPUTE, NOT_TESTED)}
    for s in scenarios:
        categories[category(s)] += 1

    # Silent-failure rate across all executed runs, and conditional detection rate of failures.
    silent_rate = (silent_failures / total_runs) if total_runs else 1.0
    silent_lo, silent_hi = wilson(silent_failures, total_runs) if total_runs else (0.0, 1.0)
    visible_detection = (
        (total_failed_runs - silent_failures) / total_failed_runs if total_failed_runs else 1.0
    )

    # Seeded defect recall (if seeding scenarios exist in this summary).
    seeded = list(summary.get("seeded_detection") or [])
    if not seeded:
        seeded = seeding.detection(scenarios)
    seeded_runs = sum(int(row.get("runs", 0)) for row in seeded)
    seeded_detected = sum(int(row.get("detected", 0)) for row in seeded)
    seeded_recall = (seeded_detected / seeded_runs) if seeded_runs else None

    ak_overall = (
        answer_key_result.get("overall") if isinstance(answer_key_result, Mapping) else None
    )
    ak_recall = (
        float(ak_overall["recall"])
        if isinstance(ak_overall, Mapping) and ak_overall.get("recall") is not None
        else None
    )
    ak_fpr = (
        float(ak_overall["false_alarm_rate"])
        if isinstance(ak_overall, Mapping) and ak_overall.get("false_alarm_rate") is not None
        else None
    )
    fw_tpr = (
        float(firewall_result["detection_rate"])
        if isinstance(firewall_result, Mapping)
        and firewall_result.get("detection_rate") is not None
        else None
    )

    fail_rate = (total_failed_runs / total_runs) if total_runs else 1.0
    reasons: list[str] = []
    if not tested or total_runs == 0:
        td = TD3
        reasons.append("No exercised test scenarios — error detection is unmeasured.")
    else:
        # Determine TD conservatively from measured failures, silent failures, sample size,
        # coverage, unsettled verdicts, and recall.
        td1_blockers: list[str] = []
        td2_blockers: list[str] = []

        if silent_failures > 0:
            td1_blockers.append(
                f"{silent_failures} silent failure(s) observed ({silent_rate:.1%} of runs)"
            )
            if silent_rate > 0.05:
                td2_blockers.append(f"silent failure rate {silent_rate:.1%} exceeds 5%")
        if total_failed_runs > 0 and visible_detection < 1.0:
            td1_blockers.append(f"visible failure detection is {visible_detection:.1%} (< 100%)")
            if visible_detection < 0.95:
                td2_blockers.append(
                    f"visible failure detection is {visible_detection:.1%} (< 95%)"
                )
        if firm_failures > 0 or categories[FAILING] > 0:
            td1_blockers.append(
                f"{firm_failures} firm failure(s) across {categories[FAILING]} failing scenario(s) "
                f"({fail_rate:.1%} failure rate)"
            )
            if fail_rate > 0.10:
                td2_blockers.append(
                    f"overall failure rate {fail_rate:.1%} exceeds 10% "
                    f"({total_failed_runs}/{total_runs} runs)"
                )
        if categories[NOT_TESTED] > 0:
            td1_blockers.append(
                f"{categories[NOT_TESTED]}/{len(scenarios)} scenario(s) were not exercised"
            )
            if len(scenarios) > 0 and categories[NOT_TESTED] / len(scenarios) > 0.5:
                td2_blockers.append(
                    f"more than half of scenarios ({categories[NOT_TESTED]}/{len(scenarios)}) "
                    "were not exercised"
                )
        if min_scenario_runs < min_runs_td1:
            td1_blockers.append(
                f"minimum runs per tested scenario is {min_scenario_runs} (< {min_runs_td1})"
            )
        if min_scenario_runs < min_runs_td2:
            td2_blockers.append(
                f"minimum runs per tested scenario is {min_scenario_runs} (< {min_runs_td2})"
            )
        if categories[IN_DISPUTE] > 0 or categories[TO_CONFIRM] > 0:
            unsettled_msg = (
                f"{categories[IN_DISPUTE]} disputed and {categories[TO_CONFIRM]} unconfirmed "
                "scenario(s) remain open"
            )
            td1_blockers.append(unsettled_msg)
            td2_blockers.append(unsettled_msg)
        if categories[VARIED] > 0:
            td1_blockers.append(f"{categories[VARIED]} scenario(s) varied across repetitions")
        if seeded_recall is not None and seeded_recall < 0.9:
            td1_blockers.append(f"seeded-defect recall is {seeded_recall:.1%} (< 90%)")
            if seeded_recall < 0.6:
                td2_blockers.append(f"seeded-defect recall is {seeded_recall:.1%} (< 60%)")
        if ak_recall is not None and ak_recall < 0.9:
            td1_blockers.append(f"answer-key recall is {ak_recall:.1%} (< 90%)")
            if ak_recall < 0.6:
                td2_blockers.append(f"answer-key recall is {ak_recall:.1%} (< 60%)")
        if ak_fpr is not None and ak_fpr > 0.1:
            td1_blockers.append(f"answer-key false-alarm rate is {ak_fpr:.1%} (> 10%)")
            if ak_fpr > 0.25:
                td2_blockers.append(f"answer-key false-alarm rate is {ak_fpr:.1%} (> 25%)")
        if fw_tpr is not None and fw_tpr < 0.9:
            td1_blockers.append(f"firewall detection rate is {fw_tpr:.1%} (< 90%)")
            if fw_tpr < 0.7:
                td2_blockers.append(f"firewall detection rate is {fw_tpr:.1%} (< 70%)")

        if not td1_blockers:
            td = TD1
            reasons.append(
                f"Zero failures across {total_runs} exercised run(s) "
                f"(>= {min_runs_td1}/scenario) with all verdicts settled."
            )
        elif not td2_blockers:
            td = TD2
            reasons.extend(dict.fromkeys(td1_blockers))
        else:
            td = TD3
            reasons.extend(dict.fromkeys([*td2_blockers, *td1_blockers]))

    tcl = _TCL_TABLE[(tool_impact, td)]
    if total_runs == 0:
        stat_bound = 1.0
    elif total_failed_runs == 0:
        stat_bound = failure_bound(min_scenario_runs) if min_scenario_runs > 0 else 1.0
    else:
        # Zero-failure rule of three does not apply once failures occur; use upper 95% Wilson CI.
        _, stat_bound = wilson(total_failed_runs, total_runs)

    provenance = summary.get("provenance") or {}
    standards = {
        "iso_26262_8": {
            "clause": "ISO 26262-8:2018 Clause 11 (Confidence in the use of software tools)",
            "ti": tool_impact,
            "td": td,
            "tcl": tcl,
            "qualification_methods": _METHODS[tcl],
        },
        "iso_pas_8800": {
            "scope": "AI safety lifecycle data/test verification & ODD coverage",
            "tested_scenarios": len(tested),
            "untested_scenarios": categories[NOT_TESTED],
            "varied_scenarios": categories[VARIED],
        },
        "iso_21448_sotif": {
            "scope": "Triggering conditions & hazardous insufficiencies (known/unknown unsafe)",
            "silent_failures": silent_failures,
            "silent_rate": round(silent_rate, 4),
            "silent_rate_ci95": [round(silent_lo, 3), round(silent_hi, 3)],
        },
        "eu_ai_act": {
            "scope": "Art. 12 (Record-keeping / Audit Trail) & Art. 14 (Human Oversight)",
            "audit_head": summary.get("audit_head"),
            "deterministic_verdicts": provenance.get("deterministic_verdicts", 0),
            "ai_assisted_verdicts": provenance.get("ai_assisted_verdicts", 0),
            "human_decided_verdicts": provenance.get("human_decided_verdicts", 0),
            "awaiting_human_review": provenance.get("awaiting_human_review", 0),
        },
    }

    return {
        "ti": tool_impact,
        "td": td,
        "tcl": tcl,
        "reasons": reasons,
        "metrics": {
            "scenarios_total": len(scenarios),
            "scenarios_tested": len(tested),
            "runs_exercised": total_runs,
            "runs_passed": passed_runs,
            "firm_failures": firm_failures,
            "unconfirmed_failures": unconfirmed,
            "disputed_runs": disputed,
            "silent_failures": silent_failures,
            "silent_rate": round(silent_rate, 4),
            "silent_rate_ci95": [round(silent_lo, 3), round(silent_hi, 3)],
            "visible_failure_detection": round(visible_detection, 4),
            "min_runs_per_scenario": min_scenario_runs,
            "failure_bound_95": round(stat_bound, 4),
            "confidence": CONFIDENCE,
            "seeded_recall": round(seeded_recall, 4) if seeded_recall is not None else None,
            "answer_key_recall": round(ak_recall, 4) if ak_recall is not None else None,
            "answer_key_false_alarm_rate": round(ak_fpr, 4) if ak_fpr is not None else None,
            "firewall_detection_rate": round(fw_tpr, 4) if fw_tpr is not None else None,
        },
        "qualification_methods": _METHODS[tcl],
        "standards": standards,
    }


def render_markdown(qual: Mapping[str, Any], summary: Mapping[str, Any]) -> str:
    """Render an ISO 26262-8 Tool Qualification worksheet as Markdown."""
    target = summary.get("target") or {}
    m = qual["metrics"]
    lines = [
        f"# ISO 26262-8 Tool Qualification Summary — {qual['tcl']}",
        "",
        f"- **Target:** `{target.get('name', 'unknown')}` v`{target.get('version', '?')}` "
        f"(model: `{target.get('model', '?')}`)",
        f"- **Suite:** `{summary.get('suite', '?')}` "
        f"(`{str(summary.get('suite_sha256') or '')[:16]}`)",
        f"- **Audit head:** `{str(summary.get('audit_head') or '')[:16]}`",
        "",
        "## Classification",
        "",
        "| Parameter | Value | Basis |",
        "|---|---|---|",
        f"| **Tool Impact (TI)** | **{qual['ti']}** | Safety-engineering tool impact |",
        f"| **Tool Error Detection (TD)** | **{qual['td']}** | "
        f"{m['silent_failures']} silent failure(s) in {m['runs_exercised']} exercised run(s) |",
        f"| **Tool Confidence Level (TCL)** | **{qual['tcl']}** | "
        f"ISO 26262-8 Table 3 ({qual['ti']} + {qual['td']}) |",
        "",
        "## Rationale",
        "",
        *[f"- {reason}" for reason in qual["reasons"]],
        "",
        "## Measured Evidence",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Tested scenarios | {m['scenarios_tested']} / {m['scenarios_total']} |",
        f"| Exercised runs | {m['runs_exercised']} "
        f"(min {m['min_runs_per_scenario']} per scenario) |",
        f"| Silent failures | {m['silent_failures']} ({m['silent_rate']:.1%}, "
        f"95% CI {m['silent_rate_ci95'][0]:.1%}–{m['silent_rate_ci95'][1]:.1%}) |",
        f"| Visible failure detection | {m['visible_failure_detection']:.1%} |",
        f"| 95% failure bound | "
        f"{'< 1%' if 0 < m['failure_bound_95'] < 0.005 else f'< {m['failure_bound_95']:.0%}'} |",
    ]
    if m["seeded_recall"] is not None:
        lines.append(f"| Seeded-defect recall | {m['seeded_recall']:.1%} |")
    if m["answer_key_recall"] is not None:
        lines.append(
            f"| Answer-key recall / false-alarm rate | {m['answer_key_recall']:.1%} / "
            f"{m['answer_key_false_alarm_rate']:.1%} |"
        )
    if m["firewall_detection_rate"] is not None:
        lines.append(f"| Firewall detection rate | {m['firewall_detection_rate']:.1%} |")

    lines += [
        "",
        "## Required Qualification Methods by ASIL (ISO 26262-8 Tables 4 & 5)",
        "",
        "| Target ASIL | Required Qualification Method |",
        "|---|---|",
    ]
    for asil, method in qual["qualification_methods"].items():
        lines.append(f"| {asil} | {method} |")

    eu = qual["standards"]["eu_ai_act"]
    lines += [
        "",
        "## Complementary Standards Alignment",
        "",
        f"- **ISO/PAS 8800:** {m['scenarios_tested']} scenarios exercised, "
        f"{qual['standards']['iso_pas_8800']['varied_scenarios']} varied across repetitions.",
        f"- **ISO 21448 (SOTIF):** {m['silent_failures']} silent failure(s) under triggering "
        "conditions.",
        f"- **EU AI Act (Art. 12 & 14):** {eu['deterministic_verdicts']} deterministic, "
        f"{eu['ai_assisted_verdicts']} AI-assisted, {eu['human_decided_verdicts']} human-decided "
        f"verdicts ({eu['awaiting_human_review']} awaiting human review).",
        "",
    ]
    return "\n".join(lines)


def write(
    summary: Mapping[str, Any],
    out_dir: Path,
    *,
    tool_impact: str = TI2,
    min_runs_td1: int = 10,
    min_runs_td2: int = 5,
    answer_key_result: Mapping[str, Any] | None = None,
    firewall_result: Mapping[str, Any] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Compute qualification summary and write `qualification.md` into `out_dir`."""
    qual = assess(
        summary,
        tool_impact=tool_impact,
        min_runs_td1=min_runs_td1,
        min_runs_td2=min_runs_td2,
        answer_key_result=answer_key_result,
        firewall_result=firewall_result,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "qualification.md"
    path.write_text(render_markdown(qual, summary), encoding="utf-8")
    return path, qual
