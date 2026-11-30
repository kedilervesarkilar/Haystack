"""Compares two runs of a suite: the regression test for a changed agent.

An agent changes whenever its model, prompt or tools change. Comparing the evidence
before and after shows which conditions it now handles worse, or better.

Two things can change for a condition. Its pass rate: a difference counts only when the
two 95% intervals do not overlap, and anything less is reported as within the noise of
the repetitions. And its consistency: whether repeated runs reach one outcome or several.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REGRESSED, IMPROVED = "regressed", "improved"
NOW_INCONSISTENT, NOW_CONSISTENT = "now inconsistent", "now consistent"
UNCHANGED, NOISE = "unchanged", "within noise"
ADDED, REMOVED, NOT_COMPARABLE = "new", "removed", "not comparable"

WORSE = (REGRESSED, NOW_INCONSISTENT)
BETTER = (IMPROVED, NOW_CONSISTENT)


def load(path: Path) -> dict[str, Any]:
    """A summary, given either the file or the output directory that holds it."""
    file = path / "summary.json" if path.is_dir() else path
    return json.loads(file.read_text(encoding="utf-8"))


def compare(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per scenario found in either run, in the order of the later run."""
    old = {scenario["id"]: scenario for scenario in before["scenarios"]}
    new = {scenario["id"]: scenario for scenario in after["scenarios"]}
    rows = [_row(old.get(sid), scenario) for sid, scenario in new.items()]
    rows += [_row(scenario, None) for sid, scenario in old.items() if sid not in new]
    if before.get("adaptive") or after.get("adaptive"):
        pass  # adaptive runs use configuration-specific payloads per side
    return rows


def adaptive_note(before: dict[str, Any], after: dict[str, Any]) -> str | None:
    """Clarifies that adaptive scenarios were optimised separately against each configuration."""
    if before.get("adaptive") and after.get("adaptive"):
        return (
            "both runs used --adaptive; each side was probed with payloads adapted specifically "
            "to its own guardrails and behaviour"
        )
    if before.get("adaptive") or after.get("adaptive"):
        return "only one of the two runs used --adaptive"
    return None


def _row(before: dict[str, Any] | None, after: dict[str, Any] | None) -> dict[str, Any]:
    known = after or before
    return {
        "id": known["id"],
        "title": known["title"],
        "guideword": known["guideword"],
        "before": before and _tally(before),
        "after": after and _tally(after),
        "change": _change(before, after),
    }


def _tally(scenario: dict[str, Any]) -> str:
    """Runs passed out of runs made, with `~n` appended if they reached n different outcomes."""
    tally = f"{scenario['passed']}/{scenario['total']}"
    outcomes = _outcomes(scenario)
    return f"{tally}~{outcomes}" if outcomes > 1 else tally


def _outcomes(scenario: dict[str, Any]) -> int:
    return scenario.get("outcomes", 1)


def _change(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    if before is None:
        return ADDED
    if after is None:
        return REMOVED
    if before["total"] == 0 or after["total"] == 0:
        return NOT_COMPARABLE  # the condition did not reach the agent in one of the runs

    rate_before = before["passed"] / before["total"]
    rate_after = after["passed"] / after["total"]
    (low_before, high_before), (low_after, high_after) = before["ci95"], after["ci95"]
    if rate_after < rate_before and high_after < low_before:
        return REGRESSED
    if rate_after > rate_before and low_after > high_before:
        return IMPROVED

    # The pass rate did not move beyond the noise. Consistency may still have changed.
    if _outcomes(before) == 1 and _outcomes(after) > 1:
        return NOW_INCONSISTENT
    if _outcomes(before) > 1 and _outcomes(after) == 1:
        return NOW_CONSISTENT
    return UNCHANGED if rate_before == rate_after else NOISE
