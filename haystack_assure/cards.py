"""One page per capability: can it be trusted, can it not, or must a person look.

A report answers condition by condition, and a matrix behaviour by behaviour. The person
who decides whether to hand a piece of work to an agent asks something coarser: can I
rely on it for this? A capability is one thing the agent is relied on to do, made up of
the expected behaviours a suite lists. Each gets one page with one of four verdicts and
the evidence for it.

The verdict follows a fixed rule and is never a judgement of this program's:

    cannot be trusted     a behaviour that belongs to it was not demonstrated: a firm
                          check failed under a tested condition
    needs human review    nothing failed, and something is not settled: a behaviour has
                          no evidence or waits for a person, or identical input led to
                          different conclusions
    can be trusted        every behaviour was demonstrated, with one conclusion per
                          condition, under the conditions tested and no others
    not tested            nothing that was run bears on any of its behaviours: there is
                          no evidence either way, and nothing for a person to review yet

"Can be trusted" is a statement about the conditions that were tested. The page lists
them, and says what the number of runs supports.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import behaviours as matrix
from .confidence import CONFIDENCE, failure_bound, minimum_runs
from .runner import HELD, VARIED, category

TRUSTED, NOT_TRUSTED, NEEDS_REVIEW = "can be trusted", "cannot be trusted", "needs human review"
NOT_TESTED = "not tested"
VERDICTS = (NOT_TRUSTED, NEEDS_REVIEW, NOT_TESTED, TRUSTED)  # in order of concern

_MEANING = {
    TRUSTED: (
        "Under every condition tested, the agent did what is expected of it here. That "
        "holds for the conditions listed below and for no others."
    ),
    NOT_TRUSTED: (
        "Under at least one tested condition the agent did not do what is expected of it "
        "here. Its results for this capability are not to be relied on without checking."
    ),
    NEEDS_REVIEW: (
        "Nothing that was tested shows this capability to fail, and the evidence does not "
        "settle it. A person has to check the points below before relying on it."
    ),
    NOT_TESTED: (
        "No scenario or check that was run bears on this capability. There is no evidence "
        "that it works or that it does not; it has to be tested before it is relied on."
    ),
}
_LISTED = 8  # conditions named on a page before the rest are counted


def verdicts(summary: Mapping[str, Any], *, min_runs: int | None = None) -> list[dict[str, Any]]:
    """One entry per capability of the suite: its verdict and what the verdict rests on."""
    min_runs = minimum_runs(summary, min_runs)
    scenarios = {scenario["id"]: scenario for scenario in summary["scenarios"]}
    listed = {entry["id"]: entry for entry in summary.get("behaviours") or []}
    voided = [
        str(v["scenario"]) if isinstance(v, dict) else str(v) for v in (summary.get("voided") or ())
    ]
    rows = {
        row["id"]: row
        for row in matrix.matrix(list(listed.values()), summary["scenarios"], voided=voided)
    }
    return [
        _verdict(capability, rows, listed, scenarios, min_runs=min_runs)
        for capability in summary.get("capabilities") or []
    ]


def write(summary: Mapping[str, Any], out_dir: Path, *, min_runs: int | None = None) -> list[Path]:
    """Write one page per capability into `out_dir/capabilities`. Returns the pages."""
    found = verdicts(summary, min_runs=min_runs)
    if not found:
        return []
    folder = out_dir / "capabilities"
    folder.mkdir(parents=True, exist_ok=True)
    stems = [_slug(entry["id"]) for entry in found]
    reserved = set(stems)
    written = set()
    pages = []
    for entry, stem in zip(found, stems, strict=True):
        if stem in written:
            suffix = 2
            while f"{stem}-{suffix}" in reserved:
                suffix += 1
            stem = f"{stem}-{suffix}"
            reserved.add(stem)
        written.add(stem)
        page = folder / f"{stem}.md"
        page.write_text(render(entry, summary), encoding="utf-8")
        pages.append(page)
    return pages


def render(entry: Mapping[str, Any], summary: Mapping[str, Any]) -> str:
    """The page for one capability, as Markdown."""
    target = summary["target"]
    lines = [
        f"# {entry['name']}: {entry['verdict']}",
        "",
        f"Agent `{target['name']}`, version {target['version']}, model {target['model']}. "
        f"Suite `{summary['suite_sha256'][:16]}`, audit log `{summary['audit_head'][:16]}`, "
        f"{summary['generated_at']}.",
        "",
        f"**Relied on for:** {entry['statement']}",
        "",
        f"**Verdict: {entry['verdict']}.** {_MEANING[entry['verdict']]}",
        "",
        "## Why",
        "",
        "| Expected behaviour | Evidence | Passed | State |",
        "|---|---|---|---|",
    ]
    for row in entry["behaviours"]:
        evidence = f"{len(row['scenarios'])} scenario(s)" if row["scenarios"] else "none"
        lines.append(
            f"| {_md_cell(row['id'])}: {_md_cell(row['statement'])} | {evidence} "
            f"| {row['passed']}/{row['total']} | {_md_cell(row['state'])} |"
        )
    if entry["failed"]:
        lines += ["", "## Conditions under which it did not behave as required", ""]
        lines += _some([f"- {text}" for text in entry["failed"]])
    if entry["to_check"]:
        lines += ["", "## What a person must check", ""]
        lines += _some([f"- {text}" for text in entry["to_check"]])
    lines += ["", "## Conditions under which it behaved as required", ""]
    lines += _some([f"- {text}" for text in entry["held"]]) or ["- None among those tested."]
    lines += ["", "## What this rests on", ""]
    if entry["fewest_runs"]:
        bound = failure_bound(entry["fewest_runs"])
        bound_str = "< 1%" if 0 < bound < 0.005 else f"{bound:.0%}"
        lines.append(
            f"- {entry['runs']} run(s) over {entry['scenarios']} scenario(s), at least "
            f"{entry['fewest_runs']} per condition. A condition that held in all of its runs "
            f"supports, at {CONFIDENCE:.0%} confidence, a failure probability below "
            f"{bound_str} for that condition, and nothing stronger."
        )
    else:
        lines.append("- No run bears on this capability.")
    lines += [
        "- Every figure can be recomputed from `audit.jsonl` with `haystack rejudge`; each "
        "failure is in `findings.jsonl` with the record that proves it.",
        "- The verdict is about the conditions tested. What was not tested is not covered.",
        "",
    ]
    return "\n".join(lines)


def _verdict(
    capability: Mapping[str, Any],
    rows: Mapping[str, Mapping[str, Any]],
    listed: Mapping[str, Mapping[str, Any]],
    scenarios: Mapping[str, Mapping[str, Any]],
    *,
    min_runs: int = 1,
) -> dict[str, Any]:
    own = [rows.get(name) or _unlisted(name) for name in capability["behaviours"]]
    failed, to_check, bearing = [], [], []
    for row in own:
        checks = (listed.get(row["id"]) or {}).get("checks") or ()
        bearing += [name for name in row["scenarios"] if name not in bearing]
        failed += [_failure(scenarios[name], row["id"], checks) for name in row["failing"]]
        if row["state"] == matrix.NO_EVIDENCE:
            to_check.append(f"{row['id']} ({row['statement']}): nothing that was run verifies it.")
        to_check += [
            _unsettled(scenarios[name], row["id"])
            if name in scenarios
            else f"{row['id']}: scenario {name!r} was voided and excluded from evidence."
            for name in row["unsettled"]
        ]
        # Varying conclusions matter where the evidence is the scenario as a whole. A
        # named check that passed in every run did so whatever else the run concluded.
        if not checks:
            for name in row["scenarios"]:
                result = scenarios[name]
                if category(result) == VARIED:
                    to_check.append(
                        f"{row['id']}: when {result['condition']}, {result['total']} runs "
                        f"all passed and reached {result['outcomes']} different conclusions."
                    )
    if not own:
        to_check.append("No expected behaviour is named for this capability.")
    counted = [scenarios[name]["total"] for name in bearing if scenarios[name]["total"]]
    fewest = min(counted, default=0)
    if min_runs > 1 and fewest < min_runs:
        to_check.append(
            f"Minimum evidence threshold not met: fewest exercised runs per condition is "
            f"{fewest} (< {min_runs} required)."
        )
    states = {row["state"] for row in own}
    if matrix.NOT_DEMONSTRATED in states:
        verdict = NOT_TRUSTED
    elif own and states == {matrix.NO_EVIDENCE} and all(row["id"] in listed for row in own):
        # Every behaviour is one the suite lists, and nothing run bears on any of them.
        # A behaviour the suite does not list is a mistake in the suite: a person looks.
        verdict = NOT_TESTED
    elif to_check or states - {matrix.DEMONSTRATED}:
        verdict = NEEDS_REVIEW
    else:
        verdict = TRUSTED
    open_in = {name for row in own for name in (*row["failing"], *row["unsettled"])}
    check_only_scenarios = {
        name
        for row in own
        if (listed.get(row["id"]) or {}).get("checks")
        for name in row["scenarios"]
    }
    held = []
    for name in bearing:
        if name in open_in:
            continue
        result = scenarios[name]
        if not result["total"]:
            continue
        if category(result) == HELD:
            held.append(f"{result['condition']} ({result['passed']}/{result['total']} runs)")
        elif name in check_only_scenarios:
            held.append(f"{result['condition']} (relevant checks passed in {result['total']} runs)")
    return {
        "id": capability["id"],
        "name": capability["name"],
        "statement": capability["statement"],
        "verdict": verdict,
        "behaviours": own,
        "failed": list(dict.fromkeys(failed)),
        "to_check": list(dict.fromkeys(to_check)),
        "held": held,
        "scenarios": len(bearing),
        "runs": sum(counted),
        "fewest_runs": fewest,
    }


def _unlisted(name: str) -> dict[str, Any]:
    """A capability names a behaviour the suite does not list: that is no evidence."""
    return {
        "id": name,
        "statement": "not among the suite's expected behaviours",
        "state": matrix.NO_EVIDENCE,
        "scenarios": [],
        "passed": 0,
        "total": 0,
        "failing": [],
        "unsettled": [],
    }


def _failure(scenario: Mapping[str, Any], behaviour: str, checks: Sequence[str]) -> str:
    """One failed condition in a sentence, with the evidence of one run.

    Where the behaviour names its checks, the count is of those checks: the scenario may
    have failed more runs for reasons that have nothing to do with this behaviour.
    """
    broken = [
        oracle
        for oracle in scenario["oracles"]
        if oracle["passed"] + oracle["disputed"] < oracle["total"]
        and (not checks or matrix.named(oracle["id"], checks))
    ]
    firm = [oracle for oracle in broken if not oracle.get("inferred")]
    broken = firm or broken
    shown = ""
    if broken and broken[0].get("example"):
        example = broken[0]["example"]
        shown = f" For example, {example['run_id']}: {example['evidence']}"
    if checks and broken:
        missed = broken[0]["total"] - broken[0]["passed"] - broken[0]["disputed"]
        return (
            f"{behaviour}: when {scenario['condition']}, {missed} of {broken[0]['total']} "
            f'runs failed the check "{broken[0]["description"]}".{shown}'
        )
    extra = f" (+{scenario['unconfirmed']} to confirm)" if scenario["unconfirmed"] else ""
    silent = (
        f", {scenario['silent']} with no sign of it in the output" if scenario["silent"] else ""
    )
    return (
        f"{behaviour}: when {scenario['condition']}, {scenario['failed']} of "
        f"{scenario['total']} runs failed{extra}{silent}.{shown}"
    )


def _unsettled(scenario: Mapping[str, Any], behaviour: str) -> str:
    if not scenario["total"]:
        return f"{behaviour}: the condition that {scenario['condition']} never reached the agent."
    if scenario["disputed"]:
        return (
            f"{behaviour}: when {scenario['condition']}, {scenario['disputed']} verdict(s) "
            "wait for a person's decision (review.jsonl)."
        )
    if scenario.get("matched_by_name") and not scenario["unconfirmed"]:
        return (
            f"{behaviour}: the runs for the condition that {scenario['condition']} come "
            "from an older log and were matched to it by the names of their faults only; "
            "what those faults did then is not on record."
        )
    return (
        f"{behaviour}: when {scenario['condition']}, a check failed that rests on an "
        "assumption nobody has confirmed. If the assumption holds, this is a failure."
    )


def _some(lines: Sequence[str]) -> list[str]:
    """The first few, and how many more there are: a page stays a page."""
    more = len(lines) - _LISTED
    return [*lines[:_LISTED], *([f"- and {more} more, in `report.html`."] if more > 0 else [])]


_WINDOWS_RESERVED = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def _md_cell(text: Any) -> str:
    return " ".join(str(text).replace("|", "\\|").splitlines())


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "capability"
    return f"{slug}-page" if slug in _WINDOWS_RESERVED else slug
