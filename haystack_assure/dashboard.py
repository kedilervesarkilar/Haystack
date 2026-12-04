"""Export an evidence view for the React dashboard.

A dashboard is where results get looked at and repeated, so nothing goes into it that
was not checked first. Every summary is verified against the audit log beside it, as
the gate verifies its evidence: the chain of the log is intact, the summary is the one
the log ends at, and its results are the log's. A summary that fails this, or has no
log beside it, is refused. Scenarios whose runs were voided after the summary was
written are left out, and the figures that depend on them are computed again.

An older log holds the totals of each scenario and no hash of the whole summary. For
such a run every figure is therefore taken from the log itself: the totals, the
interval, the result of each check with one run as evidence, and the reliability over
repeated runs. For a derived scenario the log also holds its guideword, severity,
condition and expectation, and those are taken from it too. What the log does not hold
is taken from the summary as it was found: the title of a scenario, the description of
a check, and for a scenario written by hand its guideword, severity and wording. Such a
run is marked as checked by its totals, and no capability verdict is exported for it:
a verdict follows from which behaviours a summary names, and an older log does not
bind those.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import cards
from .audit import Records
from .compare import load
from .confidence import wilson
from .gate import check_evidence
from .runner import DISPUTED, FAILED, PASSED, category
from .runner import _reliability as reliability

_FORMAT = "haystack-dashboard/v1"
_COUNTS = ("runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent", "outcomes")
# How far a run's summary is known to be the audit log's.
WHOLE, TOTALS = "summary", "totals"


def write(sources: Sequence[Path], destination: Path) -> int:
    """Write a dashboard bundle from summaries, run directories, or their parent directories."""
    runs: dict[str, dict[str, Any]] = {}
    followed: dict[str, list[str]] = {}  # per run, the records after its summary
    for source in sources:
        for path in _summaries(source):
            if path.resolve() == destination.resolve():
                raise ValueError(f"{destination} is an input summary. Choose a different output")
            label = path.parent.resolve().name if path.name == "summary.json" else path.stem
            try:
                summary, later = _evidence(path)
                run = _run(summary, label)
            except (KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"{path}: invalid Haystack summary ({exc!r})") from exc
            except ValueError as exc:
                raise ValueError(f"{path}: {exc}") from exc
            # Two copies of one run have the same audit head. If one log is the other
            # with more decisions and voids after it, that one is the run as it stands.
            # If they went different ways, neither is, and choosing would hide a void.
            head = run["auditHead"]
            known = followed.get(head)
            if known is not None and later[: len(known)] != known and known[: len(later)] != later:
                raise ValueError(
                    f"{path}: another copy of this run was given, and the two logs disagree "
                    "about what was decided after it; give only the one that is current"
                )
            if known is None or len(later) > len(known):
                runs[head], followed[head] = run, later
    if not runs:
        raise ValueError("no run summaries to export")

    ordered = sorted(runs.values(), key=lambda run: run["generatedAt"], reverse=True)
    document = {"format": _FORMAT, "runs": ordered}
    encoded = json.dumps(document, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(encoded + "\n", encoding="utf-8")
    return len(ordered)


def _summaries(source: Path) -> list[Path]:
    if source.is_file():
        return [source]
    summary = source / "summary.json"
    if summary.is_file():
        return [summary]
    found = sorted(path for path in source.glob("*/summary.json") if path.is_file())
    if not found:
        raise ValueError(f"no summary.json found in {source}")
    return found


def _evidence(path: Path) -> tuple[dict[str, Any], list[str]]:
    """A summary once it has been checked against the audit log beside it, without the
    scenarios whose runs were voided since, and the hashes of the records that follow
    the summary in that log. Raises ValueError for one that does not verify."""
    summary = load(path)
    records, whole = check_evidence(path.parent / "audit.jsonl", summary)
    voided = sorted({entry["scenario"] for entry in records if entry["kind"] == "void"})
    kept = [scenario for scenario in summary["scenarios"] if scenario["id"] not in voided]
    removed = len(kept) < len(summary["scenarios"])
    hashes = [entry["hash"] for entry in records]
    taken = dict(summary)
    if not whole:
        derived = {
            scenario["id"]: scenario
            for entry in records
            if entry["kind"] == "derivation"
            for scenario in entry.get("derived") or []
        }
        kept = [_from_log(scenario, records, derived.get(scenario["id"])) for scenario in kept]
        session = next(entry for entry in records if entry["kind"] == "session")
        taken.update({key: session[key] for key in ("suite", "contained") if key in session})
        taken["guardrails"] = session.get("guardrails") or []
    return {
        **taken,
        "scenarios": kept,
        # An average over the scenarios. It is the log's own only when computed from it.
        "pass_k": reliability(kept) if removed or not whole else summary["pass_k"],
        "verified": WHOLE if whole else TOTALS,
        "voided_since": voided if removed else [],
    }, [entry["hash"] for entry in records[hashes.index(summary["audit_head"]) + 1 :]]


def _from_log(
    scenario: Mapping[str, Any], records: Records, derived: Mapping[str, Any] | None
) -> dict[str, Any]:
    """A scenario of an older run with every figure taken from the log.

    Its totals were checked against the log already. Here the interval and the result
    of each check are computed from the recorded runs, so that nothing a reader would
    take for a result comes from a file that is not bound to the log. `derived` is the
    log's own definition of the scenario, where it is a derived one.
    """
    defined = {
        key: derived[key]
        for key in ("guideword", "severity", "condition", "expected")
        if derived is not None and key in derived
    }
    described = {check["id"]: check["description"] for check in scenario["oracles"]}
    checks: dict[str, dict[str, Any]] = {}
    failed_examples: dict[str, dict[str, Any]] = {}
    disputed_examples: dict[str, dict[str, Any]] = {}
    for run in records:
        if run["kind"] != "run" or run["scenario"] != scenario["id"] or not run["exercised"]:
            continue
        for verdict in run["verdicts"]:
            name = verdict["oracle"]
            check = checks.setdefault(
                name,
                {
                    "id": name,
                    "description": described.get(name, name),
                    "dimension": verdict["dimension"],
                    "inferred": bool(verdict.get("inferred")),
                    "passed": 0,
                    "disputed": 0,
                    "total": 0,
                    "example": None,
                },
            )
            check["total"] += 1
            check["passed"] += verdict["state"] == PASSED
            check["disputed"] += verdict["state"] == DISPUTED
            if verdict["state"] == FAILED and name not in failed_examples:
                failed_examples[name] = {"run_id": run["run_id"], "evidence": verdict["evidence"]}
            elif verdict["state"] == DISPUTED and name not in disputed_examples:
                disputed_examples[name] = {
                    "run_id": run["run_id"],
                    "evidence": verdict["evidence"],
                }
    for name, check in checks.items():
        check["example"] = failed_examples.get(name) or disputed_examples.get(name)
    low, high = wilson(scenario["passed"], scenario["total"])
    interval = [round(low, 3), round(high, 3)]
    return {**scenario, **defined, "ci95": interval, "oracles": list(checks.values())}


def _run(summary: dict[str, Any], label: str) -> dict[str, Any]:
    target = summary["target"]
    return {
        "label": label,
        "target": {key: str(target[key]) for key in ("name", "version", "model")},
        "suite": summary["suite"],
        "suiteHash": summary["suite_sha256"],
        "auditHead": summary["audit_head"],
        "generatedAt": summary["generated_at"],
        "guardrails": summary.get("guardrails") or [],
        "contained": bool(summary.get("contained", False)),
        "passK": summary["pass_k"],
        "scenarios": [_scenario(scenario) for scenario in summary["scenarios"]],
        # Which behaviours make up a capability is said by the summary alone. Where the
        # log does not bind the whole summary, a verdict from it would be the file's word.
        "capabilities": cards.verdicts(summary) if summary["verified"] == WHOLE else [],
        # "summary": the log holds a hash of this whole summary. "totals": an older log;
        # its figures were computed from the log, its wording is as the summary had it.
        "verified": summary["verified"],
        "voidedSince": summary["voided_since"],
    }


def _scenario(result: dict[str, Any]) -> dict[str, Any]:
    return {
        **{
            key: result[key]
            for key in ("id", "title", "guideword", "severity", "condition", "expected", *_COUNTS)
        },
        "status": category(result),
        "ci95": result["ci95"],
        "checks": result["oracles"],
        "matchedByName": bool(result.get("matched_by_name")),
    }
