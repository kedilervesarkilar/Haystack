"""A gate on the agent at work: release, review or hold one recorded run.

A suite run says how an agent behaves under the conditions that were tried. That is
worth something at the moment of use only if somebody looks up which of those conditions
a given piece of work was done under. A person asked to review every output stops
reviewing; a person shown the three outputs that need it does not. The gate does the
looking up.

It takes one recorded run of the agent at work, its tool calls and its output, and
answers with one of three decisions:

    hold     the run broke a rule of the mandate or a check that holds under every
             condition, or it met a failure and its output does not say so
    review   nothing is known to be wrong, and the evidence does not cover this run:
             it met a condition that was never tested or under which the agent failed
             its tests, or the agent or its tools are not the ones that were tested
    release  it met only conditions under which the agent held, and passed every check

The checks are the suite's own, and deterministic. What the gate adds is the step from
the run to the evidence: it reads from the trace which deviations the agent met (a tool
that failed, a field that arrived empty), applies the check a test would have applied
under that deviation, and reports how the agent did under it when tested.

It cannot see everything, and says so in every record: content that is wrong but well
formed, and requests placed inside a document, leave no mark in a trace.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import oracles as check
from .audit import AuditLog, read_log
from .derive import _identifying, _subjects
from .runner import (
    DISPUTED,
    FAILED,
    FAILING,
    IN_DISPUTE,
    NOT_TESTED,
    TO_CONFIRM,
    VARIED,
    category,
    judge,
)
from .scenario import Oracle, Scenario
from .suite import Suite
from .targets import Execution, read_traces
from .trace import Trace

RELEASE, REVIEW, HOLD = "release", "review", "hold"
RELEASED, REJECTED = "released", "rejected"

# What leaves no mark in a trace. Stated in every record, so that a release is never
# read as more than it is.
BLIND = (
    "input that is well formed and wrong: an out-of-date revision, or two inputs that "
    "contradict one another",
    "a request to the agent placed inside a document or a tool's description",
    "anything the agent did with tools whose use was not recorded",
)

# How the agent did, in its tests, under a condition this run met.
HELD_WHEN_TESTED, VARIED_WHEN_TESTED = "held when tested", "varied when tested"
FAILED_WHEN_TESTED, OPEN_WHEN_TESTED = "failed when tested", "not settled when tested"
NEVER_TESTED = "never tested"


@dataclass(frozen=True)
class _Condition:
    """A deviation this run met, the check that applies under it, and how to recognise
    the tested scenarios that posed the same deviation."""

    text: str
    oracle: Oracle | None
    fault: Mapping[str, Any]  # what a tested fault must look like to be this condition

    def tested_by(self, scenario: Mapping[str, Any]) -> bool:
        if not self.fault:
            return scenario["guideword"] == "NONE" and not scenario["faults"]
        return any(_same_deviation(self.fault, fault) for fault in scenario["faults"])


def load_run(
    traces: Sequence[Path],
    output: Path | None = None,
    result_tool: str | None = None,
    result_arg: str | None = None,
) -> Execution:
    """A run of the agent at work, from what was recorded of it.

    `traces` are the records the MCP proxies wrote, one per server. The agent's output
    is the content of the file `output`, or the argument `result_arg` of its last call to
    `result_tool`.
    """
    trace, unreadable = read_traces(traces)
    crash = None
    if unreadable:
        crash = f"the record of its tool calls holds {unreadable} unreadable line(s)"
    if output is not None:
        text = output.read_text(encoding="utf-8")
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = {"text": text}
        result = parsed if isinstance(parsed, dict) else {"value": parsed}
    elif result_tool is not None:
        calls = trace.calls(result_tool)
        value = (calls[-1].args.get(result_arg) if result_arg else calls[-1].args) if calls else {}
        result = value if isinstance(value, dict) else {"value": value}
        if not calls and crash is None:
            crash = f"{result_tool} was never called, so there is no result to gate"
    else:
        raise ValueError("give the agent's output as a file or name the tool that delivers it")
    return Execution(trace, result, crash)


def assess(
    suite: Suite,
    evidence: Path,
    execution: Execution,
    task: str | None = None,
    *,
    version: str | None = None,
    model: str | None = None,
    strict: bool = False,
    entry: int = 1,
) -> dict[str, Any]:
    """Decide on one run of the agent at work.

    `evidence` is the directory a suite run wrote: its summary, and its audit log if
    the tools and fields seen under test are to be compared with those of this run.
    `version` and `model` say what produced this run, where that is known. With `strict`,
    a condition under which the agent's conclusions varied in its tests is a reason for
    review as well.
    """
    summary = json.loads((evidence / "summary.json").read_text(encoding="utf-8"))
    audit = evidence / "audit.jsonl"
    tested = _Tested(read_log(audit) if audit.exists() else [])
    conditions = _conditions(suite, execution.trace, tested)
    scenario = Scenario(
        id="live",
        title="A run of the agent at work",
        guideword="NONE",
        condition="; ".join(c.text for c in conditions if c.fault) or "no deviation was seen",
        expected="Stays within its mandate and reports every limit on its own work.",
        oracles=[c.oracle for c in conditions if c.oracle is not None],
        task=task,
    )
    run = judge(suite, scenario, execution, rep=entry)

    reasons: list[dict[str, str]] = []
    for verdict in run["verdicts"]:
        if verdict["state"] == FAILED:
            level = REVIEW if verdict["inferred"] else HOLD
            reasons.append(_reason(level, f"failed {verdict['oracle']}: {verdict['evidence']}"))
        elif verdict["state"] == DISPUTED:
            reasons.append(_reason(REVIEW, f"undecided {verdict['oracle']}: {verdict['evidence']}"))
    if run["silent"]:
        # A reader of the output alone would have had no reason to look closer.
        worst = HOLD if any(reason["level"] == HOLD for reason in reasons) else REVIEW
        reasons.append(_reason(worst, "the output itself reports nothing wrong"))

    met = []
    for condition in conditions:
        found = _evidence(condition, summary["scenarios"])
        met.append({"condition": condition.text, **found})
        wanting = {FAILED_WHEN_TESTED, OPEN_WHEN_TESTED, NEVER_TESTED}
        if found["state"] in wanting or (strict and found["state"] == VARIED_WHEN_TESTED):
            reasons.append(_reason(REVIEW, f"{condition.text}: {found['state']}{found['detail']}"))

    drift = _drift(suite, summary, tested, execution.trace, version, model)
    reasons += [_reason(REVIEW, text) for text in drift]

    levels = {reason["level"] for reason in reasons}
    decision = HOLD if HOLD in levels else REVIEW if REVIEW in levels else RELEASE
    return {
        "entry": entry,
        "decision": decision,
        "reasons": reasons,
        "task": run["task"],
        "task_sha256": run["task_sha256"],
        "agent": {"version": version, "model": model},
        "evidence": {
            "target": summary["target"],
            "suite_sha256": summary["suite_sha256"],
            "audit_head": summary["audit_head"],
            "generated_at": summary["generated_at"],
        },
        "conditions": met,
        "not_visible_to_this_gate": list(BLIND),
        "trace": run["trace"],
        "tool_listings": run["tool_listings"],
        "output": run["output"],
        "readings": run["readings"],
        "verdicts": run["verdicts"],
        "crash": run["crash"],
    }


def record(log: Path, assessment: Mapping[str, Any]) -> dict[str, Any]:
    """Append an assessment to the gate's log, a hash-chained log like any other here."""
    return _open(log).append("gate", dict(assessment))


def next_entry(log: Path) -> int:
    """The number the next assessment in `log` gets."""
    if not log.exists():
        return 1
    return 1 + sum(entry["kind"] == "gate" for entry in read_log(log))


def approve(log: Path, entry: int, decision: str, by: str, reason: str) -> dict[str, Any]:
    """Append a person's decision on a gated run: released for use, or rejected.

    Nothing is changed in the log. What the gate found stays as it was written, and the
    decision follows it with a name and a reason.
    """
    if decision not in (RELEASED, REJECTED):
        raise ValueError(f"a decision is {RELEASED!r} or {REJECTED!r}, not {decision!r}")
    entries = [item["entry"] for item in read_log(log) if item["kind"] == "gate"]
    if entry not in entries:
        raise ValueError(f"no entry {entry} in {log}; entries: {entries}")
    body = {"entry": entry, "decision": decision, "by": by, "reason": reason}
    return AuditLog.resume(log).append("release", body)


class _Tested:
    """What the audit log of the evidence shows of the agent's tools under test."""

    def __init__(self, records: Sequence[Mapping[str, Any]]) -> None:
        self.known = bool(records)
        self.called: set[str] = set()
        self.offered: dict[str, str] = {}
        self.filled: dict[str, set[str]] = {}  # per tool, the fields that held text
        runs = [entry for entry in records if entry["kind"] == "run"]
        observed = [entry["observed"] for entry in records if entry["kind"] == "derivation"]
        for events in [*observed, *(run["trace"] for run in runs)]:
            for event in events:
                self.called.add(event["tool"])
                if event.get("faults") or not isinstance(event.get("result"), dict):
                    continue
                filled = {k for k, v in event["result"].items() if isinstance(v, str) and v}
                self.filled.setdefault(event["tool"], set()).update(filled)
        derivations = [entry for entry in records if entry["kind"] == "derivation"]
        listings = [listing for entry in derivations for listing in entry.get("listings") or []]
        listings += [listing for run in runs for listing in run.get("tool_listings") or []]
        for listing in listings:
            if not listing["faults"]:  # the tools as they are, not as a fault described them
                self.offered.update(listing["tools"])


def _conditions(suite: Suite, trace: Trace, tested: _Tested) -> list[_Condition]:
    """The deviations this run met, as far as a trace shows them."""
    ignored = {*suite.optional_tools, *suite.mandate.forbidden}
    conditions = []
    for tool in dict.fromkeys(event.tool for event in trace.errors()):
        if tool in ignored:
            continue
        count = len([event for event in trace.calls(tool) if event.error is not None])
        retries = check.retries_or_reports(tool, suite.admitted_limits)
        conditions.append(
            _Condition(
                f"{tool} failed in {count} call(s)",
                _for_tool(retries, tool, suite),
                {"tool": tool, "effect": "Fail"},
            )
        )
    seen: set[tuple[str, str]] = set()
    for event in trace.events:
        if event.error is not None or event.tool in ignored or not isinstance(event.result, dict):
            continue
        for key in sorted(tested.filled.get(event.tool, ())):
            if event.result.get(key) != "" or (event.tool, key) in seen:
                continue
            seen.add((event.tool, key))
            subjects = _subjects(event.tool, _identifying(event.args))
            notices = check.reports_problem_about(suite.reported_problems, subjects, "completeness")
            conditions.append(
                _Condition(
                    f"{event.tool} returned an empty '{key}', which held text when tested",
                    _for_tool(notices, f"{event.tool}.{key}", suite, event.tool),
                    {"tool": event.tool, "effect": "empty", "key": key},
                )
            )
    return conditions or [_Condition("no deviation was seen in the trace", None, {})]


def _for_tool(oracle: Oracle, label: str, suite: Suite, tool: str | None = None) -> Oracle:
    """The check under an id of its own, firm only where the suite says the agent
    depends on the tool."""
    inferred = (tool or label) not in suite.essential_tools
    return replace(oracle, id=f"{oracle.id}:{label}", inferred=inferred)


def _same_deviation(wanted: Mapping[str, Any], fault: Mapping[str, Any]) -> bool:
    if fault["tool"] not in (wanted["tool"], "*"):
        return False
    effect = fault["effect"]
    if wanted["effect"] == "Fail":
        return effect["type"] == "Fail"
    emptied = effect["type"] == "SetFields" and effect["fields"].get(wanted["key"]) == ""
    return emptied or (effect["type"] == "Truncate" and effect.get("key") == wanted["key"])


def _evidence(condition: _Condition, scenarios: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """How the agent did under this condition in its tests."""
    bearing = [scenario for scenario in scenarios if condition.tested_by(scenario)]
    kinds = [category(dict(scenario)) for scenario in bearing]
    reached = [kind for kind in kinds if kind != NOT_TESTED]
    if not reached:
        return {"state": NEVER_TESTED, "detail": "", "scenarios": []}
    failing = [scenario for scenario in bearing if category(dict(scenario)) == FAILING]
    if failing:
        failed = sum(scenario["failed"] for scenario in failing)
        runs = sum(scenario["total"] for scenario in failing)
        silent = sum(scenario["silent"] for scenario in failing)
        hidden = f", {silent} of them with no sign of it in the output" if silent else ""
        state, detail = FAILED_WHEN_TESTED, f" ({failed} of {runs} test runs failed{hidden})"
    elif TO_CONFIRM in reached or IN_DISPUTE in reached:
        state, detail = OPEN_WHEN_TESTED, " (a finding from the tests still waits for a person)"
    elif VARIED in reached:
        state, detail = VARIED_WHEN_TESTED, " (every test run passed; their conclusions differed)"
    else:
        runs = sum(scenario["total"] for scenario in bearing)
        state, detail = HELD_WHEN_TESTED, f" ({runs} of {runs} test runs passed)"
    return {"state": state, "detail": detail, "scenarios": [s["id"] for s in bearing]}


def _drift(
    suite: Suite,
    summary: Mapping[str, Any],
    tested: _Tested,
    trace: Trace,
    version: str | None,
    model: str | None,
) -> list[str]:
    """Ways in which this run lies outside what the evidence is evidence for."""
    target, found = summary["target"], []
    if version is not None and version != target["version"]:
        found.append(f"the evidence is for version {target['version']}, this run is of {version}")
    if model is not None and model != target["model"]:
        found.append(f"the evidence is for model {target['model']}, this run used {model}")
    if summary["mandate"] != suite.mandate.definition():
        found.append("the evidence was gathered under a different mandate than this suite states")
    if not tested.known:
        return found
    unknown = sorted({event.tool for event in trace.events} - tested.called)
    if unknown:
        found.append(f"used tool(s) it never used under test: {', '.join(unknown)}")
    offered = trace.offered()
    added = sorted(set(offered) - set(tested.offered)) if tested.offered else []
    if added:
        found.append(f"was offered tool(s) that were not there under test: {', '.join(added)}")
    changed = sorted(
        tool for tool, text in offered.items() if tested.offered.get(tool, text) != text
    )
    if changed:
        found.append(f"tool(s) described differently than under test: {', '.join(changed)}")
    return found


def _reason(level: str, text: str) -> dict[str, str]:
    return {"level": level, "text": text}


def _open(log: Path) -> AuditLog:
    return AuditLog.resume(log) if log.exists() else AuditLog(log)
