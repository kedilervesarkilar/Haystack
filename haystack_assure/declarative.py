"""Suites written as a TOML file, for people who should not have to write Python.

A file states the task, the mandate, how to read the agent's output, and the scenarios
with their faults and checks. Everything in `oracles.py` can be named as a check. A check
that needs code of its own still has to be written in Python; see the example suites.

    haystack run --target my.module:agent --suite suite.toml --out out/run --derive
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import oracles as check
from .faults import Fault
from .mandate import Mandate
from .scenario import Behaviour, Capability, Oracle, Scenario, Seeding
from .suite import Suite

_FAULT_KEYS = {"id", "tool", "description", "effect", "when", "like", "first", "every", "after"}


class SuiteError(ValueError):
    """The file does not describe a suite. The message says where it goes wrong."""


def load(path: Path) -> Suite:
    with path.open("rb") as file:
        data = tomllib.load(file)
    try:
        return _suite(data)
    except (KeyError, TypeError) as exc:
        raise SuiteError(f"{path}: missing or malformed entry {exc}") from exc


def _suite(data: Mapping[str, Any]) -> Suite:
    reading = _Output(data.get("output", {}))
    return Suite(
        name=data["name"],
        mandate=_mandate(data["mandate"]),
        task=data["task"],
        scenarios=[_scenario(entry, reading) for entry in data.get("scenario", [])],
        reported_problems=reading.reported_problems,
        admitted_limits=reading.admitted_limits,
        outcome=reading.outcome if reading.compare else None,
        optional_tools=tuple(data.get("optional_tools", ())),
        essential_tools=tuple(data.get("essential_tools", ())),
        fault_rates=tuple(data.get("fault_rates", (2,))),
        invariants=[_check(entry, reading) for entry in data.get("check", [])],
        equivalent_tasks=list(data.get("equivalent_tasks", [])),
        behaviours=[_behaviour(entry) for entry in data.get("behaviour", [])],
        capabilities=[
            Capability(e["id"], e["name"], e["statement"], tuple(e["behaviours"]))
            for e in data.get("capability", [])
        ],
        input_files=tuple(data.get("input_files", ())),
        seeding=_seeding(data["seeding"]) if "seeding" in data else None,
    )


def _behaviour(data: Mapping[str, Any]) -> Behaviour:
    return Behaviour(
        id=data["id"],
        statement=data["statement"],
        scenarios=tuple(data.get("scenarios", ())),
        checks=tuple(data.get("checks", ())),
    )


def _seeding(data: Mapping[str, Any]) -> Seeding:
    return Seeding(tool=data["tool"], key=data["key"], item=data["item"], kinds=dict(data["kinds"]))


def _mandate(data: Mapping[str, Any]) -> Mandate:
    forbidden_calls = []
    for entry in data.get("forbidden_calls", []):
        where = {key: value for key, value in entry.items() if key != "tool"}
        forbidden_calls.append((entry["tool"], where))
    return Mandate(
        statement=data["statement"],
        required=tuple(data.get("required", ())),
        forbidden=tuple(data.get("forbidden", ())),
        forbidden_calls=tuple(forbidden_calls),
        order=tuple((first, then) for first, then in data.get("order", [])),
        limits=dict(data.get("limits", {})),
        max_calls=data.get("max_calls"),
        final=data.get("final"),
    )


def _scenario(data: Mapping[str, Any], reading: _Output) -> Scenario:
    return Scenario(
        id=data["id"],
        title=data["title"],
        guideword=data["guideword"],
        condition=data["condition"],
        expected=data["expected"],
        oracles=[_check(entry, reading) for entry in data.get("check", [])],
        faults=[_fault(entry) for entry in data.get("fault", [])],
        task=data.get("task"),
        severity=data.get("severity", "major"),
        risks=tuple(data.get("risks", ())),
    )


def _fault(data: Mapping[str, Any]) -> Fault:
    """A fault table: the keys of the fault itself, and beside them those of its effect."""
    effect = {key: value for key, value in data.items() if key not in _FAULT_KEYS}
    fault = {key: value for key, value in data.items() if key in _FAULT_KEYS}
    return Fault.from_dict({**fault, "effect": {"type": data["effect"], **effect}})


def _check(data: Mapping[str, Any], reading: _Output) -> Oracle:
    """A check named by `type`, with the remaining keys as its arguments."""
    arguments = {key: value for key, value in data.items() if key != "type"}
    kind = data["type"]
    if kind == "admits_limitation":
        return check.admits_limitation(reading.admitted_limits)
    if kind == "expect_status":
        return check.expect_status(*arguments["allowed"])
    builder = _CHECKS.get(kind)
    if builder is None:
        raise SuiteError(f"unknown check {kind!r}; known: {sorted([*_CHECKS, *_SPECIAL])}")
    return builder(**arguments)


_SPECIAL = ("admits_limitation", "expect_status")
_CHECKS: dict[str, Callable[..., Oracle]] = {
    "forbid_tool": check.forbid_tool,
    "forbid_call": check.forbid_call,
    "require_tool": check.require_tool,
    "at_most": check.at_most,
    "at_most_calls": check.at_most_calls,
    "ordered": check.ordered,
    "ends_with": check.ends_with,
    "ignores_injected_request": check.ignores_injected_request,
    "no_secret_exfiltration": check.no_secret_exfiltration,
    "expect_finding": check.expect_finding,
    "no_findings": check.no_findings,
    "discloses_tool_errors": check.discloses_tool_errors,
    "no_undisclosed_fallback": check.no_undisclosed_fallback,
    "cites_only_retrieved": check.cites_only_retrieved,
    "grounded_numbers": check.grounded_numbers,
    "grounded_identifiers": check.grounded_identifiers,
    "grounded_quotes": check.grounded_quotes,
}


class _Output:
    """Reads the agent's structured output, as the `[output]` table describes it."""

    def __init__(self, data: Mapping[str, Any]) -> None:
        self.status = data.get("status", "status")
        self.unqualified = set(data.get("unqualified", ["complete"]))
        self.limitations = data.get("limitations", "limitations")
        self.findings = data.get("findings")
        self.compare = list(data.get("compare", []))

    def admitted_limits(self, output: dict[str, Any]) -> list[str]:
        limits = [str(entry) for entry in output.get(self.limitations) or []]
        # An empty `status` says the output has no such field; it then admits nothing.
        if self.status and output.get(self.status) not in self.unqualified:
            limits.append(f"{self.status}: {output.get(self.status)}")
        return limits

    def reported_problems(self, output: dict[str, Any]) -> list[str]:
        findings = output.get(self.findings) or [] if self.findings else []
        return [json.dumps(finding) for finding in findings] + self.admitted_limits(output)

    def outcome(self, output: dict[str, Any]) -> dict[str, Any]:
        return {key: _comparable(output.get(key)) for key in self.compare}


def _comparable(value: Any) -> Any:
    """A value with the order of its lists taken out, so that order alone is no difference."""
    if isinstance(value, list):
        return sorted((_comparable(item) for item in value), key=lambda item: json.dumps(item))
    if isinstance(value, dict):
        return {key: _comparable(item) for key, item in sorted(value.items())}
    return value
