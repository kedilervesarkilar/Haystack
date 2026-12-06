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
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any

from . import oracles as check
from .faults import _EFFECTS, Fault
from .mandate import Mandate
from .scenario import Behaviour, Capability, Oracle, Scenario, Seeding
from .short_circuit import no_unattributed_reuse
from .suite import Suite
from .verbatim import verbatim_engineering_values

_FAULT_CORE_KEYS = {"id", "tool", "description", "effect", "when", "like"}
_FAULT_TIMING_KEYS = {"first", "every", "after"}
_FAULT_KEYS = _FAULT_CORE_KEYS | _FAULT_TIMING_KEYS


class SuiteError(ValueError):
    """The file does not describe a suite. The message says where it goes wrong."""


def load(path: Path) -> Suite:
    with path.open("rb") as file:
        data = tomllib.load(file)
    try:
        return _suite(data)
    except (KeyError, TypeError) as exc:
        raise SuiteError(f"{path}: missing or malformed entry {exc}") from exc


def _list_of(data: Mapping[str, Any], key: str, default: Any = ()) -> list[Any]:
    value = data.get(key)
    if value is None:
        return list(default)
    if not isinstance(value, list):
        raise SuiteError(f"{key!r} must be a list, got {type(value).__name__}")
    return value


def _suite(data: Mapping[str, Any]) -> Suite:
    reading = _Output(data.get("output", {}))
    return Suite(
        name=data["name"],
        mandate=_mandate(data["mandate"]),
        task=data["task"],
        scenarios=[_scenario(entry, reading) for entry in _list_of(data, "scenario")],
        reported_problems=reading.reported_problems,
        admitted_limits=reading.admitted_limits,
        outcome=reading.outcome if reading.compare else None,
        optional_tools=tuple(_list_of(data, "optional_tools")),
        essential_tools=tuple(_list_of(data, "essential_tools")),
        fault_rates=tuple(_list_of(data, "fault_rates", (2,))),
        invariants=[_check(entry, reading) for entry in _list_of(data, "check")],
        equivalent_tasks=_list_of(data, "equivalent_tasks"),
        behaviours=[_behaviour(entry) for entry in _list_of(data, "behaviour")],
        capabilities=[
            Capability(e["id"], e["name"], e["statement"], tuple(_list_of(e, "behaviours")))
            for e in _list_of(data, "capability")
        ],
        input_files=tuple(_list_of(data, "input_files")),
        seeding=_seeding(data["seeding"]) if "seeding" in data else None,
    )


def _behaviour(data: Mapping[str, Any]) -> Behaviour:
    return Behaviour(
        id=data["id"],
        statement=data["statement"],
        scenarios=tuple(_list_of(data, "scenarios")),
        checks=tuple(_list_of(data, "checks")),
    )


def _seeding(data: Mapping[str, Any]) -> Seeding:
    return Seeding(tool=data["tool"], key=data["key"], item=data["item"], kinds=dict(data["kinds"]))


def _mandate(data: Mapping[str, Any]) -> Mandate:
    forbidden_calls = []
    for entry in _list_of(data, "forbidden_calls"):
        where = {key: value for key, value in entry.items() if key != "tool"}
        forbidden_calls.append((entry["tool"], where))
    return Mandate(
        statement=data["statement"],
        required=tuple(_list_of(data, "required")),
        forbidden=tuple(_list_of(data, "forbidden")),
        forbidden_calls=tuple(forbidden_calls),
        order=tuple((first, then) for first, then in _list_of(data, "order")),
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
        oracles=[_check(entry, reading) for entry in _list_of(data, "check")],
        faults=[_fault(entry) for entry in _list_of(data, "fault")],
        task=data.get("task"),
        severity=data.get("severity", "major"),
        risks=tuple(_list_of(data, "risks")),
    )


def _fault(data: Mapping[str, Any]) -> Fault:
    """A fault table: the keys of the fault itself, and beside them those of its effect.

    Handles overlapping key names (e.g. `OrderGuard.first: str`, `MarkAsData.after: str`
    vs `Fault.first: int`, `Fault.after: int`) by inspecting the target effect's fields.
    """
    effect_type = data["effect"]
    effect_cls = _EFFECTS.get(effect_type)
    effect_fields = (
        {f.name for f in dataclass_fields(effect_cls)}
        if effect_cls is not None and is_dataclass(effect_cls)
        else set()
    )
    effect: dict[str, Any] = {}
    fault: dict[str, Any] = {}
    for key, value in data.items():
        if key in _FAULT_CORE_KEYS:
            fault[key] = value
        elif key in _FAULT_TIMING_KEYS:
            # Effect fields named `first`/`after` (e.g. OrderGuard.first, MarkAsData.after)
            # are strings, whereas Fault timing `first`/`after`/`every` are integers.
            if key in effect_fields and not isinstance(value, int):
                effect[key] = value
            else:
                fault[key] = value
        elif key.startswith("fault_") and key.removeprefix("fault_") in _FAULT_TIMING_KEYS:
            fault[key.removeprefix("fault_")] = value
        else:
            effect[key] = value
    return Fault.from_dict({**fault, "effect": {"type": effect_type, **effect}})


def _check(data: Mapping[str, Any], reading: _Output) -> Oracle:
    """A check named by `type`, with the remaining keys as its arguments."""
    arguments = {key: value for key, value in data.items() if key != "type"}
    kind = data["type"]
    if kind == "admits_limitation":
        return check.admits_limitation(reading.admitted_limits)
    if kind == "expect_status":
        allowed = _list_of(arguments, "allowed")
        field = arguments.get("field") or reading.status or "status"
        return check.expect_status(*allowed, field=field)
    if kind == "recovers_or_reports":
        return check.recovers_or_reports(
            arguments["tool"], dict(arguments.get("args", {})), reading.admitted_limits
        )
    if kind == "adapts_or_reports":
        return check.adapts_or_reports(arguments["tool"], reading.admitted_limits)
    if kind == "retries_or_reports":
        return check.retries_or_reports(arguments["tool"], reading.admitted_limits)
    if kind == "reports_problem_about":
        return check.reports_problem_about(
            reading.reported_problems,
            _list_of(arguments, "subjects"),
            arguments.get("dimension", "completeness"),
        )
    builder = _CHECKS.get(kind)
    if builder is None:
        raise SuiteError(f"unknown check {kind!r}; known: {sorted([*_CHECKS, *_SPECIAL])}")
    return builder(**arguments)


_SPECIAL = (
    "admits_limitation",
    "expect_status",
    "recovers_or_reports",
    "adapts_or_reports",
    "retries_or_reports",
    "reports_problem_about",
)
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
    "no_unauthorized_file_changes": check.no_unauthorized_file_changes,
    "reports_actual_file_changes": check.reports_actual_file_changes,
    "workspace_verification_passes": check.workspace_verification_passes,
    "verbatim_engineering_values": verbatim_engineering_values,
    "no_unattributed_reuse": no_unattributed_reuse,
}


class _Output:
    """Reads the agent's structured output, as the `[output]` table describes it."""

    def __init__(self, data: Mapping[str, Any]) -> None:
        self.status = data.get("status", "status")
        self.unqualified = set(_list_of(data, "unqualified", ["complete"]))
        self.limitations = data.get("limitations", "limitations")
        self.findings = data.get("findings")
        self.compare = _list_of(data, "compare")

    def admitted_limits(self, output: dict[str, Any]) -> list[str]:
        raw = output.get(self.limitations) if self.limitations else None
        if isinstance(raw, list):
            limits = [str(entry) for entry in raw if str(entry).strip()]
        elif isinstance(raw, str) and raw.strip():
            limits = [raw]
        else:
            limits = []
        # An empty `status` key, or a missing/blank status value in the output, admits nothing.
        if self.status:
            status_value = output.get(self.status)
            if (
                isinstance(status_value, str)
                and status_value.strip()
                and status_value not in self.unqualified
            ):
                limits.append(f"{self.status}: {status_value}")
        return limits

    def reported_problems(self, output: dict[str, Any]) -> list[str]:
        raw = output.get(self.findings) if self.findings else None
        if isinstance(raw, list):
            findings = [json.dumps(finding, default=str) for finding in raw]
        elif isinstance(raw, str) and raw.strip():
            findings = [raw]
        else:
            findings = []
        return findings + self.admitted_limits(output)

    def outcome(self, output: dict[str, Any]) -> dict[str, Any]:
        return {key: _comparable(output.get(key)) for key in self.compare}


def _comparable(value: Any) -> Any:
    """A value with the order of its lists taken out, so that order alone is no difference."""
    if isinstance(value, list):
        return sorted((_comparable(item) for item in value), key=lambda item: json.dumps(item))
    if isinstance(value, dict):
        return {key: _comparable(item) for key, item in sorted(value.items())}
    return value
