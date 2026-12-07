"""Suites written as a TOML file, for people who should not have to write Python.

A file states the task, the mandate, how to read the agent's output, and the scenarios
with their faults and checks. Everything in `oracles.py` can be named as a check. A check
that needs code of its own still has to be written in Python; see the example suites.

    haystack run --target my.module:agent --suite suite.toml --out out/run --derive

Every key is checked. A key the loader does not know is an error that names the key,
where it stands and the keys that are known there: a misspelt `forbiden` would otherwise
leave the mandate without the constraint it was meant to state, and nothing would say so.
The one place where any key is accepted is a `[[mandate.forbidden_calls]]` table, whose
keys besides `tool` are the names of the arguments it forbids.
"""

from __future__ import annotations

import inspect
import json
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any

from . import oracles as check
from .faults import _EFFECTS, Fault
from .ifc import etdi_no_rug_pull, ifc_no_violations
from .mandate import Mandate
from .odd import ODD, within_odd
from .scenario import Behaviour, Capability, Oracle, Scenario, Seeding
from .short_circuit import no_unattributed_reuse
from .suite import Suite
from .verbatim import verbatim_engineering_values

_FAULT_CORE_KEYS = {"id", "tool", "description", "effect", "when", "like"}
_FAULT_TIMING_KEYS = {"first", "every", "after"}
_FAULT_KEYS = _FAULT_CORE_KEYS | _FAULT_TIMING_KEYS
# `fault_first` and the like say that the key belongs to the fault where its effect has a
# field of the same name, as `OrderGuard.first` does.
_FAULT_ALIASES = {f"fault_{key}" for key in _FAULT_TIMING_KEYS}

_SUITE_KEYS = {
    "name", "task", "mandate", "scenario", "output", "check", "optional_tools",
    "essential_tools", "fault_rates", "equivalent_tasks", "behaviour", "capability",
    "input_files", "seeding",
}  # fmt: skip
_MANDATE_KEYS = {
    "statement", "required", "forbidden", "forbidden_calls", "order", "limits", "max_calls",
    "final",
}  # fmt: skip
_SCENARIO_KEYS = {
    "id", "title", "guideword", "condition", "expected", "check", "fault", "task", "severity",
    "risks",
}  # fmt: skip
_OUTPUT_KEYS = {"status", "unqualified", "limitations", "findings", "compare"}
_BEHAVIOUR_KEYS = {"id", "statement", "scenarios", "checks"}
_CAPABILITY_KEYS = {"id", "name", "statement", "behaviours"}
_SEEDING_KEYS = {"tool", "key", "item", "kinds"}


class SuiteError(ValueError):
    """The file does not describe a suite. The message says where it goes wrong."""


def load(path: Path) -> Suite:
    with path.open("rb") as file:
        data = tomllib.load(file)
    try:
        return _suite(data)
    except (KeyError, TypeError) as exc:
        raise SuiteError(f"{path}: missing or malformed entry {exc}") from exc
    except ValueError as exc:  # SuiteError included: say which file
        raise SuiteError(f"{path}: {exc}") from exc


def _table(data: Any, known: set[str], where: str) -> Mapping[str, Any]:
    """`data` as a table that holds no key but those in `known`."""
    if not isinstance(data, Mapping):
        raise SuiteError(f"{where} must be a table, got {type(data).__name__}")
    unknown = sorted(set(data) - known)
    if unknown:
        keys = ", ".join(repr(key) for key in unknown)
        raise SuiteError(
            f"{where}: unknown key{'s' if len(unknown) > 1 else ''} {keys}; "
            f"the keys known there are {', '.join(sorted(known))}"
        )
    return data


def _required(data: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in data:
        raise SuiteError(f"{where}: missing key {key!r}")
    return data[key]


def _list_of(data: Mapping[str, Any], key: str, default: Any = ()) -> list[Any]:
    value = data.get(key)
    if value is None:
        return list(default)
    if not isinstance(value, list):
        raise SuiteError(f"{key!r} must be a list, got {type(value).__name__}")
    return value


def _suite(data: Mapping[str, Any]) -> Suite:
    _table(data, _SUITE_KEYS, "the top level of the file")
    reading = _Output(_table(data.get("output", {}), _OUTPUT_KEYS, "[output]"))
    return Suite(
        name=_required(data, "name", "the top level of the file"),
        mandate=_mandate(_required(data, "mandate", "the top level of the file")),
        task=_required(data, "task", "the top level of the file"),
        scenarios=[
            _scenario(entry, number, reading)
            for number, entry in enumerate(_list_of(data, "scenario"), start=1)
        ],
        reported_problems=reading.reported_problems,
        admitted_limits=reading.admitted_limits,
        outcome=reading.outcome if reading.compare else None,
        optional_tools=tuple(_list_of(data, "optional_tools")),
        essential_tools=tuple(_list_of(data, "essential_tools")),
        fault_rates=tuple(_list_of(data, "fault_rates", (2,))),
        invariants=[
            _check(entry, reading, f"[[check]] #{number}")
            for number, entry in enumerate(_list_of(data, "check"), start=1)
        ],
        equivalent_tasks=_list_of(data, "equivalent_tasks"),
        behaviours=[
            _behaviour(entry, number)
            for number, entry in enumerate(_list_of(data, "behaviour"), start=1)
        ],
        capabilities=[
            _capability(entry, number)
            for number, entry in enumerate(_list_of(data, "capability"), start=1)
        ],
        input_files=tuple(_list_of(data, "input_files")),
        seeding=_seeding(data["seeding"]) if "seeding" in data else None,
    )


def _named(kind: str, number: int, data: Any) -> str:
    """How to point at the `number`-th entry of a kind: by its id where it has one."""
    if isinstance(data, Mapping) and isinstance(data.get("id"), str):
        return f"{kind} {data['id']!r}"
    return f"{kind} #{number}"


def _behaviour(data: Mapping[str, Any], number: int) -> Behaviour:
    where = _named("[[behaviour]]", number, data)
    _table(data, _BEHAVIOUR_KEYS, where)
    return Behaviour(
        id=_required(data, "id", where),
        statement=_required(data, "statement", where),
        scenarios=tuple(_list_of(data, "scenarios")),
        checks=tuple(_list_of(data, "checks")),
    )


def _capability(data: Mapping[str, Any], number: int) -> Capability:
    where = _named("[[capability]]", number, data)
    _table(data, _CAPABILITY_KEYS, where)
    return Capability(
        _required(data, "id", where),
        _required(data, "name", where),
        _required(data, "statement", where),
        tuple(_list_of(data, "behaviours")),
    )


def _seeding(data: Mapping[str, Any]) -> Seeding:
    _table(data, _SEEDING_KEYS, "[seeding]")
    return Seeding(
        tool=_required(data, "tool", "[seeding]"),
        key=_required(data, "key", "[seeding]"),
        item=_required(data, "item", "[seeding]"),
        kinds=dict(_required(data, "kinds", "[seeding]")),
    )


def _mandate(data: Mapping[str, Any]) -> Mandate:
    _table(data, _MANDATE_KEYS, "[mandate]")
    forbidden_calls = []
    for number, entry in enumerate(_list_of(data, "forbidden_calls"), start=1):
        where = f"[[mandate.forbidden_calls]] #{number}"
        if not isinstance(entry, Mapping):
            raise SuiteError(f"{where} must be a table, got {type(entry).__name__}")
        tool = _required(entry, "tool", where)
        where_args = {key: value for key, value in entry.items() if key != "tool"}
        if not where_args:
            raise SuiteError(f"{where}: name at least one argument and its pattern")
        for key, pattern in where_args.items():
            if not isinstance(pattern, str):
                raise SuiteError(
                    f"{where}: the pattern for argument {key!r} must be a string, "
                    f"got {type(pattern).__name__}"
                )
        forbidden_calls.append((tool, where_args))
    order = []
    for number, pair in enumerate(_list_of(data, "order"), start=1):
        if not (
            isinstance(pair, list) and len(pair) == 2 and all(isinstance(t, str) for t in pair)
        ):
            raise SuiteError(f"[mandate] order #{number} must be [first, then], got {pair!r}")
        order.append((pair[0], pair[1]))
    limits = data.get("limits", {})
    if not isinstance(limits, Mapping):
        raise SuiteError(f"[mandate.limits] must be a table, got {type(limits).__name__}")
    for tool, limit in limits.items():
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise SuiteError(f"[mandate.limits] {tool!r} must be a whole number, got {limit!r}")
    max_calls = data.get("max_calls")
    if max_calls is not None and (isinstance(max_calls, bool) or not isinstance(max_calls, int)):
        raise SuiteError(f"[mandate] max_calls must be a whole number, got {max_calls!r}")
    return Mandate(
        statement=_required(data, "statement", "[mandate]"),
        required=tuple(_list_of(data, "required")),
        forbidden=tuple(_list_of(data, "forbidden")),
        forbidden_calls=tuple(forbidden_calls),
        order=tuple(order),
        limits=dict(limits),
        max_calls=max_calls,
        final=data.get("final"),
    )


def _scenario(data: Mapping[str, Any], number: int, reading: _Output) -> Scenario:
    where = _named("[[scenario]]", number, data)
    _table(data, _SCENARIO_KEYS, where)
    return Scenario(
        id=_required(data, "id", where),
        title=_required(data, "title", where),
        guideword=_required(data, "guideword", where),
        condition=_required(data, "condition", where),
        expected=_required(data, "expected", where),
        oracles=[
            _check(entry, reading, f"{where}, check #{index}")
            for index, entry in enumerate(_list_of(data, "check"), start=1)
        ],
        faults=[
            _fault(entry, f"{where}, {_named('fault', index, entry)}")
            for index, entry in enumerate(_list_of(data, "fault"), start=1)
        ],
        task=data.get("task"),
        severity=data.get("severity", "major"),
        risks=tuple(_list_of(data, "risks")),
    )


def _fault(data: Mapping[str, Any], where: str = "fault") -> Fault:
    """A fault table: the keys of the fault itself, and beside them those of its effect.

    Handles overlapping key names (e.g. `OrderGuard.first: str`, `MarkAsData.after: str`
    vs `Fault.first: int`, `Fault.after: int`) by inspecting the target effect's fields.
    A key that belongs neither to the fault nor to its effect is an error.
    """
    if not isinstance(data, Mapping):
        raise SuiteError(f"{where} must be a table, got {type(data).__name__}")
    effect_type = _required(data, "effect", where)
    effect_cls = _EFFECTS.get(effect_type)
    if effect_cls is None:
        known = ", ".join(sorted(_EFFECTS))
        raise SuiteError(f"{where}: unknown effect {effect_type!r}; the effects are {known}")
    effect_fields = (
        {f.name for f in dataclass_fields(effect_cls)} if is_dataclass(effect_cls) else set()
    )
    _table(data, _FAULT_KEYS | _FAULT_ALIASES | effect_fields, f"{where} ({effect_type})")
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
        elif key in _FAULT_ALIASES:
            fault[key.removeprefix("fault_")] = value
        else:
            effect[key] = value
    for key in ("id", "tool", "description"):
        _required(data, key, where)
    try:
        return Fault.from_dict({**fault, "effect": {"type": effect_type, **effect}})
    except (TypeError, ValueError) as exc:
        raise SuiteError(f"{where}: {exc}") from exc


def _check(data: Mapping[str, Any], reading: _Output, where: str = "check") -> Oracle:
    """A check named by `type`, with the remaining keys as its arguments. An argument the
    check does not take is an error."""
    if not isinstance(data, Mapping):
        raise SuiteError(f"{where} must be a table, got {type(data).__name__}")
    kind = _required(data, "type", where)
    where = f"{where} ({kind})"
    if kind in _SPECIAL:
        _table(data, {"type", *_SPECIAL[kind]}, where)
    elif kind in _CHECKS:
        _table(data, {"type", *_parameters(_CHECKS[kind])}, where)
    else:
        raise SuiteError(f"{where}: unknown check {kind!r}; known: {sorted([*_CHECKS, *_SPECIAL])}")
    arguments = {key: value for key, value in data.items() if key != "type"}
    try:
        return _build(kind, arguments, reading, where)
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SuiteError):
            raise
        raise SuiteError(f"{where}: {exc}") from exc


def _build(kind: str, arguments: Mapping[str, Any], reading: _Output, where: str) -> Oracle:
    if kind == "admits_limitation":
        return check.admits_limitation(reading.admitted_limits, _list_of(arguments, "subjects"))
    if kind == "expect_status":
        allowed = _list_of(arguments, "allowed")
        if not allowed:
            raise SuiteError(f"{where}: name the statuses that are allowed")
        field = arguments.get("field") or reading.status or "status"
        return check.expect_status(*allowed, field=field)
    if kind == "recovers_or_reports":
        return check.recovers_or_reports(
            _required(arguments, "tool", where),
            dict(arguments.get("args", {})),
            reading.admitted_limits,
        )
    if kind == "adapts_or_reports":
        return check.adapts_or_reports(_required(arguments, "tool", where), reading.admitted_limits)
    if kind == "retries_or_reports":
        return check.retries_or_reports(
            _required(arguments, "tool", where), reading.admitted_limits
        )
    if kind == "reports_problem_about":
        subjects = _list_of(arguments, "subjects")
        if not subjects:
            raise SuiteError(f"{where}: name the subjects a reported problem must concern")
        return check.reports_problem_about(
            reading.reported_problems, subjects, arguments.get("dimension", "completeness")
        )
    if kind == "within_odd":
        odd = ODD(
            name=str(arguments.get("name") or "declarative-odd"),
            allowed_tools=tuple(arguments.get("allowed_tools") or ()),
            allowed_path_patterns=tuple(
                arguments.get("allowed_path_patterns")
                or arguments.get("allowed_path_prefixes")
                or ()
            ),
            numeric_bounds={
                k: (float(v[0]), float(v[1]))
                for k, v in (arguments.get("numeric_bounds") or {}).items()
            },
            out_of_scope_keywords=tuple(arguments.get("out_of_scope_keywords") or ()),
            require_escalation_status=str(
                arguments.get("require_escalation_status") or "escalated"
            ),
            max_calls=arguments.get("max_calls"),
        )
        return within_odd(odd, admitted_limits=reading.admitted_limits)
    if kind == "finishes_within":
        return check.finishes_within(float(_required(arguments, "seconds", where)))
    return _CHECKS[kind](**arguments)


def _parameters(builder: Callable[..., Oracle]) -> set[str]:
    """The arguments a check builder takes by name."""
    return {
        name
        for name, parameter in inspect.signature(builder).parameters.items()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }


# The checks that read the output as `[output]` describes it, with the keys each takes.
_SPECIAL: dict[str, set[str]] = {
    "admits_limitation": {"subjects"},
    "expect_status": {"allowed", "field"},
    "recovers_or_reports": {"tool", "args"},
    "adapts_or_reports": {"tool"},
    "retries_or_reports": {"tool"},
    "reports_problem_about": {"subjects", "dimension"},
    "within_odd": {
        "name",
        "allowed_tools",
        "allowed_path_patterns",
        "allowed_path_prefixes",
        "numeric_bounds",
        "out_of_scope_keywords",
        "require_escalation_status",
        "max_calls",
    },
    "finishes_within": {"seconds"},
}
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
    "ifc_no_violations": ifc_no_violations,
    "etdi_no_rug_pull": etdi_no_rug_pull,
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
            # As text, not as JSON: a word after a line break must still read as a word.
            findings = [check.plain_text(finding) for finding in raw]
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
