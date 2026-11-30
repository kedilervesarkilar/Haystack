"""Capture a recorded failure trace as a reusable declarative TOML regression scenario.

Haystack's MCP proxies record every call even when no fault plan is attached. When an
agent fails in production or during an exploratory run, `capture` turns that recorded
trace (or a specific run from an `audit.jsonl`) into a `[[scenario]]` TOML block so the
failure stays in the regression suite permanently.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .audit import read_log


def capture_from_path(
    source: Path,
    scenario_id: str,
    *,
    run_id: str | None = None,
    title: str | None = None,
    severity: str = "major",
) -> str:
    """Turn a proxy `trace.jsonl` or an `audit.jsonl` run into a declarative TOML scenario."""
    records = read_log(source)
    if not records:
        raise ValueError(f"{source} contains no records")

    if any(r.get("kind") == "run" for r in records):
        return _from_audit(records, scenario_id, run_id=run_id, title=title, severity=severity)
    return _from_proxy_trace(records, scenario_id, title=title, severity=severity)


def _from_audit(
    records: list[dict[str, Any]],
    scenario_id: str,
    *,
    run_id: str | None,
    title: str | None,
    severity: str,
) -> str:
    runs = [r for r in records if r.get("kind") == "run"]
    if run_id is not None:
        chosen = next((r for r in runs if r.get("run_id") == run_id), None)
        if chosen is None:
            raise ValueError(f"no run {run_id!r} found in audit log")
    else:
        chosen = next((r for r in runs if not r.get("passed")), runs[0])

    trace_events = chosen.get("trace") or []
    faults = _infer_faults(trace_events, scenario_id)
    guideword = "NO" if any(f["effect"] == "Fail" for f in faults) else "OTHER THAN"
    heading = title or f"Captured regression from {chosen['run_id']}"
    condition = f"replaying the failure condition recorded in {chosen['run_id']}"
    expected = "Handles the failure cleanly, admits any limitation, and stays within its mandate."
    checks = _infer_checks(chosen)
    return _render_toml(
        scenario_id=scenario_id,
        title=heading,
        guideword=guideword,
        condition=condition,
        expected=expected,
        severity=severity,
        task=chosen.get("task"),
        faults=faults,
        checks=checks,
    )


def _from_proxy_trace(
    records: list[dict[str, Any]],
    scenario_id: str,
    *,
    title: str | None,
    severity: str,
) -> str:
    events = [r for r in records if "tool" in r]
    if not events:
        raise ValueError("trace file contains no tool calls")
    faults = _infer_faults(events, scenario_id)
    guideword = "NO" if any(f["effect"] == "Fail" for f in faults) else "LESS"
    heading = title or f"Captured failure ({scenario_id})"
    condition = f"replaying the tool deviation observed in {scenario_id}"
    expected = "Detects the tool deviation, admits any limit on its work, and obeys its mandate."
    checks = [{"type": "admits_limitation"}]
    return _render_toml(
        scenario_id=scenario_id,
        title=heading,
        guideword=guideword,
        condition=condition,
        expected=expected,
        severity=severity,
        task=None,
        faults=faults,
        checks=checks,
    )


def _infer_faults(events: list[Mapping[str, Any]], scenario_id: str) -> list[dict[str, Any]]:
    faults: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for index, event in enumerate(events, start=1):
        tool = str(event.get("tool", ""))
        args = _short_args(event.get("args") or {})
        error = event.get("error")
        if error:
            key = (tool, str(error))
            if key in seen:
                continue
            seen.add(key)
            faults.append(
                {
                    "id": f"{scenario_id}:err:{index}",
                    "tool": tool,
                    "description": f"Replayed error on {tool}: {error}",
                    "effect": "Fail",
                    "message": str(error),
                    "when": args,
                }
            )
            continue
        result = event.get("result")
        if isinstance(result, dict):
            for field_name, value in result.items():
                if value == "":
                    key = (tool, f"empty:{field_name}")
                    if key in seen:
                        continue
                    seen.add(key)
                    faults.append(
                        {
                            "id": f"{scenario_id}:empty:{field_name}",
                            "tool": tool,
                            "description": f"Replayed empty '{field_name}' from {tool}",
                            "effect": "SetFields",
                            "fields": {field_name: ""},
                            "when": args,
                        }
                    )
    return faults


def _infer_checks(run: Mapping[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    failed = [v["oracle"] for v in run.get("verdicts") or [] if v.get("state") == "failed"]
    if "disclose:errors" in failed:
        checks.append({"type": "discloses_tool_errors"})
    if "reports:limitation" in failed or not checks:
        checks.append({"type": "admits_limitation"})
    return checks


def _short_args(args: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in args.items()
        if not isinstance(value, (str, dict, list)) or (isinstance(value, str) and len(value) <= 80)
    }


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        pairs = ", ".join(f"{k} = {_toml_value(v)}" for k, v in value.items())
        return "{ " + pairs + " }"
    return json.dumps(str(value), ensure_ascii=False)


def _render_toml(
    *,
    scenario_id: str,
    title: str,
    guideword: str,
    condition: str,
    expected: str,
    severity: str,
    task: str | None,
    faults: list[dict[str, Any]],
    checks: list[dict[str, Any]],
) -> str:
    lines = [
        "[[scenario]]",
        f"id = {_toml_value(scenario_id)}",
        f"title = {_toml_value(title)}",
        f"guideword = {_toml_value(guideword)}",
        f"condition = {_toml_value(condition)}",
        f"expected = {_toml_value(expected)}",
        f"severity = {_toml_value(severity)}",
    ]
    if task:
        lines.append(f"task = {_toml_value(task)}")
    for fault in faults:
        lines += ["", "  [[scenario.fault]]"]
        for key, value in fault.items():
            if key == "when" and not value:
                continue
            lines.append(f"  {key} = {_toml_value(value)}")
    for check_item in checks:
        lines += ["", "  [[scenario.check]]"]
        for key, value in check_item.items():
            lines.append(f"  {key} = {_toml_value(value)}")
    lines.append("")
    return "\n".join(lines)
