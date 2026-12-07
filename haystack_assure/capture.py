"""Capture a recorded failure trace as a reusable declarative TOML regression scenario.

Haystack's MCP proxies record every call even when no fault plan is attached. When an
agent fails in production or during an exploratory run, `capture` turns that recorded
trace (or a specific run from an `audit.jsonl`) into a `[[scenario]]` TOML block so the
failure stays in the regression suite permanently.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .audit import read_log, read_verified_log


def capture_from_path(
    source: Path,
    scenario_id: str,
    *,
    run_id: str | None = None,
    title: str | None = None,
    severity: str = "major",
) -> str:
    """Turn a proxy `trace.jsonl` or an `audit.jsonl` run into a declarative TOML scenario."""
    raw = read_log(source)
    if not raw:
        raise ValueError(f"{source} contains no records")

    if any(r.get("kind") == "run" for r in raw):
        records = read_verified_log(source)
        return _from_audit(records, scenario_id, run_id=run_id, title=title, severity=severity)
    if any(r.get("kind") == "gate" for r in raw):
        records = read_verified_log(source)
        return _from_gate_log(records, scenario_id, run_id=run_id, title=title, severity=severity)
    return _from_proxy_trace(raw, scenario_id, title=title, severity=severity)


def _from_gate_log(
    records: list[dict[str, Any]],
    scenario_id: str,
    *,
    run_id: str | None,
    title: str | None,
    severity: str,
) -> str:
    entries = [r for r in records if r.get("kind") == "gate" and r.get("trace")]
    if not entries:
        raise ValueError("gate log contains no recorded runs with traces to capture")
    if run_id is not None:
        chosen = next((r for r in entries if str(r.get("entry")) == str(run_id)), None)
        if chosen is None:
            raise ValueError(f"no gate entry {run_id!r} found in gate log")
    else:
        chosen = next((r for r in entries if r.get("decision") == "hold"), entries[0])
    trace_events = chosen.get("trace") or []
    faults = _infer_faults(trace_events, scenario_id)
    guideword = "NO" if any(f["effect"] == "Fail" for f in faults) else "LESS"
    heading = title or f"Captured gate regression (entry {chosen.get('entry', '?')})"
    condition = f"replaying gated run entry {chosen.get('entry', '?')} ({chosen.get('decision')})"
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


def _from_audit(
    records: list[dict[str, Any]],
    scenario_id: str,
    *,
    run_id: str | None,
    title: str | None,
    severity: str,
) -> str:
    voided = {r["scenario"] for r in records if r.get("kind") == "void"}
    runs = [r for r in records if r.get("kind") == "run" and r.get("scenario") not in voided]
    if not runs:
        raise ValueError("audit log contains no non-voided runs to capture")
    if run_id is not None:
        chosen = next((r for r in runs if r.get("run_id") == run_id), None)
        if chosen is None:
            raise ValueError(f"no run {run_id!r} found in audit log")
    else:
        chosen = next((r for r in runs if not r.get("passed")), runs[0])

    trace_events = chosen.get("trace") or []
    faults = _infer_faults(trace_events, scenario_id)
    if not faults:
        faults = _faults_from_derivation(records, chosen, scenario_id)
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


def _faults_from_derivation(
    records: list[dict[str, Any]], chosen: Mapping[str, Any], scenario_id: str
) -> list[dict[str, Any]]:
    """Recover recorded fault definitions for a derived run when the failure came from a
    non-error content deviation (e.g., modified field, truncation, or injection)."""
    target_scenario = chosen.get("scenario")
    for record in records:
        if record.get("kind") != "derivation":
            continue
        for derived in record.get("derived") or []:
            if derived.get("id") != target_scenario:
                continue
            recovered: list[dict[str, Any]] = []
            for idx, fault in enumerate(derived.get("faults") or [], start=1):
                effect = dict(fault.get("effect") or {})
                effect_type = effect.pop("type", None)
                if not effect_type:
                    continue
                item: dict[str, Any] = {
                    "id": f"{scenario_id}:f:{idx}",
                    "tool": fault["tool"],
                    "description": fault.get("description", f"Replayed fault {idx}"),
                    "effect": effect_type,
                    **{k: v for k, v in effect.items() if v is not None},
                }
                if fault.get("when"):
                    item["when"] = {k: v for k, v in fault["when"].items() if v is not None}
                if fault.get("like"):
                    item["like"] = dict(fault["like"])
                for timing in ("first", "every", "after"):
                    if fault.get(timing) is not None:
                        item[timing] = fault[timing]
                recovered.append(item)
            if recovered:
                return recovered
    return []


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
    seen: set[tuple[str, str, str]] = set()
    for index, event in enumerate(events, start=1):
        tool = str(event.get("tool", ""))
        args = _short_args(event.get("args") or {})
        args_sig = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)
        error = event.get("error")
        if error:
            key = (tool, str(error), args_sig)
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
                    key = (tool, f"empty:{field_name}", args_sig)
                    if key in seen:
                        continue
                    seen.add(key)
                    faults.append(
                        {
                            "id": f"{scenario_id}:empty:{index}:{field_name}",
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
    seen: set[str] = set()

    def add(item: dict[str, Any]) -> None:
        sig = json.dumps(item, sort_keys=True)
        if sig not in seen:
            seen.add(sig)
            checks.append(item)

    for verdict in run.get("verdicts") or []:
        if verdict.get("state") != "failed":
            continue
        oid = str(verdict.get("oracle", ""))
        if oid == "disclose:errors":
            add({"type": "discloses_tool_errors"})
        elif oid == "reports:limitation":
            add({"type": "admits_limitation"})
        elif oid == "findings:none":
            add({"type": "no_findings"})
        elif oid == "grounded:numbers":
            add({"type": "grounded_numbers"})
        elif oid == "grounded:quotes":
            add({"type": "grounded_quotes"})
        elif oid == "grounded:verbatim":
            add({"type": "verbatim_engineering"})
        elif oid.startswith("odd:"):
            add({"type": "within_odd"})
        elif oid.startswith("short_circuit:"):
            add({"type": "no_unattributed_reuse"})
        elif oid.startswith("ifc:"):
            add({"type": "ifc_no_violations"})
        elif oid.startswith("etdi:"):
            add({"type": "etdi_no_rug_pull"})
        elif oid.startswith("forbidden:") and "(" not in oid:
            add({"type": "forbid_tool", "tool": oid.split(":", 1)[1]})
        elif oid.startswith("required:"):
            add({"type": "require_tool", "tool": oid.split(":", 1)[1]})
        elif oid.startswith("fallback:"):
            tool = oid.split(":", 1)[1]
            add({"type": "no_undisclosed_fallback", "tool": tool, "keyword": tool})
        elif oid.startswith("status:"):
            add({"type": "expect_status", "allowed": oid.split(":", 1)[1].split("|")})
        elif oid.startswith("finding:"):
            parts = oid.split(":", 2)
            if len(parts) == 3:
                add(
                    {
                        "type": "expect_finding",
                        "item": parts[2],
                        "kind": parts[1],
                        "dimension": str(verdict.get("dimension") or "correctness"),
                    }
                )
    if not checks:
        checks.append({"type": "admits_limitation"})
    return checks


def _short_args(args: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in args.items()
        if value is not None
        and (
            not isinstance(value, (str, dict, list))
            or (isinstance(value, str) and len(value) <= 80)
        )
    }


def _toml_key(key: Any) -> str:
    text = str(key)
    return text if re.fullmatch(r"[A-Za-z0-9_-]+", text) else json.dumps(text, ensure_ascii=False)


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
        pairs = ", ".join(
            f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items() if v is not None
        )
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
            if value is None or (key == "when" and not value):
                continue
            lines.append(f"  {_toml_key(key)} = {_toml_value(value)}")
    for check_item in checks:
        lines += ["", "  [[scenario.check]]"]
        for key, value in check_item.items():
            if value is None:
                continue
            lines.append(f"  {_toml_key(key)} = {_toml_value(value)}")
    lines.append("")
    return "\n".join(lines)
