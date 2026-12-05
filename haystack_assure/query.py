"""Audit-trail query engine: 'who touched what and when', agent history, and session views.

Answers the auditability proofs (Nachweise) required for regulated engineering workflows:
  - Per-entity touchpoints with step seq, timestamp, duration, LLM flag, and actor/agent role
  - Per-agent history across runs over time
  - Extracted verbatim engineering values per session
  - Short-circuited / reused turns
  - ODD drift and quarantine events

Every query path enforces `TenantGuard` constructively when supplied.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .audit import read_verified_log
from .short_circuit import short_circuited_turns
from .tenant import TenantGuard
from .verbatim import extract_session_values

__all__ = [
    "agent_history",
    "drift_and_quarantine_events",
    "session_values",
    "short_circuited_turns",
    "who_touched",
]

session_values = extract_session_values
__all__ = [
    "agent_history",
    "drift_and_quarantine_events",
    "session_values",
    "short_circuited_turns",
    "who_touched",
]

_ENTITY_ID = re.compile(r"\b(?:SR|REQ|SYS|SW|HW|TC|HAZ|SG)-\d+\b")
_ENTITY_ARG_KEYS = (
    "requirement_id",
    "id",
    "path",
    "file",
    "file_path",
    "item",
    "document",
    "entity",
    "target",
)


def _extract_entities(tool: str, args: Mapping[str, Any], result: Any) -> list[str]:
    found: list[str] = []
    for key in _ENTITY_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val.strip())
    blob = json.dumps({"args": args, "result": result}, ensure_ascii=False, default=str)
    for match in _ENTITY_ID.finditer(blob):
        found.append(match.group(0))
    if not found:
        found.append(f"tool:{tool}")
    return list(dict.fromkeys(found))


def _in_window(ts: str | None, since: str | None, until: str | None) -> bool:
    if since is None and until is None:
        return True
    if not ts:
        return False
    if since is not None and ts < since:
        return False
    if until is not None and ts > until:
        return False
    return True


def _load_scoped(
    path: Path, tenant: TenantGuard | None, *, signing_key: str | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    records = read_verified_log(path, signing_key=signing_key)
    session = next((r for r in records if r.get("kind") == "session"), {})
    session_tenant = session.get("tenant_id")
    if tenant is not None:
        # Inherit session-level tenant_id onto records that omit an explicit per-record tag.
        tagged = [
            {**r, "tenant_id": r.get("tenant_id", session_tenant)}
            if (r.get("tenant_id") is not None or session_tenant is not None)
            else r
            for r in records
        ]
        records = tenant.filter_records(tagged)
    return records, session


def who_touched(
    logs: Sequence[Path],
    *,
    entity: str | None = None,
    tool: str | None = None,
    actor: str | None = None,
    since: str | None = None,
    until: str | None = None,
    llm_only: bool = False,
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> list[dict[str, Any]]:
    """Query 'who touched what and when' across one or more verified audit logs."""
    rows: list[dict[str, Any]] = []
    entity_needle = entity.lower() if entity else None
    actor_needle = actor.lower() if actor else None

    for path in logs:
        records, session = _load_scoped(path, tenant, signing_key=signing_key)
        target = session.get("target") or {}
        default_agent = str(target.get("name") or "unknown")
        default_role = str(session.get("agent_role") or "engineering-agent")

        for rec in records:
            kind = rec.get("kind")
            rec_at = rec.get("at")
            rec_hash = rec.get("hash")

            if kind == "run":
                for event in rec.get("trace") or []:
                    if not isinstance(event, Mapping):
                        continue
                    evt_tool = str(event.get("tool") or "")
                    if tool and evt_tool != tool:
                        continue
                    evt_llm = bool(event.get("llm_call", False))
                    if llm_only and not evt_llm:
                        continue
                    evt_ts = event.get("timestamp") or rec_at
                    if not _in_window(evt_ts, since, until):
                        continue
                    evt_actor = str(event.get("agent_id") or default_agent)
                    evt_actor_type = str(event.get("actor_type") or "agent")
                    evt_role = str(event.get("agent_role") or default_role)
                    if actor_needle and actor_needle not in evt_actor.lower():
                        continue
                    entities = _extract_entities(
                        evt_tool, event.get("args") or {}, event.get("result")
                    )
                    if entity_needle and not any(entity_needle in e.lower() for e in entities):
                        continue
                    rows.append(
                        {
                            "log": str(path),
                            "record_kind": "run",
                            "run_id": rec.get("run_id"),
                            "scenario": rec.get("scenario"),
                            "seq": event.get("seq"),
                            "timestamp": evt_ts,
                            "duration_ms": event.get("duration_ms"),
                            "actor_type": evt_actor_type,
                            "actor_id": evt_actor,
                            "actor_role": evt_role,
                            "llm_call": evt_llm,
                            "tool": evt_tool,
                            "entities": entities,
                            "args": event.get("args") or {},
                            "error": event.get("error"),
                            "faults": list(event.get("faults") or []),
                            "audit_hash": rec_hash,
                            "tenant_id": event.get("tenant_id") or rec.get("tenant_id"),
                        }
                    )
            elif kind in ("review", "void", "release", "quarantine", "quarantine_release", "drift"):
                if tool or llm_only:
                    continue
                if not _in_window(rec_at, since, until):
                    continue
                actor_info = rec.get("actor") if isinstance(rec.get("actor"), Mapping) else {}
                rec_actor = str(
                    actor_info.get("id") or rec.get("by") or rec.get("agent_id") or default_agent
                )
                rec_actor_type = str(
                    actor_info.get("actor_type")
                    or ("human" if rec.get("by") else "system")
                )
                rec_role = str(actor_info.get("role") or kind)
                if actor_needle and actor_needle not in rec_actor.lower():
                    continue
                target_entities = [
                    str(v)
                    for v in (
                        rec.get("scenario"),
                        rec.get("run_id"),
                        rec.get("oracle"),
                        rec.get("entity"),
                        rec.get("quarantine_id"),
                    )
                    if v is not None
                ] or [kind]
                if entity_needle and not any(entity_needle in e.lower() for e in target_entities):
                    continue
                rows.append(
                    {
                        "log": str(path),
                        "record_kind": kind,
                        "run_id": rec.get("run_id"),
                        "scenario": rec.get("scenario"),
                        "seq": rec.get("seq"),
                        "timestamp": rec_at,
                        "duration_ms": None,
                        "actor_type": rec_actor_type,
                        "actor_id": rec_actor,
                        "actor_role": rec_role,
                        "llm_call": False,
                        "tool": kind,
                        "entities": target_entities,
                        "args": {},
                        "error": None,
                        "faults": [],
                        "audit_hash": rec_hash,
                        "tenant_id": rec.get("tenant_id"),
                    }
                )

    rows.sort(key=lambda r: (str(r.get("timestamp") or ""), int(r.get("seq") or 0)))
    return rows


def agent_history(
    logs: Sequence[Path],
    *,
    agent: str | None = None,
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> list[dict[str, Any]]:
    """Produce a chronological accountability overview per agent across sessions."""
    by_agent: dict[str, dict[str, Any]] = {}
    needle = agent.lower() if agent else None

    for path in logs:
        records, session = _load_scoped(path, tenant, signing_key=signing_key)
        if not records:
            continue
        target = session.get("target") or {}
        name = str(target.get("name") or "unknown")
        if needle and needle not in name.lower():
            continue
        runs = [r for r in records if r.get("kind") == "run"]
        reviews = [r for r in records if r.get("kind") == "review"]
        voids = [r for r in records if r.get("kind") == "void"]
        drifts = [r for r in records if r.get("kind") == "drift"]
        quarantines = [r for r in records if r.get("kind") == "quarantine"]
        passed = sum(1 for r in runs if r.get("passed"))
        silent = sum(1 for r in runs if r.get("silent"))
        entry = by_agent.setdefault(
            name,
            {
                "agent": name,
                "sessions": [],
                "total_runs": 0,
                "passed_runs": 0,
                "silent_failures": 0,
                "human_reviews": 0,
                "voids": 0,
                "drift_events": 0,
                "quarantine_events": 0,
            },
        )
        entry["total_runs"] += len(runs)
        entry["passed_runs"] += passed
        entry["silent_failures"] += silent
        entry["human_reviews"] += len(reviews)
        entry["voids"] += len(voids)
        entry["drift_events"] += len(drifts)
        entry["quarantine_events"] += len(quarantines)
        entry["sessions"].append(
            {
                "log": str(path),
                "at": session.get("at") or records[0].get("at"),
                "version": target.get("version"),
                "model": target.get("model"),
                "suite": session.get("suite"),
                "runs": len(runs),
                "passed": passed,
                "silent": silent,
                "audit_head": records[-1]["hash"],
            }
        )

    for item in by_agent.values():
        item["sessions"].sort(key=lambda s: str(s.get("at") or ""))
    return sorted(by_agent.values(), key=lambda x: x["agent"])


def drift_and_quarantine_events(
    logs: Sequence[Path],
    *,
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return all recorded ODD drift events and quarantine records across `logs`."""
    drifts: list[dict[str, Any]] = []
    quarantines: list[dict[str, Any]] = []
    releases: list[dict[str, Any]] = []
    for path in logs:
        records, _ = _load_scoped(path, tenant, signing_key=signing_key)
        for rec in records:
            kind = rec.get("kind")
            if kind == "drift":
                drifts.append({**rec, "log": str(path)})
            elif kind == "quarantine":
                quarantines.append({**rec, "log": str(path)})
            elif kind == "quarantine_release":
                releases.append({**rec, "log": str(path)})
    return {"drift": drifts, "quarantine": quarantines, "quarantine_release": releases}
