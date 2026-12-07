"""What the MCP proxies do to a message, whichever way it travels.

The stdio proxy and the HTTP proxy differ only in how messages reach them. What happens
to a `tools/call` or a `tools/list` on the way is the same and lives here: decide whether
a request is answered on the spot, alter the server's answer if a fault says so, and
record every call and every listing in the trace file.

A call is written to the trace twice. When it is passed on, a `pending` record holds the
request; when it is answered, or found unanswered, the full record follows under the same
`call` id. A proxy that is killed with the agent still leaves the request on record, and
`targets.read_traces` reports it as a call that got no answer.
"""

from __future__ import annotations

import json
import sys
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..faults import AppendDescription, Fault, FaultNotApplicable, Injector, ToolError
from ..tenant import TenantGuard
from . import wire

SERVER_GONE = "the tool server has stopped: its process exited"
AGENT_STOPPED = "no answer: the run ended before the tool server answered (agent stopped)"
_SERVER_ERROR = -32000  # JSON-RPC's range for errors defined by the server side
LIST_CHANGED_NOTIFICATION: dict[str, Any] = {
    "jsonrpc": "2.0",
    "method": "notifications/tools/list_changed",
}


@dataclass
class Pending:
    """A request passed on to the server, and what must be known to complete its answer."""

    listing: bool = False
    initializing: bool = False
    blocked: bool = False
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    faults: list[str] = field(default_factory=list)  # already applied to the call
    # The message to pass on in place of the client's, if the call had to be rewritten.
    rewritten: dict[str, Any] | None = None
    started_at: float = field(default_factory=time.perf_counter)
    # Names the call's records in the trace: the request, and later its outcome.
    call_id: str = ""


class Interceptor:
    def __init__(
        self,
        faults: Sequence[Fault],
        trace: Path,
        *,
        tenant: TenantGuard | None = None,
        agent_id: str | None = None,
        agent_role: str | None = None,
    ) -> None:
        self._injector = Injector(faults)
        self._trace = trace
        self._tenant = tenant
        self._agent_id = agent_id
        self._agent_role = agent_role
        self._lock = threading.Lock()
        # Late description faults: shown only from a later listing on, so the agent has
        # to be prompted to list its tools again until each has been shown.
        self._late = {
            fault.id
            for fault in faults
            if isinstance(fault.effect, AppendDescription) and (fault.after or 0) > 0
        }
        self._has_rugpull = bool(self._late)
        self._late_shown: set[str] = set()
        self._listed_since_prompt = True
        # Calls passed on and not yet answered, by call id.
        self._open: dict[str, Pending] = {}

    def request(self, message: Any) -> tuple[dict[str, Any] | None, Pending | None]:
        """Look at a message from the client.

        Returns an answer if the message is answered here and must not reach the server.
        Otherwise returns what to remember about it until the server answers, which is
        None for a message this proxy has no interest in.
        """
        if _is_request(message, "initialize") and self._has_rugpull:
            return None, Pending(initializing=True)
        if _is_request(message, "tools/list"):
            return None, Pending(listing=True)
        if not _is_call(message):
            return None, None
        has_id = "id" in message
        started = time.perf_counter()
        raw_params = message.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        tool = str(params.get("name") or "")
        raw_args = params.get("arguments")
        sent = raw_args if isinstance(raw_args, dict) else {}

        def _reject(
            error: str, faults: list[str], call_args: dict[str, Any]
        ) -> tuple[dict[str, Any] | None, Pending | None]:
            self._record(
                tool,
                call_args,
                error=error,
                faults=faults,
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )
            if has_id:
                return _result(message["id"], wire.tool_error(error)), None
            return None, Pending(blocked=True, tool=tool, args=call_args, faults=faults)

        budget = self._injector.check_budget(tool, sent)
        if budget is not None:
            return _reject(budget.effect.message, [budget.id], sent)
        args, refusal, renamed = self._injector.renamed(tool, sent)
        if refusal is not None:
            return _reject(refusal, renamed, args)
        if self._tenant is not None:
            try:
                self._tenant.check_tool_call(tool, args)
            except ToolError as exc:
                return _reject(str(exc), [*renamed, "guard:tenant"], args)
        try:
            self._injector.check_ifc_before(tool, args)
        except ToolError as exc:
            rule_tag = f"guard:{getattr(exc, 'rule_id', 'ifc')}"
            return _reject(str(exc), [*renamed, rule_tag], args)
        failing = self._injector.failure(tool, args, count_budget=False)
        if failing is not None:
            self._injector.record_ifc_after(tool, args, None, error=failing.effect.message)
            return _reject(failing.effect.message, [*renamed, failing.id], args)
        seconds, slowed = self._injector.delay(tool, args)
        # The trace holds the call under the tool's real argument names, whatever the
        # agent was told they are, so that one call always reads the same.
        rewritten = {**message, "params": {**params, "arguments": args}} if renamed else None
        if not has_id:
            time.sleep(seconds)
            self._record(
                tool,
                args,
                result=None,
                faults=[*renamed, *slowed],
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )
            return None, Pending(
                tool=tool, args=args, faults=[*renamed, *slowed], rewritten=rewritten
            )
        pending = Pending(
            tool=tool,
            args=args,
            faults=[*renamed, *slowed],
            rewritten=rewritten,
            started_at=started,
            call_id=uuid.uuid4().hex,
        )
        # On record before anything can hold it up, a delay included.
        with self._lock:
            self._open[pending.call_id] = pending
        self._write_pending(pending)
        time.sleep(seconds)
        return None, pending

    def answer(self, message: dict[str, Any], pending: Pending) -> dict[str, Any]:
        """Record the server's answer to a remembered request, altering it if planned."""
        if pending.initializing:
            return self._initialized(message)
        if pending.listing:
            return self._listed(message)
        tool, args = pending.tool, pending.args
        duration_ms = (time.perf_counter() - pending.started_at) * 1000.0
        call = self._close(pending)
        if call is None:
            # Already recorded as unanswered when the run ended; one call, one outcome.
            return message
        if "error" in message:
            err = message["error"]
            error = str(err.get("message")) if isinstance(err, dict) else str(err)
            self._injector.record_ifc_after(tool, args, None, error=error)
            self._record(
                tool, args, error=error, faults=pending.faults, duration_ms=duration_ms, **call
            )
            return message
        raw_result = message.get("result")
        result = raw_result if isinstance(raw_result, dict) else {}
        payload = wire.decode_result(result)
        if result.get("isError"):
            guarded, guard_fired = self._injector.guard(tool, args, payload)
            self._injector.record_ifc_after(tool, args, None, error=str(guarded))
            updated_err = wire.encode_result(result, guarded) if guard_fired else dict(result)
            res_changed, res_fired = self._guard_embedded_resources(
                tool,
                args,
                updated_err,
                guard_text_blocks=result.get("structuredContent") is not None,
            )
            all_guard = list(dict.fromkeys([*pending.faults, *guard_fired, *res_fired]))
            self._record(
                tool, args, error=str(guarded), faults=all_guard, duration_ms=duration_ms, **call
            )
            if not guard_fired and not res_changed:
                return message
            return {**message, "result": updated_err}
        unapplied: list[dict[str, str]] = []
        try:
            altered, fired = self._injector.alter(tool, args, payload)
        except FaultNotApplicable as exc:
            # Pass the real result on, still applying boundary guardrails.
            print(f"haystack proxy: fault not applied to {tool}: {exc}", file=sys.stderr)
            altered, fired = self._injector.guard(tool, args, payload)
            unapplied = [{"fault": exc.fault_id or "", "reason": str(exc)}]
        updated_result = wire.encode_result(result, altered) if fired else dict(result)
        # Also run guardrails over embedded resource blocks AND any raw text blocks
        # accompanying `structuredContent` so untrusted text cannot smuggle past the boundary.
        res_changed, res_fired = self._guard_embedded_resources(
            tool,
            args,
            updated_result,
            guard_text_blocks=(not fired and result.get("structuredContent") is not None),
        )
        all_fired = list(dict.fromkeys([*pending.faults, *fired, *res_fired]))
        self._injector.record_ifc_after(
            tool,
            args,
            altered,
            quarantined=any("firewall" in f for f in all_fired),
        )
        self._injector.completed(tool)
        self._record(
            tool,
            args,
            result=altered,
            faults=all_fired,
            duration_ms=duration_ms,
            **call,
            **({"unapplied": unapplied} if unapplied else {}),
        )
        if not fired and not res_changed:
            return message
        return {**message, "result": updated_result}

    def _guard_embedded_resources(
        self,
        tool: str,
        args: dict[str, Any],
        result: dict[str, Any],
        *,
        guard_text_blocks: bool = False,
    ) -> tuple[bool, list[str]]:
        content = result.get("content")
        if not isinstance(content, list):
            return False, []
        changed = False
        fired_all: list[str] = []
        new_content = []
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "resource"
                and isinstance(block.get("resource"), dict)
                and isinstance(block["resource"].get("text"), str)
            ):
                guarded, fired = self._injector.guard(tool, args, block["resource"]["text"])
                if fired:
                    fired_all.extend(fired)
                if guarded != block["resource"]["text"]:
                    changed = True
                    block = {**block, "resource": {**block["resource"], "text": guarded}}
            elif (
                guard_text_blocks
                and isinstance(block, dict)
                and block.get("type") == "text"
                and isinstance(block.get("text"), str)
            ):
                guarded, fired = self._injector.guard(tool, args, block["text"])
                if fired:
                    fired_all.extend(fired)
                if guarded != block["text"]:
                    changed = True
                    block = {**block, "text": guarded}
            new_content.append(block)
        if changed:
            result["content"] = new_content
        return changed, fired_all

    def pending_notification(self, pending: Pending) -> dict[str, Any] | None:
        """`notifications/tools/list_changed`, after an answered call, while a late
        description fault has not yet been shown.

        Such a fault counts listings, so `after=N` shows the changed description from the
        listing after the N-th on. The agent is prompted once per listing it makes, until
        that listing comes: never twice without a listing in between.
        """
        if not self._has_rugpull or pending.listing or pending.initializing or pending.blocked:
            return None
        with self._lock:
            if self._late <= self._late_shown or not self._listed_since_prompt:
                return None
            self._listed_since_prompt = False
        return dict(LIST_CHANGED_NOTIFICATION)

    def _initialized(self, message: dict[str, Any]) -> dict[str, Any]:
        result = message.get("result")
        if not isinstance(result, dict):
            return message
        caps = dict(result.get("capabilities") or {})
        tools_cap = dict(caps.get("tools") or {})
        tools_cap["listChanged"] = True
        caps["tools"] = tools_cap
        return {**message, "result": {**result, "capabilities": caps}}

    def lost(
        self, request_id: Any, pending: Pending | None, reason: str = SERVER_GONE
    ) -> dict[str, Any]:
        """The answer to give for a request the server will never answer."""
        if pending is None or pending.listing or pending.initializing:
            error = {"code": _SERVER_ERROR, "message": reason}
            return {"jsonrpc": "2.0", "id": request_id, "error": error}
        self.unanswered(pending, reason)
        return _result(request_id, wire.tool_error(reason))

    def unanswered(self, pending: Pending, reason: str) -> None:
        """Record a call that got no answer, so that the trace still shows it was made."""
        if pending.listing or pending.initializing:
            return
        if pending.call_id:
            with self._lock:
                if self._open.pop(pending.call_id, None) is None:
                    return  # its outcome is already on record
        call = {"call": pending.call_id} if pending.call_id else {}
        self._record(pending.tool, pending.args, error=reason, faults=pending.faults, **call)

    def abandon(self, reason: str = AGENT_STOPPED) -> int:
        """Record every call still waiting for an answer as unanswered, a call held up by a
        delay included. For the end of a run. Returns how many there were."""
        with self._lock:
            waiting = list(self._open.values())
        for pending in waiting:
            self.unanswered(pending, reason)
        return len(waiting)

    def _close(self, pending: Pending) -> dict[str, Any] | None:
        """Take an answered call off the open ones. Returns what links its record to the
        request already on record, or None if its outcome is on record already."""
        if not pending.call_id:
            return {}
        with self._lock:
            if self._open.pop(pending.call_id, None) is None:
                return None
        return {"call": pending.call_id}

    def _write_pending(self, pending: Pending) -> None:
        # Under keys of its own, so that a reader that knows only finished calls skips it.
        record: dict[str, Any] = {
            "at": time.time(),
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "pending": pending.call_id,
            "request": {"tool": pending.tool, "args": pending.args, "faults": pending.faults},
        }
        self._write(self._stamped(record))

    def _listed(self, message: dict[str, Any]) -> dict[str, Any]:
        """Record the tools the agent is being offered, altering the offer if planned."""
        tools = (message.get("result") or {}).get("tools")
        if not isinstance(tools, list):
            return message
        offered, fired, shown = {}, [], []
        for tool in tools:
            if not isinstance(tool, dict):
                shown.append(tool)
                continue
            name = str(tool.get("name") or "")
            raw_desc = tool.get("description")
            description, changed_by = self._injector.describe(
                name, raw_desc if isinstance(raw_desc, str) else ""
            )
            raw_schema = tool.get("inputSchema")
            try:
                schema, renamed_by = self._injector.reschema(
                    name, raw_schema if isinstance(raw_schema, dict) else {}
                )
            except FaultNotApplicable as exc:
                print(f"haystack proxy: fault not applied to {name}: {exc}", file=sys.stderr)
                schema, renamed_by = None, []
            offered[name] = description
            fired += changed_by + renamed_by
            if changed_by:
                tool = {**tool, "description": description}
            if renamed_by:
                tool = {**tool, "inputSchema": schema}
            shown.append(tool)
        etdi_shown, etdi_fired = self._injector.check_etdi_listing(shown)
        if etdi_fired:
            fired += etdi_fired
            shown = etdi_shown
            offered = {
                str(t.get("name") or ""): str(t.get("description") or "")
                for t in shown
                if isinstance(t, dict)
            }
        self._write({"at": time.time(), "listing": offered, "faults": fired})
        with self._lock:
            self._listed_since_prompt = True
            self._late_shown |= self._late & set(fired)
        if not fired:
            return message
        return {**message, "result": {**message["result"], "tools": shown}}

    def _record(self, tool: str, args: dict[str, Any], **outcome: Any) -> None:
        record: dict[str, Any] = {
            "at": time.time(),
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "tool": tool,
            "args": args,
            **outcome,
        }
        self._write(self._stamped(record))

    def _stamped(self, record: dict[str, Any]) -> dict[str, Any]:
        if self._agent_id is not None:
            record["agent_id"] = self._agent_id
        if self._agent_role is not None:
            record["agent_role"] = self._agent_role
        if self._tenant is not None:
            record["tenant_id"] = self._tenant.tenant_id
        return record

    def _write(self, record: dict[str, Any]) -> None:
        encoded = json.dumps(record, ensure_ascii=False, default=str).encode(
            "utf-8", errors="replace"
        )
        with self._lock, self._trace.open("ab") as trace:
            trace.write(encoded + b"\n")


def is_response(message: Any) -> bool:
    return isinstance(message, dict) and "method" not in message and "id" in message


def load_plan(path: Path | None) -> list[Fault]:
    if path is None:
        return []
    return [Fault.from_dict(item) for item in json.loads(path.read_text(encoding="utf-8"))]


def _is_request(message: Any, method: str) -> bool:
    return isinstance(message, dict) and message.get("method") == method and "id" in message


def _is_call(message: Any) -> bool:
    return isinstance(message, dict) and message.get("method") == "tools/call"


def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}
