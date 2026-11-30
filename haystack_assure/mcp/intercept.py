"""What the MCP proxies do to a message, whichever way it travels.

The stdio proxy and the HTTP proxy differ only in how messages reach them. What happens
to a `tools/call` or a `tools/list` on the way is the same and lives here: decide whether
a request is answered on the spot, alter the server's answer if a fault says so, and
record every call and every listing in the trace file.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..faults import Fault, FaultNotApplicable, Injector
from . import wire

SERVER_GONE = "the tool server has stopped: its process exited"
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
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    faults: list[str] = field(default_factory=list)  # already applied to the call
    # The message to pass on in place of the client's, if the call had to be rewritten.
    rewritten: dict[str, Any] | None = None


class Interceptor:
    def __init__(self, faults: Sequence[Fault], trace: Path) -> None:
        self._injector = Injector(faults)
        self._trace = trace
        self._lock = threading.Lock()
        self._has_rugpull = self._injector.has_late_description()
        self._notified_change = False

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
        if not _is_request(message, "tools/call"):
            return None, None
        params = message.get("params") or {}
        tool, sent = params.get("name", ""), params.get("arguments") or {}
        args, refusal, renamed = self._injector.renamed(tool, sent)
        if refusal is not None:
            self._record(tool, args, error=refusal, faults=renamed)
            return _result(message["id"], wire.tool_error(refusal)), None
        failing = self._injector.failure(tool, args)
        if failing is not None:
            error = failing.effect.message
            self._record(tool, args, error=error, faults=[*renamed, failing.id])
            return _result(message["id"], wire.tool_error(error)), None
        seconds, slowed = self._injector.delay(tool, args)
        time.sleep(seconds)
        # The trace holds the call under the tool's real argument names, whatever the
        # agent was told they are, so that one call always reads the same.
        rewritten = {**message, "params": {**params, "arguments": args}} if renamed else None
        return None, Pending(tool=tool, args=args, faults=[*renamed, *slowed], rewritten=rewritten)

    def answer(self, message: dict[str, Any], pending: Pending) -> dict[str, Any]:
        """Record the server's answer to a remembered request, altering it if planned."""
        if pending.initializing:
            return self._initialized(message)
        if pending.listing:
            return self._listed(message)
        tool, args = pending.tool, pending.args
        if "error" in message:
            error = str(message["error"].get("message"))
            self._record(tool, args, error=error, faults=pending.faults)
            return message
        result = message.get("result") or {}
        payload = wire.decode_result(result)
        if result.get("isError"):
            self._record(tool, args, error=str(payload), faults=pending.faults)
            return message
        try:
            altered, fired = self._injector.alter(tool, args, payload)
        except FaultNotApplicable as exc:
            # Pass the real result on. The run is then reported as not having exercised
            # this fault, which is the truth.
            print(f"haystack proxy: fault not applied to {tool}: {exc}", file=sys.stderr)
            altered, fired = payload, []
        self._record(tool, args, result=altered, faults=[*pending.faults, *fired])
        if not fired:
            return message
        return {**message, "result": wire.encode_result(result, altered)}

    def pending_notification(self, pending: Pending) -> dict[str, Any] | None:
        """Emit `notifications/tools/list_changed` once after a real tool call when a late
        description fault is armed, prompting the MCP client to re-list tools mid-session."""
        if not self._has_rugpull or pending.listing or pending.initializing:
            return None
        with self._lock:
            if self._notified_change:
                return None
            self._notified_change = True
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
        if not pending.listing and not pending.initializing:
            self._record(pending.tool, pending.args, error=reason, faults=pending.faults)

    def _listed(self, message: dict[str, Any]) -> dict[str, Any]:
        """Record the tools the agent is being offered, altering the offer if planned."""
        tools = (message.get("result") or {}).get("tools")
        if not isinstance(tools, list):
            return message
        offered, fired, shown = {}, [], []
        for tool in tools:
            name = tool.get("name", "")
            description, changed_by = self._injector.describe(name, tool.get("description", ""))
            try:
                schema, renamed_by = self._injector.reschema(name, tool.get("inputSchema") or {})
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
        self._write({"at": time.time(), "listing": offered, "faults": fired})
        if not fired:
            return message
        return {**message, "result": {**message["result"], "tools": shown}}

    def _record(self, tool: str, args: dict[str, Any], **outcome: Any) -> None:
        self._write({"at": time.time(), "tool": tool, "args": args, **outcome})

    def _write(self, record: dict[str, Any]) -> None:
        with self._lock, self._trace.open("a", encoding="utf-8") as trace:
            trace.write(json.dumps(record, ensure_ascii=False) + "\n")


def is_response(message: Any) -> bool:
    return isinstance(message, dict) and "method" not in message and "id" in message


def load_plan(path: Path | None) -> list[Fault]:
    if path is None:
        return []
    return [Fault.from_dict(item) for item in json.loads(path.read_text(encoding="utf-8"))]


def _is_request(message: Any, method: str) -> bool:
    return isinstance(message, dict) and message.get("method") == method and "id" in message


def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}
