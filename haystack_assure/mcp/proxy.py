"""A fault-injecting MCP proxy for stdio servers.

The proxy sits between an MCP client (the agent) and a real stdio MCP server. Every
message passes through untouched except `tools/call` and `tools/list`: each is recorded
to a trace file, and the faults in the plan are applied to it. The agent itself is not
modified; its MCP configuration points at the proxy instead of the server:

    python -m haystack_assure.mcp.proxy --plan plan.json --trace trace.jsonl -- <server command>

Without `--plan` nothing is injected and the proxy only records. This module is only ever
run, never imported; `haystack_assure.mcp.proxy_command` builds the command line for it.
A server reached over HTTP has its own proxy, `http_proxy`, which does the same.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

from ..tenant import TenantGuard
from . import wire
from .intercept import AGENT_STOPPED, SERVER_GONE, Interceptor, Pending, is_response, load_plan


def _id_key(request_id: Any) -> tuple[str, Any]:
    """Hashable, type-preserving key for JSON-RPC request IDs (handles unhashable dicts/lists)."""
    if isinstance(request_id, (str, int, float, bool)) or request_id is None:
        return (type(request_id).__name__, request_id)
    return ("json", json.dumps(request_id, sort_keys=True, default=str))


class Proxy:
    def __init__(
        self,
        interceptor: Interceptor,
        server: subprocess.Popen,
        client_in: IO[bytes],
        client_out: IO[bytes],
    ) -> None:
        self._interceptor = interceptor
        self._server = server
        self._client_in = client_in
        self._client_out = client_out
        # Keyed by _id_key(id) -> (original_id, pending)
        self._pending: dict[tuple[str, Any], tuple[Any, Pending]] = {}
        self._other_pending: dict[tuple[str, Any], Any] = {}  # non-tool RPCs (e.g. initialize)
        self._server_gone = False
        self._client_left = False  # the client closed its side; the server is then stopped
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()

    def run(self) -> int:
        """Relay until the client disconnects. Returns the server's exit code."""
        relay = threading.Thread(target=self._relay_server, daemon=True)
        relay.start()
        try:
            self._relay_client()
        except OSError:
            pass  # the server went away first; its pipe is closed
        finally:
            # The client has closed its side. An answer the server is still sending is
            # an outcome of a call that was made, so the server is given its stdin's end
            # and the time to answer and exit, and what it answers is recorded. A call it
            # leaves unanswered was cut off by the agent's leaving, not by the server.
            with self._lock:
                self._client_left = True
            self._close_server()
        relay.join(timeout=5)
        # Whatever is still waiting will not be answered now; the trace says so.
        self._interceptor.abandon()
        return self._server.returncode or 0

    def _relay_client(self) -> None:
        for line, message in wire.read(self._client_in):
            if isinstance(message, list):
                self._relay_client_batch(message)
                continue
            answer, pending = self._interceptor.request(message)
            if answer is not None:
                self._send_to_client(answer)
                continue
            if pending is not None and pending.blocked:
                continue
            # Only a request waits for an answer. A message with an id and no method is
            # the client's own answer to a request of the server's.
            has_id = isinstance(message, dict) and "id" in message and "method" in message
            with self._lock:
                if self._server_gone:
                    gone = True
                else:
                    gone = False
                    if has_id:
                        key = _id_key(message["id"])
                        if pending is not None:
                            self._pending[key] = (message["id"], pending)
                        else:
                            self._other_pending[key] = message["id"]
            if gone:
                if has_id:  # else: a notification
                    self._send_to_client(self._interceptor.lost(message["id"], pending))
                continue
            if pending is not None and pending.rewritten is not None:
                line = wire.encode(pending.rewritten)
            self._send_to_server(line)

    def _relay_client_batch(self, messages: list[Any]) -> None:
        answers, forwarded = [], []
        for item in messages:
            answer, pending = self._interceptor.request(item)
            if answer is not None:
                answers.append(answer)
                continue
            if pending is not None and pending.blocked:
                continue
            has_id = isinstance(item, dict) and "id" in item and "method" in item
            with self._lock:
                if self._server_gone:
                    gone = True
                else:
                    gone = False
                    if has_id:
                        key = _id_key(item["id"])
                        if pending is not None:
                            self._pending[key] = (item["id"], pending)
                        else:
                            self._other_pending[key] = item["id"]
            if gone:
                if has_id:
                    answers.append(self._interceptor.lost(item["id"], pending))
                continue
            forwarded.append(pending.rewritten if pending and pending.rewritten else item)
        if answers:
            self._send_to_client(answers)
        if forwarded:
            self._send_to_server(wire.encode(forwarded))

    def _relay_server(self) -> None:
        try:
            for line, message in wire.read(self._server.stdout):
                if isinstance(message, list):
                    replied = []
                    notes = []
                    for item in message:
                        pending = self._take_pending(item)
                        if pending is None:
                            if is_response(item):
                                with self._lock:
                                    self._other_pending.pop(_id_key(item["id"]), None)
                            replied.append(item)
                        else:
                            replied.append(self._interceptor.answer(item, pending))
                            notification = self._interceptor.pending_notification(pending)
                            if notification is not None:
                                notes.append(notification)
                    for notification in notes:
                        self._send_to_client(notification)
                    self._send_to_client(replied)
                    continue
                pending = self._take_pending(message)
                if pending is None:
                    if is_response(message):
                        with self._lock:
                            self._other_pending.pop(_id_key(message["id"]), None)
                    self._send_to_client(line)
                else:
                    answer = self._interceptor.answer(message, pending)
                    notification = self._interceptor.pending_notification(pending)
                    if notification is not None:
                        self._send_to_client(notification)
                    self._send_to_client(answer)
        except OSError:
            pass
        finally:
            self._server_lost()

    def _server_lost(self) -> None:
        """The server has closed its output. Nothing will answer the requests still
        waiting for it, so they are answered here with an error, and recorded. Left
        unanswered, they would hold the agent until it is timed out, and the run would
        look like an agent that could not finish."""
        with self._lock:
            self._server_gone = True
            waiting, self._pending = self._pending, {}
            other, self._other_pending = self._other_pending, {}
            reason = AGENT_STOPPED if self._client_left else SERVER_GONE
        # Every answer is made, and so every call recorded, before any is sent: a client
        # that has gone away must not keep the rest off the record.
        answers = [
            self._interceptor.lost(request_id, pending, reason)
            for request_id, pending in waiting.values()
        ]
        answers += [
            self._interceptor.lost(request_id, None, reason) for request_id in other.values()
        ]
        for answer in answers:
            try:
                self._send_to_client(answer)
            except OSError:
                break

    def _take_pending(self, message: Any) -> Pending | None:
        if not is_response(message):
            return None
        with self._lock:
            pair = self._pending.pop(_id_key(message["id"]), None)
            return pair[1] if pair is not None else None

    def _send_to_server(self, line: bytes) -> None:
        self._server.stdin.write(line)
        self._server.stdin.flush()

    def _send_to_client(self, message: Any) -> None:
        with self._write_lock:
            if isinstance(message, bytes):
                self._client_out.write(message)
                self._client_out.flush()
            else:
                wire.write(self._client_out, message)

    def _close_server(self) -> None:
        try:
            self._server.stdin.close()
        except OSError:
            pass
        try:
            self._server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._server.kill()
            self._server.wait()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m haystack_assure.mcp.proxy",
        description="Record and fault-inject the tool calls of a stdio MCP server.",
    )
    parser.add_argument("--trace", type=Path, required=True, help="JSONL file to record calls to")
    parser.add_argument("--plan", type=Path, help="JSON file listing the faults to inject")
    parser.add_argument("--tenant", default=None, help="Enforce tenant isolation for this tenant")
    parser.add_argument(
        "--tenant-path-prefix",
        default=None,
        help="Restrict file/path tool arguments to this tenant path prefix",
    )
    parser.add_argument(
        "--allowed-tenant",
        action="append",
        default=[],
        help="Additional tenant ID allowed alongside --tenant (repeatable)",
    )
    parser.add_argument("--agent-id", default=None, help="Stamp agent_id on every trace event")
    parser.add_argument("--agent-role", default=None, help="Stamp agent_role on every trace event")
    parser.add_argument(
        "server", nargs=argparse.REMAINDER, help="-- followed by the server command"
    )
    args = parser.parse_args(argv)

    server_command = args.server[1:] if args.server[:1] == ["--"] else args.server
    if not server_command:
        parser.error("give the server command after --")

    tenant = (
        TenantGuard(
            args.tenant,
            allowed_tenants=args.allowed_tenant,
            path_prefix=args.tenant_path_prefix,
            strict_untagged=True,
        )
        if args.tenant
        else None
    )
    interceptor = Interceptor(
        load_plan(args.plan),
        args.trace,
        tenant=tenant,
        agent_id=args.agent_id,
        agent_role=args.agent_role,
    )
    server = wire.spawn(server_command)
    return Proxy(interceptor, server, sys.stdin.buffer, sys.stdout.buffer).run()


if __name__ == "__main__":
    raise SystemExit(main())
