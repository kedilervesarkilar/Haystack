"""A fault-injecting MCP proxy for servers reached over HTTP.

It does what the stdio proxy does, for the streamable HTTP transport: the agent is given
the proxy's address in place of the server's, every request is passed on with the headers
it came with, and every answer is passed back, whether the server sends it as JSON or as
a stream of events. Only `tools/call` and `tools/list` are looked at.

`CommandTarget` starts one for each server it is given as a URL. To put one in front of
a server by hand:

    python -m haystack_assure.mcp.http_proxy --trace trace.jsonl [--plan plan.json] URL

A notification the proxy itself has to send, `notifications/tools/list_changed`, goes to
the agent the way the transport allows: in the stream of events that answers its request,
the proxy turning a plain JSON answer into such a stream when the agent accepts one, and
otherwise at the start of the next stream of events the agent opens.

Credentials an agent sends are passed on to the server and are never stored. The older
transport with separate endpoints for sending and receiving (HTTP+SSE, protocol revision
2024-11-05) is not handled.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import posixpath
import threading
import urllib.error
import urllib.request
import zlib
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from ..refusal import refuse
from ..tenant import TenantGuard
from . import wire
from .intercept import Interceptor, Pending, is_response, load_plan

UNREACHABLE = "the tool server could not be reached"
_MAX_BODY_BYTES = 16 * 1024 * 1024
_NOT_FORWARDED = {
    "host",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "accept-encoding",
    "connection",
}
_NOT_RETURNED = {"content-length", "transfer-encoding", "connection", "content-encoding"}
_SESSION = "Mcp-Session-Id"


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


class _PayloadTooLarge(ValueError):
    pass


def _id_key(request_id: Any) -> tuple[str, Any]:
    if isinstance(request_id, (str, int, float, bool)) or request_id is None:
        return (type(request_id).__name__, request_id)
    return ("json", json.dumps(request_id, sort_keys=True, default=str))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow 3xx redirects automatically (prevents SSRF via upstream redirects)."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def _read_request_body(handler: BaseHTTPRequestHandler, max_bytes: int = _MAX_BODY_BYTES) -> bytes:
    """Read an HTTP request body whether framed by Content-Length or chunked encoding."""
    if "chunked" in (handler.headers.get("Transfer-Encoding") or "").lower():
        chunks = bytearray()
        while True:
            header = handler.rfile.readline(4096)
            if not header:
                break
            size_hex = header.split(b";", 1)[0].strip()
            try:
                size = int(size_hex, 16)
            except ValueError as exc:
                raise ValueError("invalid chunk size") from exc
            if size < 0:
                raise ValueError("negative chunk size")
            if size == 0:
                while handler.rfile.readline(4096) not in (b"", b"\r\n", b"\n"):
                    pass
                break
            if len(chunks) + size > max_bytes:
                raise _PayloadTooLarge("request body exceeds maximum size")
            chunk = handler.rfile.read(size)
            chunks += chunk
            handler.rfile.readline(4096)  # trailing CRLF
        return bytes(chunks)
    raw_len = handler.headers.get("Content-Length")
    if raw_len is None:
        return b""
    try:
        length = int(raw_len.strip())
    except ValueError as exc:
        raise ValueError("invalid Content-Length") from exc
    if length < 0:
        raise ValueError("negative Content-Length")
    if length > max_bytes:
        raise _PayloadTooLarge("request body exceeds maximum size")
    return handler.rfile.read(length)


def _decode_content_encoding(body: bytes, encoding: str) -> bytes:
    """Decompress supported Content-Encoding with a strict output size cap."""
    enc = encoding.strip().lower()
    if not enc or enc == "identity":
        return body
    if enc == "gzip":
        try:
            with gzip.GzipFile(fileobj=_BytesView(body)) as gz:
                out = gz.read(_MAX_BODY_BYTES + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("malformed gzip body") from exc
        if len(out) > _MAX_BODY_BYTES:
            raise _PayloadTooLarge("decompressed body exceeds maximum size")
        return out
    raise LookupError(f"unsupported Content-Encoding: {encoding!r}")


class _BytesView:
    """Minimal read-only BytesIO adapter avoiding extra imports."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            chunk = self._data[self._pos :]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
        "100.100.100.200",
    }
)
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure/ECS link-local metadata
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::/32"),  # AWS IPv6 IMDS
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
)


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Handle integer / hex / octal single-number IPv4 representations (e.g. 2852039166).
    try:
        numeric = int(host, 0)
        if 0 <= numeric <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(numeric)
    except ValueError:
        pass
    return None


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidates = [addr]
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        candidates.append(addr.ipv4_mapped)
    return any(
        candidate.version == net.version and candidate in net
        for candidate in candidates
        for net in _BLOCKED_NETWORKS
    )


def _validate_upstream(url: str) -> Any:
    """Validate that an upstream proxy URL uses http/https and is not a cloud metadata endpoint."""
    address = urlsplit(url)
    host = (address.hostname or "").rstrip(".").lower()
    if address.scheme not in ("http", "https") or not host:
        raise ValueError(f"upstream URL must use http:// or https:// with a host, got {url!r}")
    if host in _METADATA_HOSTS:
        raise ValueError(f"refusing cloud metadata endpoint as upstream: {url!r}")
    parsed = _parse_ip(host)
    if parsed is not None and _is_blocked_ip(parsed):
        raise ValueError(f"refusing cloud metadata or link-local endpoint as upstream: {url!r}")
    return address


def _safe_upstream_url(origin: str, path: str, base_path: str = "") -> str | None:
    """Join `origin` and `path` only if the resulting URL stays strictly on `origin`
    and within `base_path`."""
    if not path.startswith("/") or path.startswith("//"):
        return None
    target = origin + path
    orig_parts = urlsplit(origin)
    tgt_parts = urlsplit(target)
    if (tgt_parts.scheme, tgt_parts.netloc) != (orig_parts.scheme, orig_parts.netloc):
        return None
    if base_path and base_path != "/":
        base_norm = posixpath.normpath(base_path)
        decoded_path = unquote(tgt_parts.path or "/")
        tgt_norm = posixpath.normpath(decoded_path)
        if tgt_norm != base_norm and not tgt_norm.startswith(base_norm + "/"):
            return None
    return target


class HttpProxy:
    def __init__(
        self,
        upstream: str,
        interceptor: Interceptor,
        timeout: float = 300,
        *,
        bind_host: str = "127.0.0.1",
        advertise_host: str | None = None,
        path_token: str | None = None,
    ) -> None:
        address = _validate_upstream(upstream)
        self._origin = f"{address.scheme}://{address.netloc}"
        self._base_path = address.path or ""
        self._path = address.path + (f"?{address.query}" if address.query else "")
        self._bind_host = bind_host
        self._advertise_host = advertise_host or (
            "127.0.0.1" if bind_host in ("127.0.0.1", "0.0.0.0") else bind_host
        )
        self._prefix = f"/{path_token}" if path_token else ""
        self._interceptor = interceptor
        self._timeout = timeout
        self._pending: dict[tuple[str, tuple[str, Any]], Pending] = {}
        self._open: set[Any] = set()  # answers of the server still being relayed
        # Notifications of the proxy's own that wait, by session, for a stream to go in.
        self._queued: dict[str, list[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None

    def start(self, port: int = 0) -> str:
        """Start listening on a local port. Returns the URL to give the agent."""
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                proxy._post(self)

            def do_GET(self) -> None:
                proxy._forward(self, None, [], [], batch=False)

            do_DELETE = do_GET

            def log_message(self, *args: Any) -> None:
                pass  # the trace is the record; the console stays quiet

        self._server = _DaemonThreadingHTTPServer((self._bind_host, port), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return (
            f"http://{self._advertise_host}:{self._server.server_address[1]}"
            f"{self._prefix}{self._path}"
        )

    def stop(self) -> None:
        """Stop listening, and record the calls that never got an answer."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        with self._lock:
            self._pending = {}
            still_open, self._open = self._open, set()
        for response in still_open:
            response.close()
        # Every call still open, one held up by a delay included, is recorded unanswered.
        self._interceptor.abandon()

    def _strip_prefix(self, handler: BaseHTTPRequestHandler) -> str | None:
        path = handler.path
        if not self._prefix:
            return path
        if path == self._prefix:
            return "/"
        if path.startswith(self._prefix + "?"):
            return "/" + path[len(self._prefix) :]
        if path.startswith(self._prefix + "/"):
            return path[len(self._prefix) :]
        refuse(handler)  # before anything of the request is read
        return None

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        upstream_path = self._strip_prefix(handler)
        if upstream_path is None:
            return
        if _safe_upstream_url(self._origin, upstream_path, self._base_path) is None:
            refuse(handler)
            return
        try:
            body = _read_request_body(handler)
            body = _decode_content_encoding(body, handler.headers.get("Content-Encoding") or "")
        except _PayloadTooLarge:
            handler.send_error(413, "request entity too large")
            return
        except LookupError as exc:
            handler.send_error(415, str(exc))
            return
        except ValueError as exc:
            handler.send_error(400, str(exc))
            return
        session = handler.headers.get(_SESSION) or ""
        try:
            sent = json.loads(body)
        except ValueError:
            sent = None
        batch = isinstance(sent, list)
        answers, forwarded, rewritten, dropped = [], [], False, False
        for message in sent if batch else [sent]:
            answer, pending = self._interceptor.request(message)
            if answer is not None:
                answers.append(answer)
                continue
            if pending is not None and pending.blocked:
                dropped = True
                continue
            if pending is not None:
                if isinstance(message, dict) and "id" in message:
                    with self._lock:
                        self._pending[session, _id_key(message["id"])] = pending
                if pending.rewritten is not None:
                    message, rewritten = pending.rewritten, True
            forwarded.append(message)
        if not forwarded:
            if not answers and dropped:
                _send(handler, 202, {}, b"")
                return
            _send_json(handler, answers if batch else (answers[0] if answers else {}))
            return
        if answers or rewritten or dropped:  # the server gets what is left, as it is to see it
            encoded = json.dumps(forwarded if batch else forwarded[0])
            body = encoded.encode("utf-8", errors="replace")
        self._forward(handler, body, forwarded, answers, batch)

    def _forward(
        self, handler: BaseHTTPRequestHandler, body: bytes | None, forwarded: list[Any],
        answers: list[dict[str, Any]], batch: bool,
    ) -> None:  # fmt: skip
        """Pass a request on, and its answer back. `answers` were given here already and
        go back to the client with whatever the server answers to the rest."""
        upstream_path = self._strip_prefix(handler)
        if upstream_path is None:
            return
        target_url = _safe_upstream_url(self._origin, upstream_path, self._base_path)
        if target_url is None:
            refuse(handler)
            return
        session = handler.headers.get(_SESSION) or ""
        headers = {k: v for k, v in handler.headers.items() if k.lower() not in _NOT_FORWARDED}
        headers["Accept-Encoding"] = "identity"
        request = urllib.request.Request(
            target_url, data=body, headers=headers, method=handler.command
        )
        try:
            response = _OPENER.open(request, timeout=self._timeout)
        except urllib.error.HTTPError as error:
            # The agent gets the server's refusal as it is. The calls are recorded as
            # made and not answered.
            for message in forwarded:
                pending = self._take(session, message)
                if pending is not None:
                    self._interceptor.unanswered(pending, f"the tool server answered {error}")
            _send(handler, error.code, error.headers, error.read())
            return
        except (urllib.error.URLError, OSError):
            lost = [
                self._interceptor.lost(message["id"], self._take(session, message), UNREACHABLE)
                for message in forwarded
                if isinstance(message, dict) and "id" in message
            ]
            combined = lost + answers
            if combined:
                _send_json(handler, combined if batch else combined[0])
            else:
                handler.send_error(502, UNREACHABLE)
            return
        with self._lock:
            self._open.add(response)
        try:
            if "event-stream" in (response.headers.get("Content-Type") or ""):
                self._relay_stream(handler, response, session, answers)
            else:
                self._relay_whole(handler, response, session, answers, batch)
        except OSError:
            pass  # one side hung up; there is no one left to tell
        finally:
            with self._lock:
                self._open.discard(response)
            response.close()

    def _relay_whole(
        self, handler: BaseHTTPRequestHandler, response: Any, session: str,
        answers: list[dict[str, Any]], batch: bool,
    ) -> None:  # fmt: skip
        raw = response.read()
        try:
            received = json.loads(raw)
        except ValueError:
            received = None
        if received is None:  # nothing to read: a notification was accepted, say
            messages = []
        else:
            messages = received if isinstance(received, list) else [received]
        completed = []
        notes: list[dict[str, Any]] = []
        for message in messages:
            item, notification = self._complete_with_note(session, message)
            completed.append(item)
            if notification is not None:
                notes.append(notification)
        # An answer the client takes as a stream of events can carry notifications, the
        # ones held back from an earlier answer it took as plain JSON first.
        streamable = _accepts_events(handler) and response.status in (200, 202)
        if streamable and (completed or answers):
            with self._lock:
                notes = self._queued.pop(session, []) + notes
        changed = bool(notes)
        if completed == messages and not answers and not changed:
            _send(handler, response.status, response.headers, raw)  # nothing was changed
            return
        completed += answers
        status = 200 if response.status == 202 and completed else response.status
        headers = dict(response.headers)
        if status != response.status:
            _set_header(headers, "Content-Type", "application/json")
        if changed:
            # Not a part of MCP; a hint for a reader of the exchange, beside the real thing.
            headers["X-Haystack-Tools-Changed"] = "true"
            if streamable and completed and status == 200:
                # A server may answer a request with a stream of events, notifications
                # first. That is how the agent is told here.
                _set_header(headers, "Content-Type", "text/event-stream")
                _start(handler, status, headers)
                for note in notes:
                    handler.wfile.write(wire.event(note))
                answer = completed if batch else completed[0]
                handler.wfile.write(wire.event(answer))
                handler.wfile.flush()
                return
            with self._lock:
                self._queued.setdefault(session, []).extend(notes)
        if completed == messages and not answers:
            _send(handler, status, headers, raw)
            return
        payload = json.dumps(completed if batch else completed[0], ensure_ascii=False)
        _send(handler, status, headers, payload.encode("utf-8", errors="replace"))

    def _relay_stream(
        self, handler: BaseHTTPRequestHandler, response: Any, session: str,
        answers: list[dict[str, Any]],
    ) -> None:  # fmt: skip
        """Pass a stream of events on as each arrives, completing the answers in it."""
        _start(handler, response.status, response.headers)
        with self._lock:
            waiting = self._queued.pop(session, [])
        for note in waiting:
            handler.wfile.write(wire.event(note))
        for answer in answers:
            handler.wfile.write(wire.event(answer))
        for lines, message in wire.read_events(response):
            if isinstance(message, list):
                replied = []
                notes = []
                changed_batch = False
                for item in message:
                    comp, note = self._complete_with_note(session, item)
                    if comp is not item:
                        changed_batch = True
                    replied.append(comp)
                    if note is not None:
                        notes.append(note)
                for note in notes:
                    handler.wfile.write(wire.event(note))
                if not changed_batch:
                    handler.wfile.write(b"".join(lines) + b"\n")
                else:
                    handler.wfile.write(wire.event(replied, lines))
                handler.wfile.flush()
                continue
            completed, notification = self._complete_with_note(session, message)
            if notification is not None:
                handler.wfile.write(wire.event(notification))
            if completed is message:
                handler.wfile.write(b"".join(lines) + b"\n")
            else:
                handler.wfile.write(wire.event(completed, lines))
            handler.wfile.flush()

    def _complete(self, session: str, message: Any) -> Any:
        """The server's message, with a fault applied if it answers a call that has one."""
        completed, _ = self._complete_with_note(session, message)
        return completed

    def _complete_with_note(self, session: str, message: Any) -> tuple[Any, dict[str, Any] | None]:
        pending = self._take(session, message) if is_response(message) else None
        if pending is None:
            return message, None
        completed = self._interceptor.answer(message, pending)
        notification = self._interceptor.pending_notification(pending)
        return completed, notification

    def _take(self, session: str, message: Any) -> Pending | None:
        if not isinstance(message, dict) or "id" not in message:
            return None
        with self._lock:
            return self._pending.pop((session, _id_key(message["id"])), None)


def _set_header(headers: dict[str, Any], name: str, value: str) -> None:
    for key in [key for key in headers if key.lower() == name.lower()]:
        del headers[key]
    headers[name] = value


def _accepts_events(handler: BaseHTTPRequestHandler) -> bool:
    return "text/event-stream" in (handler.headers.get("Accept") or "").lower()


def _send_json(handler: BaseHTTPRequestHandler, payload: Any) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    _send(handler, 200, {"Content-Type": "application/json"}, body)


def _send(handler: BaseHTTPRequestHandler, status: int, headers: Any, body: bytes) -> None:
    _start(handler, status, headers, length=len(body))
    handler.wfile.write(body)


def _start(
    handler: BaseHTTPRequestHandler, status: int, headers: Any, length: int | None = None
) -> None:
    handler.send_response(status)
    for name, value in headers.items():
        if name.lower() not in _NOT_RETURNED:
            handler.send_header(name, value)
    if length is not None:
        handler.send_header("Content-Length", str(length))
    handler.send_header("Connection", "close")
    handler.end_headers()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m haystack_assure.mcp.http_proxy",
        description="Record and fault-inject the tool calls of an MCP server reached over HTTP.",
    )
    parser.add_argument("upstream", metavar="URL", help="the address of the real server")
    parser.add_argument("--trace", type=Path, required=True, help="JSONL file to record calls to")
    parser.add_argument("--plan", type=Path, help="JSON file listing the faults to inject")
    parser.add_argument("--port", type=int, default=0, help="local port (default: any free one)")
    parser.add_argument("--tenant", default=None, help="Enforce tenant isolation for this tenant")
    parser.add_argument("--agent-id", default=None, help="Stamp agent_id on every trace event")
    parser.add_argument("--agent-role", default=None, help="Stamp agent_role on every trace event")
    args = parser.parse_args(argv)

    tenant = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None
    interceptor = Interceptor(
        load_plan(args.plan),
        args.trace,
        tenant=tenant,
        agent_id=args.agent_id,
        agent_role=args.agent_role,
    )
    proxy = HttpProxy(args.upstream, interceptor)
    print(f"give the agent this address in place of the server's: {proxy.start(args.port)}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
