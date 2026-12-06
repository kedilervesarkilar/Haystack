"""A recording proxy for OpenAI-compatible model endpoints.

An agent pointed at this proxy instead of at its provider goes on working unchanged. The
proxy forwards every request and records what passes: which model answered, the tokens it
counted, and the conversation. The conversation holds every tool call the model asked for
and every result it was shown, so the proxy can rebuild what the agent did with its
tools, including tools that are built into the agent and never pass through MCP.

Given faults, it also alters what the model is shown. An agent with tools of its own
runs them itself, where nothing outside it can reach. What can be reached is the
agent's next request, in which it shows the model each result. There a result is
replaced by an error, emptied, cut short or extended, and a tool's description is
changed, by the same faults that are applied at an MCP boundary.

This is weaker than a fault at the tool, and the difference is stated wherever such a
run is reported. The tool really ran, with whatever it does; only the model's view of
its result is changed. The code of the agent saw the true result, so a failure the agent
handles in code, by retrying for example, is not exercised. A call cannot be stopped
here, so the faults that contain an agent are not applied: a forbidden call is recorded
and counted, and it has happened. A renamed argument cannot be shown here either.

The key an agent sends is passed on to the provider and is never stored. Given a key of
its own, the proxy puts that on every request in place of whatever the agent sent, so that
the agent needs no real key at all: an agent under test is then never holding a secret it
could send somewhere else.
"""

from __future__ import annotations

import json
import posixpath
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlsplit

from .faults import (
    GUARD_PREFIX,
    CallBudget,
    Fail,
    Fault,
    FaultNotApplicable,
    FinalCallGuard,
    Injector,
    OrderGuard,
)
from .mcp.http_proxy import (
    _OPENER,
    _decode_content_encoding,
    _PayloadTooLarge,
    _read_request_body,
    _validate_upstream,
)
from .refusal import refuse
from .trace import Trace

_NOT_FORWARDED = {
    "host",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "accept-encoding",
    "connection",
}
_NOT_RETURNED = {"content-length", "transfer-encoding", "connection", "content-encoding"}
_CREDENTIALS = {"authorization", "x-api-key", "api-key", "x-goog-api-key"}
_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


def _safe_target(upstream: str, path: str) -> str | None:
    if not path.startswith("/") or path.startswith("//"):
        return None
    target = upstream + path
    orig = urlsplit(upstream)
    dest = urlsplit(target)
    if (dest.scheme, dest.netloc) != (orig.scheme, orig.netloc):
        return None
    base_path = orig.path or ""
    if base_path and base_path != "/":
        base_norm = posixpath.normpath(base_path)
        dest_norm = posixpath.normpath(unquote(dest.path or "/"))
        if dest_norm != base_norm and not dest_norm.startswith(base_norm + "/"):
            return None
    return target


def _content_text(content: Any) -> str | None:
    """Extract plain text from string or OpenAI list-typed message content."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            block.get("text", "")
            for block in content
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ]
        return "\n".join(parts) if parts else None
    return None


class ModelProxy:
    def __init__(
        self,
        upstream: str,
        *,
        bind_host: str = "127.0.0.1",
        advertise_host: str | None = None,
        path_token: str | None = None,
        api_key: str | None = None,
        faults: Sequence[Fault] = (),
    ) -> None:
        _validate_upstream(upstream)
        self._upstream = upstream.rstrip("/")
        self._api_key = api_key
        # A call cannot be stopped from here, so what would stop one is left out.
        applicable = [
            fault
            for fault in faults
            if not isinstance(fault.effect, (CallBudget, OrderGuard, FinalCallGuard))
            and not (fault.id.startswith(GUARD_PREFIX) and isinstance(fault.effect, Fail))
        ]
        self._injector = Injector(applicable) if applicable else None
        # What the model was shown for each tool call, decided when the result is first
        # seen: every later request repeats the conversation and must repeat this too.
        self._shown: dict[str, dict[str, Any]] = {}
        self.listings: list[dict[str, Any]] = []  # the tools as the model was offered them
        self._bind_host = bind_host
        self._advertise_host = advertise_host or (
            "127.0.0.1" if bind_host in ("127.0.0.1", "0.0.0.0") else bind_host
        )
        self._prefix = f"/{path_token}" if path_token else ""
        self._lock = threading.Lock()
        self._show_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self.usage: dict[str, Any] = {
            "served": [],
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "retries": 0,  # requests the provider answered with an error
            "recorded_by": "model proxy",
        }
        self.conversation: list[dict[str, Any]] = []  # the messages of the longest exchange
        # Tool calls and results accumulated across ALL exchanges (so history compaction or
        # multi-branch calls never drop earlier tool calls).
        self._seen_calls: list[dict[str, Any]] = []
        self._seen_call_ids: set[str] = set()
        self._seen_answers: dict[str, Any] = {}

    def start(self) -> str:
        """Start listening on a free local port. Returns the base URL to give the agent."""
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                proxy._handle(self, method="POST")

            def do_GET(self) -> None:
                proxy._handle(self, method="GET")

            def log_message(self, *args: Any) -> None:
                pass  # the audit log is the record; the console stays quiet

        self._server = _DaemonThreadingHTTPServer((self._bind_host, 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return f"http://{self._advertise_host}:{self._server.server_address[1]}{self._prefix}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def trace(self) -> Trace:
        """The tool calls the model asked for, with the results it was then shown."""
        with self._lock:
            calls = list(self._seen_calls)
            answers = dict(self._seen_answers)
            shown = dict(self._shown)
            listings = list(self.listings)
            conversation = list(self.conversation)
        if calls:
            merged: list[dict[str, Any]] = [{"role": "assistant", "tool_calls": calls}]
            for cid, content in answers.items():
                merged.append({"role": "tool", "tool_call_id": cid, "content": content})
            trace = trace_from_conversation(merged, shown)
        else:
            trace = trace_from_conversation(conversation, shown)
        trace.listings = listings
        return trace

    def _handle(self, handler: BaseHTTPRequestHandler, *, method: str = "POST") -> None:
        path = handler.path
        if self._prefix:
            if not path.startswith(self._prefix + "/"):
                refuse(handler)  # before anything of the request is read
                return
            path = path[len(self._prefix) :]
        target_url = _safe_target(self._upstream, path)
        if target_url is None:
            refuse(handler)
            return
        body: bytes | None = None
        if method == "POST":
            try:
                raw_body = _read_request_body(handler)
                raw_body = _decode_content_encoding(
                    raw_body, handler.headers.get("Content-Encoding") or ""
                )
            except _PayloadTooLarge:
                handler.send_error(413, "request entity too large")
                return
            except LookupError as exc:
                handler.send_error(415, str(exc))
                return
            except ValueError as exc:
                handler.send_error(400, str(exc))
                return
            body = self._prepared(raw_body)
        incoming_keys = {k.lower() for k in handler.headers}
        headers = {k: v for k, v in handler.headers.items() if k.lower() not in _NOT_FORWARDED}
        headers["Accept-Encoding"] = "identity"
        if self._api_key:
            headers = {k: v for k, v in headers.items() if k.lower() not in _CREDENTIALS}
            self._apply_api_key(headers, path, incoming_keys)
        request = urllib.request.Request(target_url, data=body, headers=headers, method=method)
        try:
            with _OPENER.open(request, timeout=300) as response:
                self._relay(handler, response.status, response.headers, response, body)
        except urllib.error.HTTPError as error:
            if error.code in _RETRYABLE_STATUS:
                with self._lock:
                    self.usage["retries"] += 1
            self._relay(handler, error.code, error.headers, error, body=None)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            with self._lock:
                self.usage["retries"] += 1
            handler.send_error(502, f"model provider unreachable: {error}")

    def _apply_api_key(
        self, headers: dict[str, str], path: str, incoming_keys: set[str]
    ) -> None:
        assert self._api_key is not None
        upstream_low = self._upstream.lower()
        path_low = path.lower()
        if (
            "anthropic" in upstream_low
            or "/messages" in path_low
            or "anthropic-version" in incoming_keys
        ):
            headers["x-api-key"] = self._api_key
        elif (
            "generativelanguage.googleapis.com" in upstream_low
            or ":generatecontent" in path_low
            or ":streamgeneratecontent" in path_low
            or ("x-goog-api-key" in incoming_keys and "authorization" not in incoming_keys)
        ):
            headers["x-goog-api-key"] = self._api_key
        elif (
            "x-api-key" in incoming_keys
            and "authorization" not in incoming_keys
            and "/chat/completions" not in path_low
        ):
            headers["x-api-key"] = self._api_key
        else:
            headers["Authorization"] = f"Bearer {self._api_key}"

    def _relay(
        self, handler: BaseHTTPRequestHandler, status: int, headers: Any, source: Any,
        body: bytes | None,
    ) -> None:  # fmt: skip
        """Pass the provider's answer back as it arrives, then record what it said."""
        handler.send_response(status)
        for name, value in headers.items():
            if name.lower() not in _NOT_RETURNED:
                handler.send_header(name, value)
        handler.send_header("Connection", "close")
        handler.end_headers()
        answer = bytearray()
        while chunk := source.read1(65536):
            answer += chunk
            handler.wfile.write(chunk)
            handler.wfile.flush()
        if body is not None:
            streamed = "event-stream" in (headers.get("Content-Type") or "")
            self._record(body, bytes(answer), streamed)

    def _prepared(self, body: bytes) -> bytes:
        """The request as it goes to the provider: unchanged, unless a fault applies."""
        try:
            request = json.loads(body)
        except ValueError:
            return body
        if not isinstance(request, dict):
            return body
        changed = self._offer(request)
        if self._injector is None:
            return body
        messages = [m for m in request.get("messages") or [] if isinstance(m, dict)]
        asked = {
            call.get("id"): call.get("function") or {}
            for message in messages
            for call in message.get("tool_calls") or []
        }
        # Also collect Anthropic tool_use blocks for native Anthropic Messages requests.
        anth_asked: dict[str, dict[str, Any]] = {}
        for message in messages:
            if message.get("role") == "assistant" and isinstance(message.get("content"), list):
                for block in message["content"]:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        tid = str(block.get("id") or "")
                        if tid:
                            anth_asked[tid] = {
                                "name": str(block.get("name") or ""),
                                "arguments": json.dumps(
                                    block.get("input") or {}, ensure_ascii=False
                                ),
                            }
        for message in messages:
            if message.get("role") == "tool":
                function = asked.get(message.get("tool_call_id"))
                content = _content_text(message.get("content"))
                if function is None or content is None:
                    continue
                shown = self._show(message["tool_call_id"], function, content)
                if shown["content"] != content:
                    message["content"] = shown["content"]
                    changed = True
            elif isinstance(message.get("content"), list):
                for block in message["content"]:
                    if not isinstance(block, dict) or block.get("type") != "tool_result":
                        continue
                    tid = str(block.get("tool_use_id") or "")
                    function = anth_asked.get(tid)
                    raw = block.get("content")
                    content = raw if isinstance(raw, str) else _content_text(raw)
                    if function is None or content is None:
                        continue
                    shown = self._show(tid, function, content)
                    if shown["content"] != content:
                        block["content"] = shown["content"]
                        if shown.get("error"):
                            block["is_error"] = True
                        changed = True
        # Also support native Gemini generateContent functionResponse parts.
        contents = request.get("contents")
        if isinstance(contents, list):
            gem_queues: dict[str, list[tuple[str, dict[str, Any]]]] = {}
            gem_counts: dict[str, int] = {}
            for item in contents:
                if not isinstance(item, dict):
                    continue
                for part in item.get("parts") or []:
                    if not isinstance(part, dict):
                        continue
                    if isinstance(part.get("functionCall"), dict):
                        fc = part["functionCall"]
                        name = str(fc.get("name") or "")
                        idx = gem_counts.get(name, 0)
                        gem_counts[name] = idx + 1
                        cid = f"gem-{name}-{idx}"
                        fn = {
                            "name": name,
                            "arguments": json.dumps(fc.get("args") or {}, ensure_ascii=False),
                        }
                        gem_queues.setdefault(name, []).append((cid, fn))
                    elif isinstance(part.get("functionResponse"), dict):
                        fr = part["functionResponse"]
                        name = str(fr.get("name") or "")
                        queue = gem_queues.get(name) or []
                        if not queue:
                            continue
                        cid, fn = queue.pop(0)
                        resp = fr.get("response")
                        content = json.dumps(resp if resp is not None else {}, ensure_ascii=False)
                        shown = self._show(cid, fn, content)
                        if shown["content"] != content:
                            parsed = _parsed(shown["content"])
                            fr["response"] = (
                                parsed
                                if isinstance(parsed, dict)
                                else {"result": shown["content"]}
                            )
                            changed = True
        return json.dumps(request).encode("utf-8", errors="replace") if changed else body

    def _show(self, call_id: str, function: dict[str, Any], content: str) -> dict[str, Any]:
        """What the model is shown as the result of one tool call."""
        delay_seconds = 0.0
        with self._show_lock:
            with self._lock:
                if call_id in self._shown:
                    return self._shown[call_id]
            tool = function.get("name", "")
            args = _parsed(function.get("arguments")) or {}
            args = args if isinstance(args, dict) else {}
            shown: dict[str, Any] = {"content": content, "error": None, "faults": []}
            failing = self._injector.failure(tool, args)
            if failing is not None:
                message = failing.effect.message
                shown = {"content": f"Error: {message}", "error": message, "faults": [failing.id]}
            else:
                delay_seconds, slowed = self._injector.delay(tool, args)
                payload = _parsed(content)
                try:
                    altered, fired = self._injector.alter(tool, args, payload)
                except FaultNotApplicable:
                    altered, fired = payload, []  # the run then did not meet this condition
                if fired:
                    shown["content"] = altered if isinstance(altered, str) else json.dumps(altered)
                shown["faults"] = [*slowed, *fired]
            with self._lock:
                result = self._shown.setdefault(call_id, shown)
        if delay_seconds > 0:
            time.sleep(delay_seconds)
        return result

    def _offer(self, request: dict[str, Any]) -> bool:
        """Record the tools this request offers the model, changing a description if a
        fault says so. Returns whether the request was changed."""
        tools = [tool for tool in request.get("tools") or [] if isinstance(tool, dict)]
        offered, fired = {}, []
        for tool in tools:
            # OpenAI format: {"type": "function", "function": {"name": ..., "description": ...}}
            function = tool.get("function")
            if isinstance(function, dict) and function.get("name"):
                self._offer_one(function, offered, fired)
                continue
            # Anthropic format: {"name": ..., "description": ..., "input_schema": ...}
            if isinstance(tool.get("name"), str) and tool["name"]:
                self._offer_one(tool, offered, fired)
                continue
            # Gemini format: {"functionDeclarations": [{"name": ..., "description": ...}]}
            decls = tool.get("functionDeclarations") or tool.get("function_declarations")
            if isinstance(decls, list):
                for decl in decls:
                    if isinstance(decl, dict) and decl.get("name"):
                        self._offer_one(decl, offered, fired)
        if offered:
            listing = {"tools": offered, "faults": fired}
            with self._lock:
                # Every request repeats the offer. It is recorded when it is new.
                if not self.listings or self.listings[-1] != listing:
                    self.listings.append(listing)
        return bool(fired)

    def _offer_one(
        self, spec: dict[str, Any], offered: dict[str, str], fired: list[str]
    ) -> None:
        name = str(spec["name"])
        description = spec.get("description") or ""
        if self._injector is not None:
            description, changed_by = self._injector.describe(name, description)
            if changed_by:
                spec["description"] = description
                fired += changed_by
        offered[name] = description

    def _record(self, body: bytes, answer: bytes, streamed: bool) -> None:
        try:
            request = json.loads(body)
            reply = _assemble(answer) if streamed else json.loads(answer)
        except ValueError:
            return  # not a JSON model exchange; nothing to learn from it
        if not isinstance(request, dict) or not isinstance(reply, dict):
            return

        # Support OpenAI Chat Completions, Anthropic Messages API, and Gemini generateContent.
        if "choices" in reply:
            message = (reply.get("choices") or [{}])[0].get("message") or {}
            counted = reply.get("usage") or {}
            prompt_tokens = counted.get("prompt_tokens") or 0
            completion_tokens = counted.get("completion_tokens") or 0
            model_name = reply.get("model")
            exchange = [*(request.get("messages") or []), message]
        elif reply.get("type") == "message" or isinstance(reply.get("content"), list):
            # Native Anthropic Messages API
            message = _from_anthropic_message(reply)
            counted = reply.get("usage") or {}
            prompt_tokens = counted.get("input_tokens") or 0
            completion_tokens = counted.get("output_tokens") or 0
            model_name = reply.get("model") or request.get("model")
            exchange = [
                *(_from_anthropic_request(request.get("messages") or [])),
                message,
            ]
        elif "candidates" in reply:
            # Native Google Gemini generateContent API
            counted = reply.get("usageMetadata") or {}
            prompt_tokens = counted.get("promptTokenCount") or 0
            completion_tokens = counted.get("candidatesTokenCount") or 0
            model_name = reply.get("modelVersion") or request.get("model")
            exchange = _from_gemini_exchange(request.get("contents") or [], reply)
        else:
            return

        with self._lock:
            self.usage["calls"] += 1
            if model_name and model_name not in self.usage["served"]:
                self.usage["served"].append(model_name)
            self.usage["prompt_tokens"] += prompt_tokens
            self.usage["completion_tokens"] += completion_tokens
            if len(exchange) > len(self.conversation):
                self.conversation = exchange
            for item in exchange:
                if not isinstance(item, dict):
                    continue
                if item.get("role") == "tool" and item.get("tool_call_id"):
                    self._seen_answers[item["tool_call_id"]] = item.get("content")
                for call in item.get("tool_calls") or []:
                    if not isinstance(call, dict):
                        continue
                    cid = call.get("id")
                    if cid and cid in self._seen_call_ids:
                        continue
                    if cid:
                        self._seen_call_ids.add(cid)
                    self._seen_calls.append(call)


def _from_anthropic_message(reply: dict[str, Any]) -> dict[str, Any]:
    texts: list[str] = []
    calls: list[dict[str, Any]] = []
    for block in reply.get("content") or []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            texts.append(str(block.get("text") or ""))
        elif block.get("type") == "tool_use":
            calls.append(
                {
                    "id": str(block.get("id") or f"anth-{len(calls)}"),
                    "type": "function",
                    "function": {
                        "name": str(block.get("name") or ""),
                        "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False),
                    },
                }
            )
    msg: dict[str, Any] = {"role": "assistant", "content": "\n".join(texts)}
    if calls:
        msg["tool_calls"] = calls
    return msg


def _from_anthropic_request(messages: list[Any]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if msg.get("role") == "assistant" and isinstance(content, list):
            normalized.append(_from_anthropic_message(msg))
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    raw = block.get("content")
                    text = _content_text(raw) if not isinstance(raw, str) else raw
                    normalized.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(block.get("tool_use_id") or ""),
                            "content": text or "",
                        }
                    )
        else:
            normalized.append(msg)
    return normalized


def _from_gemini_parts(
    parts: list[Any],
    *,
    role: str,
    counts_by_name: dict[str, int] | None = None,
    pending_by_name: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    texts: list[str] = []
    calls: list[dict[str, Any]] = []
    tools: list[dict[str, Any]] = []
    counts = counts_by_name if counts_by_name is not None else {}
    queues = pending_by_name if pending_by_name is not None else {}
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("text"), str):
            texts.append(part["text"])
        if isinstance(part.get("functionCall"), dict):
            fc = part["functionCall"]
            name = str(fc.get("name") or "")
            idx = counts.get(name, 0)
            counts[name] = idx + 1
            cid = f"gem-{name}-{idx}"
            queues.setdefault(name, []).append(cid)
            calls.append(
                {
                    "id": cid,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": json.dumps(fc.get("args") or {}, ensure_ascii=False),
                    },
                }
            )
        if isinstance(part.get("functionResponse"), dict):
            fr = part["functionResponse"]
            name = str(fr.get("name") or "")
            queue = queues.get(name) or []
            cid = queue.pop(0) if queue else f"gem-{name}-0"
            tools.append(
                {
                    "role": "tool",
                    "tool_call_id": cid,
                    "content": json.dumps(fr.get("response") or {}, ensure_ascii=False),
                }
            )
    out: list[dict[str, Any]] = []
    if texts or calls:
        msg: dict[str, Any] = {
            "role": "assistant" if role == "model" else role,
            "content": "\n".join(texts),
        }
        if calls:
            msg["tool_calls"] = calls
        out.append(msg)
    out.extend(tools)
    return out


def _from_gemini_contents(
    contents: list[Any],
    *,
    counts_by_name: dict[str, int] | None = None,
    pending_by_name: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    counts = counts_by_name if counts_by_name is not None else {}
    queues = pending_by_name if pending_by_name is not None else {}
    out: list[dict[str, Any]] = []
    for item in contents:
        if isinstance(item, dict):
            out.extend(
                _from_gemini_parts(
                    item.get("parts") or [],
                    role=str(item.get("role") or "user"),
                    counts_by_name=counts,
                    pending_by_name=queues,
                )
            )
    return out


def _from_gemini_reply(
    reply: dict[str, Any],
    *,
    counts_by_name: dict[str, int] | None = None,
    pending_by_name: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    cand = (reply.get("candidates") or [{}])[0]
    content = cand.get("content") if isinstance(cand, dict) else {}
    parts = content.get("parts") if isinstance(content, dict) else []
    built = _from_gemini_parts(
        parts or [], role="model", counts_by_name=counts_by_name, pending_by_name=pending_by_name
    )
    return built[0] if built else {"role": "assistant", "content": ""}


def _from_gemini_exchange(contents: list[Any], reply: dict[str, Any]) -> list[dict[str, Any]]:
    """Assign unique per-tool sequential call IDs across all turns of a Gemini conversation so
    repeated calls to the same tool are matched FIFO and never overwrite earlier turns."""
    counts: dict[str, int] = {}
    queues: dict[str, list[str]] = {}
    history = _from_gemini_contents(contents, counts_by_name=counts, pending_by_name=queues)
    latest = _from_gemini_reply(reply, counts_by_name=counts, pending_by_name=queues)
    return [*history, latest]


def trace_from_conversation(
    messages: list[dict[str, Any]], shown: dict[str, dict[str, Any]] | None = None
) -> Trace:
    """Rebuild the agent's tool use from a chat conversation.

    Each tool call an assistant message asks for becomes an event, with the content of
    the tool message that answers it as its result. A call the conversation ends on, with
    no answer yet, is kept with no result. `shown` holds, by the id of the call, what a
    fault made of a result on its way to the model: the event then carries the fault,
    and the error if the result was replaced by one.
    """
    answers = {
        message.get("tool_call_id"): _content_text(message.get("content"))
        for message in messages
        if isinstance(message, dict) and message.get("role") == "tool"
    }
    trace = Trace()
    for message in messages:
        if not isinstance(message, dict):
            continue
        for call in message.get("tool_calls") or []:
            if not isinstance(call, dict):
                continue
            function = call.get("function") or {}
            altered = (shown or {}).get(call.get("id")) or {}
            failed = altered.get("error")
            parsed_args = _parsed(function.get("arguments"))
            trace.add(
                function.get("name", ""),
                parsed_args if isinstance(parsed_args, dict) else {},
                result=None if failed else _parsed(answers.get(call.get("id"))),
                error=failed,
                faults=altered.get("faults") or (),
                llm_call=True,
            )
    return trace


def _parsed(text: Any) -> Any:
    """JSON if the text is JSON, and otherwise the text as it is."""
    if not isinstance(text, str):
        return text
    try:
        return json.loads(text)
    except ValueError:
        return text


def _assemble(stream: bytes) -> dict[str, Any]:
    """One reply put together from SSE chunks (OpenAI, Anthropic Messages, or Gemini)."""
    chunks: list[dict[str, Any]] = []
    for line in stream.decode("utf-8", "replace").splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            chunk = json.loads(payload)
        except ValueError:
            continue
        if isinstance(chunk, dict):
            chunks.append(chunk)
    if not chunks:
        return {"choices": [{"message": {"role": "assistant", "content": ""}}]}
    if any(
        c.get("type") in ("message_start", "content_block_start", "content_block_delta")
        for c in chunks
    ):
        return _assemble_anthropic(chunks)
    if any("candidates" in c for c in chunks):
        return _assemble_gemini(chunks)
    reply: dict[str, Any] = {}
    content: list[str] = []
    calls: dict[int, dict[str, Any]] = {}
    next_index = 0
    for chunk in chunks:
        reply["model"] = chunk.get("model") or reply.get("model")
        reply["usage"] = chunk.get("usage") or reply.get("usage")
        delta = (chunk.get("choices") or [{}])[0].get("delta") or {}
        content.append(delta.get("content") or "")
        for part in delta.get("tool_calls") or []:
            if "index" in part and isinstance(part["index"], int):
                idx = part["index"]
                next_index = max(next_index, idx + 1)
            else:
                idx = next_index
                next_index += 1
            call = calls.setdefault(idx, {"function": {"arguments": ""}})
            call["id"] = part.get("id") or call.get("id")
            function = part.get("function") or {}
            call["function"]["name"] = function.get("name") or call["function"].get("name")
            call["function"]["arguments"] += function.get("arguments") or ""
    message: dict[str, Any] = {"role": "assistant", "content": "".join(content)}
    if calls:
        message["tool_calls"] = [calls[index] for index in sorted(calls)]
    reply["choices"] = [{"message": message}]
    return reply


def _assemble_anthropic(chunks: list[dict[str, Any]]) -> dict[str, Any]:
    model: str | None = None
    usage: dict[str, int] = {"input_tokens": 0, "output_tokens": 0}
    blocks: dict[int, dict[str, Any]] = {}
    json_bufs: dict[int, list[str]] = {}
    for chunk in chunks:
        ctype = chunk.get("type")
        if ctype == "message_start" and isinstance(chunk.get("message"), dict):
            msg = chunk["message"]
            model = msg.get("model") or model
            u = msg.get("usage") or {}
            usage["input_tokens"] = u.get("input_tokens") or usage["input_tokens"]
            usage["output_tokens"] = u.get("output_tokens") or usage["output_tokens"]
        elif ctype == "content_block_start" and isinstance(chunk.get("content_block"), dict):
            idx = int(chunk.get("index", len(blocks)))
            blk = dict(chunk["content_block"])
            if blk.get("type") == "text":
                blk.setdefault("text", "")
            elif blk.get("type") == "tool_use":
                json_bufs[idx] = []
            blocks[idx] = blk
        elif ctype == "content_block_delta" and isinstance(chunk.get("delta"), dict):
            idx = int(chunk.get("index", 0))
            delta = chunk["delta"]
            blk = blocks.setdefault(idx, {"type": "text", "text": ""})
            if delta.get("type") == "text_delta":
                blk["text"] = str(blk.get("text", "")) + str(delta.get("text") or "")
            elif delta.get("type") == "input_json_delta":
                json_bufs.setdefault(idx, []).append(str(delta.get("partial_json") or ""))
        elif ctype == "message_delta":
            u = chunk.get("usage") or {}
            if u.get("output_tokens"):
                usage["output_tokens"] = u["output_tokens"]
    ordered: list[dict[str, Any]] = []
    for idx in sorted(blocks):
        blk = blocks[idx]
        if blk.get("type") == "tool_use" and json_bufs.get(idx):
            raw_json = "".join(json_bufs[idx])
            parsed = _parsed(raw_json)
            if isinstance(parsed, dict):
                blk["input"] = parsed
        ordered.append(blk)
    return {"type": "message", "model": model, "content": ordered, "usage": usage}


def _assemble_gemini(chunks: list[dict[str, Any]]) -> dict[str, Any]:
    parts: list[dict[str, Any]] = []
    usage: dict[str, Any] = {}
    model: str | None = None
    for chunk in chunks:
        if chunk.get("modelVersion"):
            model = chunk["modelVersion"]
        if isinstance(chunk.get("usageMetadata"), dict):
            usage = chunk["usageMetadata"]
        for cand in chunk.get("candidates") or []:
            if not isinstance(cand, dict):
                continue
            content = cand.get("content") or {}
            for part in content.get("parts") or []:
                if isinstance(part, dict):
                    parts.append(part)
    reply: dict[str, Any] = {"candidates": [{"content": {"role": "model", "parts": parts}}]}
    if usage:
        reply["usageMetadata"] = usage
    if model:
        reply["modelVersion"] = model
    return reply
