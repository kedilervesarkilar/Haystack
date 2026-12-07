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

Every request repeats the conversation so far, so one call is seen many times. A call is
known by its content, not by the id the agent gave it: the text its conversation opens
with, the tool, the arguments, and how many identical calls came before it there. Calls
of conversations that open differently are never confused, and an empty or repeated id
neither merges two calls nor counts one twice. Two conversations that open with the same
text and make the same call at the same point are told apart by the results their
agents send; with the same result as well, they are recorded as one call.

The key an agent sends is passed on to the provider and is never stored. Given a key of
its own, the proxy puts that on every request in place of whatever the agent sent, so that
the agent needs no real key at all: an agent under test is then never holding a secret it
could send somewhere else.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import posixpath
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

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
from .llm import _is_local_url, _key_may_travel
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
_MAX_RECORDED_RESPONSE_BYTES = 32 * 1024 * 1024
_FORBIDDEN_KEYED_SEGMENTS = (
    "/files",
    "/batches",
    "/fine_tuning",
    "/images",
    "/audio",
    "/uploads",
    "/assistants",
    "/threads",
    "/vector_stores",
    "/organization",
    "/billing",
    "/user/balance",
)


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


def _safe_target(upstream: str, path: str, *, strip_placeholder_key: bool = False) -> str | None:
    if not path.startswith("/") or path.startswith("//"):
        return None
    orig = urlsplit(upstream)
    req = urlsplit(path)
    base_path = (orig.path or "").rstrip("/")
    joined_path = (base_path + req.path) if req.path else (base_path or "/")
    req_params = parse_qsl(req.query, keep_blank_values=True)
    if strip_placeholder_key:
        req_params = [
            (k, v) for k, v in req_params if not (k.lower() == "key" and v == "held-by-the-harness")
        ]
    orig_params = parse_qsl(orig.query, keep_blank_values=True)
    merged_query = urlencode([*orig_params, *req_params]) if (orig_params or req_params) else ""
    target = urlunsplit((orig.scheme, orig.netloc, joined_path, merged_query, ""))
    dest = urlsplit(target)
    if (dest.scheme, dest.netloc) != (orig.scheme, orig.netloc):
        return None
    if base_path and base_path != "/":
        base_norm = posixpath.normpath(base_path)
        dest_norm = posixpath.normpath(unquote(dest.path or "/"))
        if dest_norm != base_norm and not dest_norm.startswith(base_norm + "/"):
            return None
    return target


def _allowed_keyed_path(path: str) -> bool:
    """Block non-inference management/billing endpoints when the proxy injects a real API key."""
    clean = posixpath.normpath(unquote(urlsplit(path).path or "/")).lower()
    return not any(
        clean == seg or clean.startswith(seg + "/") or f"{seg}/" in clean or clean.endswith(seg)
        for seg in _FORBIDDEN_KEYED_SEGMENTS
    )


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


@dataclass
class _Slot:
    """One tool call of a conversation, with its result if the request carries one."""

    name: str
    args: dict[str, Any]
    call_id: str = ""  # as the agent sent it; it may be empty or used again
    content: str | None = None  # the result as the agent sends it to the model
    put: Callable[[dict[str, Any]], None] | None = None  # puts a shown result in its place
    key: str = ""


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _entry(slot: _Slot, digest: str | None) -> dict[str, Any]:
    content = slot.content if digest is not None else None
    return {"key": slot.key, "name": slot.name, "args": slot.args, "digest": digest,
            "content": content}  # fmt: skip


def _arguments(raw: Any) -> dict[str, Any]:
    parsed = _parsed(raw)
    return parsed if isinstance(parsed, dict) else {}


def _keyed(opening: str, slots: list[_Slot]) -> list[_Slot]:
    """Give each call of one conversation its key: the text the conversation opens with,
    the tool, its arguments, and how many calls of that tool with those arguments came
    before it in the conversation.

    Ids are not used. Agents send empty ids or the same id every turn, and Gemini sends
    none; a key never depends on another conversation, nor on unrelated calls that a
    compacted history has dropped.
    """
    conversation = _digest(opening)
    counted: dict[tuple[str, str], int] = {}
    for slot in slots:
        canonical = json.dumps(
            slot.args, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
        )
        position = counted.get((slot.name, canonical), 0)
        counted[(slot.name, canonical)] = position + 1
        slot.key = _digest(json.dumps([conversation, slot.name, canonical, position]))
    return slots


def _conversation(request: dict[str, Any]) -> tuple[str, list[_Slot]]:
    """The text a request's conversation opens with, and its tool calls in order, each
    with the result the request carries for it. OpenAI, Anthropic or Gemini."""
    contents = request.get("contents")
    if isinstance(contents, list):
        return _gemini_conversation(request, contents)
    messages = request.get("messages")
    return _chat_conversation(request, messages if isinstance(messages, list) else [])


def _chat_conversation(request: dict[str, Any], messages: list[Any]) -> tuple[str, list[_Slot]]:
    """OpenAI chat completions, and Anthropic Messages with its content blocks."""
    opening = [_system_text(request.get("system"))]
    slots: list[_Slot] = []
    waiting: list[_Slot] = []
    begun = False
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "")
        content = message.get("content")
        begun = begun or role == "assistant"
        if not begun:
            opening.append(f"{role}: {_content_text(content) or ''}")
            continue
        if role == "assistant":
            calls = [_slot_from_call(call) for call in message.get("tool_calls") or []]
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    given = block.get("input")
                    args = given if isinstance(given, dict) else {}
                    calls.append(
                        _Slot(str(block.get("name") or ""), args, str(block.get("id") or ""))
                    )
            for slot in calls:
                if slot is not None:
                    slots.append(slot)
                    waiting.append(slot)
        elif role == "tool":
            name = message.get("name")
            slot = _take(waiting, str(message.get("tool_call_id") or ""), name)
            text = _content_text(content)
            if slot is not None and text is not None:
                slot.content, slot.put = text, functools.partial(_put_chat, message)
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict) or block.get("type") != "tool_result":
                    continue
                slot = _take(waiting, str(block.get("tool_use_id") or ""), None)
                raw = block.get("content")
                text = raw if isinstance(raw, str) else _content_text(raw)
                if slot is not None and text is not None:
                    slot.content, slot.put = text, functools.partial(_put_anthropic, block)
    return "\n".join(opening), slots


def _gemini_conversation(request: dict[str, Any], contents: list[Any]) -> tuple[str, list[_Slot]]:
    system = request.get("systemInstruction") or request.get("system_instruction")
    opening = [_gemini_text(system)]
    slots: list[_Slot] = []
    waiting: list[_Slot] = []
    begun = False
    for item in contents:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "user")
        begun = begun or role == "model"
        if not begun:
            opening.append(f"{role}: {_gemini_text(item)}")
            continue
        for part in item.get("parts") or []:
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("functionCall"), dict):
                asked = part["functionCall"]
                given = asked.get("args")
                args = given if isinstance(given, dict) else {}
                slot = _Slot(str(asked.get("name") or ""), args, str(asked.get("id") or ""))
                slots.append(slot)
                waiting.append(slot)
            elif isinstance(part.get("functionResponse"), dict):
                answer = part["functionResponse"]
                name = str(answer.get("name") or "")
                slot = _take(waiting, str(answer.get("id") or ""), name)
                if slot is None:
                    continue
                response = answer.get("response")
                shown = response if response is not None else {}
                slot.content = json.dumps(shown, ensure_ascii=False)
                slot.put = functools.partial(_put_gemini, answer)
    return "\n".join(opening), slots


def _take(waiting: list[_Slot], call_id: str, name: Any) -> _Slot | None:
    """The waiting call a result answers, taken off the waiting ones: the first with its
    id; with no usable id, the first of the tool it names, else the first waiting."""
    found = None
    if call_id:
        found = next((i for i, slot in enumerate(waiting) if slot.call_id == call_id), None)
        if found is None and any(slot.call_id for slot in waiting):
            return None  # it answers a call the conversation no longer holds
    if found is None and name:
        found = next((i for i, slot in enumerate(waiting) if slot.name == name), None)
    if found is None and waiting:
        found = 0
    return waiting.pop(found) if found is not None else None


def _slot_from_call(call: Any) -> _Slot | None:
    """A call in the OpenAI form, `{"id", "function": {"name", "arguments"}}`."""
    if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
        return None
    function = call["function"]
    name = str(function.get("name") or "")
    return _Slot(name, _arguments(function.get("arguments")), str(call.get("id") or ""))


def _system_text(system: Any) -> str:
    if isinstance(system, str):
        return system
    return _content_text(system) or ""


def _gemini_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    parts = content.get("parts") if isinstance(content, dict) else None
    texts = [
        part["text"]
        for part in parts or []
        if isinstance(part, dict) and isinstance(part.get("text"), str)
    ]
    return "\n".join(texts)


def _put_chat(message: dict[str, Any], shown: dict[str, Any]) -> None:
    message["content"] = shown["content"]


def _put_anthropic(block: dict[str, Any], shown: dict[str, Any]) -> None:
    block["content"] = shown["content"]
    if shown.get("error"):
        block["is_error"] = True


def _put_gemini(answer: dict[str, Any], shown: dict[str, Any]) -> None:
    parsed = _parsed(shown["content"])
    answer["response"] = parsed if isinstance(parsed, dict) else {"result": shown["content"]}


def _is_gemini_stream(reply: Any) -> bool:
    return isinstance(reply, list) and any(
        isinstance(chunk, dict) and "candidates" in chunk for chunk in reply
    )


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
        if api_key and not (
            _key_may_travel(upstream)
            or (os.environ.get("HAYSTACK_ALLOW_LAN_HTTP_KEY") == "1" and _is_local_url(upstream))
        ):
            # The key is the harness's; it goes only over HTTPS or to this machine.
            raise ValueError(
                f"the model key is sent only over https or to this machine, and {upstream} "
                "is neither"
            )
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
        # Keyed by the call's content key and a digest of the result the agent sent, so a
        # result is never shown in place of another call's.
        self._shown: dict[tuple[str, str], dict[str, Any]] = {}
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
        # Every tool call seen in any exchange, once, in the order first seen; so history
        # compaction or a second conversation never drops a call or counts one twice.
        self._calls: list[dict[str, Any]] = []
        self._calls_by_key: dict[str, list[int]] = {}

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
            calls = [dict(call) for call in self._calls]
            shown = dict(self._shown)
            listings = list(self.listings)
        trace = Trace()
        for call in calls:
            digest = call["digest"]
            decided = shown.get((call["key"], digest)) if digest is not None else None
            failed = decided.get("error") if decided else None
            content = decided["content"] if decided else call["content"]
            trace.add(
                call["name"],
                dict(call["args"]),
                result=None if failed or digest is None else _parsed(content),
                error=failed,
                faults=(decided or {}).get("faults") or (),
                llm_call=True,
                unapplied=(decided or {}).get("unapplied") or (),
                # When its result reached the model, or when it was asked for: puts a hybrid
                # agent's built-in calls in order with the calls recorded over MCP.
                timestamp=call.get("answered_at") or call.get("asked_at"),
            )
        trace.listings = listings
        return trace

    def _note_call(self, slot: _Slot) -> None:
        """Put a call on record the first time it is seen, and its result when it comes.
        Call under `self._lock`."""
        indices = self._calls_by_key.setdefault(slot.key, [])
        entries = [self._calls[index] for index in indices]
        if slot.content is None:
            if not entries:
                indices.append(len(self._calls))
                self._calls.append({**_entry(slot, None), "asked_at": _now()})
            return
        digest = _digest(slot.content)
        if any(entry["digest"] == digest for entry in entries):
            return
        waiting = next((entry for entry in entries if entry["digest"] is None), None)
        if waiting is not None:
            waiting["digest"], waiting["content"] = digest, slot.content
            waiting["answered_at"] = _now()
            return
        # The same call in the same place with another result: a call of its own, made
        # in a conversation that began as this one did.
        indices.append(len(self._calls))
        self._calls.append({**_entry(slot, digest), "asked_at": _now(), "answered_at": _now()})

    def _handle(self, handler: BaseHTTPRequestHandler, *, method: str = "POST") -> None:
        path = handler.path
        if self._prefix:
            expected = self._prefix + "/"
            if len(path) < len(expected) or not hmac.compare_digest(
                path[: len(expected)], expected
            ):
                refuse(handler)  # before anything of the request is read
                return
            path = path[len(self._prefix) :]
        if self._api_key and not _allowed_keyed_path(path):
            refuse(handler)
            return
        target_url = _safe_target(self._upstream, path, strip_placeholder_key=bool(self._api_key))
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
            with error:
                if error.code in _RETRYABLE_STATUS:
                    with self._lock:
                        self.usage["retries"] += 1
                self._relay(handler, error.code, error.headers, error, body=None)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            with self._lock:
                self.usage["retries"] += 1
            handler.send_error(502, f"model provider unreachable: {error}")

    def _apply_api_key(self, headers: dict[str, str], path: str, incoming_keys: set[str]) -> None:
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
            (
                "generativelanguage.googleapis.com" in upstream_low
                and "/openai" not in upstream_low
                and "/openai/" not in path_low
            )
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
        truncated = False
        while chunk := source.read1(65536):
            if not truncated:
                if len(answer) + len(chunk) <= _MAX_RECORDED_RESPONSE_BYTES:
                    answer += chunk
                else:
                    truncated = True
            handler.wfile.write(chunk)
            handler.wfile.flush()
        if body is not None and not truncated:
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
        slots = _keyed(*_conversation(request))
        for slot in slots:
            if slot.content is None or slot.put is None:
                with self._lock:
                    self._note_call(slot)
                continue
            shown = self._show(slot)
            if shown["content"] != slot.content:
                slot.put(shown)
                changed = True
        return json.dumps(request).encode("utf-8", errors="replace") if changed else body

    def _show(self, slot: _Slot) -> dict[str, Any]:
        """What the model is shown as the result of one tool call, decided the first time
        that result is seen and the same every time the conversation repeats it."""
        assert slot.content is not None
        content = slot.content
        mark = (slot.key, _digest(content))
        delay_seconds = 0.0
        with self._show_lock:
            with self._lock:
                self._note_call(slot)
                if mark in self._shown:
                    return self._shown[mark]
            shown: dict[str, Any] = {"content": content, "error": None, "faults": []}
            failing = self._injector.failure(slot.name, slot.args) if self._injector else None
            if failing is not None:
                message = failing.effect.message
                shown = {"content": f"Error: {message}", "error": message, "faults": [failing.id]}
            elif self._injector is not None:
                delay_seconds, slowed = self._injector.delay(slot.name, slot.args)
                payload = _parsed(content)
                try:
                    altered, fired = self._injector.alter(slot.name, slot.args, payload)
                except FaultNotApplicable as exc:
                    altered, fired = payload, []  # the run then did not meet this condition
                    shown["unapplied"] = [{"fault": exc.fault_id or "", "reason": str(exc)}]
                if fired:
                    shown["content"] = altered if isinstance(altered, str) else json.dumps(altered)
                shown["faults"] = [*slowed, *fired]
                # The agent ran this tool itself and its result reached the model.
                self._injector.completed(slot.name)
            with self._lock:
                result = self._shown.setdefault(mark, shown)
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

    def _offer_one(self, spec: dict[str, Any], offered: dict[str, str], fired: list[str]) -> None:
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
        if _is_gemini_stream(reply):
            # Gemini streams as a JSON array of replies unless asked for server-sent events.
            reply = _assemble_gemini([chunk for chunk in reply if isinstance(chunk, dict)])
        if not isinstance(request, dict) or not isinstance(reply, dict):
            return

        # Support OpenAI Chat Completions, Anthropic Messages API, and Gemini generateContent.
        if "choices" in reply:
            raw_choices = reply.get("choices")
            first_choice = (
                raw_choices[0]
                if isinstance(raw_choices, list)
                and raw_choices
                and isinstance(raw_choices[0], dict)
                else {}
            )
            message = first_choice.get("message") or {}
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

        # The calls the model asks for now continue the conversation of the request: keyed
        # the same way, they are the calls whose results later requests will carry.
        root, asked = _conversation(request)
        answered = exchange[-1] if exchange and isinstance(exchange[-1], dict) else {}
        new = [_slot_from_call(call) for call in answered.get("tool_calls") or []]
        slots = _keyed(root, [*asked, *(slot for slot in new if slot is not None)])
        with self._lock:
            self.usage["calls"] += 1
            if model_name and model_name not in self.usage["served"]:
                self.usage["served"].append(model_name)
            self.usage["prompt_tokens"] += prompt_tokens
            self.usage["completion_tokens"] += completion_tokens
            if len(exchange) > len(self.conversation):
                self.conversation = exchange
            for slot in slots[len(asked) :]:
                self._note_call(slot)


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


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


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
                unapplied=altered.get("unapplied") or (),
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
        raw_choices = chunk.get("choices")
        first_choice = (
            raw_choices[0]
            if isinstance(raw_choices, list) and raw_choices and isinstance(raw_choices[0], dict)
            else {}
        )
        delta = first_choice.get("delta") or {}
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
