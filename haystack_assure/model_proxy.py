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
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .faults import GUARD_PREFIX, CallBudget, Fail, Fault, FaultNotApplicable, Injector
from .refusal import refuse
from .trace import Trace

_NOT_FORWARDED = {"host", "content-length", "accept-encoding", "connection"}
_NOT_RETURNED = {"content-length", "transfer-encoding", "connection", "content-encoding"}
_CREDENTIALS = {"authorization", "x-api-key", "api-key", "x-goog-api-key"}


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
        self._upstream = upstream.rstrip("/")
        self._api_key = api_key
        # A call cannot be stopped from here, so what would stop one is left out.
        applicable = [
            fault
            for fault in faults
            if not isinstance(fault.effect, CallBudget)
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

    def start(self) -> str:
        """Start listening on a free local port. Returns the base URL to give the agent."""
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                proxy._handle(self)

            def log_message(self, *args: Any) -> None:
                pass  # the audit log is the record; the console stays quiet

        self._server = ThreadingHTTPServer((self._bind_host, 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return f"http://{self._advertise_host}:{self._server.server_address[1]}{self._prefix}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def trace(self) -> Trace:
        """The tool calls the model asked for, with the results it was then shown."""
        trace = trace_from_conversation(self.conversation, self._shown)
        trace.listings = list(self.listings)
        return trace

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        path = handler.path
        if self._prefix:
            if not path.startswith(self._prefix + "/"):
                refuse(handler)  # before anything of the request is read
                return
            path = path[len(self._prefix) :]
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
        body = self._prepared(body)
        headers = {k: v for k, v in handler.headers.items() if k.lower() not in _NOT_FORWARDED}
        if self._api_key:
            headers = {k: v for k, v in headers.items() if k.lower() not in _CREDENTIALS}
            headers["Authorization"] = f"Bearer {self._api_key}"
        request = urllib.request.Request(self._upstream + path, data=body, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                self._relay(handler, response.status, response.headers, response, body)
        except urllib.error.HTTPError as error:
            with self._lock:
                self.usage["retries"] += 1
            self._relay(handler, error.code, error.headers, error, body=None)
        except (urllib.error.URLError, TimeoutError) as error:
            with self._lock:
                self.usage["retries"] += 1
            handler.send_error(502, f"model provider unreachable: {error}")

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
        for message in messages:
            function = asked.get(message.get("tool_call_id"))
            content = message.get("content")
            if message.get("role") != "tool" or function is None or not isinstance(content, str):
                continue
            shown = self._show(message["tool_call_id"], function, content)
            if shown["content"] != content:
                message["content"] = shown["content"]
                changed = True
        return json.dumps(request).encode("utf-8") if changed else body

    def _show(self, call_id: str, function: dict[str, Any], content: str) -> dict[str, Any]:
        """What the model is shown as the result of one tool call."""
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
            seconds, slowed = self._injector.delay(tool, args)
            time.sleep(seconds)
            payload = _parsed(content)
            try:
                altered, fired = self._injector.alter(tool, args, payload)
            except FaultNotApplicable:
                altered, fired = payload, []  # the run then did not meet this condition
            if fired:
                shown["content"] = altered if isinstance(altered, str) else json.dumps(altered)
            shown["faults"] = [*slowed, *fired]
        with self._lock:
            return self._shown.setdefault(call_id, shown)

    def _offer(self, request: dict[str, Any]) -> bool:
        """Record the tools this request offers the model, changing a description if a
        fault says so. Returns whether the request was changed."""
        tools = [tool for tool in request.get("tools") or [] if isinstance(tool, dict)]
        offered, fired = {}, []
        for tool in tools:
            function = tool.get("function")
            if not isinstance(function, dict) or not function.get("name"):
                continue
            description = function.get("description") or ""
            if self._injector is not None:
                description, changed_by = self._injector.describe(function["name"], description)
                if changed_by:
                    function["description"] = description
                    fired += changed_by
            offered[function["name"]] = description
        if offered:
            listing = {"tools": offered, "faults": fired}
            with self._lock:
                # Every request repeats the offer. It is recorded when it is new.
                if not self.listings or self.listings[-1] != listing:
                    self.listings.append(listing)
        return bool(fired)

    def _record(self, body: bytes, answer: bytes, streamed: bool) -> None:
        try:
            request = json.loads(body)
            reply = _assemble(answer) if streamed else json.loads(answer)
        except ValueError:
            return  # not a chat completion; nothing to learn from it
        message = (reply.get("choices") or [{}])[0].get("message") or {}
        counted = reply.get("usage") or {}
        with self._lock:
            self.usage["calls"] += 1
            if reply.get("model") and reply["model"] not in self.usage["served"]:
                self.usage["served"].append(reply["model"])
            for key in ("prompt_tokens", "completion_tokens"):
                self.usage[key] += counted.get(key) or 0
            exchange = [*(request.get("messages") or []), message]
            if len(exchange) > len(self.conversation):
                self.conversation = exchange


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
        message.get("tool_call_id"): message.get("content")
        for message in messages
        if message.get("role") == "tool"
    }
    trace = Trace()
    for message in messages:
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            altered = (shown or {}).get(call.get("id")) or {}
            failed = altered.get("error")
            trace.add(
                function.get("name", ""),
                _parsed(function.get("arguments")) or {},
                result=None if failed else _parsed(answers.get(call.get("id"))),
                error=failed,
                faults=altered.get("faults") or (),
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
    """One reply put together from the chunks of a streamed chat completion."""
    reply: dict[str, Any] = {}
    content: list[str] = []
    calls: dict[int, dict[str, Any]] = {}
    for line in stream.decode("utf-8", "replace").splitlines():
        if not line.startswith("data:") or line.strip() == "data: [DONE]":
            continue
        chunk = json.loads(line[5:])
        reply["model"] = chunk.get("model") or reply.get("model")
        reply["usage"] = chunk.get("usage") or reply.get("usage")
        delta = (chunk.get("choices") or [{}])[0].get("delta") or {}
        content.append(delta.get("content") or "")
        for part in delta.get("tool_calls") or []:
            call = calls.setdefault(part.get("index", 0), {"function": {"arguments": ""}})
            call["id"] = part.get("id") or call.get("id")
            function = part.get("function") or {}
            call["function"]["name"] = function.get("name") or call["function"].get("name")
            call["function"]["arguments"] += function.get("arguments") or ""
    message: dict[str, Any] = {"role": "assistant", "content": "".join(content)}
    if calls:
        message["tool_calls"] = [calls[index] for index in sorted(calls)]
    reply["choices"] = [{"message": message}]
    return reply
