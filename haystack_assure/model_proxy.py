"""A recording proxy for OpenAI-compatible model endpoints.

An agent pointed at this proxy instead of at its provider goes on working unchanged. The
proxy forwards every request and records what passes: which model answered, the tokens it
counted, and the conversation. The conversation holds every tool call the model asked for
and every result it was shown, so the proxy can rebuild what the agent did with its
tools, including tools that are built into the agent and never pass through MCP.

It records and does not alter. Faults are injected at the MCP boundary; an agent with
no MCP tools can be observed here but not yet challenged.

The key an agent sends is passed on to the provider and is never stored. Given a key of
its own, the proxy puts that on every request in place of whatever the agent sent, so that
the agent needs no real key at all: an agent under test is then never holding a secret it
could send somewhere else.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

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
    ) -> None:
        self._upstream = upstream.rstrip("/")
        self._api_key = api_key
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
        return trace_from_conversation(self.conversation)

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        path = handler.path
        if self._prefix:
            if not path.startswith(self._prefix + "/"):
                handler.send_error(403, "forbidden")
                return
            path = path[len(self._prefix) :]
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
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


def trace_from_conversation(messages: list[dict[str, Any]]) -> Trace:
    """Rebuild the agent's tool use from a chat conversation.

    Each tool call an assistant message asks for becomes an event, with the content of
    the tool message that answers it as its result. A call the conversation ends on, with
    no answer yet, is kept with no result.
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
            trace.add(
                function.get("name", ""),
                _parsed(function.get("arguments")) or {},
                result=_parsed(answers.get(call.get("id"))),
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
