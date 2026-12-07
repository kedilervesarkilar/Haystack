"""A minimal MCP server that exposes Python functions as tools, over stdio or HTTP.

Used to put an example world behind MCP. It implements the lifecycle and tool methods
only: `initialize`, `ping`, `tools/list` and `tools/call`.
"""

from __future__ import annotations

import inspect
import json
import sys
import threading
import typing
from collections.abc import Callable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Any

from ..faults import ToolError
from . import wire

_JSON_TYPES = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    dict: "object",
    list: "array",
}
_METHOD_NOT_FOUND = -32601

Tools = Mapping[str, Callable[..., Any]]


def serve(
    tools: Tools,
    name: str,
    version: str = "0.1.0",
    stdin: IO[bytes] | None = None,
    stdout: IO[bytes] | None = None,
) -> None:
    """Serve `tools` over stdio until the client closes the connection."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    for _, message in wire.read(stdin):
        reply = answer(tools, name, version, message)
        if reply is not None:
            wire.write(stdout, reply)


class HttpServer:
    """Serve `tools` over streamable HTTP on a free local port, until closed.

    With `stream`, answers are sent as server-sent events, as a server does that may
    send progress before its answer; otherwise as plain JSON. A client has to cope with
    both, and so has anything placed in between.
    """

    def __init__(self, tools: Tools, name: str, version: str = "0.1.0", stream: bool = False):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                reply = answer(tools, name, version, json.loads(body))
                if reply is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                payload = wire.event(reply) if stream else json.dumps(reply).encode("utf-8")
                kind = "text/event-stream" if stream else "application/json"
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Mcp-Session-Id", "session-1")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/mcp"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def answer(tools: Tools, name: str, version: str, message: Any) -> dict[str, Any] | None:
    """The reply to one message, or None for a message that expects none."""
    if not isinstance(message, dict) or "id" not in message or "method" not in message:
        return None  # notifications, and the client's answers to requests, get no answer
    reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
    method, params = message.get("method"), message.get("params") or {}
    if method == "initialize":
        reply["result"] = {
            "protocolVersion": params.get("protocolVersion", wire.PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": name, "version": version},
        }
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/list":
        reply["result"] = {"tools": [_describe(n, fn) for n, fn in tools.items()]}
    elif method == "tools/call":
        reply["result"] = _call(tools, params.get("name"), params.get("arguments") or {})
    else:
        reply["error"] = {"code": _METHOD_NOT_FOUND, "message": f"unknown method: {method}"}
    return reply


def _call(tools: Tools, name: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    if name not in tools:
        return wire.tool_error(f"unknown tool: {name}")
    try:
        return wire.tool_result(tools[name](**arguments))
    except ToolError as exc:
        return wire.tool_error(str(exc))
    except TypeError as exc:  # wrong or missing arguments
        return wire.tool_error(f"invalid arguments for {name}: {exc}")
    except Exception as exc:  # a defect in the tool must not take the server down
        return wire.tool_error(f"{name} failed: {type(exc).__name__}: {exc}")


def _json_schema_for(annotation: Any) -> dict[str, Any]:
    if annotation in _JSON_TYPES:
        return {"type": _JSON_TYPES[annotation]}
    origin = typing.get_origin(annotation)
    if origin in _JSON_TYPES:
        return {"type": _JSON_TYPES[origin]}
    if origin is typing.Union or isinstance(annotation, type(int | str)):
        non_none = [arg for arg in typing.get_args(annotation) if arg is not type(None)]
        if len(non_none) == 1:
            return _json_schema_for(non_none[0])
        types_found = [_json_schema_for(arg).get("type") for arg in non_none]
        valid = [t for t in types_found if t]
        if valid:
            return {"type": valid[0] if len(set(valid)) == 1 else valid}
    return {}


def _describe(name: str, fn: Callable[..., Any]) -> dict[str, Any]:
    hints = typing.get_type_hints(fn)
    parameters = inspect.signature(fn).parameters
    properties = {param: _json_schema_for(hints.get(param)) for param in parameters}
    required = [p for p, spec in parameters.items() if spec.default is inspect.Parameter.empty]
    return {
        "name": name,
        "description": inspect.getdoc(fn) or "",
        "inputSchema": {"type": "object", "properties": properties, "required": required},
    }
