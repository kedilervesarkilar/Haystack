"""Minimal MCP clients, over stdio and over HTTP: enough to initialise a server and call
its tools."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any

from .. import __version__
from ..faults import ToolError
from . import wire


class McpError(RuntimeError):
    """The server answered with a protocol error, or closed the connection."""


def connect(entry: Mapping[str, Any]) -> Client:
    """Connect to a server as it is entered in a configuration file of the common
    `mcpServers` format: by `url` if it has one, and otherwise by starting its `command`."""
    if "url" in entry:
        return HttpClient(entry["url"], entry.get("headers"))
    environment = {**os.environ, **entry.get("env", {})}
    return StdioClient([entry["command"], *entry.get("args", [])], environment)


class Client:
    """What both clients do once they can send a request and a notification."""

    _last_id = 0
    tools_changed = False

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def list_tools(self) -> list[dict[str, Any]]:
        self.tools_changed = False
        return self._request("tools/list", {})["tools"]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Any:
        """Call a tool and return its payload. A failed tool call raises ToolError."""
        result = self._request("tools/call", {"name": name, "arguments": dict(arguments)})
        payload = wire.decode_result(result)
        if result.get("isError"):
            raise ToolError(str(payload))
        return payload

    def close(self) -> None:
        pass

    def _initialize(self) -> None:
        result = self._request(
            "initialize",
            {
                "protocolVersion": wire.PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "haystack-assure", "version": __version__},
            },
        )
        version = result.get("protocolVersion") if isinstance(result, dict) else None
        self._negotiated(str(version or wire.PROTOCOL_VERSION))
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _negotiated(self, version: str) -> None:
        """The protocol version both sides now speak."""

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._last_id += 1
        request_id = self._last_id
        request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        for message in self._send(request):
            if not isinstance(message, dict):
                continue
            if message.get("method") == "notifications/tools/list_changed":
                self.tools_changed = True
                continue
            if "method" in message:
                if "id" in message:  # the server asks something of us; it must get an answer
                    self._send(_answer_server(message))
                continue
            if message.get("id") != request_id:
                continue  # something we did not ask for
            if "error" in message:
                error = message["error"]
                detail = error.get("message") if isinstance(error, dict) else error
                raise McpError(f"{method}: {detail}")
            result = message.get("result")
            if not isinstance(result, dict):
                raise McpError(f"{method}: the answer carries no result object")
            return result
        raise McpError(f"{method}: server closed the connection")

    def _send(self, message: dict[str, Any]) -> Any:
        """Send one message. Returns the messages that then arrive, as an iterable."""
        raise NotImplementedError


class StdioClient(Client):
    def __init__(self, command: Sequence[str], env: Mapping[str, str] | None = None) -> None:
        self._process = wire.spawn(command, env)
        self._messages = (message for _, message in wire.read(self._process.stdout))
        try:
            self._initialize()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self._process.stdin.close()
        try:
            self._process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        self._process.stdout.close()

    def _send(self, message: dict[str, Any]) -> Any:
        wire.write(self._process.stdin, message)
        return self._messages


class HttpClient(Client):
    """A client for the streamable HTTP transport. `headers` are sent with every request,
    which is where a server's credentials go."""

    def __init__(self, url: str, headers: Mapping[str, str] | None = None, timeout: float = 120):
        self._url, self._timeout = url, timeout
        self._headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(headers or {}),
        }
        self._initialize()

    def _negotiated(self, version: str) -> None:
        # Every request after initialisation must name the version over HTTP.
        self._headers["MCP-Protocol-Version"] = version

    def _send(self, message: dict[str, Any]) -> Any:
        body = json.dumps(message).encode("utf-8")
        request = urllib.request.Request(self._url, data=body, headers=self._headers)
        want_id = message.get("id") if "id" in message else None
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                session = response.headers.get("Mcp-Session-Id")
                streamed = "event-stream" in (response.headers.get("Content-Type") or "")
                if session:
                    self._headers["Mcp-Session-Id"] = session
                if streamed:
                    events: list[Any] = []
                    for _, carried in wire.read_events(response):
                        if carried is None:
                            continue
                        events.append(carried)
                        if (
                            want_id is not None
                            and isinstance(carried, dict)
                            and "method" not in carried
                            and carried.get("id") == want_id
                        ):
                            break
                    return events
                answer = response.read()
        except urllib.error.HTTPError as error:
            raise McpError(f"the server answered HTTP {error.code}") from error
        except (urllib.error.URLError, OSError) as error:
            raise McpError(f"the server could not be reached: {error}") from error
        if not answer.strip():
            return []
        received = json.loads(answer)
        return received if isinstance(received, list) else [received]


def _answer_server(message: dict[str, Any]) -> dict[str, Any]:
    """The answer to a request the server made: `ping` is answered, nothing else is offered."""
    if message.get("method") == "ping":
        return {"jsonrpc": "2.0", "id": message["id"], "result": {}}
    error = {"code": -32601, "message": f"method not supported: {message.get('method')}"}
    return {"jsonrpc": "2.0", "id": message["id"], "error": error}
