"""MCP on the wire: newline-delimited JSON-RPC 2.0 over stdio, server-sent events over
HTTP, and the shape of a tool result."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import IO, Any

PROTOCOL_VERSION = "2025-06-18"
_NODE_SHIM = re.compile(r'"%~dp0\\([^"]+)"')


def _resolve_spawn_command(command: Sequence[str]) -> list[str]:
    """Resolve launcher through PATH and unwrap Windows npm .cmd shims to node.exe directly."""
    executable = shutil.which(command[0]) or command[0]
    args = list(command[1:])
    if os.name == "nt" and executable.lower().endswith((".cmd", ".bat")):
        shim = Path(executable)
        try:
            text = shim.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        match = _NODE_SHIM.search(text)
        node = shutil.which("node")
        if match and node:
            script = shim.parent / match.group(1)
            if script.is_file():
                return [node, str(script), *args]
    return [executable, *args]


def spawn(command: Sequence[str], env: Mapping[str, str] | None = None) -> subprocess.Popen:
    """Start a stdio MCP process. Its stderr is left attached so its logs stay visible."""
    return subprocess.Popen(
        _resolve_spawn_command(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=dict(env) if env is not None else None,
    )


def read(stream: IO[bytes]) -> Iterator[tuple[bytes, Any]]:
    """Yield each line with its parsed message, or None when the line is not JSON."""
    for line in stream:
        if not line.strip():
            continue
        try:
            yield line, json.loads(line)
        except ValueError:
            yield line, None


def encode(message: Any) -> bytes:
    return json.dumps(message, ensure_ascii=False).encode("utf-8", errors="replace") + b"\n"


def write(stream: IO[bytes], message: Any) -> None:
    stream.write(encode(message))
    stream.flush()


def read_events(stream: IO[bytes]) -> Iterator[tuple[list[bytes], Any]]:
    """Yield each server-sent event of a stream as its lines, with the message its data
    carries, or None when the data is not JSON."""
    lines: list[bytes] = []
    for line in stream:
        if line.strip():
            lines.append(line)
        elif lines:
            yield lines, _carried(lines)
            lines = []
    if lines:
        yield lines, _carried(lines)


def event(message: Any, keep: Sequence[bytes] = ()) -> bytes:
    """A server-sent event carrying `message`. `keep` holds the lines of the event it
    replaces; whatever they said besides the data, such as the event's id, is kept."""
    kept = b"".join(line for line in keep if not line.startswith(b"data:"))
    data = json.dumps(message, ensure_ascii=False).encode("utf-8", errors="replace")
    return (kept or b"event: message\n") + b"data: " + data + b"\n\n"


def _carried(lines: Sequence[bytes]) -> Any:
    data = [line[5:].strip() for line in lines if line.startswith(b"data:")]
    try:
        return json.loads(b"\n".join(data))
    except ValueError:
        return None


def tool_result(payload: Any) -> dict[str, Any]:
    """Wrap a value as a successful `tools/call` result."""
    if isinstance(payload, str):
        return {"content": [{"type": "text", "text": payload}]}
    result: dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(payload)}]}
    if isinstance(payload, dict):
        result["structuredContent"] = payload
    return result


def tool_error(message: str) -> dict[str, Any]:
    """A failed tool call. MCP reports these inside the result, not as a protocol error."""
    return {"content": [{"type": "text", "text": message}], "isError": True}


def decode_result(result: Mapping[str, Any]) -> Any:
    """The payload of a `tools/call` result: structured content, else JSON text, else text."""
    if result.get("structuredContent") is not None:
        return result["structuredContent"]
    content = result.get("content") or []
    text = "\n".join(
        block.get("text", "")
        for block in content
        if isinstance(block, Mapping) and block.get("type") == "text"
    )
    try:
        return json.loads(text)
    except ValueError:
        return text


def encode_result(original: Mapping[str, Any], payload: Any) -> dict[str, Any]:
    """Rebuild `original` around a changed payload, keeping any non-text content blocks."""
    replacement = tool_result(payload)
    content = original.get("content") or []
    other_blocks = [b for b in content if isinstance(b, Mapping) and b.get("type") != "text"]
    result = {**original, "content": replacement["content"] + other_blocks}
    if original.get("structuredContent") is not None:
        if isinstance(payload, dict):
            result["structuredContent"] = payload
        else:
            result.pop("structuredContent", None)
    return result
