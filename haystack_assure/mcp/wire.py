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
# A Node script named relative to the shim's own folder, in every form npm has written:
# `"%~dp0\pkg\cli.js"` (old shims), `"%dp0%\node_modules\pkg\cli.js"` (cmd-shim today)
# and `SET "NPX_CLI_JS=%~dp0\node_modules\npm\bin\npx-cli.js"` (npm's own npm/npx.cmd).
_SHIM_SCRIPT = re.compile(
    r"%~?dp0%?[\\/]([^\"\r\n%*]+?\.(?:cjs|mjs|js))(?=[\"\s]|$)", re.IGNORECASE | re.MULTILINE
)
# What cmd.exe acts on in a command line, inside quotes or not.
_CMD_SPECIAL = frozenset('"%&|<>^\r\n')


def unwrap_cmd_shim(shim: Path) -> list[str] | None:
    """`[node, script]` for a Windows npm `.cmd` launcher of a Node script, or None.

    Running the script with node directly keeps cmd.exe, which would parse the arguments
    a second time, out of the way.
    """
    try:
        text = shim.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    candidates = [shim.parent / Path(rel.replace("\\", "/")) for rel in _SHIM_SCRIPT.findall(text)]
    existing = [path for path in candidates if path.is_file()]
    # npm.cmd and npx.cmd also name a helper that only finds npm's prefix.
    script = next(
        (path for path in reversed(existing) if "prefix" not in path.name.lower()),
        existing[-1] if existing else None,
    )
    if script is None:
        return None
    sibling = shim.parent / "node.exe"
    node = str(sibling) if sibling.is_file() else shutil.which("node")
    if not node:
        return None
    return [node, str(script.resolve())]


def cmd_safe_args(launcher: str, args: Sequence[str]) -> list[str]:
    """`args` unchanged if cmd.exe can be given them as they are; otherwise refuse.

    A batch file is run by cmd.exe, which expands `%NAME%` and acts on `&`, `|`, `<`,
    `>` and `^` however the argument is quoted. No escaping makes every argument safe,
    so an argument that holds one of these is refused rather than passed on altered.
    """
    for arg in args:
        special = sorted(_CMD_SPECIAL & set(arg))
        if special:
            raise ValueError(
                f"cannot pass the argument {arg!r} to {launcher} safely: cmd.exe would "
                f"interpret {''.join(special)!r}. Start the program without its .cmd launcher."
            )
    return list(args)


def resolve_command(command: Sequence[str]) -> list[str]:
    """The command to start, with a Windows `.cmd`/`.bat` launcher resolved: unwrapped
    to node for an npm launcher, and otherwise run only with arguments cmd.exe leaves alone."""
    if not command:
        return []
    executable = shutil.which(command[0]) or command[0]
    args = list(command[1:])
    if os.name == "nt" and executable.lower().endswith((".cmd", ".bat")):
        unwrapped = unwrap_cmd_shim(Path(executable))
        if unwrapped is not None:
            return [*unwrapped, *args]
        return [executable, *cmd_safe_args(executable, args)]
    return [executable, *args]


def spawn(command: Sequence[str], env: Mapping[str, str] | None = None) -> subprocess.Popen:
    """Start a stdio MCP process. Its stderr is left attached so its logs stay visible."""
    return subprocess.Popen(
        resolve_command(command),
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
