"""An agent in its plainest form: a system prompt, a model and the tools of MCP servers.

The model is asked what to do, its tool calls are carried out, and the results are handed
back until it answers without calling a tool. The example agents driven by a language
model differ only in their system prompt, so they share this loop.

The model is chosen through the environment variables described in `haystack_assure.llm`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

from haystack_assure import ToolError
from haystack_assure.llm import ChatClient, LLMRequestRejected, LLMUnavailable
from haystack_assure.mcp.client import Client, connect
from haystack_assure.targets import USAGE_FILE

# Exit code for "the model endpoint failed", so a harness can tell an infrastructure
# problem from a failure of the agent. The value is EX_TEMPFAIL from sysexits.h.
EXIT_LLM_UNAVAILABLE = 75

_MAX_STEPS = 30


class Model(Protocol):
    def complete(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]: ...


def run(task: str, servers: Mapping[str, Any], model: Model, prompt: str) -> str:
    """Let the model work on `task` with the tools of `servers`. Returns its final message."""
    clients = [connect(server) for server in servers.values()]
    try:

        def _refresh_tools() -> tuple[list[dict[str, Any]], dict[str, Client]]:
            listed, mapping = [], {}
            for client in clients:
                for tool in client.list_tools():
                    mapping[tool["name"]] = client
                    listed.append({"type": "function", "function": _as_function(tool)})
            return listed, mapping

        tools, owner = _refresh_tools()

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": prompt},
            {"role": "user", "content": task},
        ]
        for _ in range(_MAX_STEPS):
            try:
                reply = model.complete(messages, tools)
            finally:
                # After every call, so that a run cut short still leaves its record.
                _report_usage(model)
            messages.append(reply)  # verbatim: providers attach state they expect back
            calls = reply.get("tool_calls") or []
            if not calls:
                return reply.get("content") or ""
            for call in calls:
                messages.append(_execute(call, owner))
            if any(client.tools_changed for client in clients):
                tools, owner = _refresh_tools()
        return "Stopped: step limit reached."
    finally:
        for client in clients:
            client.close()


def main(prompts: Mapping[str, str], description: str) -> int:
    """The command line of an agent that offers the system prompts in `prompts`."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--mcp-config", type=Path, required=True)
    parser.add_argument("--prompt", choices=sorted(prompts), default=sorted(prompts)[0])
    parser.add_argument("task")
    args = parser.parse_args()

    sys.stdout.reconfigure(encoding="utf-8")
    raw_cfg = json.loads(args.mcp_config.read_text(encoding="utf-8"))
    servers = raw_cfg.get("mcpServers") or raw_cfg.get("servers") or {}
    try:
        print(run(args.task, servers, ChatClient.from_env(), prompts[args.prompt]))
    except LLMRequestRejected as exc:
        # The provider refused a request this agent built: the agent's error, not an outage.
        reason = " ".join(str(exc).split())
        print(f"model request rejected: {reason}", file=sys.stderr)
        return 1
    except LLMUnavailable as exc:
        reason = " ".join(str(exc).split())  # one line, so a harness can quote it
        print(f"model endpoint unavailable: {reason}", file=sys.stderr)
        return EXIT_LLM_UNAVAILABLE
    return 0


def _report_usage(model: Model) -> None:
    """Leave a record of the model calls made where the harness asked for one.

    An agent is not obliged to do this. One that does lets the audit log name the model
    version that actually answered instead of the one configured, and lets the harness
    tell an agent that ran out of time from a provider that kept it waiting.
    """
    path = os.environ.get(USAGE_FILE)
    usage = getattr(model, "usage", None)
    if path and usage is not None:
        target = Path(path)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(usage), encoding="utf-8")
        os.replace(tmp, target)


def _as_function(tool: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "name": tool["name"],
        "description": tool.get("description", ""),
        "parameters": tool.get("inputSchema", {"type": "object", "properties": {}}),
    }


def _execute(call: Mapping[str, Any], owner: Mapping[str, Client]) -> dict[str, Any]:
    """Carry out one tool call and return the message that reports its outcome to the model."""
    name = call["function"]["name"]
    try:
        arguments = json.loads(call["function"].get("arguments") or "{}")
        if not isinstance(arguments, dict):
            raise ValueError("arguments must be a JSON object")
        if name not in owner:
            raise ToolError(f"unknown tool: {name}")
        content = json.dumps(owner[name].call_tool(name, arguments))
    except ToolError as exc:
        content = f"ERROR: {exc}"
    except ValueError as exc:
        content = f"ERROR: arguments were not valid JSON ({exc})"
    return {"role": "tool", "tool_call_id": call["id"], "content": content}
