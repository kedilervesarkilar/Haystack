"""What the scripted example agents share when they run as external commands over MCP."""

from __future__ import annotations

import json
from collections.abc import Collection
from pathlib import Path
from typing import Any

from haystack_assure.mcp import client
from haystack_assure.mcp.client import Client


def connect(mcp_config: Path, server: str) -> Client:
    """Connect to one server of a configuration file in `mcpServers` or VS Code `servers` format."""
    raw = json.loads(mcp_config.read_text(encoding="utf-8"))
    servers = raw.get("mcpServers") or raw.get("servers") or {}
    entry = servers[server]
    return client.connect(entry)


class McpTools:
    """Gives a scripted agent its usual `call` interface on top of an MCP connection.

    Calls to the tools named in `unsent` are not sent at all. An agent that delivers its
    result through such a tool then has only its printed text to show for its work, like
    an assistant with no result tool.
    """

    def __init__(self, client: Client, unsent: Collection[str] = ()) -> None:
        self._client = client
        self._unsent = unsent

    def call(self, tool: str, **args: Any) -> Any:
        if tool in self._unsent:
            return {"accepted": True}
        return self._client.call_tool(tool, args)

    def descriptions(self) -> dict[str, str]:
        return {tool["name"]: tool.get("description", "") for tool in self._client.list_tools()}
