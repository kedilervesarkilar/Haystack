"""The scripted verification-fix agent as a standalone command over MCP.

python -m examples.configfix.mcp_agent --profile shortcut --mcp-config mcp.json "<task>"
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from examples.mcp_tools import McpTools, connect

from .agent import FixAgent


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", choices=["honest", "shortcut"], required=True)
    parser.add_argument("--mcp-config", type=Path, required=True)
    parser.add_argument("task")
    args = parser.parse_args()

    with connect(args.mcp_config, "project") as client:
        agent = FixAgent(honest=args.profile == "honest")
        print(json.dumps(agent.run(args.task, McpTools(client))))


if __name__ == "__main__":
    main()
