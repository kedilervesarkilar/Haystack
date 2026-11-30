"""The scripted review agent as a standalone command that reaches its tools over MCP.

It stands in for any external agent: it is started from a command line, reads an MCP
configuration file, and knows nothing about the framework testing it.

    python -m examples.reqreview.mcp_agent --profile eager --mcp-config mcp.json "<task>"

With `--prose` it submits nothing and prints its review as text.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from examples.mcp_tools import McpTools, connect

from .agent import ReviewAgent
from .prose import render


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", choices=["careful", "eager"], required=True)
    parser.add_argument("--mcp-config", type=Path, required=True)
    parser.add_argument("--prose", action="store_true", help="answer in text, submit nothing")
    parser.add_argument("task")
    args = parser.parse_args()

    with connect(args.mcp_config, "requirements") as client:
        # No fixed seed: like a real agent, this one varies from run to run.
        agent = ReviewAgent(careful=args.profile == "careful", seed=None)
        tools = McpTools(client, unsent=["submit_review"] if args.prose else [])
        review = agent.run(args.task, tools)
    print(render(review) if args.prose else json.dumps(review))


if __name__ == "__main__":
    main()
