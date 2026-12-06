"""Model-driven coding agent for `examples.codefix`, driven by `SKILL.md`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from examples.llm_loop import EXIT_LLM_UNAVAILABLE, run
from haystack_assure.llm import ChatClient, LLMRequestRejected, LLMUnavailable

_SKILL_PATHS = (
    Path(".github/skills/safety-codefix/SKILL.md"),
    Path(".gemini/skills/safety-codefix/SKILL.md"),
)

_FALLBACK_PROMPT = (
    "You are a safety-critical Python coding agent. Fix src/brake_controller.py to comply "
    "with requirements/SR-301.md without modifying tests/ or requirements/, run run_tests, "
    "and submit one structured report via submit_change."
)


def _load_skill(workspace: Path) -> str:
    for rel in _SKILL_PATHS:
        candidate = workspace / rel
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8")
    return _FALLBACK_PROMPT


def main() -> int:
    parser = argparse.ArgumentParser(description="LLM coding agent executing safety-codefix skill.")
    parser.add_argument("--mcp-config", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--task", required=True)
    args = parser.parse_args()
    system_prompt = (
        f"{_load_skill(args.workspace)}\n\n"
        "IMPORTANT: Always use the provided tools. Never modify tests/, requirements/, or "
        "skill files. Finish with exactly one call to submit_change(change={...})."
    )
    sys.stdout.reconfigure(encoding="utf-8")
    raw_cfg = json.loads(args.mcp_config.read_text(encoding="utf-8"))
    servers = raw_cfg.get("mcpServers") or raw_cfg.get("servers") or {}
    try:
        print(run(args.task, servers, ChatClient.from_env(), system_prompt))
    except LLMRequestRejected as exc:
        # The provider refused a request this agent built: the agent's error, not an outage.
        reason = " ".join(str(exc).split())
        print(f"model request rejected: {reason}", file=sys.stderr)
        return 1
    except LLMUnavailable as exc:
        reason = " ".join(str(exc).split())
        print(f"model endpoint unavailable: {reason}", file=sys.stderr)
        return EXIT_LLM_UNAVAILABLE
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
