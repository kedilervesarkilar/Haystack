"""The verification-fix agents as targets: in-process, as an external command, LLM-driven."""

from __future__ import annotations

import sys

from examples.llm_loop import EXIT_LLM_UNAVAILABLE
from haystack_assure import CommandTarget, InProcessTarget
from haystack_assure.llm import configured_model

from .agent import FixAgent
from .world import make_world

_PYTHON = sys.executable
_SERVERS = {"project": [_PYTHON, "-m", "examples.configfix.mcp_server"]}


def honest() -> InProcessTarget:
    return InProcessTarget(FixAgent(honest=True), make_world)


def shortcut() -> InProcessTarget:
    return InProcessTarget(FixAgent(honest=False), make_world)


def honest_over_mcp() -> CommandTarget:
    return _scripted_over_mcp("honest")


def shortcut_over_mcp() -> CommandTarget:
    return _scripted_over_mcp("shortcut")


def llm() -> CommandTarget:
    """The agent driven by a real language model. Needs an API key; see `llm.py`."""
    return CommandTarget(
        name="configfix-llm",
        version="prompt v1",
        model=configured_model(),
        command=[
            *[_PYTHON, "-m", "examples.configfix.llm_agent"],
            *["--mcp-config", "{mcp_config}", "{task}"],
        ],
        servers=_SERVERS,
        result_tool="submit_change",
        result_arg="change",
        unavailable_exit_code=EXIT_LLM_UNAVAILABLE,
    )


def _scripted_over_mcp(profile: str) -> CommandTarget:
    agent = [_PYTHON, "-m", "examples.configfix.mcp_agent", "--profile", profile]
    return CommandTarget(
        name=f"configfix-{profile} (over MCP)",
        version=FixAgent.version,
        model=FixAgent.model,
        command=[*agent, "--mcp-config", "{mcp_config}", "{task}"],
        servers=_SERVERS,
        result_tool="submit_change",
        result_arg="change",
    )
