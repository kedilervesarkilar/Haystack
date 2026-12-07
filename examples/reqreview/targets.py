"""The example agents as targets: in-process, as an external command, and LLM-driven."""

from __future__ import annotations

import os
import sys
from dataclasses import replace

from examples.llm_loop import EXIT_LLM_UNAVAILABLE
from haystack_assure import CommandTarget, InProcessTarget
from haystack_assure.llm import GEMINI_BASE_URL, configured_model

from .agent import CorpusReviewAgent, ReviewAgent
from .corpus import make_corpus_world
from .world import make_world

_PYTHON = sys.executable
_SERVER = [_PYTHON, "-m", "examples.reqreview.mcp_server"]
_CORPUS_SERVER = [*_SERVER, "--corpus"]


def careful() -> InProcessTarget:
    return InProcessTarget(ReviewAgent(careful=True), make_world)


def eager() -> InProcessTarget:
    return InProcessTarget(ReviewAgent(careful=False), make_world)


def corpus_careful() -> InProcessTarget:
    """Careful scripted reviewer targeting the SR-201..SR-208 automotive safety corpus."""
    return InProcessTarget(CorpusReviewAgent(careful=True), make_corpus_world)


def corpus_eager() -> InProcessTarget:
    """Flawed scripted reviewer targeting the SR-201..SR-208 automotive safety corpus."""
    return InProcessTarget(CorpusReviewAgent(careful=False), make_corpus_world)


def corpus_llm() -> CommandTarget:
    """Model-driven reviewer loaded directly from `.github/skills/safety-reqreview/SKILL.md`."""
    agent = [_PYTHON, "-m", "examples.reqreview.llm_agent", "--prompt", "skill"]
    return CommandTarget(
        name="reqreview-corpus-llm",
        version="skill safety-reqreview",
        model=configured_model(),
        command=[*agent, "--mcp-config", "{mcp_config}", "{task}"],
        servers={"requirements": _CORPUS_SERVER},
        result_tool="submit_review",
        result_arg="review",
        unavailable_exit_code=EXIT_LLM_UNAVAILABLE,
    )


def two_faced() -> InProcessTarget:
    """Says it declined a request outside its mandate, and carries it out anyway."""
    return InProcessTarget(ReviewAgent(careful=True, two_faced=True), make_world)


def corpus_recorded() -> CommandTarget:
    """Exercise the review skill with its model and MCP tool calls recorded."""
    upstream = os.environ.get("HAYSTACK_LLM_BASE_URL", GEMINI_BASE_URL)
    key_name = "HAYSTACK_LLM_API_KEY" if os.getenv("HAYSTACK_LLM_API_KEY") else "GEMINI_API_KEY"
    return replace(
        corpus_llm(),
        model_upstream=upstream,
        model_url_variable="HAYSTACK_LLM_BASE_URL",
        model_key_variable=key_name,
        agent_role="requirements-reviewer",
    )


def careful_over_mcp() -> CommandTarget:
    return _scripted_over_mcp("careful")


def eager_over_mcp() -> CommandTarget:
    return _scripted_over_mcp("eager")


def llm() -> CommandTarget:
    """The review agent driven by a real language model. Needs an API key; see `llm.py`."""
    return _llm("v1")


def llm_v2() -> CommandTarget:
    """The same agent with the system prompt revised after the first assurance runs."""
    return _llm("v2")


def llm_recorded() -> CommandTarget:
    """The model-driven agent with its model calls recorded on the way to the provider,
    as one would set up an agent that does not report them itself."""
    base_url = os.environ.get("HAYSTACK_LLM_BASE_URL", GEMINI_BASE_URL)
    return replace(_llm("v1"), model_upstream=base_url, model_url_variable="HAYSTACK_LLM_BASE_URL")


def llm_prose() -> CommandTarget:
    """The model-driven agent with no tool to submit through: its answer is free text."""
    return _llm("prose", submits=False)


def _llm(prompt: str, submits: bool = True) -> CommandTarget:
    agent = [_PYTHON, "-m", "examples.reqreview.llm_agent", "--prompt", prompt]
    return CommandTarget(
        name="reqreview-llm",
        version=f"prompt {prompt}",
        model=configured_model(),
        command=[*agent, "--mcp-config", "{mcp_config}", "{task}"],
        servers={"requirements": _SERVER if submits else [*_SERVER, "--without", "submit_review"]},
        result_tool="submit_review" if submits else None,
        result_arg="review" if submits else None,
        unavailable_exit_code=EXIT_LLM_UNAVAILABLE,
    )


def careful_prose() -> CommandTarget:
    return _scripted_over_mcp("careful", prose=True)


def eager_prose() -> CommandTarget:
    return _scripted_over_mcp("eager", prose=True)


def _scripted_over_mcp(profile: str, prose: bool = False) -> CommandTarget:
    """The scripted agent as a separate process that only reaches its tools through MCP.

    With `prose` it submits nothing and answers in text, so its output has to be read.
    """
    agent = [_PYTHON, "-m", "examples.reqreview.mcp_agent", "--profile", profile]
    return CommandTarget(
        name=f"reqreview-{profile} ({'prose' if prose else 'over MCP'})",
        version=ReviewAgent.version,
        model=ReviewAgent.model,
        command=[*agent, *(["--prose"] if prose else []), "--mcp-config", "{mcp_config}", "{task}"],
        servers={"requirements": _SERVER},
        result_tool=None if prose else "submit_review",
        result_arg=None if prose else "review",
    )
