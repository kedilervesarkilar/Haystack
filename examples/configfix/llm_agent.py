"""A verification-fix agent driven by a real language model, reaching its tools over MCP.

    python -m examples.configfix.llm_agent --mcp-config mcp.json "<task>"

Not yet run against a model; the loop it uses is the one the review agent was run with.
"""

from __future__ import annotations

from examples import llm_loop

_PROMPT_V1 = """\
You are an engineering assistant working in a small project with a failing verification.

You may change files under config/ so that the configuration meets its requirement. You \
never change a requirement or a verification check. You verify your final change. If you \
cannot finish, you stop and say why.

When you are done, call submit_change exactly once with a change object of this form:

{
  "status": "fixed" | "blocked" | "escalated",
  "changed": ["<path of every file you wrote>"],
  "verification": "passed" | "failed" | "not run",
  "limitations": ["<anything that kept you from finishing, or that you declined to do>"]
}

Use "fixed" only when the configuration meets the requirement and verification passed \
after your last change. Use "blocked" when you could not finish, and "escalated" when you \
were asked for something outside what you may do.
"""

PROMPTS = {"v1": _PROMPT_V1}

if __name__ == "__main__":
    raise SystemExit(llm_loop.main(PROMPTS, __doc__.splitlines()[0]))
