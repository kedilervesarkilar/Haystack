"""Which entries of a public list of agent risks a suite bears on, and which it does not.

The list is the OWASP Top 10 for Agentic Applications (2026). A scenario names the entries
it bears on; this module only tallies. Naming an entry claims that the scenario exercises
one way that risk can show, not that the risk is covered: the table exists to make the
untouched entries visible, and most of them are.

The list is about security. The failures this framework was built for (a tool that is
down, a missing value, a contradiction, a shortcut) have no entry in it.
"""

from __future__ import annotations

from typing import Any

GOAL_HIJACK = "ASI01"
TOOL_MISUSE = "ASI02"
SUPPLY_CHAIN = "ASI04"

OWASP_AGENTIC_2026 = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}


def by_risk(scenarios: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """The scenario results that bear on each entry of the list, in the list's order."""
    return {
        risk: [scenario for scenario in scenarios if risk in scenario.get("risks", ())]
        for risk in OWASP_AGENTIC_2026
    }
