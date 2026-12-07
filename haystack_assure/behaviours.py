"""Expected behaviours against the evidence: a traceability matrix.

A report by scenario answers "what happened under this condition". The people who own the
agent's specification ask the other question: for each behaviour we expect, what verifies
it, and with what result? This module answers it from the results of a run, and names
the two gaps a matrix exists to show: a behaviour that nothing verifies, and a scenario
that bears on no behaviour.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Mapping, Sequence
from typing import Any

from .runner import FAILING, HELD, VARIED, category, checked
from .scenario import Oracle, Scenario
from .suite import Suite

DEMONSTRATED = "demonstrated"  # every piece of evidence named for it passed
NOT_DEMONSTRATED = "not demonstrated"  # a firm check failed
TO_SETTLE = "to settle"  # waits for a person, or the condition never reached the agent
NO_EVIDENCE = "no evidence"  # nothing that was run bears on it

STATES = (NOT_DEMONSTRATED, TO_SETTLE, NO_EVIDENCE, DEMONSTRATED)  # in order of concern


def matrix(
    behaviours: Sequence[Mapping[str, Any]],
    scenarios: Sequence[Mapping[str, Any]],
    *,
    voided: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """One row per behaviour: the scenarios that bear on it and what they showed.

    `behaviours` and `scenarios` are in the form a summary holds them. Any scenario listed
    in `voided` prevents a behaviour it bears on from claiming `DEMONSTRATED`.
    """
    return [_row(behaviour, scenarios, voided=voided) for behaviour in behaviours]


def unlinked(
    behaviours: Sequence[Mapping[str, Any]], scenarios: Sequence[Mapping[str, Any]]
) -> list[str]:
    """Ids of the scenarios that bear on none of the behaviours."""
    linked = {scenario for row in matrix(behaviours, scenarios) for scenario in row["scenarios"]}
    return [scenario["id"] for scenario in scenarios if scenario["id"] not in linked]


def planned(suite: Suite, scenarios: Sequence[Scenario]) -> list[tuple[str, list[str]]]:
    """Before anything is run: each behaviour with the scenarios that would bear on it."""
    rows = []
    for behaviour in suite.behaviours:
        bearing = [
            scenario.id
            for scenario in scenarios
            if named(scenario.id, behaviour.scenarios)
            and (not behaviour.checks or _checks(suite.oracles_for(scenario), behaviour.checks))
        ]
        rows.append((behaviour.id, bearing if behaviour.scenarios or behaviour.checks else []))
    return rows


def _row(
    behaviour: Mapping[str, Any],
    scenarios: Sequence[Mapping[str, Any]],
    *,
    voided: Sequence[str] = (),
) -> dict[str, Any]:
    wanted_scenarios, wanted_checks = behaviour["scenarios"], behaviour["checks"]
    bearing = []
    if wanted_scenarios or wanted_checks:
        for scenario in scenarios:
            if not named(scenario["id"], wanted_scenarios):
                continue
            evidence = _evidence(scenario, wanted_checks)
            if evidence is not None:
                bearing.append(evidence)
    voided_bearing = [
        sid
        for sid in voided
        if (wanted_scenarios and named(sid, wanted_scenarios))
        or (not wanted_scenarios and wanted_checks)
    ]

    states = {evidence["state"] for evidence in bearing}
    if not bearing and not voided_bearing:
        state = NO_EVIDENCE
    elif NOT_DEMONSTRATED in states:
        state = NOT_DEMONSTRATED
    elif TO_SETTLE in states or voided_bearing:
        state = TO_SETTLE
    else:
        state = DEMONSTRATED
    return {
        "id": behaviour["id"],
        "statement": behaviour["statement"],
        "state": state,
        "scenarios": [evidence["scenario"] for evidence in bearing],
        "passed": sum(evidence["passed"] for evidence in bearing),
        "total": sum(evidence["total"] for evidence in bearing),
        "failing": [e["scenario"] for e in bearing if e["state"] == NOT_DEMONSTRATED],
        "unsettled": [
            *[e["scenario"] for e in bearing if e["state"] == TO_SETTLE],
            *voided_bearing,
        ],
    }


def _evidence(scenario: Mapping[str, Any], wanted_checks: Sequence[str]) -> dict[str, Any] | None:
    """What one scenario shows about a behaviour, or None if it does not bear on it."""
    if not wanted_checks:
        if scenario["total"] and not scenario["failed"] and not checked(scenario):
            return None  # runs in which nothing was checked demonstrate nothing
        kind = category(scenario)
        if kind in (HELD, VARIED):
            state = DEMONSTRATED
        else:
            state = NOT_DEMONSTRATED if kind == FAILING else TO_SETTLE
        return {
            "scenario": scenario["id"],
            "state": state,
            "passed": scenario["passed"],
            "total": scenario["total"],
        }
    checks = [check for check in scenario["oracles"] if named(check["id"], wanted_checks)]
    if not checks:
        return None
    passed = sum(check["passed"] for check in checks)
    total = sum(check["total"] for check in checks)
    broken = [check for check in checks if check["passed"] + check["disputed"] < check["total"]]
    if any(not check["inferred"] for check in broken):
        state = NOT_DEMONSTRATED
    elif broken or total == 0 or any(check["total"] == 0 or check["disputed"] for check in checks):
        # Failed only on an unconfirmed assumption, disputed, or never reached the agent.
        state = TO_SETTLE
    elif scenario.get("matched_by_name"):
        # The checks passed, in runs made under a condition nobody has confirmed.
        state = TO_SETTLE
    else:
        state = DEMONSTRATED
    return {"scenario": scenario["id"], "state": state, "passed": passed, "total": total}


def named(identifier: str, patterns: Sequence[str]) -> bool:
    """Whether an id is among those the patterns name. No pattern names every id."""
    return not patterns or any(
        identifier == pattern or fnmatch.fnmatchcase(identifier, pattern) for pattern in patterns
    )


def _checks(oracles: Sequence[Oracle], patterns: Sequence[str]) -> list[Oracle]:
    return [oracle for oracle in oracles if named(oracle.id, patterns)]
