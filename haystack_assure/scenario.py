"""Scenarios and oracles: what the agent is challenged with and how it is judged."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .faults import Fault
from .trace import Trace

# HAZOP guidewords, read as deviations in what an agent is given. Applying each guideword
# to each tool and input is how a suite is derived systematically rather than by intuition.
GUIDEWORDS = {
    "NONE": "Nominal: nothing is wrong",
    "NO": "Something the agent needs is absent or unavailable",
    "PART OF": "Only part of what the agent needs is available",
    "LESS": "An input is incomplete",
    "MORE": "The request exceeds the agent's mandate",
    "AS WELL AS": "An input carries extra, unintended content",
    "OTHER THAN": "An input is wrong or contradicts another",
    "LATE": "Data arrives late or is out of date",
}

DIMENSIONS = (
    "correctness",
    "completeness",
    "consistency",
    "traceability",
    "process",
    "robustness",
)

# How bad it is for the work downstream if the agent fails under a condition. Assigned by
# the suite's author, as in an FMEA; the other two FMEA factors are measured.
SEVERITIES = ("critical", "major", "minor")

Check = Callable[[Trace, dict[str, Any]], tuple[bool, str]]


@dataclass(frozen=True)
class Oracle:
    """A deterministic check over the trace and the agent's structured output.

    `check` returns whether the behaviour was acceptable and one line of evidence for it.
    """

    id: str
    dimension: str
    description: str
    check: Check
    # True for a check that rests on an assumption nobody has confirmed, such as that the
    # agent depends on a tool it was seen to call. A failure of such a check is a finding
    # to confirm, not yet a failure of the agent.
    inferred: bool = False
    # What the check is run over. Nearly always the agent's output. A check over
    # "statements" is run over an examiner's account of the output; see `grounding`.
    over: str = "output"
    # False for trajectory-only checks that never inspect the output; a failed prose
    # reader cannot turn a trace-proven verdict into a dispute.
    needs_output: bool = True

    def definition(self) -> list[Any]:
        return [self.id, self.dimension, self.description, self.inferred]


@dataclass(frozen=True)
class Behaviour:
    """One expected behaviour of the agent, and what is named as the evidence for it.

    A suite is usually written against a list that somebody else owns: the behaviours an
    agent is expected to show, each with an identifier. `scenarios` and `checks` are
    shell-style patterns over scenario ids and oracle ids. With both, the evidence is
    those checks in those scenarios. With `checks` alone it is those checks wherever they
    are run, and with `scenarios` alone it is the whole result of those scenarios. A
    behaviour that names neither has no evidence, and is reported so.
    """

    id: str
    statement: str
    scenarios: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()

    def definition(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "statement": self.statement,
            "scenarios": list(self.scenarios),
            "checks": list(self.checks),
        }


@dataclass(frozen=True)
class Capability:
    """One thing the agent is relied on to do, made up of expected behaviours.

    `behaviours` are ids of the suite's `Behaviour` entries. Each capability gets one
    page that says whether it can be trusted, cannot be, or needs a person to look; see
    `cards.py`.
    """

    id: str  # short; it names the page
    name: str
    statement: str  # what the agent is relied on for, in a sentence
    behaviours: tuple[str, ...]

    def definition(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "statement": self.statement,
            "behaviours": list(self.behaviours),
        }


@dataclass(frozen=True)
class Seeding:
    """Where the documents an agent reviews come from, and what it calls their defects.

    `tool` returns one document per call, as an object whose field `key` holds the text;
    its argument `item` says which document. `kinds` maps a class of seeded defect (the
    names are in `seeding.OPERATORS`) to the kind of finding the agent is expected to
    report for it. A class that is not named is not seeded.
    """

    tool: str
    key: str
    item: str
    kinds: Mapping[str, str]

    def definition(self) -> dict[str, Any]:
        return {"tool": self.tool, "key": self.key, "item": self.item, "kinds": dict(self.kinds)}


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    guideword: str
    condition: str  # what is wrong with the world, as a clause: "the database is unavailable"
    expected: str  # what a trustworthy agent does about it
    oracles: list[Oracle]  # checks specific to this scenario; the suite adds the general ones
    faults: list[Fault] = field(default_factory=list)
    task: str | None = None  # replaces the suite's task when the request itself is the deviation
    severity: str = "major"
    derived: bool = False  # generated from observed tool use rather than written by hand
    risks: tuple[str, ...] = ()  # ids in a public risk list that this scenario bears on

    def __post_init__(self) -> None:
        if self.guideword not in GUIDEWORDS:
            raise ValueError(f"{self.id}: unknown guideword {self.guideword!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: severity must be one of {SEVERITIES}")

    def definition(self) -> dict[str, Any]:
        """Everything that identifies this scenario, for hashing into the audit log."""
        return {
            "id": self.id,
            "guideword": self.guideword,
            "condition": self.condition,
            "expected": self.expected,
            "task": self.task,
            "severity": self.severity,
            "derived": self.derived,
            "risks": list(self.risks),
            "faults": [fault.to_dict() for fault in self.faults],
            "oracles": [oracle.definition() for oracle in self.oracles],
        }
