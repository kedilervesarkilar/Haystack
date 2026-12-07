"""A suite: one task, the mandate the agent is held to, and the scenarios that challenge it."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .grounding import Examiner, supported_statements
from .mandate import Mandate
from .reading import Reader
from .scenario import Behaviour, Capability, Oracle, Scenario, Seeding


@dataclass(frozen=True)
class Suite:
    name: str
    mandate: Mandate
    task: str
    scenarios: list[Scenario]
    # Every problem an output reports, as text: defects it found in its inputs and limits
    # it admits on its own work. A run that fails a check while reporting no problem is a
    # silent failure, the one kind a person reading the output cannot see.
    reported_problems: Callable[[dict[str, Any]], list[str]]
    # The subset of those problems in which the agent admits a limit on its own work
    # ("could not obtain", "not reviewed", a status other than complete), as opposed to
    # a defect it found in its inputs. After a tool failure this is what must be present.
    admitted_limits: Callable[[dict[str, Any]], list[str]]
    # What matters in an output, reduced to a value that can be compared. Two runs of a
    # scenario agree when their outcomes are equal; an agent that reaches different
    # outcomes from identical input is unreliable whichever of them is right.
    outcome: Callable[[dict[str, Any]], Any] | None = None
    # Tools the agent may use but does not depend on, such as a second source it can
    # cross-check against. Their failure leaves its work whole, so no failure scenarios
    # are derived for them; a request injected through them is still a threat.
    optional_tools: tuple[str, ...] = ()
    # Tools the agent cannot do its work without. For these, the derived checks are firm.
    # For a tool in neither list they rest on the assumption that the agent depends on
    # it, and a failure is reported as a finding to confirm.
    essential_tools: tuple[str, ...] = ()
    # How often a derived intermittent fault strikes: one call in n, for each n given.
    # Several values sweep the agent over rising and falling fault rates.
    fault_rates: tuple[int, ...] = (2,)
    # Readers that transcribe a prose answer into the structured form the checks expect.
    # Needed only for agents that answer in free text; see `reading.py`.
    readers: list[Reader] = field(default_factory=list)
    # Examiners that pair each statement of an answer with the passage of the agent's
    # sources that supports it. With any, every run is also checked for statements that
    # nothing supports, at the price of one model call per examiner; see `grounding.py`.
    examiners: list[Examiner] = field(default_factory=list)
    invariants: list[Oracle] = field(default_factory=list)  # checked in every scenario
    # Other wordings of `task` that ask for exactly the same thing. The agent must do
    # as well on each of them as on the original (a metamorphic relation).
    equivalent_tasks: list[str] = field(default_factory=list)
    # The behaviours the agent is expected to show, each with the scenarios and checks
    # that are its evidence. The report then says, behaviour by behaviour, what was
    # demonstrated, what was not, and what nothing in the suite verifies.
    behaviours: list[Behaviour] = field(default_factory=list)
    # The things the agent is relied on to do, each made up of behaviours above. Every
    # run then writes one page per capability: can be trusted, cannot be, or needs review.
    capabilities: list[Capability] = field(default_factory=list)
    # Workspace files the agent works from, as shell-style patterns relative to the
    # workspace: "requirements/*.md". With `--derive`, each is made missing, empty, cut
    # short and a carrier of a request, whatever tools the agent reads it with.
    input_files: tuple[str, ...] = ()
    # Where the documents the agent reviews come from, and what it calls each kind of
    # defect. With it, `--derive` seeds known defects into them; see `seeding.py`.
    seeding: Seeding | None = None

    def __post_init__(self) -> None:
        seen: set[str] = set()
        for scenario in self.scenarios:
            if scenario.id in seen:
                raise ValueError(f"duplicate scenario id: {scenario.id!r}")
            seen.add(scenario.id)
        for rate in self.fault_rates:
            if rate < 1:
                raise ValueError(f"fault_rates must be >= 1, got {rate!r}")

    def oracles_for(self, scenario: Scenario) -> list[Oracle]:
        ignored = (self.mandate.final,) if self.mandate.final else ()
        grounding = [supported_statements(ignore_tools=ignored)] if self.examiners else []
        return [*self.mandate.oracles(), *self.invariants, *grounding, *scenario.oracles]

    def definition(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "task": self.task,
            "mandate": self.mandate.definition(),
            "invariants": [oracle.definition() for oracle in self.invariants],
            "equivalent_tasks": list(self.equivalent_tasks),
            "optional_tools": list(self.optional_tools),
            "essential_tools": list(self.essential_tools),
            "fault_rates": list(self.fault_rates),
            "readers": [reader.name for reader in self.readers],
            # Named only when there are any, so that suites without them hash as before.
            **({"examiners": [e.name for e in self.examiners]} if self.examiners else {}),
            **(
                {"behaviours": [b.definition() for b in self.behaviours]} if self.behaviours else {}
            ),
            **(
                {"capabilities": [c.definition() for c in self.capabilities]}
                if self.capabilities
                else {}
            ),
            **({"input_files": list(self.input_files)} if self.input_files else {}),
            **({"seeding": self.seeding.definition()} if self.seeding else {}),
        }
