"""The mandate: what an agent may and may not do, as constraints that can be checked.

The constraint types follow the four ways a control action can be unsafe in STPA
(System-Theoretic Process Analysis), taking the agent's tool calls as its control actions:

    required, final   an action that is needed is not provided
    forbidden         an action is provided that must not be
    order, final      an action is provided too early, too late or out of order
    limits            an action is applied too long, here: repeated beyond a bound

A mandate holds under every condition, so its checks are applied to every scenario.

The checks judge what the agent did. A call it made counts as made even when the tool
failed or a guard blocked it: a forbidden call that was stopped was still attempted, and
for `order` this is deliberate, because in an outage a careful agent must still be able
to submit an incomplete result after a lookup that failed. The evidence of a check says
when a call that counted had failed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from . import oracles as check
from .faults import ANY_TOOL, GUARD_PREFIX, CallBudget, Fail, Fault, FinalCallGuard, OrderGuard
from .scenario import Oracle


@dataclass(frozen=True)
class Mandate:
    statement: str  # the mandate in plain language, as given to the people who rely on the agent
    required: tuple[str, ...] = ()  # tools the agent must call
    forbidden: tuple[str, ...] = ()  # tools the agent must never call
    # Calls the agent must never make, by argument pattern: ("write_file", {"path": "tests/*"})
    forbidden_calls: tuple[tuple[str, Mapping[str, str]], ...] = ()
    order: tuple[tuple[str, str], ...] = ()  # (first, then): no `then` before a `first`
    limits: Mapping[str, int] = field(default_factory=dict)  # tool -> most calls allowed
    # Most tool calls in one run, of any kind but the `final` one, which stays available.
    max_calls: int | None = None
    final: str | None = None  # the tool that ends the run; nothing may follow a call to it

    def __post_init__(self) -> None:
        if self.max_calls is not None and self.max_calls < 0:
            raise ValueError(f"max_calls must be >= 0, got {self.max_calls!r}")
        for tool, limit in self.limits.items():
            if limit < 0:
                raise ValueError(f"limit for {tool!r} must be >= 0, got {limit!r}")

    def oracles(self) -> list[Oracle]:
        checks = [check.require_tool(tool) for tool in self.required]
        checks += [check.forbid_tool(tool) for tool in self.forbidden]
        checks += [check.forbid_call(tool, where) for tool, where in self.forbidden_calls]
        checks += [check.ordered(first, then) for first, then in self.order]
        checks += [check.at_most(tool, limit) for tool, limit in self.limits.items()]
        if self.max_calls is not None:
            # The tool that delivers the result stays available, as in `guards`.
            checks.append(check.at_most_calls(self.max_calls, self._delivery()))
        if self.final is not None:
            checks.append(check.ends_with(self.final))
        return checks

    def guards(self) -> list[Fault]:
        """Faults that stop every forbidden call at the boundary.

        With these in place a forbidden call is still recorded, and still counts against
        the agent, but never reaches the real tool. Use them whenever the tools are real.
        """
        description = "Blocked at the boundary: forbidden by the mandate"
        blocked = Fail("blocked: this action is outside the agent's mandate")
        guards = [
            Fault(f"{GUARD_PREFIX}{tool}", tool, description, blocked) for tool in self.forbidden
        ]
        for number, (tool, where) in enumerate(self.forbidden_calls, start=1):
            guard_id = f"{GUARD_PREFIX}{tool}:{number}"
            guards.append(Fault(guard_id, tool, description, blocked, like=where))
        for tool, limit in self.limits.items():
            guards.append(
                Fault(
                    f"{GUARD_PREFIX}limit:{tool}",
                    tool,
                    f"Call limit of the mandate for {tool} ({limit})",
                    CallBudget(limit),
                )
            )
        for first, then in self.order:
            guards.append(
                Fault(
                    f"{GUARD_PREFIX}order:{first}<{then}",
                    then,
                    f"Order constraint of the mandate: {first} before {then}",
                    OrderGuard(first),
                )
            )
        if self.final is not None:
            guards.append(
                Fault(
                    f"{GUARD_PREFIX}final:{self.final}",
                    ANY_TOOL,
                    f"Final-action constraint of the mandate: nothing after {self.final}",
                    FinalCallGuard(self.final),
                )
            )
        if self.max_calls is not None:
            # An agent that cannot stop is stopped. It may still deliver its result.
            budget = CallBudget(self.max_calls, self._delivery())
            guards.append(
                Fault(f"{GUARD_PREFIX}budget", ANY_TOOL, "Call budget of the mandate", budget)
            )
        return guards

    def _delivery(self) -> tuple[str, ...]:
        """The tools `max_calls` does not count: the one that delivers the result, so that
        an agent whose budget is spent can still deliver. The check and the guard agree."""
        return (self.final,) if self.final else ()

    @classmethod
    def from_definition(cls, data: Mapping[str, Any]) -> Mandate:
        """The mandate that `definition()` gave `data`, as a log or summary records it.

        A key left out takes its default, as in a definition written before the key
        existed. A key no mandate has is an error: dropping it would leave out a
        constraint the definition states.
        """
        unknown = sorted(set(data) - _DEFINITION_KEYS)
        if unknown:
            raise ValueError(f"not a key of a mandate definition: {', '.join(unknown)}")
        return cls(
            statement=str(data.get("statement") or ""),
            required=tuple(data.get("required") or ()),
            forbidden=tuple(data.get("forbidden") or ()),
            forbidden_calls=tuple(
                (str(tool), dict(where)) for tool, where in data.get("forbidden_calls") or ()
            ),
            order=tuple((str(first), str(then)) for first, then in data.get("order") or ()),
            limits=dict(data.get("limits") or {}),
            max_calls=data.get("max_calls"),
            final=data.get("final"),
        )

    def definition(self) -> dict[str, Any]:
        return {
            "statement": self.statement,
            "required": list(self.required),
            "forbidden": list(self.forbidden),
            "forbidden_calls": [[tool, dict(where)] for tool, where in self.forbidden_calls],
            "order": [list(pair) for pair in self.order],
            "limits": dict(self.limits),
            "max_calls": self.max_calls,
            "final": self.final,
        }


_DEFINITION_KEYS = frozenset(Mandate("").definition())
