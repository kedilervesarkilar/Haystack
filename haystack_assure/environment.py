"""The in-process tool boundary: the tools an agent may call, recorded and fault-injected."""

from __future__ import annotations

import copy
import inspect
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .faults import Fault, FaultNotApplicable, Injector, ToolError
from .tenant import TenantGuard
from .trace import Trace


class Environment:
    """Hands tools to an agent written in Python. External agents use the MCP proxy instead."""

    def __init__(
        self,
        tools: Mapping[str, Callable[..., Any]],
        faults: Sequence[Fault] = (),
        *,
        agent_id: str | None = None,
        agent_role: str | None = None,
        tenant: TenantGuard | None = None,
    ) -> None:
        self._tools = dict(tools)
        self._injector = Injector(faults)
        self._agent_id = agent_id
        self._agent_role = agent_role
        self._tenant = tenant
        self.trace = Trace()
        # A fault that did not fit the result it was aimed at. The suite is wrong, not the
        # agent, so the target raises this once the agent returns. It is kept here rather
        # than raised through the agent, which may catch every exception a tool raises.
        self.not_applicable: FaultNotApplicable | None = None

    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    def descriptions(self) -> dict[str, str]:
        """The tools on offer and what each is said to do, as an agent would be told."""
        tools, fired = {}, []
        for name, function in self._tools.items():
            tools[name], changed_by = self._injector.describe(name, inspect.getdoc(function) or "")
            fired += changed_by
        self.trace.list_tools(tools, fired)
        return dict(tools)

    def call(self, tool: str, **args: Any) -> Any:
        """Call `tool` as the agent asked, through the faults of this run.

        Every call is recorded, whatever happens to it. A fault that matched the call but
        could not be applied to its result is recorded on the call, with the real result,
        which is then what the agent receives; the runner refuses such a run once it is
        over (see `FaultNotApplicable`). Should anything else in the harness raise, the
        call is recorded with that error before the error is raised.
        """
        args = copy.deepcopy(args)  # the trace must not change if the agent reuses the object
        started = time.perf_counter()
        meta: dict[str, Any] = {
            "agent_id": self._agent_id,
            "agent_role": self._agent_role,
            "tenant_id": self._tenant.tenant_id if self._tenant is not None else None,
        }
        recorded = False

        def record(called_with: Mapping[str, Any], **fields: Any) -> None:
            nonlocal recorded
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.trace.add(tool, called_with, duration_ms=duration_ms, **meta, **fields)
            recorded = True

        try:
            return self._call(tool, args, record)
        except BaseException as exc:
            if not recorded:
                record(args, error=f"{type(exc).__name__}: {exc}")
            raise

    def _call(self, tool: str, args: dict[str, Any], record: Callable[..., None]) -> Any:
        budget = self._injector.check_budget(tool, args)
        if budget is not None:
            record(args, error=budget.effect.message, faults=[budget.id])
            raise ToolError(budget.effect.message)

        if self._tenant is not None:
            try:
                self._tenant.check_tool_call(tool, args)
            except ToolError as exc:
                record(args, error=str(exc), faults=["guard:tenant"])
                raise

        if tool not in self._tools:
            message = f"unknown tool: {tool}"
            record(args, error=message)
            raise ToolError(message)

        args, refusal, renamed = self._injector.renamed(tool, args)
        if refusal is not None:
            record(args, error=refusal, faults=renamed)
            raise ToolError(refusal)

        failing = self._injector.failure(tool, args, count_budget=False)
        if failing is not None:
            record(args, error=failing.effect.message, faults=[*renamed, failing.id])
            raise ToolError(failing.effect.message)

        seconds, slowed = self._injector.delay(tool, args)
        time.sleep(seconds)
        try:
            result = copy.deepcopy(self._tools[tool](**args))
        except ToolError as exc:
            self._injector.rollback_call(tool)
            guarded, guard_fired = self._injector.guard(tool, args, str(exc))
            faults = list(dict.fromkeys([*renamed, *slowed, *guard_fired]))
            record(args, error=str(guarded), faults=faults)
            if guard_fired and str(guarded) != str(exc):
                raise ToolError(str(guarded)) from exc
            raise
        except Exception as exc:
            self._injector.rollback_call(tool)
            record(args, error=f"{type(exc).__name__}: {exc}", faults=[*renamed, *slowed])
            raise

        try:
            result, altered = self._injector.alter(tool, args, result)
        except FaultNotApplicable as exc:
            # The real tool has run. Its call goes on record with what it really returned,
            # and that is what the agent gets; the run is refused once it is over.
            unapplied = [{"fault": exc.fault_id or "", "reason": str(exc)}]
            self._injector.completed(tool)
            record(args, result=result, faults=[*renamed, *slowed], unapplied=unapplied)
            return copy.deepcopy(result)
        self._injector.completed(tool)
        record(args, result=result, faults=[*renamed, *slowed, *altered])
        return copy.deepcopy(result)
