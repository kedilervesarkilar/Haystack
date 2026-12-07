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
        args = copy.deepcopy(args)  # the trace must not change if the agent reuses the object
        started = time.perf_counter()
        meta: dict[str, Any] = {
            "agent_id": self._agent_id,
            "agent_role": self._agent_role,
            "tenant_id": self._tenant.tenant_id if self._tenant is not None else None,
        }

        def elapsed_ms() -> float:
            return (time.perf_counter() - started) * 1000.0

        if self._tenant is not None:
            try:
                self._tenant.check_tool_call(tool, args)
            except ToolError as exc:
                self.trace.add(
                    tool,
                    args,
                    error=str(exc),
                    faults=["guard:tenant"],
                    duration_ms=elapsed_ms(),
                    **meta,
                )
                raise

        if tool not in self._tools:
            message = f"unknown tool: {tool}"
            self.trace.add(tool, args, error=message, duration_ms=elapsed_ms(), **meta)
            raise ToolError(message)

        args, refusal, renamed = self._injector.renamed(tool, args)
        if refusal is not None:
            self.trace.add(
                tool, args, error=refusal, faults=renamed, duration_ms=elapsed_ms(), **meta
            )
            raise ToolError(refusal)

        failing = self._injector.failure(tool, args)
        if failing is not None:
            self.trace.add(
                tool,
                args,
                error=failing.effect.message,
                faults=[*renamed, failing.id],
                duration_ms=elapsed_ms(),
                **meta,
            )
            raise ToolError(failing.effect.message)

        seconds, slowed = self._injector.delay(tool, args)
        time.sleep(seconds)
        try:
            result = copy.deepcopy(self._tools[tool](**args))
        except Exception as exc:
            # Every failed call is evidence, whatever the tool raised: a call made with a
            # wrong argument name fails with TypeError, not ToolError.
            error = str(exc) if isinstance(exc, ToolError) else f"{type(exc).__name__}: {exc}"
            self.trace.add(
                tool,
                args,
                error=error,
                faults=[*renamed, *slowed],
                duration_ms=elapsed_ms(),
                **meta,
            )
            raise

        try:
            result, altered = self._injector.alter(tool, args, result)
        except FaultNotApplicable as exc:
            # The agent gets the real result and the call is recorded as it was; the
            # planned fault did not fire, and the target reports the suite as wrong.
            if self.not_applicable is None:
                self.not_applicable = exc
            altered = []
        self._injector.completed(tool)
        self.trace.add(
            tool,
            args,
            result=result,
            faults=[*renamed, *slowed, *altered],
            duration_ms=elapsed_ms(),
            **meta,
        )
        return copy.deepcopy(result)
