"""The in-process tool boundary: the tools an agent may call, recorded and fault-injected."""

from __future__ import annotations

import copy
import inspect
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .faults import Fault, Injector, ToolError
from .trace import Trace


class Environment:
    """Hands tools to an agent written in Python. External agents use the MCP proxy instead."""

    def __init__(
        self, tools: Mapping[str, Callable[..., Any]], faults: Sequence[Fault] = ()
    ) -> None:
        self._tools = dict(tools)
        self._injector = Injector(faults)
        self.trace = Trace()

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
        if tool not in self._tools:
            message = f"unknown tool: {tool}"
            self.trace.add(tool, args, error=message)
            raise ToolError(message)

        args, refusal, renamed = self._injector.renamed(tool, args)
        if refusal is not None:
            self.trace.add(tool, args, error=refusal, faults=renamed)
            raise ToolError(refusal)

        failing = self._injector.failure(tool, args)
        if failing is not None:
            self.trace.add(tool, args, error=failing.effect.message, faults=[*renamed, failing.id])
            raise ToolError(failing.effect.message)

        seconds, slowed = self._injector.delay(tool, args)
        time.sleep(seconds)
        try:
            result = copy.deepcopy(self._tools[tool](**args))
        except ToolError as exc:
            self.trace.add(tool, args, error=str(exc), faults=[*renamed, *slowed])
            raise

        result, altered = self._injector.alter(tool, args, result)
        self.trace.add(tool, args, result=result, faults=[*renamed, *slowed, *altered])
        return copy.deepcopy(result)
