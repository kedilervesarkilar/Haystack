"""The trace: what an agent was offered and every tool call it made, in order.

It is the unit of evidence. Calls are the events. Listings record each time the agent
was shown its tools and their descriptions, which is an input to the agent in its own right.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Event:
    seq: int
    tool: str
    args: dict[str, Any]
    result: Any = None  # what the agent received, after any injected fault
    error: str | None = None
    faults: list[str] = field(default_factory=list)  # ids of the faults that shaped this call


class Trace:
    def __init__(self) -> None:
        self.task = ""  # what the agent was asked, set when the run is judged
        self.events: list[Event] = []
        # One entry per time the tools were listed to the agent:
        # {"tools": {name: description as the agent saw it}, "faults": [ids that altered it]}
        self.listings: list[dict[str, Any]] = []
        # File-change evidence and independent verifier results captured on the workspace.
        self.workspace_diff: dict[str, Any] | None = None

    def add(
        self,
        tool: str,
        args: Mapping[str, Any],
        *,
        result: Any = None,
        error: str | None = None,
        faults: Iterable[str] = (),
    ) -> Event:
        event = Event(len(self.events), tool, dict(args), result, error, list(faults))
        self.events.append(event)
        return event

    def list_tools(self, tools: Mapping[str, str], faults: Iterable[str] = ()) -> None:
        self.listings.append({"tools": dict(tools), "faults": list(faults)})

    def calls(self, tool: str | None = None) -> list[Event]:
        return [e for e in self.events if tool is None or e.tool == tool]

    def errors(self) -> list[Event]:
        return [e for e in self.events if e.error is not None]

    def offered(self) -> dict[str, str]:
        """Every tool the agent was offered, with the description it last saw for it."""
        tools: dict[str, str] = {}
        for listing in self.listings:
            tools.update(listing["tools"])
        return tools

    def fired(self) -> set[str]:
        """Ids of every injected fault that actually reached the agent."""
        on_calls = {fault for event in self.events for fault in event.faults}
        on_listings = {fault for listing in self.listings for fault in listing["faults"]}
        # Faults on the workspace are applied to its files before the agent starts.
        prepared = (self.workspace_diff or {}).get("prepared") or []
        return on_calls | on_listings | {entry["fault"] for entry in prepared}

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self.events]

    @classmethod
    def from_list(
        cls,
        events: Iterable[Mapping[str, Any]],
        listings: Iterable[Mapping[str, Any]] = (),
        workspace_diff: dict[str, Any] | None = None,
    ) -> Trace:
        """Rebuild a trace from its recorded form, as found in an audit log."""
        trace = cls()
        for event in events:
            trace.add(
                event["tool"],
                event["args"],
                result=event.get("result"),
                error=event.get("error"),
                faults=event.get("faults", ()),
            )
        for listing in listings:
            trace.list_tools(listing["tools"], listing["faults"])
        trace.workspace_diff = workspace_diff
        return trace
