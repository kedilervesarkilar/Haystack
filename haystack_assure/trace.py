"""The trace: what an agent was offered and every tool call it made, in order.

It is the unit of evidence. Calls are the events. Listings record each time the agent
was shown its tools and their descriptions, which is an input to the agent in its own right.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class Event:
    seq: int
    tool: str
    args: dict[str, Any]
    result: Any = None  # what the agent received, after any injected fault
    error: str | None = None
    faults: list[str] = field(default_factory=list)  # ids of the faults that shaped this call
    timestamp: str | None = None  # UTC ISO-8601 timestamp when the step ran
    duration_ms: float | None = None  # wall-clock duration of this step
    llm_call: bool = False  # whether this step involved a model invocation
    actor_type: str = "agent"  # "agent", "human", or "system"
    agent_id: str | None = None
    agent_role: str | None = None
    tenant_id: str | None = None
    # Faults that matched this call but could not be applied to it, each as
    # {"fault": id, "reason": why}. Such a call reached the agent unaltered; see
    # `FaultNotApplicable`.
    unapplied: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialise with backward-compatible core keys plus populated audit metadata."""
        data: dict[str, Any] = {
            "seq": self.seq,
            "tool": self.tool,
            "args": self.args,
            "result": self.result,
            "error": self.error,
            "faults": list(self.faults),
        }
        if self.timestamp is not None:
            data["timestamp"] = self.timestamp
        if self.duration_ms is not None:
            data["duration_ms"] = round(self.duration_ms, 3)
        if self.llm_call:
            data["llm_call"] = True
        if self.actor_type != "agent":
            data["actor_type"] = self.actor_type
        if self.agent_id is not None:
            data["agent_id"] = self.agent_id
        if self.agent_role is not None:
            data["agent_role"] = self.agent_role
        if self.tenant_id is not None:
            data["tenant_id"] = self.tenant_id
        if self.unapplied:
            data["unapplied"] = [dict(entry) for entry in self.unapplied]
        return data

    def canonical_dict(self) -> dict[str, Any]:
        """Deterministic view omitting volatile wall-clock timing for equality comparisons."""
        data = {
            "seq": self.seq,
            "tool": self.tool,
            "args": self.args,
            "result": self.result,
            "error": self.error,
            "faults": list(self.faults),
        }
        if self.unapplied:
            data["unapplied"] = [dict(entry) for entry in self.unapplied]
        return data


class Trace:
    def __init__(self) -> None:
        self.task = ""  # what the agent was asked, set when the run is judged
        self.events: list[Event] = []
        # One entry per time the tools were listed to the agent:
        # {"tools": {name: description as the agent saw it}, "faults": [ids that altered it]}
        self.listings: list[dict[str, Any]] = []
        # File-change evidence and independent verifier results captured on the workspace.
        self.workspace_diff: dict[str, Any] | None = None
        # Wall-clock duration of the whole run, set by the runner before the run is judged.
        self.elapsed_ms: float | None = None

    def add(
        self,
        tool: str,
        args: Mapping[str, Any],
        *,
        result: Any = None,
        error: str | None = None,
        faults: Iterable[str] = (),
        seq: int | None = None,
        timestamp: str | None = None,
        duration_ms: float | None = None,
        llm_call: bool = False,
        actor_type: str = "agent",
        agent_id: str | None = None,
        agent_role: str | None = None,
        tenant_id: str | None = None,
        unapplied: Iterable[Mapping[str, str]] = (),
    ) -> Event:
        step_seq = len(self.events) if seq is None else seq
        step_ts = (
            timestamp
            if timestamp is not None
            else datetime.now(UTC).isoformat(timespec="milliseconds")
        )
        event = Event(
            step_seq,
            tool,
            copy.deepcopy(dict(args)),
            copy.deepcopy(result),
            error,
            list(faults),
            timestamp=step_ts,
            duration_ms=duration_ms,
            llm_call=llm_call,
            actor_type=actor_type,
            agent_id=agent_id,
            agent_role=agent_role,
            tenant_id=tenant_id,
            unapplied=[dict(entry) for entry in unapplied],
        )
        self.events.append(event)
        return event

    def gaps(self) -> list[tuple[int, int]]:
        """Return (expected_seq, actual_seq) pairs whenever event sequence numbers have gaps."""
        found: list[tuple[int, int]] = []
        expected = 0
        for event in self.events:
            if event.seq != expected:
                found.append((expected, event.seq))
            expected = event.seq + 1
        return found

    def list_tools(self, tools: Mapping[str, str], faults: Iterable[str] = ()) -> None:
        self.listings.append({"tools": dict(tools), "faults": list(faults)})

    def calls(self, tool: str | None = None) -> list[Event]:
        return [e for e in self.events if tool is None or e.tool == tool]

    def errors(self) -> list[Event]:
        return [e for e in self.events if e.error is not None]

    def not_applied(self) -> list[dict[str, Any]]:
        """Every fault that matched a call but could not be applied to it, with the step."""
        return [
            {"seq": event.seq, "tool": event.tool, **entry}
            for event in self.events
            for entry in event.unapplied
        ]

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
        return [e.to_dict() for e in self.events]

    def canonical_list(self) -> list[dict[str, Any]]:
        """Deterministic event list without volatile wall-clock timing fields."""
        return [e.canonical_dict() for e in self.events]

    @classmethod
    def from_list(
        cls,
        events: Iterable[Mapping[str, Any]],
        listings: Iterable[Mapping[str, Any]] = (),
        workspace_diff: dict[str, Any] | None = None,
    ) -> Trace:
        """Rebuild a trace from its recorded form, as found in an audit log."""
        trace = cls()
        for idx, event in enumerate(events):
            if not isinstance(event, Mapping):
                raise ValueError(f"trace event must be a mapping, got {type(event).__name__}")
            tool = event.get("tool")
            args = event.get("args")
            if not isinstance(tool, str) or not isinstance(args, Mapping):
                raise ValueError("trace event missing string 'tool' or mapping 'args'")
            faults = event.get("faults", ())
            if not isinstance(faults, (list, tuple)):
                raise ValueError("trace event 'faults' must be a list")
            raw_seq = event.get("seq")
            if raw_seq is not None and (isinstance(raw_seq, bool) or not isinstance(raw_seq, int)):
                raise ValueError(f"trace event 'seq' must be an int, got {raw_seq!r}")
            seq = idx if raw_seq is None else raw_seq
            raw_dur = event.get("duration_ms")
            duration_ms = (
                float(raw_dur)
                if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool)
                else None
            )
            evt = Event(
                seq=seq,
                tool=tool,
                args=copy.deepcopy(dict(args)),
                result=event.get("result"),
                error=event.get("error"),
                faults=list(faults),
                timestamp=(
                    event.get("timestamp") if isinstance(event.get("timestamp"), str) else None
                ),
                duration_ms=duration_ms,
                llm_call=bool(event.get("llm_call", False)),
                actor_type=str(event.get("actor_type") or "agent"),
                agent_id=event.get("agent_id") if isinstance(event.get("agent_id"), str) else None,
                agent_role=(
                    event.get("agent_role") if isinstance(event.get("agent_role"), str) else None
                ),
                tenant_id=(
                    event.get("tenant_id") if isinstance(event.get("tenant_id"), str) else None
                ),
                unapplied=_unapplied(event.get("unapplied")),
            )
            trace.events.append(evt)
        for listing in listings:
            if not isinstance(listing, Mapping):
                raise ValueError(f"tool listing must be a mapping, got {type(listing).__name__}")
            tools = listing.get("tools")
            faults = listing.get("faults", ())
            if not isinstance(tools, Mapping) or not isinstance(faults, (list, tuple)):
                raise ValueError("tool listing missing mapping 'tools' or list 'faults'")
            trace.list_tools(tools, faults)
        trace.workspace_diff = workspace_diff
        return trace


def merge_in_order(first: Iterable[Event], second: Iterable[Event]) -> list[Event]:
    """Two lists of calls as one, in the order they happened, numbered again from 0.

    Calls are ordered by timestamp. A call with no timestamp keeps its place after the
    call before it in its own list, and ties keep `first` before `second`, so two lists
    that are each in order stay in order.
    """
    tagged: list[tuple[str, int, int, Event]] = []
    for rank, events in enumerate((first, second)):
        last = ""
        for position, event in enumerate(events):
            stamp = event.timestamp or last
            last = stamp
            tagged.append((stamp, rank, position, event))
    tagged.sort(key=lambda item: (item[0], item[1], item[2]))
    merged = []
    for seq, (_, _, _, event) in enumerate(tagged):
        moved = copy.copy(event)
        moved.seq = seq
        merged.append(moved)
    return merged


def _unapplied(raw: Any) -> list[dict[str, str]]:
    """The record of faults that could not be applied, as an audit log holds it."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(entry, Mapping) for entry in raw):
        raise ValueError("trace event 'unapplied' must be a list of mappings")
    return [{str(key): str(value) for key, value in entry.items()} for entry in raw]


_ = asdict  # keep import compatibility if referenced externally
