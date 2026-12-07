"""Constructive multi-tenant isolation (`TenantGuard`) for tool calls, logs, and queries.

Implements Minimum requirement #10 (tenant separation): every tool call, audit record,
and query path passes through a constructive `TenantGuard` so cross-tenant data cannot
be read, written, or returned across tenant boundaries.
"""

from __future__ import annotations

import functools
import posixpath
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .faults import ToolError

_TENANT_ARG_KEYS = ("tenant_id", "tenant", "org_id", "organization_id", "namespace")
_PATH_ARG_KEYS = ("path", "file", "file_path", "filepath", "target_path", "dir", "directory")


class TenantViolation(ToolError):
    """Raised when an agent or query attempts to cross a tenant boundary."""


def _normalize_rel(raw: str) -> str:
    cleaned = raw.replace("\\", "/").lstrip("/")
    return posixpath.normpath(cleaned)


@dataclass(frozen=True)
class TenantContext:
    """Identity and tenant scope attached to a run, agent, or audit query."""

    tenant_id: str
    actor_id: str = ""
    actor_role: str = "agent"
    allowed_tenants: tuple[str, ...] = ()
    path_prefix: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")

    @property
    def permitted(self) -> frozenset[str]:
        return frozenset({self.tenant_id, *self.allowed_tenants})


class TenantGuard:
    """Constructive tenant boundary enforced at tool calls, proxies, and audit queries."""

    def __init__(
        self,
        tenant_id: str,
        *,
        allowed_tenants: Iterable[str] = (),
        path_prefix: str | None = None,
        strict_untagged: bool = False,
        actor_id: str = "",
        actor_role: str = "agent",
    ) -> None:
        self.context = TenantContext(
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_role=actor_role,
            allowed_tenants=tuple(allowed_tenants),
            path_prefix=path_prefix,
        )
        self.strict_untagged = strict_untagged
        self.denials: list[dict[str, Any]] = []

    @property
    def tenant_id(self) -> str:
        return self.context.tenant_id

    def check_tenant(self, target_tenant: str | None, *, operation: str = "access") -> None:
        """Raise `TenantViolation` if `target_tenant` is outside this guard's scope."""
        if target_tenant is None:
            if self.strict_untagged:
                self._deny(operation, None, "untagged resource blocked in strict tenant mode")
            return
        if target_tenant not in self.context.permitted:
            self._deny(
                operation,
                target_tenant,
                f"tenant {self.tenant_id!r} cannot {operation} tenant {target_tenant!r}",
            )

    def check_tool_call(self, tool: str, args: Mapping[str, Any]) -> None:
        """Constructively inspect tool arguments before execution."""
        for key in _TENANT_ARG_KEYS:
            if key in args and args[key] is not None:
                self.check_tenant(str(args[key]), operation=f"call {tool}")
        if self.context.path_prefix is not None:
            expected = _normalize_rel(self.context.path_prefix).rstrip("/") + "/"
            for key in _PATH_ARG_KEYS:
                raw = args.get(key)
                if not isinstance(raw, str) or not raw.strip():
                    continue
                norm = _normalize_rel(raw)
                if (
                    norm == ".."
                    or norm.startswith("../")
                    or not (norm == expected.rstrip("/") or norm.startswith(expected))
                ):
                    self._deny(
                        f"call {tool}",
                        raw,
                        f"path {raw!r} escapes tenant {self.tenant_id!r} prefix {expected!r}",
                    )

    def check_record(self, record: Mapping[str, Any], *, operation: str = "read") -> None:
        """Enforce tenant scope on a single audit or trace record."""
        rec_tenant = record.get("tenant_id")
        if rec_tenant is None and isinstance(record.get("meta"), Mapping):
            rec_tenant = record["meta"].get("tenant_id")
        self.check_tenant(
            str(rec_tenant) if rec_tenant is not None else None,
            operation=operation,
        )

    def filter_records(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        raise_on_foreign: bool = False,
    ) -> list[dict[str, Any]]:
        """Return only records belonging to this guard's permitted tenant(s)."""
        kept: list[dict[str, Any]] = []
        for record in records:
            rec_tenant = record.get("tenant_id")
            if rec_tenant is None and isinstance(record.get("meta"), Mapping):
                rec_tenant = record["meta"].get("tenant_id")
            if rec_tenant is None:
                if self.strict_untagged:
                    if raise_on_foreign:
                        self._deny("query", None, "untagged record blocked in strict tenant mode")
                    continue
                kept.append(dict(record))
            elif str(rec_tenant) in self.context.permitted:
                kept.append(dict(record))
            elif raise_on_foreign:
                self._deny(
                    "query",
                    str(rec_tenant),
                    f"tenant {self.tenant_id!r} cannot query tenant {rec_tenant!r}",
                )
        return kept

    def tag_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Attach this guard's tenant_id to an outgoing record."""
        return {**record, "tenant_id": self.tenant_id}

    def wrap_tools(self, tools: Mapping[str, Callable[..., Any]]) -> dict[str, Callable[..., Any]]:
        """Wrap every tool function so cross-tenant arguments are rejected before execution."""
        wrapped: dict[str, Callable[..., Any]] = {}
        for name, func in tools.items():
            wrapped[name] = self._wrap_one(name, func)
        return wrapped

    def _wrap_one(self, name: str, func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def guarded(**kwargs: Any) -> Any:
            self.check_tool_call(name, kwargs)
            return func(**kwargs)

        return guarded

    def _deny(self, operation: str, target: Any, reason: str) -> None:
        self.denials.append(
            {
                "tenant_id": self.tenant_id,
                "actor_id": self.context.actor_id,
                "actor_role": self.context.actor_role,
                "operation": operation,
                "target": target,
                "reason": reason,
            }
        )
        raise TenantViolation(f"tenant isolation violation: {reason}")
