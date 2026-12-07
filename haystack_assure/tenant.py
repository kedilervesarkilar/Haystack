"""Multi-tenant isolation (`TenantGuard`) for tool calls, audit records and queries.

A `TenantGuard` holds one tenant's scope. It rejects a tool call whose arguments name
another tenant or a path outside the tenant's prefix, before the tool runs, and it filters
audit records and query results to the tenant's own.

What it does not do: it does not filter what a tool returns. A tool that answers a
permitted request with another tenant's data passes the guard; such a tool has to scope
its own results, or its results have to be passed through `filter_records`.
"""

from __future__ import annotations

import functools
import inspect
import posixpath
import re
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .faults import ToolError

_TENANT_ARG_KEYS = frozenset(
    {
        "tenant_id",
        "tenant",
        "org_id",
        "organization_id",
        "namespace",
        "customer_id",
        "account_id",
        "workspace_id",
        "project_id",
    }
)
_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "file_path",
        "filepath",
        "filename",
        "target_path",
        "output_path",
        "dest",
        "src",
        "dir",
        "directory",
        "folder",
        "uri",
        "log",
    }
)
_WIN_DRIVE = re.compile(r"^[A-Za-z]:")


class TenantViolation(ToolError):
    """Raised when an agent or query attempts to cross a tenant boundary."""


def _is_absolute(raw: str) -> bool:
    cleaned = raw.replace("\\", "/").strip()
    return cleaned.startswith("/") or bool(_WIN_DRIVE.match(cleaned))


def _normalize_rel(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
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
        object.__setattr__(self, "tenant_id", self.tenant_id.strip())
        object.__setattr__(
            self,
            "allowed_tenants",
            tuple(str(t).strip() for t in self.allowed_tenants if str(t).strip()),
        )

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
        self._lock = threading.Lock()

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
        """Constructively inspect tool arguments (including nested dicts/lists) before execution."""
        self._walk_args(tool, args)

    def _walk_args(self, tool: str, obj: Any) -> None:
        if isinstance(obj, Mapping):
            for key, value in obj.items():
                key_low = str(key).lower()
                if key_low in _TENANT_ARG_KEYS and value is not None:
                    self.check_tenant(str(value).strip(), operation=f"call {tool}")
                if self.context.path_prefix is not None and key_low in _PATH_ARG_KEYS:
                    if isinstance(value, str) and value.strip():
                        self._check_path(tool, value)
                    elif isinstance(value, (list, tuple)):
                        for item in value:
                            if isinstance(item, str) and item.strip():
                                self._check_path(tool, item)
                if isinstance(value, (Mapping, list, tuple)):
                    self._walk_args(tool, value)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (Mapping, list, tuple)):
                    self._walk_args(tool, item)

    def _check_path(self, tool: str, raw: str) -> None:
        assert self.context.path_prefix is not None
        prefix_raw = self.context.path_prefix.replace("\\", "/").strip()
        prefix_is_abs = _is_absolute(prefix_raw)
        raw_is_abs = _is_absolute(raw)
        if raw_is_abs != prefix_is_abs:
            self._deny(
                f"call {tool}",
                raw,
                f"path {raw!r} crosses absolute/relative boundary for tenant {self.tenant_id!r}",
            )
        expected_norm = _normalize_rel(prefix_raw).rstrip("/")
        norm = _normalize_rel(raw)
        if not prefix_is_abs and (norm == ".." or norm.startswith("../")):
            self._deny(
                f"call {tool}",
                raw,
                f"path {raw!r} traverses outside tenant {self.tenant_id!r} "
                f"prefix {expected_norm!r}",
            )
        if expected_norm in ("", "."):
            return
        expected_dir = expected_norm + "/"
        if not (norm == expected_norm or norm.startswith(expected_dir)):
            self._deny(
                f"call {tool}",
                raw,
                f"path {raw!r} escapes tenant {self.tenant_id!r} prefix {expected_dir!r}",
            )

    def allows_record(self, record: Mapping[str, Any]) -> bool:
        """Return True iff `record` belongs to this guard's permitted tenant scope."""
        rec_tenant = record.get("tenant_id")
        if rec_tenant is None and isinstance(record.get("meta"), Mapping):
            rec_tenant = record["meta"].get("tenant_id")
        if rec_tenant is None:
            return not self.strict_untagged
        return str(rec_tenant) in self.context.permitted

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
        """Wrap every tool function so cross-tenant arguments are rejected before execution.

        Arguments are checked whether they are passed by keyword or by position: positional
        arguments are bound to the tool's parameter names first. What the tool returns is not
        checked (see the module docstring).
        """
        wrapped: dict[str, Callable[..., Any]] = {}
        for name, func in tools.items():
            wrapped[name] = self._wrap_one(name, func)
        return wrapped

    def _wrap_one(self, name: str, func: Callable[..., Any]) -> Callable[..., Any]:
        try:
            signature: inspect.Signature | None = inspect.signature(func)
        except (TypeError, ValueError):
            signature = None

        @functools.wraps(func)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            self.check_tool_call(name, self._named_arguments(signature, args, kwargs))
            return func(*args, **kwargs)

        return guarded

    @staticmethod
    def _named_arguments(
        signature: inspect.Signature | None, args: tuple[Any, ...], kwargs: Mapping[str, Any]
    ) -> dict[str, Any]:
        """The call's arguments by parameter name. The rule: `tenant_id="b"` passed by
        position is the same argument as passed by keyword. Positional arguments that
        cannot be bound to a name (no signature, or a call that does not bind) are still
        inspected for nested mappings, under "*args"."""
        if signature is not None:
            try:
                bound = signature.bind(*args, **kwargs)
            except TypeError:
                pass
            else:
                named: dict[str, Any] = {}
                for param_name, value in bound.arguments.items():
                    kind = signature.parameters[param_name].kind
                    if kind is inspect.Parameter.VAR_KEYWORD and isinstance(value, Mapping):
                        named.update(value)
                    else:
                        named[param_name] = value
                return named
        return {**kwargs, "*args": list(args)} if args else dict(kwargs)

    def _deny(self, operation: str, target: Any, reason: str) -> None:
        with self._lock:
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
