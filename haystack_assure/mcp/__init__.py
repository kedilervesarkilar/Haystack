"""Model Context Protocol support: the fault-injecting proxy and a minimal client and server."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path


def proxy_command(
    server: Sequence[str],
    trace: Path | str,
    plan: Path | str | None = None,
    *,
    python_exe: str | None = None,
    tenant: str | None = None,
    tenant_path_prefix: str | None = None,
    allowed_tenants: Sequence[str] = (),
    agent_id: str | None = None,
    agent_role: str | None = None,
) -> list[str]:
    """The command line that runs the MCP server `server` behind the fault-injecting proxy.

    Calls are recorded to `trace`. Faults are read from `plan`; without it the proxy only records.
    """
    options = ["--trace", str(trace)]
    if plan is not None:
        options += ["--plan", str(plan)]
    if tenant is not None:
        options += ["--tenant", tenant]
    if tenant_path_prefix is not None:
        options += ["--tenant-path-prefix", tenant_path_prefix]
    for allowed in allowed_tenants:
        options += ["--allowed-tenant", allowed]
    if agent_id is not None:
        options += ["--agent-id", agent_id]
    if agent_role is not None:
        options += ["--agent-role", agent_role]
    return [python_exe or sys.executable, "-m", f"{__name__}.proxy", *options, "--", *server]
