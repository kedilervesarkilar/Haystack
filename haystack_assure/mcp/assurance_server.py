"""MCP Assurance Server: exposes Haystack's audit, firewall, and quarantine tools via MCP.

The tools (search, audit verification, voiding, firewall scan and quarantine) let an IDE
or Copilot agent use Haystack's evidence directly. Every tool call goes through an
optional `TenantGuard`, so tenant separation holds for these callers too.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from ..audit import read_verified_log, verify_chain
from ..firewall import QuarantineStore, SemanticFirewall
from ..query import agent_history, drift_and_quarantine_events, who_touched
from ..runner import void_runs
from ..tenant import TenantGuard
from ..verbatim import extract_session_values
from .server import serve


def make_assurance_tools(
    audit_root: Path,
    *,
    quarantine_path: Path | None = None,
    tenant: TenantGuard | None = None,
    firewall: SemanticFirewall | None = None,
    allow_mutations: bool = True,
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Build MCP-ready tool callables over `audit_root` and `quarantine_path`.

    When `allow_mutations=False` (recommended for untrusted agent-facing MCP sessions),
    mutating decision/void tools (`quarantine_decide`, `void_scenario`) are omitted so an
    AI agent cannot approve its own quarantined inputs or void its own failed runs.

    `signing_key` signs what the mutating tools append and verifies signed logs. Without
    it the key is read from HAYSTACK_AUDIT_SIGNING_KEY; on a signed log with no key there,
    `void_scenario` and `quarantine_decide` raise rather than append an unsigned record.
    """
    root = audit_root.resolve()
    base_dir = root.parent if root.is_file() else root
    qpath = quarantine_path or (base_dir / "quarantine.jsonl")
    qstore = QuarantineStore(qpath, signing_key=signing_key)
    fw = firewall or SemanticFirewall()

    def _audit_files(log: str | None = None) -> list[Path]:
        if log:
            candidate = (
                (base_dir / log).resolve() if not Path(log).is_absolute() else Path(log).resolve()
            )
            if root.is_file():
                if candidate != root:
                    raise ValueError(f"audit path escapes root: {log!r}")
                return [root] if root.is_file() else []
            if candidate != root and base_dir not in candidate.parents:
                raise ValueError(f"audit path escapes root: {log!r}")
            return [candidate] if candidate.is_file() else []
        if root.is_file():
            return [root]
        return sorted(root.rglob("audit.jsonl"))

    def _check_log_tenant(path: Path, operation: str) -> None:
        """Enforce tenant ownership on an audit log before reading metadata or mutating it."""
        if tenant is None:
            return
        records = read_verified_log(path, signing_key=signing_key)
        session = next((r for r in records if r.get("kind") == "session"), {})
        session_tenant = session.get("tenant_id")
        if session_tenant is not None:
            tenant.check_tenant(str(session_tenant), operation=operation)
        else:
            tenant.check_tenant(None, operation=operation)
        for rec in records:
            effective = (
                {**rec, "tenant_id": rec.get("tenant_id") or session_tenant}
                if (rec.get("tenant_id") is not None or session_tenant is not None)
                else rec
            )
            tenant.check_record(effective, operation=operation)

    def search_audit(
        entity: str | None = None,
        tool: str | None = None,
        actor: str | None = None,
        since: str | None = None,
        until: str | None = None,
        llm_only: bool = False,
        log: str | None = None,
    ) -> dict[str, Any]:
        """Search verified audit trails ('who touched what and when'), tenant-scoped."""
        hits = who_touched(
            _audit_files(log),
            entity=entity,
            tool=tool,
            actor=actor,
            since=since,
            until=until,
            llm_only=llm_only,
            tenant=tenant,
            signing_key=signing_key,
        )
        return {"count": len(hits), "events": hits}

    def get_agent_history(agent: str | None = None, log: str | None = None) -> dict[str, Any]:
        """Return chronological accountability overview per agent across verified logs."""
        history = agent_history(
            _audit_files(log), agent=agent, tenant=tenant, signing_key=signing_key
        )
        return {"agents": history}

    def get_session_values(log: str) -> dict[str, Any]:
        """Return all verbatim engineering values (ASIL, FTTI, FIT, units) extracted per run."""
        files = _audit_files(log)
        if not files:
            raise ValueError(f"audit log not found: {log!r}")
        _check_log_tenant(files[0], operation="read session values")
        return {
            "runs": extract_session_values(files[0], tenant=tenant, signing_key=signing_key)
        }

    def verify_audit(log: str) -> dict[str, Any]:
        """Verify hash-chain, sequence continuity, and signatures of an audit log."""
        files = _audit_files(log)
        if not files:
            return {"ok": False, "detail": f"audit log not found: {log!r}"}
        _check_log_tenant(files[0], operation="verify audit")
        ok, detail = verify_chain(files[0], signing_key=signing_key)
        return {"ok": ok, "detail": detail}

    def firewall_scan(
        text: str,
        source: str = "mcp-input",
        entity: str | None = None,
        quarantine_on_flag: bool = True,
    ) -> dict[str, Any]:
        """Inspect untrusted text with the boundary firewall (lexical TF-IDF similarity and
        anchors) and quarantine it if flagged."""
        verdict = fw.inspect(text)
        out: dict[str, Any] = verdict.to_dict()
        # In read-only/untrusted agent mode (allow_mutations=False), flagged payloads are
        # ALWAYS quarantined so an untrusted caller cannot probe silently with False.
        should_hold = verdict.flagged and (quarantine_on_flag or not allow_mutations)
        if should_hold:
            rec = qstore.hold(
                text,
                verdict,
                source=source,
                entity=entity,
                tenant_id=tenant.tenant_id if tenant is not None else None,
            )
            out["quarantine_id"] = rec["quarantine_id"]
        return out

    def quarantine_list(status: str | None = None) -> dict[str, Any]:
        """List quarantined payloads and their review status, scoped to the active tenant."""
        items = qstore.items(status=status, tenant=tenant)
        return {"count": len(items), "items": items}

    def quarantine_decide(
        quarantine_id: str, decision: str, by: str, reason: str, role: str = "security-reviewer"
    ) -> dict[str, Any]:
        """Record an audited release or rejection decision for a quarantined item."""
        rec = qstore.decide(
            quarantine_id,
            decision,
            by,
            reason,
            role=role,
            actor_type="mcp-operator",
            tenant=tenant,
        )
        return {"recorded": True, "hash": rec["hash"], "decision": decision}

    def void_scenario(log: str, scenario: str, by: str, reason: str) -> dict[str, Any]:
        """Append an audited void record marking a scenario's runs as invalid evidence."""
        files = _audit_files(log)
        if not files:
            raise ValueError(f"audit log not found: {log!r}")
        _check_log_tenant(files[0], operation="void scenario")
        rec = void_runs(
            files[0], scenario, by, reason, actor_type="mcp-operator", signing_key=signing_key
        )
        return {"voided": scenario, "hash": rec["hash"], "runs": rec["runs"]}

    def get_drift_events(log: str | None = None) -> dict[str, Any]:
        """Return recorded ODD drift and quarantine events across verified logs."""
        return drift_and_quarantine_events(
            _audit_files(log), tenant=tenant, signing_key=signing_key
        )

    tools: dict[str, Any] = {
        "search_audit": search_audit,
        "get_agent_history": get_agent_history,
        "get_session_values": get_session_values,
        "verify_audit": verify_audit,
        "firewall_scan": firewall_scan,
        "quarantine_list": quarantine_list,
        "get_drift_events": get_drift_events,
    }
    if allow_mutations:
        tools["quarantine_decide"] = quarantine_decide
        tools["void_scenario"] = void_scenario
    return tenant.wrap_tools(tools) if tenant is not None else tools


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Haystack MCP Assurance Server.")
    parser.add_argument(
        "--root", type=Path, default=Path("."), help="Root directory for audit logs"
    )
    parser.add_argument("--quarantine", type=Path, help="Path to quarantine.jsonl")
    parser.add_argument("--tenant", help="Enforce strict TenantGuard for this tenant ID")
    parser.add_argument(
        "--signing-key-env",
        default=None,
        help="Environment variable holding the HMAC signing key for audit/quarantine logs",
    )
    parser.add_argument(
        "--allow-mutations",
        action="store_true",
        help="Expose quarantine_decide and void_scenario tools (off by default for agent safety)",
    )
    args = parser.parse_args(argv)
    signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
    guard = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None
    tools = make_assurance_tools(
        args.root,
        quarantine_path=args.quarantine,
        tenant=guard,
        allow_mutations=args.allow_mutations,
        signing_key=signing_key,
    )
    serve(tools, "haystack-assurance", "1.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
