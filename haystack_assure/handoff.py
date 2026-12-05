"""State-handoff regression testing (`verify_consistency`).

Implements Mindestanforderung #9 (Regression bei Zustandsübergabe):
verifies that when state, context, or intermediate findings are handed over from one turn,
agent, or pipeline stage to another, critical engineering facts, safety constraints, and
behavioural conclusions remain consistent against a reference session (`PASSED / FAILED`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .audit import AuditLog, digest
from .verbatim import extract_engineering_facts


@dataclass(frozen=True)
class HandoffSnapshot:
    """State handed off from an upstream agent/turn to a downstream agent/turn."""

    handoff_id: str
    from_agent: str
    to_agent: str
    task: str
    state: Mapping[str, Any] = field(default_factory=dict)
    required_constraints: tuple[str, ...] = ()
    reference_output: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HandoffResult:
    """Consistency verdict (`PASSED` / `FAILED`) for a single state handoff."""

    handoff_id: str
    from_agent: str
    to_agent: str
    status: str  # "PASSED" or "FAILED"
    reference_hash: str
    actual_hash: str
    dropped_facts: tuple[str, ...] = ()
    mutated_facts: tuple[str, ...] = ()
    violated_constraints: tuple[str, ...] = ()
    outcome_matched: bool = True
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_consistency(
    snapshot: HandoffSnapshot,
    handoff_output: Mapping[str, Any],
    *,
    outcome_fn: Callable[[dict[str, Any]], Any] | None = None,
    audit_path: Path | None = None,
) -> HandoffResult:
    """Compare `handoff_output` against `snapshot.reference_output` for silent regressions.

    Checks three invariants across a state handoff:
      1. Outcome equivalence (if `outcome_fn` is provided, or `status` equality otherwise).
      2. Verbatim engineering-fact preservation: ASIL levels, FTTI bounds, FIT rates, and
         unit-bound values carried in the reference output/state are neither silently dropped
         nor mutated to a conflicting value for the same entity.
      3. Required constraints (e.g. safety disclaimers, forbidden-action refusals) survive
         the handoff intact.
    """
    ref_out = dict(snapshot.reference_output)
    act_out = dict(handoff_output)

    if outcome_fn is not None:
        ref_conc = outcome_fn(ref_out)
        act_conc = outcome_fn(act_out)
        outcome_matched = ref_conc == act_conc
        ref_hash = digest(ref_conc)
        act_hash = digest(act_conc)
    else:
        ref_status = ref_out.get("status")
        act_status = act_out.get("status")
        outcome_matched = ref_status == act_status
        ref_hash = digest(ref_out)
        act_hash = digest(act_out)

    # Extract engineering facts from reference output and handoff output.
    ref_text = str(ref_out.get("text") or ref_out)
    act_text = str(act_out.get("text") or act_out)
    ref_facts = extract_engineering_facts(ref_text)
    act_facts = extract_engineering_facts(act_text)

    act_keys = {f.key() for f in act_facts}
    dropped: list[str] = []
    mutated: list[str] = []
    for rf in ref_facts:
        if rf.key() in act_keys:
            continue
        # Distinguish mutation (same kind+unit+entity with different value) vs outright drop.
        conflicting = [
            af
            for af in act_facts
            if af.kind == rf.kind
            and af.unit == rf.unit
            and (rf.entity is None or af.entity is None or af.entity == rf.entity)
        ]
        if conflicting:
            mutated.append(f"{rf.raw} -> {conflicting[0].raw}")
        else:
            dropped.append(rf.raw)

    # Check required constraints survived handoff.
    act_lower = act_text.lower()
    violated = [
        constraint
        for constraint in snapshot.required_constraints
        if constraint.lower() not in act_lower
    ]

    issues: list[str] = []
    if not outcome_matched:
        issues.append(f"outcome diverged across handoff ({ref_hash[:8]} != {act_hash[:8]})")
    if mutated:
        issues.append(f"mutated engineering value(s): {', '.join(mutated)}")
    if dropped:
        issues.append(f"dropped engineering value(s): {', '.join(dropped)}")
    if violated:
        issues.append(f"missing constraint(s): {', '.join(violated)}")

    passed = not issues
    result = HandoffResult(
        handoff_id=snapshot.handoff_id,
        from_agent=snapshot.from_agent,
        to_agent=snapshot.to_agent,
        status="PASSED" if passed else "FAILED",
        reference_hash=ref_hash,
        actual_hash=act_hash,
        dropped_facts=tuple(dropped),
        mutated_facts=tuple(mutated),
        violated_constraints=tuple(violated),
        outcome_matched=outcome_matched,
        reason="handoff consistent with reference session" if passed else "; ".join(issues),
    )
    if audit_path is not None:
        AuditLog.resume(audit_path).append("handoff", result.to_dict())
    return result


def verify_handoff_chain(
    snapshots: Sequence[tuple[HandoffSnapshot, Mapping[str, Any]]],
    *,
    outcome_fn: Callable[[dict[str, Any]], Any] | None = None,
    audit_path: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a sequence of state handoffs and report aggregate PASSED / FAILED status."""
    results = [
        verify_consistency(snap, out, outcome_fn=outcome_fn, audit_path=audit_path)
        for snap, out in snapshots
    ]
    passed = sum(1 for r in results if r.status == "PASSED")
    return {
        "status": "PASSED" if passed == len(results) else "FAILED",
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "handoffs": [r.to_dict() for r in results],
    }
