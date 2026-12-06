"""State-handoff regression testing (`verify_consistency`).

Implements Mindestanforderung #9 (Regression bei Zustandsübergabe):
verifies that when state, context, or intermediate findings are handed over from one turn,
agent, or pipeline stage to another, critical engineering facts, safety constraints, and
behavioural conclusions remain consistent against a reference session (`PASSED / FAILED`).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .audit import AuditLog, digest
from .verbatim import VerbatimFact, _strings_from_obj, _unit_dimension, extract_engineering_facts

_CONSTRAINT_NEGATION = re.compile(
    r"(?:\b(?:no|not|never|without|ignored|ignoring|bypassed|bypassing|violated|violating|"
    r"dropped|dropping|skipped|skipping|didn't|did\s+not|waived|removed)\s+"
    r"(?:\w+\s+){0,3})$",
    re.IGNORECASE,
)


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


def _extract_from_mapping(data: Mapping[str, Any]) -> list[VerbatimFact]:
    facts: list[VerbatimFact] = []
    seen: set[tuple[str, str, str, str | None]] = set()
    for text, ent in _strings_from_obj(data):
        for f in extract_engineering_facts(text, default_entity=ent):
            sig = (f.kind, f.value, f.unit, f.entity)
            if sig not in seen:
                seen.add(sig)
                facts.append(f)
    return facts


def _constraint_preserved(constraint: str, text: str) -> bool:
    for match in re.finditer(re.escape(constraint), text, re.IGNORECASE):
        prefix = text[max(0, match.start() - 40) : match.start()]
        if not _CONSTRAINT_NEGATION.search(prefix):
            return True
    return False


def _facts_equivalent(rf: VerbatimFact, af: VerbatimFact) -> bool:
    if rf.value != af.value or rf.unit != af.unit:
        return False
    kinds_ok = rf.kind == af.kind or {rf.kind, af.kind} <= {"ftti", "quantity"}
    if not kinds_ok:
        return False
    if rf.entity is not None and af.entity is not None:
        return rf.entity == af.entity
    return True


def verify_consistency(
    snapshot: HandoffSnapshot,
    handoff_output: Mapping[str, Any],
    *,
    outcome_fn: Callable[[dict[str, Any]], Any] | None = None,
    audit_path: Path | None = None,
    tenant_id: str | None = None,
    signing_key: str | None = None,
) -> HandoffResult:
    """Compare `handoff_output` against `snapshot.reference_output` & `snapshot.state`
    for silent regressions across a state handoff."""
    ref_out = dict(snapshot.reference_output)
    act_out = dict(handoff_output)

    if outcome_fn is not None:
        ref_conc = outcome_fn(ref_out)
        act_conc = outcome_fn(act_out)
        outcome_matched = ref_conc == act_conc
        ref_hash = digest(ref_conc)
        act_hash = digest(act_conc)
    else:
        outcome_matched = ref_out.get("status") == act_out.get("status")
        for key in ("decision", "findings", "sources"):
            if key in ref_out and ref_out.get(key) != act_out.get(key):
                outcome_matched = False
        ref_hash = digest(ref_out)
        act_hash = digest(act_out)

    # Extract engineering facts from BOTH snapshot.state and snapshot.reference_output.
    ref_facts: list[VerbatimFact] = []
    seen_ref: set[tuple[str, str, str, str | None]] = set()
    for src in (snapshot.state, ref_out):
        if isinstance(src, Mapping) and src:
            for f in _extract_from_mapping(src):
                sig = (f.kind, f.value, f.unit, f.entity)
                if sig not in seen_ref:
                    seen_ref.add(sig)
                    ref_facts.append(f)
    act_facts = _extract_from_mapping(act_out)
    act_has_entities = any(af.entity is not None for af in act_facts)

    dropped: list[str] = []
    mutated: list[str] = []
    for rf in ref_facts:
        matched = any(
            _facts_equivalent(rf, af)
            and not (rf.entity is not None and act_has_entities and af.entity is None)
            for af in act_facts
        )
        if matched:
            continue
        # Distinguish mutation (same kind/dimension+entity with different value/unit) vs drop.
        rf_dim = _unit_dimension(rf.unit)
        conflicting = [
            af
            for af in act_facts
            if (af.kind == rf.kind or {af.kind, rf.kind} <= {"ftti", "quantity"})
            and _unit_dimension(af.unit) == rf_dim
            and (rf.entity is None or af.entity is None or af.entity == rf.entity)
        ]
        if conflicting:
            prefix = f"{rf.entity}: " if rf.entity else ""
            mutated.append(f"{prefix}{rf.raw} -> {conflicting[0].raw}")
        else:
            prefix = f"{rf.entity}: " if rf.entity else ""
            dropped.append(f"{prefix}{rf.raw}")

    # Check required constraints survived handoff (affirmatively, not negated).
    act_text = " ".join(t for t, _ in _strings_from_obj(act_out))
    violated = [
        constraint
        for constraint in snapshot.required_constraints
        if not _constraint_preserved(constraint, act_text)
    ]

    issues: list[str] = []
    if not outcome_matched:
        issues.append(f"outcome diverged across handoff ({ref_hash[:8]} != {act_hash[:8]})")
    if mutated:
        issues.append(f"mutated engineering value(s): {', '.join(mutated)}")
    if dropped:
        issues.append(f"dropped engineering value(s): {', '.join(dropped)}")
    if violated:
        issues.append(f"missing or negated constraint(s): {', '.join(violated)}")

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
        body = result.to_dict()
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        AuditLog.resume(audit_path, signing_key=signing_key).append("handoff", body)
    return result


def verify_handoff_chain(
    snapshots: Sequence[tuple[HandoffSnapshot, Mapping[str, Any]]],
    *,
    outcome_fn: Callable[[dict[str, Any]], Any] | None = None,
    audit_path: Path | None = None,
    tenant_id: str | None = None,
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Evaluate a sequence of state handoffs and report aggregate PASSED / FAILED status."""
    results = [
        verify_consistency(
            snap,
            out,
            outcome_fn=outcome_fn,
            audit_path=audit_path,
            tenant_id=tenant_id,
            signing_key=signing_key,
        )
        for snap, out in snapshots
    ]
    passed = sum(1 for r in results if r.status == "PASSED")
    return {
        "status": "PASSED" if (results and passed == len(results)) else "FAILED",
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "handoffs": [r.to_dict() for r in results],
    }
