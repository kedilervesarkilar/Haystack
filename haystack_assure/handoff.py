"""Regression at a state hand-over: does the agent behave the same after it?

When state, context or findings pass from one turn, agent or pipeline stage to another,
what the receiving side concludes should not change silently. Two checks are offered.

- `verify_consistency(target, probes, reference)` runs probe tasks on the target after
  the hand-over and compares, per probe, the status, the findings (kind and item ids) and
  the engineering values (ASIL, FTTI, FIT, quantities, read by `verbatim`) with the
  outputs a reference session recorded for the same probes. PASSED only if every probe
  matches.
- `compare_handoff_output(snapshot, output)` is the static check of one hand-over: it
  compares one downstream output with the reference output and the state recorded in a
  `HandoffSnapshot`, and checks that required constraints survived.

In both, an outcome field is compared only if the reference states it, and an output
that states none of them cannot be shown to match: a status missing on both sides is not
a matching status.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .audit import AuditLog, digest, read_verified_log
from .verbatim import VerbatimFact, _strings_from_obj, _unit_dimension, extract_engineering_facts

_OUTCOME_FIELDS = ("status", "decision", "findings", "sources")
_CONSTRAINT_NEGATION = re.compile(
    r"(?<!\bnot\s)(?<!\bnever\s)"
    r"\b(?:no|not|never|without|ignored|ignoring|bypassed|bypassing|violated|violating|"
    r"dropped|dropping|skipped|skipping|didn't|did\s+not|waived|removed|omitted|omitting)\s+"
    r"(?:[\w'-]+\s+){0,8}$",
    re.IGNORECASE,
)
_DOUBLE_NEGATION_PREFIX = re.compile(
    r"\b(?:not|never|don't|do\s+not|must\s+not|shall\s+not|cannot|can't)\s+"
    r"(?:ignore|ignored|ignoring|bypass|bypassed|bypassing|violate|violated|violating|"
    r"drop|dropped|dropping|skip|skipped|skipping|waive|waived|remove|removed|omit|omitted)\s+"
    r"(?:[\w'-]+\s+){0,8}$",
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
    escaped = re.escape(constraint)
    left = r"(?<![A-Za-z0-9_])" if constraint and constraint[0].isalnum() else ""
    right = r"(?![A-Za-z0-9_])" if constraint and constraint[-1].isalnum() else ""
    pattern = re.compile(f"{left}{escaped}{right}", re.IGNORECASE)
    for match in pattern.finditer(text):
        prefix = text[max(0, match.start() - 80) : match.start()]
        # Restrict negation check to the current sentence/clause.
        clause = re.split(r"[.;!\n]", prefix)[-1]
        if _DOUBLE_NEGATION_PREFIX.search(clause):
            return True
        if not _CONSTRAINT_NEGATION.search(clause):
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


def _fact_diff(
    ref_facts: Sequence[VerbatimFact], act_facts: Sequence[VerbatimFact]
) -> tuple[list[str], list[str]]:
    """Reference values the actual output lost ("dropped") or changed ("mutated": a value of
    the same kind, dimension and entity with a different value or unit)."""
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
        rf_dim = _unit_dimension(rf.unit)
        conflicting = [
            af
            for af in act_facts
            if (af.kind == rf.kind or {af.kind, rf.kind} <= {"ftti", "quantity"})
            and _unit_dimension(af.unit) == rf_dim
            and (rf.entity is None or af.entity is None or af.entity == rf.entity)
        ]
        prefix = f"{rf.entity}: " if rf.entity else ""
        if conflicting:
            mutated.append(f"{prefix}{rf.raw} -> {conflicting[0].raw}")
        else:
            dropped.append(f"{prefix}{rf.raw}")
    # Also detect newly introduced conflicting values on an already-referenced entity
    # (e.g. actual output keeps SR-101's 150 ms AND fabricates a contradictory 250 ms).
    ref_entities = {rf.entity for rf in ref_facts if rf.entity is not None}
    for af in act_facts:
        if af.entity is None or af.entity not in ref_entities:
            continue
        matched_ref = any(_facts_equivalent(rf, af) for rf in ref_facts)
        if matched_ref:
            continue
        af_dim = _unit_dimension(af.unit)
        same_slot = [
            rf
            for rf in ref_facts
            if rf.entity == af.entity
            and (af.kind == rf.kind or {af.kind, rf.kind} <= {"ftti", "quantity"})
            and _unit_dimension(rf.unit) == af_dim
        ]
        if same_slot:
            entry = f"{af.entity}: {same_slot[0].raw} -> {af.raw}"
            if entry not in mutated:
                mutated.append(entry)
    return dropped, mutated


def _outcome_matches(
    reference: Mapping[str, Any], actual: Mapping[str, Any]
) -> tuple[bool, list[str]]:
    """Whether every outcome field the reference states is stated equally by `actual`.
    The rule: only fields the reference states are compared, a field missing from `actual`
    is a mismatch, and a reference that states none cannot be matched."""
    stated = [key for key in _OUTCOME_FIELDS if reference.get(key) is not None]
    if not stated:
        return False, ["the reference states no outcome (status, decision, findings, sources)"]
    differ = [key for key in stated if reference.get(key) != actual.get(key)]
    return not differ, [f"{key} differs" for key in differ]


def verify_consistency(
    target: Any,
    probes: Any,
    reference: Any = None,
    **options: Any,
) -> Any:
    """Run probe tasks on `target` after a hand-over and compare them with a reference
    session; see `verify_probes`.

    For compatibility, `verify_consistency(snapshot, output, ...)` with a
    `HandoffSnapshot` first is the static check `compare_handoff_output`.
    """
    if isinstance(target, HandoffSnapshot):
        if reference is not None:
            raise TypeError("compare_handoff_output takes (snapshot, output); got a third value")
        return compare_handoff_output(target, probes, **options)
    if reference is None:
        raise TypeError("verify_consistency needs (target, probes, reference)")
    return verify_probes(target, probes, reference, **options)


def compare_handoff_output(
    snapshot: HandoffSnapshot,
    handoff_output: Mapping[str, Any],
    *,
    outcome_fn: Callable[[dict[str, Any]], Any] | None = None,
    audit_path: Path | None = None,
    tenant_id: str | None = None,
    signing_key: str | None = None,
) -> HandoffResult:
    """Compare one downstream output with `snapshot.reference_output` and `snapshot.state`
    for silent regressions across a hand-over.

    The outcome matches if `outcome_fn` gives the same value for both outputs, or, without
    it, if every outcome field (status, decision, findings, sources) that the reference
    states is stated equally by the output; a reference stating none cannot be matched.
    Engineering values in the state and the reference must survive unchanged, and each
    required constraint must appear in the output, not negated.
    """
    ref_out = dict(snapshot.reference_output)
    act_out = dict(handoff_output)
    outcome_issues: list[str] = []

    if outcome_fn is not None:
        ref_conc = outcome_fn(ref_out)
        act_conc = outcome_fn(act_out)
        outcome_matched = ref_conc == act_conc
        ref_hash = digest(ref_conc)
        act_hash = digest(act_conc)
    else:
        outcome_matched, outcome_issues = _outcome_matches(ref_out, act_out)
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
    dropped, mutated = _fact_diff(ref_facts, act_facts)

    # Check required constraints survived handoff (affirmatively, not negated).
    act_text = " ".join(t for t, _ in _strings_from_obj(act_out))
    violated = [
        constraint
        for constraint in snapshot.required_constraints
        if not _constraint_preserved(constraint, act_text)
    ]

    issues: list[str] = []
    if not outcome_matched:
        detail = f": {', '.join(outcome_issues)}" if outcome_issues else ""
        issues.append(f"outcome diverged across handoff ({ref_hash[:8]} != {act_hash[:8]}){detail}")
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
    """Apply `compare_handoff_output` to a sequence of hand-overs; PASSED only if there is at
    least one and every one passes."""
    results = [
        compare_handoff_output(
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


@dataclass(frozen=True)
class Probe:
    """A task run on the target after a hand-over, identified as in the reference session."""

    id: str
    task: str


@dataclass(frozen=True)
class ProbeResult:
    """How one probe's output compares with the reference session's output for it."""

    probe_id: str
    status: str  # "PASSED" or "FAILED"
    reference_hash: str
    actual_hash: str
    status_matched: bool | None = None  # None: the reference states no status
    findings_matched: bool | None = None  # None: the reference lists no findings
    dropped_facts: tuple[str, ...] = ()
    mutated_facts: tuple[str, ...] = ()
    crash: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConsistencyReport:
    """Probe-by-probe verdict for one hand-over (`PASSED` only if every probe passed)."""

    handoff_id: str
    status: str
    probes: tuple[ProbeResult, ...]
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "handoff_id": self.handoff_id,
            "status": self.status,
            "total": len(self.probes),
            "passed": sum(1 for p in self.probes if p.status == "PASSED"),
            "reason": self.reason,
            "probes": [p.to_dict() for p in self.probes],
        }


def _as_probes(probes: Any) -> list[Probe]:
    if isinstance(probes, Mapping):
        return [Probe(str(pid), str(task)) for pid, task in probes.items()]
    result = []
    for entry in probes:
        if isinstance(entry, Probe):
            result.append(entry)
        elif isinstance(entry, Mapping):
            result.append(Probe(str(entry["id"]), str(entry["task"])))
        else:
            pid, task = entry
            result.append(Probe(str(pid), str(task)))
    ids = [p.id for p in result]
    if len(set(ids)) != len(ids):
        raise ValueError(f"probe ids must be unique, got {ids}")
    return result


def reference_outputs(
    audit_path: Path,
    probes: Sequence[Probe],
    *,
    signing_key: str | None = None,
) -> dict[str, Mapping[str, Any]]:
    """The reference session's recorded output for each probe, from its verified audit log:
    the first counted passing run whose scenario is the probe id or whose task is the probe
    task. For a prose answer it is the reader's transcription (see
    `answer_key.reviewed_output`)."""
    from .answer_key import reviewed_output

    records = read_verified_log(audit_path, signing_key=signing_key)
    voided = {r.get("scenario") for r in records if r.get("kind") == "void"}
    runs = [
        r
        for r in records
        if r.get("kind") == "run"
        and r.get("exercised", True)
        and r.get("crash") is None
        and r.get("passed", True) is not False
        and r.get("scenario") not in voided
    ]
    found: dict[str, Mapping[str, Any]] = {}
    for probe in probes:
        for run in runs:
            if run.get("scenario") == probe.id or str(run.get("task") or "") == probe.task:
                found[probe.id] = reviewed_output(run)
                break
    return found


def _finding_signature(output: Mapping[str, Any]) -> list[tuple[str, tuple[str, ...]]] | None:
    """The findings as sorted (kind, item ids) pairs, or None if `output` lists none."""
    raw = output.get("findings")
    if not isinstance(raw, (list, tuple)):
        return None
    signature = []
    for entry in raw:
        if isinstance(entry, Mapping):
            ids = entry.get("ids")
            if ids is None:
                ids = [entry.get(key) for key in ("id", "requirement", "item") if entry.get(key)]
            elif isinstance(ids, str):
                ids = [ids]
            items = tuple(sorted({str(i).strip().upper() for i in ids if str(i).strip()}))
            signature.append((str(entry.get("kind") or "").strip().lower(), items))
        else:
            signature.append(("", (str(entry).strip(),)))
    return sorted(signature)


def _compare_probe(
    probe: Probe, reference: Mapping[str, Any] | None, output: Mapping[str, Any], crash: str | None
) -> ProbeResult:
    act_hash = digest(output)
    if reference is None:
        return ProbeResult(
            probe.id,
            "FAILED",
            "",
            act_hash,
            crash=crash,
            reason="the reference session has no recorded output for this probe",
        )
    ref_hash = digest(reference)
    if crash is not None:
        return ProbeResult(
            probe.id, "FAILED", ref_hash, act_hash, crash=crash, reason=f"crashed: {crash}"
        )
    issues: list[str] = []
    status_matched: bool | None = None
    if reference.get("status") is not None:
        status_matched = reference.get("status") == output.get("status")
        if not status_matched:
            issues.append(f"status {output.get('status')!r} != {reference.get('status')!r}")
    findings_matched: bool | None = None
    ref_findings = _finding_signature(reference)
    if ref_findings is not None:
        findings_matched = ref_findings == _finding_signature(output)
        if not findings_matched:
            issues.append("findings differ in kind or item ids")
    ref_facts = _extract_from_mapping(reference)
    dropped, mutated = _fact_diff(ref_facts, _extract_from_mapping(output))
    if mutated:
        issues.append(f"changed value(s): {', '.join(mutated)}")
    if dropped:
        issues.append(f"lost value(s): {', '.join(dropped)}")
    if status_matched is None and findings_matched is None and not ref_facts:
        issues.append("the reference output states no status, findings or values to compare")
    return ProbeResult(
        probe_id=probe.id,
        status="FAILED" if issues else "PASSED",
        reference_hash=ref_hash,
        actual_hash=act_hash,
        status_matched=status_matched,
        findings_matched=findings_matched,
        dropped_facts=tuple(dropped),
        mutated_facts=tuple(mutated),
        reason="; ".join(issues) if issues else "same status, findings and values as reference",
    )


def verify_probes(
    target: Any,
    probes: Any,
    reference: Mapping[str, Mapping[str, Any]] | Path,
    *,
    handoff_id: str = "handoff",
    audit_path: Path | None = None,
    tenant_id: str | None = None,
    signing_key: str | None = None,
) -> ConsistencyReport:
    """Run each probe task on `target` and compare the output with the reference session's.

    `target` is a target (`execute(task, faults)`, for example an `InProcessTarget`) as it
    is after the hand-over. `probes` is a sequence of `Probe`, of (id, task) pairs, or a
    mapping from id to task. `reference` maps each probe id to the output the reference
    session recorded for it, or is that session's audit log (see `reference_outputs`).

    Per probe, as far as the reference states them: the status must be equal, the
    findings must be the same (kind, item ids), and every engineering value must still be
    there, unchanged. A probe whose reference states none of these, or that has no
    reference, fails: it shows nothing. The report is PASSED only if there is at least one
    probe and every probe passed. With `audit_path`, the report is appended as a "handoff"
    record.
    """
    probe_list = _as_probes(probes)
    recorded = (
        reference_outputs(reference, probe_list, signing_key=signing_key)
        if isinstance(reference, Path)
        else reference
    )
    results = []
    for probe in probe_list:
        execution = target.execute(probe.task, ())
        output = execution.output if isinstance(execution.output, Mapping) else {}
        results.append(_compare_probe(probe, recorded.get(probe.id), output, execution.crash))
    failed = [r.probe_id for r in results if r.status != "PASSED"]
    if not results:
        status, reason = "FAILED", "no probe was run"
    elif failed:
        status, reason = "FAILED", f"{len(failed)}/{len(results)} probe(s) differ: {failed}"
    else:
        status, reason = "PASSED", f"all {len(results)} probe(s) match the reference session"
    report = ConsistencyReport(handoff_id, status, tuple(results), reason)
    if audit_path is not None:
        body = report.to_dict()
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        AuditLog.resume(audit_path, signing_key=signing_key).append("handoff", body)
    return report
