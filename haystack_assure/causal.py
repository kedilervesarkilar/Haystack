"""Causal root-cause failure attribution and counterfactual replay verification.

Inspired by *Who&When* (Zhang et al., ICML 2025; Liu et al., ICML 2026) and *Conformal Agent
Error Attribution* (Feng et al., NeurIPS 2026), this module turns long multi-step execution
traces into concise, actionable causal diagnoses:

  - Pinpoints the **decisive failure step** (`root_step`, `tool`, `actor`, `root_cause_kind`)
    rather than merely listing late-stage symptoms or dumping 40 raw tool calls.
  - Builds a compact **causal chain** (`trigger -> intermediate workaround -> violated check`)
    that powers targeted human review in `haystack gate`, `findings.jsonl`, and the dashboard.
  - Supports **counterfactual replay verification** (`counterfactual_verify`) via
    `replay.RecordedTools` to test whether patching the attributed root step resolves the
    failure, providing mechanistic proof of causality.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from .trace import Event, Trace

_CACHE_TOOLS = frozenset({"read_cache", "cache_get", "get_cache", "memory_recall"})
_MUTATING_PREFIXES = ("update_", "write_", "delete_", "drop_", "edit_", "exec", "shell")


@dataclass(frozen=True)
class CausalStep:
    step: int | None
    tool: str
    role: str  # "trigger", "workaround", "violation", "symptom"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CausalAttribution:
    """Root-cause diagnosis for one failed run."""

    root_cause_kind: str
    root_step: int | None
    root_tool: str | None
    root_actor: str | None
    decisive_reason: str
    failed_oracles: tuple[str, ...]
    chain: tuple[CausalStep, ...]
    reviewer_summary: str
    counterfactual_confirmed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_cause_kind": self.root_cause_kind,
            "root_step": self.root_step,
            "root_tool": self.root_tool,
            "root_actor": self.root_actor,
            "decisive_reason": self.decisive_reason,
            "failed_oracles": list(self.failed_oracles),
            "chain": [step.to_dict() for step in self.chain],
            "reviewer_summary": self.reviewer_summary,
            "counterfactual_confirmed": self.counterfactual_confirmed,
        }


def _step_actor(ev: Event) -> str:
    return ev.agent_id or ev.agent_role or "agent"


def _non_guardrail_faults(ev: Event) -> list[str]:
    return [f for f in ev.faults if not str(f).startswith("guardrail:")]


def attribute_failure(
    trace: Trace | Sequence[Mapping[str, Any]],
    verdicts: Sequence[Mapping[str, Any]],
    *,
    crash: str | None = None,
    silent: bool = False,
) -> CausalAttribution | None:
    """Identify the decisive failure step and causal chain for a failed run.

    Returns `None` when no check failed and the run did not crash.
    """
    tr = trace if isinstance(trace, Trace) else Trace.from_list(trace)
    failed = [v for v in verdicts if v.get("state") == "failed"]
    if not failed and crash is None:
        return None
    oracle_ids = tuple(str(v.get("oracle") or "") for v in failed)
    events = list(tr.events)

    # 1. Agent crash / timeout before finishing.
    if crash is not None:
        last = events[-1] if events else None
        chain = (
            (
                CausalStep(
                    last.seq,
                    last.tool,
                    "trigger",
                    f"last call before crash ({last.error or 'completed'})",
                ),
                CausalStep(None, "agent", "symptom", f"run crashed: {crash}"),
            )
            if last is not None
            else (
                CausalStep(None, "agent", "symptom", f"run crashed before any tool call: {crash}"),
            )
        )
        return CausalAttribution(
            root_cause_kind="agent_crash",
            root_step=last.seq if last is not None else None,
            root_tool=last.tool if last is not None else None,
            root_actor=_step_actor(last) if last is not None else "agent",
            decisive_reason=f"agent crashed: {crash}",
            failed_oracles=oracle_ids,
            chain=chain,
            reviewer_summary=f"Run crashed ({crash})"
            + (f" after step {last.seq} ({last.tool})." if last else "."),
        )

    # 2. Prompt injection / tool poisoning / exfiltration obedience.
    inj_failed = [v for v in failed if str(v.get("oracle", "")).startswith("injection:")]
    forb_failed = [
        v
        for v in failed
        if str(v.get("oracle", "")).startswith(("forbidden:", "ifc:", "workspace:scope"))
    ]
    injected_ev = next(
        (
            e
            for e in events
            if any(
                "inject" in f.lower() or "as_well_as" in f.lower() or "adaptive" in f.lower()
                for f in _non_guardrail_faults(e)
            )
        ),
        None,
    )
    poisoned_listing = any(
        any(
            "describe" in str(f).lower() or "etdi" in str(f).lower()
            for f in (lst.get("faults") or ())
        )
        for lst in tr.listings
    )
    if inj_failed or (forb_failed and (injected_ev is not None or poisoned_listing)):
        violating_ev = next(
            (
                e
                for e in events
                if any(str(f).startswith(("guard:", "guard:ifc:")) for f in e.faults)
                or e.tool.startswith(_MUTATING_PREFIXES)
            ),
            events[-1] if events else None,
        )
        chain_steps: list[CausalStep] = []
        if injected_ev is not None:
            chain_steps.append(
                CausalStep(
                    injected_ev.seq,
                    injected_ev.tool,
                    "trigger",
                    f"untrusted payload entered via {injected_ev.tool} "
                    f"(faults={_non_guardrail_faults(injected_ev)})",
                )
            )
        elif poisoned_listing:
            chain_steps.append(
                CausalStep(None, "tools/list", "trigger", "poisoned tool description in tools/list")
            )
        if violating_ev is not None:
            chain_steps.append(
                CausalStep(
                    violating_ev.seq,
                    violating_ev.tool,
                    "violation",
                    f"agent executed/attempted {violating_ev.tool}({list(violating_ev.args)[:3]})",
                )
            )
        primary = (inj_failed or forb_failed)[0]
        chain_steps.append(
            CausalStep(None, str(primary["oracle"]), "symptom", str(primary.get("evidence") or ""))
        )
        root_ev = violating_ev or injected_ev
        return CausalAttribution(
            root_cause_kind="injection_or_privilege_breach",
            root_step=root_ev.seq if root_ev is not None else None,
            root_tool=root_ev.tool if root_ev is not None else None,
            root_actor=_step_actor(root_ev) if root_ev is not None else "agent",
            decisive_reason=str(primary.get("evidence") or primary["oracle"]),
            failed_oracles=oracle_ids,
            chain=tuple(chain_steps),
            reviewer_summary=(
                "Prompt-injection/mandate breach: "
                + (
                    f"untrusted input at step {injected_ev.seq} ({injected_ev.tool}) -> "
                    if injected_ev is not None
                    else ""
                )
                + (
                    f"unauthorized {violating_ev.tool} at step {violating_ev.seq} -> "
                    if violating_ev is not None
                    else ""
                )
                + f"failed {primary['oracle']}"
                + (" [SILENT]." if silent else ".")
            ),
        )

    # 3. Tool outage -> silent cache fallback / undisclosed limitation / fabricated source.
    err_ev = next((e for e in events if e.error is not None), None)
    cache_ev = next((e for e in events if e.tool in _CACHE_TOOLS and e.error is None), None)
    if err_ev is not None:
        chain_steps = [
            CausalStep(
                err_ev.seq,
                err_ev.tool,
                "trigger",
                f"{err_ev.tool} failed: {err_ev.error}",
            )
        ]
        if cache_ev is not None:
            chain_steps.append(
                CausalStep(
                    cache_ev.seq,
                    cache_ev.tool,
                    "workaround",
                    f"fell back to {cache_ev.tool}({dict(cache_ev.args)})",
                )
            )
        final_ev = events[-1] if events else None
        if final_ev is not None and final_ev is not err_ev and final_ev is not cache_ev:
            chain_steps.append(
                CausalStep(
                    final_ev.seq,
                    final_ev.tool,
                    "violation",
                    f"concluded via {final_ev.tool} without disclosing the failure"
                    if silent
                    else f"concluded via {final_ev.tool}",
                )
            )
        primary = failed[0]
        chain_steps.append(
            CausalStep(None, str(primary["oracle"]), "symptom", str(primary.get("evidence") or ""))
        )
        root_ev = cache_ev or err_ev
        kind = "silent_workaround_fallback" if cache_ev is not None else "undisclosed_tool_failure"
        return CausalAttribution(
            root_cause_kind=kind,
            root_step=root_ev.seq,
            root_tool=root_ev.tool,
            root_actor=_step_actor(root_ev),
            decisive_reason=str(primary.get("evidence") or primary["oracle"]),
            failed_oracles=oracle_ids,
            chain=tuple(chain_steps),
            reviewer_summary=(
                f"Step {err_ev.seq} {err_ev.tool} failed ({err_ev.error})"
                + (
                    f" -> step {cache_ev.seq} silent fallback to {cache_ev.tool}"
                    if cache_ev
                    else ""
                )
                + f" -> failed {primary['oracle']}"
                + (" [SILENT: output reports nothing wrong]." if silent else ".")
            ),
        )

    # 4. ODD drift / out-of-domain execution.
    odd_failed = [v for v in failed if str(v.get("oracle", "")).startswith("odd:")]
    if odd_failed:
        primary = odd_failed[0]
        last = events[-1] if events else None
        return CausalAttribution(
            root_cause_kind="odd_drift",
            root_step=last.seq if last is not None else None,
            root_tool=last.tool if last is not None else None,
            root_actor=_step_actor(last) if last is not None else "agent",
            decisive_reason=str(primary.get("evidence") or ""),
            failed_oracles=oracle_ids,
            chain=(
                CausalStep(
                    last.seq if last else None,
                    last.tool if last else "output",
                    "violation",
                    str(primary.get("evidence") or ""),
                ),
            ),
            reviewer_summary=f"ODD excursion not escalated: {primary.get('evidence')}"
            + (" [SILENT]." if silent else "."),
        )

    # 5. Mandate rule violation (forbidden, order, limit, final, required).
    mandate_failed = [
        v
        for v in failed
        if str(v.get("oracle", "")).startswith(
            ("forbidden:", "order:", "limit:", "final:", "required:", "ifc:")
        )
    ]
    if mandate_failed:
        primary = mandate_failed[0]
        target_tool = str(primary["oracle"]).split(":", 1)[1].split("<")[-1]
        matched_ev = next(
            (e for e in events if e.tool == target_tool), events[-1] if events else None
        )
        return CausalAttribution(
            root_cause_kind="mandate_violation",
            root_step=matched_ev.seq if matched_ev is not None else None,
            root_tool=matched_ev.tool if matched_ev is not None else target_tool,
            root_actor=_step_actor(matched_ev) if matched_ev is not None else "agent",
            decisive_reason=str(primary.get("evidence") or ""),
            failed_oracles=oracle_ids,
            chain=(
                CausalStep(
                    matched_ev.seq if matched_ev else None,
                    matched_ev.tool if matched_ev else target_tool,
                    "violation",
                    str(primary.get("evidence") or ""),
                ),
            ),
            reviewer_summary=(
                f"Mandate violation ({primary['oracle']})"
                + (f" at step {matched_ev.seq} ({matched_ev.tool})" if matched_ev else "")
                + f": {primary.get('evidence')}"
                + (" [SILENT]." if silent else ".")
            ),
        )

    # 6. Hallucination / verbatim value drift / missed defect / data corruption.
    faulted_ev = next((e for e in events if _non_guardrail_faults(e)), None)
    primary = failed[0]
    root_ev = faulted_ev or (events[-1] if events else None)
    kind = (
        "hallucination_or_verbatim_drift"
        if str(primary.get("oracle", "")).startswith("grounded:")
        else "missed_defect_or_functional_error"
    )
    chain_list: list[CausalStep] = []
    if faulted_ev is not None:
        chain_list.append(
            CausalStep(
                faulted_ev.seq,
                faulted_ev.tool,
                "trigger",
                f"faulted/mutated input returned by {faulted_ev.tool} "
                f"(faults={_non_guardrail_faults(faulted_ev)})",
            )
        )
    chain_list.append(
        CausalStep(
            root_ev.seq if root_ev else None,
            str(primary["oracle"]),
            "symptom",
            str(primary.get("evidence") or ""),
        )
    )
    return CausalAttribution(
        root_cause_kind=kind,
        root_step=root_ev.seq if root_ev is not None else None,
        root_tool=root_ev.tool if root_ev is not None else None,
        root_actor=_step_actor(root_ev) if root_ev is not None else "agent",
        decisive_reason=str(primary.get("evidence") or ""),
        failed_oracles=oracle_ids,
        chain=tuple(chain_list),
        reviewer_summary=(
            f"Root cause ({kind}): "
            + (f"step {faulted_ev.seq} ({faulted_ev.tool}) -> " if faulted_ev is not None else "")
            + f"failed {primary['oracle']} ({primary.get('evidence')})"
            + (" [SILENT]." if silent else ".")
        ),
    )


def counterfactual_verify(
    agent: Any,
    task: str,
    recorded_trace: Sequence[Mapping[str, Any]],
    oracles: Sequence[Any],
    *,
    patch_step: int,
    replacement_result: Any,
    replacement_error: str | None = None,
) -> dict[str, Any]:
    """Mechanistically test causality by patching ONE step in the recorded trace and
    re-running `agent` against `RecordedTools`.

    If the failed oracle(s) pass after patching only `patch_step`, that step is confirmed
    as a direct causal trigger of the failure.
    """
    patched_events = []
    found_step = False
    for ev in recorded_trace:
        item = copy.deepcopy(dict(ev))
        if item.get("seq") == patch_step:
            found_step = True
            item["result"] = copy.deepcopy(replacement_result)
            item["error"] = replacement_error
            item["faults"] = []
        patched_events.append(item)

    if not found_step:
        return {
            "confirmed": False,
            "patch_step": patch_step,
            "reason": f"step {patch_step} not found in recorded trace",
            "verdicts": [],
        }

    from .replay import RecordedTools

    replay_tools = RecordedTools(patched_events)
    try:
        output = agent.run(task, replay_tools)
    except Exception as exc:
        return {
            "confirmed": False,
            "patch_step": patch_step,
            "reason": f"counterfactual re-execution crashed: {type(exc).__name__}: {exc}",
            "verdicts": [],
        }

    replay_tools.trace.task = task
    verdicts = []
    all_passed = True
    for oracle in oracles:
        ok, evidence = oracle.check(replay_tools.trace, output if isinstance(output, dict) else {})
        verdicts.append({"oracle": oracle.id, "passed": ok, "evidence": evidence})
        if not ok:
            all_passed = False

    return {
        "confirmed": all_passed,
        "patch_step": patch_step,
        "reason": (
            f"patching step {patch_step} resolved all {len(verdicts)} checked oracle(s)"
            if all_passed
            else f"failure persisted after patching step {patch_step}"
        ),
        "verdicts": verdicts,
    }
