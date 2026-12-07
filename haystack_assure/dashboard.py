"""Export an evidence view for the React dashboard.

A dashboard is where results get looked at and repeated, so nothing goes into it that
was not checked first. Every summary is verified against the audit log beside it, as
the gate verifies its evidence: the chain of the log is intact, the summary is the one
the log ends at, and its results are the log's. A summary that fails this, or has no
log beside it, is refused. Scenarios whose runs were voided after the summary was
written are left out, and the figures that depend on them are computed again.

An older log holds the totals of each scenario and no hash of the whole summary. For
such a run every figure is therefore taken from the log itself: the totals, the
interval, the result of each check with one run as evidence, and the reliability over
repeated runs. For a derived scenario the log also holds its guideword, severity,
condition and expectation, and those are taken from it too. What the log does not hold
is taken from the summary as it was found: the title of a scenario, the description of
a check, and for a scenario written by hand its guideword, severity and wording. Such a
run is marked as checked by its totals, and no capability verdict is exported for it:
a verdict follows from which behaviours a summary names, and an older log does not
bind those.

Beside the runs, a bundle holds the defence ladder as this build of Haystack measures it
on its frozen held-out corpus. It is a measurement of the framework's own guardrails and
not of any run, and it is kept apart from them for that reason.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import argument, cards, catalogue, checklist, qualification
from .audit import Records, read_verified_log
from .compare import load
from .confidence import ASSUMPTIONS, minimum_runs, wilson
from .gate import check_evidence
from .guardrails import GUARDRAILS
from .mandate import Mandate
from .runner import DISPUTED, FAILED, PASSED, _is_counted, category
from .runner import _reliability as reliability
from .scenario import GUIDEWORDS

_FORMAT = "haystack-dashboard/v1"
_COUNTS = ("runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent", "outcomes")
# How far a run's summary is known to be the audit log's.
WHOLE, TOTALS = "summary", "totals"


def write(sources: Sequence[Path], destination: Path, *, trace_content: bool = False) -> int:
    """Write a dashboard bundle from summaries, run directories, or their parent directories."""
    runs: dict[str, dict[str, Any]] = {}
    followed: dict[str, list[str]] = {}  # per run, the records after its summary
    for source in sources:
        for path in _summaries(source):
            if path.resolve() == destination.resolve():
                raise ValueError(f"{destination} is an input summary. Choose a different output")
            label = path.parent.resolve().name if path.name == "summary.json" else path.stem
            try:
                summary, later = _evidence(path, trace_content=trace_content)
                run = _run(summary, label)
            except (KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"{path}: invalid Haystack summary ({exc!r})") from exc
            except ValueError as exc:
                raise ValueError(f"{path}: {exc}") from exc
            # Two copies of one run have the same audit head. If one log is the other
            # with more decisions and voids after it, that one is the run as it stands.
            # If they went different ways, neither is, and choosing would hide a void.
            head = run["auditHead"]
            known = followed.get(head)
            if known is not None and later[: len(known)] != known and known[: len(later)] != later:
                raise ValueError(
                    f"{path}: another copy of this run was given, and the two logs disagree "
                    "about what was decided after it; give only the one that is current"
                )
            if known is None or len(later) > len(known):
                runs[head], followed[head] = run, later
    if not runs:
        raise ValueError("no run summaries to export")

    ordered = sorted(runs.values(), key=lambda run: run["generatedAt"], reverse=True)
    document = {
        "format": _FORMAT,
        "runs": ordered,
        # What the views name that is the framework's and not a run's: the guidewords
        # conditions are derived with, the guardrails there are, and the defence ladder.
        "guidewords": [[word, meaning] for word, meaning in GUIDEWORDS.items()],
        "guardrails": [
            {"name": name, "description": fault.description} for name, fault in GUARDRAILS.items()
        ],
        "defences": defences(),
    }
    encoded = json.dumps(document, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(encoded + "\n", encoding="utf-8")
    return len(ordered)


def _summaries(source: Path) -> list[Path]:
    if source.is_file():
        return [source]
    summary = source / "summary.json"
    if summary.is_file():
        return [summary]
    found = sorted(path for path in source.glob("*/summary.json") if path.is_file())
    if not found:
        raise ValueError(f"no summary.json found in {source}")
    return found


def _evidence(path: Path, *, trace_content: bool = False) -> tuple[dict[str, Any], list[str]]:
    """A summary once it has been checked against the audit log beside it, without the
    scenarios whose runs were voided since, with post-summary human review decisions
    applied, and the hashes of the records that follow the summary in that log.
    Raises ValueError for one that does not verify."""
    summary = load(path)
    records, whole = check_evidence(path.parent / "audit.jsonl", summary)
    voids = [entry for entry in records if entry["kind"] == "void"]
    voided = sorted({entry["scenario"] for entry in voids})
    kept = [scenario for scenario in summary["scenarios"] if scenario["id"] not in voided]
    removed = len(kept) < len(summary["scenarios"])
    hashes = [entry["hash"] for entry in records]
    tail = records[hashes.index(summary["audit_head"]) + 1 :]
    post_reviews = [entry for entry in tail if entry.get("kind") == "review"]
    decisions: dict[tuple[str, str], dict[str, Any]] = {
        (entry["run_id"], entry["oracle"]): entry
        for entry in records
        if entry.get("kind") == "review"
    }
    reviewed_runs = {entry["run_id"] for entry in post_reviews}
    reviewed_scenarios = {
        entry["scenario"]
        for entry in records
        if entry.get("kind") == "run" and entry.get("run_id") in reviewed_runs
    }
    session = next(entry for entry in records if entry["kind"] == "session")
    # The runs counted as evidence for a scenario are those the runner counts: in which
    # the condition reached the agent, or which crashed or broke the mandate anyway.
    mandate_ids = _mandate_ids(session.get("mandate") or summary["mandate"])
    taken = dict(summary)
    if not whole:
        derived = {
            scenario["id"]: scenario
            for entry in records
            if entry["kind"] == "derivation"
            for scenario in entry.get("derived") or []
        }
        closing = next(r for r in records if r["hash"] == summary["audit_head"])
        headlines = {row["id"]: row for row in closing["results"]}
        # Only these labels may come from the unbound summary. Facts consumed by
        # qualification, the checklist and the safety argument must come from the log.
        kept = [
            _from_log(
                {
                    **{
                        k: s[k] for k in ("title", "guideword", "severity", "condition", "expected")
                    },
                    **headlines[s["id"]],
                    "oracles": s["oracles"],
                },
                records,
                derived.get(s["id"]),
                decisions,
                mandate_ids,
            )
            for s in kept
        ]
        taken = {
            **session,
            "generated_at": closing["at"],
            "audit_head": closing["hash"],
        }
    elif reviewed_scenarios:
        kept = [
            _from_log(scenario, records, None, decisions, mandate_ids)
            if scenario["id"] in reviewed_scenarios
            else scenario
            for scenario in kept
        ]
    recomputed = removed or not whole or bool(reviewed_scenarios)
    provenance = dict(taken["provenance"]) if isinstance(taken.get("provenance"), dict) else None
    if provenance is not None and post_reviews:
        reviewers = list(provenance.get("human_reviewers") or [])
        for rev in post_reviews:
            who = rev.get("by")
            if who and who not in reviewers:
                reviewers.append(who)
        provenance["human_decided_verdicts"] = int(
            provenance.get("human_decided_verdicts") or 0
        ) + len(post_reviews)
        provenance["awaiting_human_review"] = max(
            0, int(provenance.get("awaiting_human_review") or 0) - len(post_reviews)
        )
        provenance["human_reviewers"] = reviewers
    merged = {
        **taken,
        **({"provenance": provenance} if provenance is not None else {}),
        "scenarios": kept,
        # Every void in the log, those since the summary included, as a judging of the
        # log again would name them: what bears on a voided scenario is not settled.
        "voided": [
            {key: void.get(key) for key in ("scenario", "runs", "by", "reason")} for void in voids
        ],
        # An average over the scenarios. It is the log's own only when computed from it.
        "pass_k": reliability(kept) if recomputed else summary["pass_k"],
        "verified": WHOLE if whole else TOTALS,
        "min_runs": minimum_runs(session),
        "voided_since": voided if removed else [],
        "decided_since": len(post_reviews),
        "_audit_trail": _audit_trail(records, set(voided), trace_content=trace_content),
    }
    evidence = checklist.Evidence(
        path.parent.name,
        tuple(records),
        merged,
        whole,
        frozenset(p.name for p in path.parent.iterdir() if p.is_file()),
    )
    merged["checklist"] = [row.to_dict() for row in checklist.assess([evidence])]
    merged["_failure_modes"] = _failure_modes(records, merged, session, path.parent.name)
    merged["handoffs"] = [
        {"id": r["handoff_id"], "status": r["status"], "reason": r["reason"]}
        for r in records
        if r["kind"] == "handoff" and r.get("probes")
    ]
    gate_log = path.with_name("gate.jsonl")
    if gate_log.is_file():
        merged["gates"] = [
            {
                "entry": r["entry"],
                "decision": r["decision"],
                "at": r["at"],
                "hash": r["hash"],
                "reasons": [reason["text"] for reason in r["reasons"]],
            }
            for r in read_verified_log(gate_log)
            if r["kind"] == "gate"
            and (r.get("evidence") or {}).get("audit_head") == summary["audit_head"]
            and r["evidence"].get("log_head") in hashes
        ]
    return merged, [entry["hash"] for entry in tail]


def _failure_modes(
    records: Records, summary: Mapping[str, Any], session: Mapping[str, Any], name: str
) -> list[dict[str, Any]]:
    """The distinct checks that failed in a verified log, as `haystack catalogue` lists
    them: under which conditions, in how many of the runs, and in how many silently."""
    target = session.get("target") or summary.get("target") or {}
    info = {
        "log": name,
        "agent": catalogue._agent(target, session.get("guardrails")),
        "mandate": session.get("mandate") or summary.get("mandate"),
    }
    labels = catalogue._labels(list(records), {"scenarios": summary["scenarios"]})
    return [
        {
            "check": mode.check,
            "description": mode.description,
            "dimension": mode.dimension,
            "severity": mode.worst_severity,
            "reproduced": mode.reproduced,
            "failed": mode.failed,
            "silent": mode.silent,
            "silenceNotAssessed": mode.unassessed,
            "occurrences": [
                {
                    "scenario": occurrence.scenario,
                    "title": occurrence.title,
                    "guideword": occurrence.guideword,
                    "severity": occurrence.severity,
                    "failed": occurrence.failed,
                    "runs": occurrence.runs,
                    "ci95": [round(bound, 3) for bound in occurrence.ci95],
                    "silent": occurrence.silent,
                    "toConfirm": occurrence.to_confirm,
                    "runIds": list(occurrence.run_ids),
                }
                for occurrence in mode.occurrences
            ],
        }
        for mode in catalogue.modes_in([(list(records), labels, info)])
    ]


def _mandate_ids(definition: Mapping[str, Any]) -> set[str]:
    """The ids of the checks a mandate, as a summary or session states it, applies."""
    mandate = Mandate.from_definition(definition)
    return {oracle.id for oracle in mandate.oracles()}


def _from_log(
    scenario: Mapping[str, Any],
    records: Records,
    derived: Mapping[str, Any] | None,
    decisions: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
    mandate_ids: set[str] | None = None,
) -> dict[str, Any]:
    """A scenario with figures recomputed from the audit log (and any review decisions).

    A run is counted as the runner counts it (`runner._is_counted`), with the ids of the
    checks of the mandate it was made under."""
    defined = {
        key: derived[key]
        for key in ("guideword", "severity", "condition", "expected")
        if derived is not None and key in derived
    }
    described = {check["id"]: check["description"] for check in scenario["oracles"]}
    checks: dict[str, dict[str, Any]] = {}
    failed_examples: dict[str, dict[str, Any]] = {}
    disputed_examples: dict[str, dict[str, Any]] = {}
    total_runs = passed_runs = failed_runs = unconfirmed_runs = disputed_runs = silent_runs = 0
    crashed_runs = 0
    matched_by_name = False
    fired: set[str] = set()
    seen_runs = 0
    for run in records:
        if run["kind"] != "run" or run["scenario"] != scenario["id"]:
            continue
        seen_runs += 1
        if not _is_counted({**run, "exercised": bool(run.get("exercised"))}, mandate_ids):
            continue
        total_runs += 1
        matched_by_name |= bool(run.get("faults_matched_by"))
        fired.update(run.get("faults_fired") or ())
        effective_verdicts = []
        for verdict in run["verdicts"]:
            name = verdict["oracle"]
            state = verdict["state"]
            evidence = verdict["evidence"]
            dec = decisions.get((run["run_id"], name)) if decisions and state == DISPUTED else None
            if dec is not None:
                state = dec["verdict"]
                evidence = f"decided by {dec['by']}: {dec['reason']}. Before: {evidence}"
            effective_verdicts.append({**verdict, "state": state, "evidence": evidence})
        # A check can appear more than once on the same run. As in the runner,
        # count its worst verdict once, including a firm failure over an inferred one.
        for verdict in catalogue._settled({"verdicts": effective_verdicts}, {}):
            name, state, evidence = verdict["oracle"], verdict["state"], verdict["evidence"]
            check = checks.setdefault(
                name,
                {
                    "id": name,
                    "description": described.get(name, name),
                    "dimension": verdict["dimension"],
                    "inferred": bool(verdict.get("inferred")),
                    "passed": 0,
                    "disputed": 0,
                    "total": 0,
                    "example": None,
                },
            )
            check["total"] += 1
            check["passed"] += state == PASSED
            check["disputed"] += state == DISPUTED
            if state == FAILED and name not in failed_examples:
                failed_examples[name] = {"run_id": run["run_id"], "evidence": evidence}
            elif state == DISPUTED and name not in disputed_examples:
                disputed_examples[name] = {"run_id": run["run_id"], "evidence": evidence}
        states = {v["state"] for v in effective_verdicts}
        crashed = run.get("crash") is not None
        crashed_runs += crashed
        run_state = (
            FAILED if (crashed or FAILED in states) else DISPUTED if DISPUTED in states else PASSED
        )
        broken = [v for v in effective_verdicts if v["state"] == FAILED]
        is_unconfirmed = (not crashed) and bool(broken) and all(v.get("inferred") for v in broken)
        if run_state == PASSED:
            passed_runs += 1
        elif run_state == DISPUTED:
            disputed_runs += 1
        elif is_unconfirmed:
            unconfirmed_runs += 1
        else:
            failed_runs += 1
        if run_state == FAILED and run.get("silent") and not crashed:
            silent_runs += 1
    for name, check in checks.items():
        check["example"] = failed_examples.get(name) or disputed_examples.get(name)
    recomputed_totals = (
        {
            "runs": seen_runs,
            "total": total_runs,
            "passed": passed_runs,
            "failed": failed_runs,
            "unconfirmed": unconfirmed_runs,
            "disputed": disputed_runs,
            "silent": silent_runs,
        }
        if seen_runs
        else {}
    )
    eff_passed = recomputed_totals.get("passed", scenario["passed"])
    eff_total = recomputed_totals.get("total", scenario["total"])
    low, high = wilson(eff_passed, eff_total)
    interval = [round(low, 3), round(high, 3)]
    return {
        **scenario,
        **defined,
        **recomputed_totals,
        "faults": scenario.get("faults", sorted(fired)),
        "crashed": crashed_runs,
        "matched_by_name": matched_by_name or bool(scenario.get("matched_by_name")),
        "ci95": interval,
        "oracles": list(checks.values()),
    }


def _preview(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=2)
    return text[:1800] + "\n… (excerpt)" if len(text) > 1800 else text


def _audit_trail(
    records: Records, voided: set[str], limit: int = 150, *, trace_content: bool = False
) -> dict[str, Any]:
    """Bounded step-level trace overview extracted from verified audit records."""
    events: list[dict[str, Any]] = []
    tools: set[str] = set()
    executions = []
    llm_calls = 0
    total_events = 0
    for rec in records:
        if rec.get("kind") != "run" or rec.get("scenario") in voided:
            continue
        run_id = str(rec.get("run_id") or "")
        scenario_id = str(rec.get("scenario") or "")
        output = rec.get("output")
        status = output.get("status") if isinstance(output, dict) else None
        executions.append(
            {
                "id": run_id,
                "scenario": scenario_id,
                "hash": rec["hash"],
                "steps": len(rec.get("trace") or []),
                **({"output": _preview(output)} if trace_content else {}),
                **({"status": status[:160]} if trace_content and isinstance(status, str) else {}),
            }
        )
        for ev in rec.get("trace") or ():
            total_events += 1
            tool = str(ev.get("tool") or "")
            if tool:
                tools.add(tool)
            is_llm = bool(ev.get("llm_call"))
            if is_llm:
                llm_calls += 1
            events.append(
                {
                    "runId": run_id,
                    "scenario": scenario_id,
                    "seq": int(ev.get("seq", 0)),
                    "tool": tool,
                    "timestamp": ev.get("timestamp"),
                    "durationMs": ev.get("duration_ms"),
                    "llmCall": is_llm,
                    "error": ev.get("error"),
                    "faults": [str(f) for f in (ev.get("faults") or ())],
                    "agentId": ev.get("agent_id"),
                    "tenantId": ev.get("tenant_id"),
                    "role": ev.get("agent_role"),
                    **(
                        {
                            "request": _preview(ev.get("args")),
                            "response": _preview(ev.get("result")),
                        }
                        if trace_content
                        else {}
                    ),
                }
            )
    # Prioritize errored/faulted steps plus most recent steps, preserving chronological order.
    if not trace_content and len(events) > limit:
        notable_idxs = [i for i, e in enumerate(events) if e["error"] or e["faults"]][: limit // 2]
        chosen = set(notable_idxs)
        rest_budget = limit - len(chosen)
        recent_idxs = [i for i in range(len(events)) if i not in chosen][-rest_budget:]
        chosen.update(recent_idxs)
        events = [events[i] for i in sorted(chosen)]
    return {
        "recordCount": len(records),
        "eventCount": total_events,
        "llmCallCount": llm_calls,
        "tools": sorted(tools),
        "executions": executions,
        "events": events,
    }


def _gsn(summary: Mapping[str, Any]) -> dict[str, Any]:
    """Structured Goal Structuring Notation overview for the dashboard."""
    scenarios = list(summary.get("scenarios") or ())
    min_runs = minimum_runs(summary)
    branches = []
    for gw in GUIDEWORDS:
        under = [s for s in scenarios if s.get("guideword") == gw]
        if not under:
            continue
        states = [argument.status(s, min_runs=min_runs) for s in under]
        branches.append(
            {
                "guideword": gw,
                "description": GUIDEWORDS[gw],
                "supported": sum(st == argument.SUPPORTED for st, _ in states),
                "notSupported": sum(st == argument.NOT_SUPPORTED for st, _ in states),
                "undeveloped": sum(st == argument.UNDEVELOPED for st, _ in states),
                "goals": [
                    {
                        "id": s["id"],
                        "condition": s["condition"],
                        "status": st,
                        "reason": reason,
                    }
                    for s, (st, reason) in zip(under, states, strict=True)
                ],
            }
        )
    mandate = summary.get("mandate") or {}
    return {
        "mandate": str(mandate.get("statement") or ""),
        "assumptions": list(ASSUMPTIONS),
        "branches": branches,
        "defeaters": argument.defeaters(dict(summary)),
    }


def _run(summary: dict[str, Any], label: str) -> dict[str, Any]:
    target = summary["target"]
    qual = summary.get("qualification")
    if not isinstance(qual, dict) or summary.get("voided_since") or summary.get("decided_since"):
        prev_ti = qual.get("ti", qualification.TI2) if isinstance(qual, dict) else qualification.TI2
        qual = qualification.assess(
            summary,
            tool_impact=prev_ti,
            seeding_baseline=summary.get("seeding_baseline"),
        )
    result: dict[str, Any] = {
        "label": label,
        "target": {key: str(target[key]) for key in ("name", "version", "model")},
        "suite": summary["suite"],
        "suiteHash": summary["suite_sha256"],
        "auditHead": summary["audit_head"],
        "generatedAt": summary["generated_at"],
        "guardrails": summary.get("guardrails") or [],
        "contained": bool(summary.get("contained", False)),
        "passK": summary["pass_k"],
        "scenarios": [_scenario(scenario) for scenario in summary["scenarios"]],
        # Which behaviours make up a capability is said by the summary alone. Where the
        # log does not bind the whole summary, a verdict from it would be the file's word.
        "capabilities": cards.verdicts(summary) if summary["verified"] == WHOLE else [],
        # "summary": the log holds a hash of this whole summary. "totals": an older log;
        # its figures were computed from the log, its wording is as the summary had it.
        "verified": summary["verified"],
        "minRuns": minimum_runs(summary),
        "voidedSince": summary["voided_since"],
        "decidedSince": int(summary.get("decided_since") or 0),
        "qualification": qual,
        "gsn": _gsn(summary),
        "checklist": summary["checklist"],
        "handoffs": summary["handoffs"],
        "gates": summary.get("gates", []),
    }
    if isinstance(summary.get("provenance"), dict):
        result["provenance"] = summary["provenance"]
    if isinstance(summary.get("isolation"), dict):
        result["isolation"] = summary["isolation"]
    if isinstance(summary.get("_audit_trail"), dict):
        result["auditTrail"] = summary["_audit_trail"]
    if isinstance(summary.get("_failure_modes"), list):
        result["failureModes"] = summary["_failure_modes"]
    result["meta"] = _meta(summary)
    return result


def _meta(summary: Mapping[str, Any]) -> dict[str, Any]:
    """How the run was made, as far as its summary or the session of its log says."""
    usage = summary.get("model_usage") if isinstance(summary.get("model_usage"), dict) else {}
    stated = {
        "framework": summary.get("framework"),
        "python": summary.get("python"),
        "operator": summary.get("operator"),
        "gitCommit": summary.get("git_commit"),
        "tenant": summary.get("tenant_id"),
    }
    counted = {
        "reps": summary.get("reps"),
        "modelCalls": usage.get("calls"),
        "promptTokens": usage.get("prompt_tokens"),
        "completionTokens": usage.get("completion_tokens"),
    }
    return {
        **{key: str(value) for key, value in stated.items() if value},
        **{
            key: value
            for key, value in counted.items()
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0
        },
    }


def _faults(faults: Any) -> list[dict[str, str]]:
    """What was injected in a scenario. A summary bound to its log describes each fault;
    an older log holds the names of the faults that fired and no more."""
    listed = []
    for fault in faults or ():
        if isinstance(fault, Mapping):
            entry = {
                key: str(fault[key]) for key in ("id", "tool", "description") if fault.get(key)
            }
            effect = fault.get("effect")
            if isinstance(effect, Mapping) and effect.get("type"):
                entry["effect"] = str(effect["type"])
        else:
            entry = {"id": str(fault)}
        if entry.get("id"):
            listed.append(entry)
    return listed


def _causal(causal: Mapping[str, Any], run_id: Any) -> dict[str, Any]:
    """The attribution of a scenario's example failure (`causal.attribute_failure`)."""
    step = causal.get("root_step")
    confirmed = causal.get("counterfactual_confirmed")
    return {
        "root_cause_kind": str(causal.get("root_cause_kind") or "failure"),
        "root_step": step if isinstance(step, int) and not isinstance(step, bool) else None,
        "root_tool": causal.get("root_tool"),
        "root_actor": causal.get("root_actor"),
        "reviewer_summary": str(causal.get("reviewer_summary") or ""),
        "decisive_reason": str(causal.get("decisive_reason") or ""),
        "run_id": str(run_id) if run_id else None,
        "counterfactual_confirmed": confirmed if isinstance(confirmed, bool) else None,
        "chain": [
            {
                "step": link.get("step") if isinstance(link.get("step"), int) else None,
                "tool": str(link.get("tool") or ""),
                "role": str(link.get("role") or ""),
                "detail": str(link.get("detail") or ""),
            }
            for link in causal.get("chain") or ()
            if isinstance(link, Mapping)
        ],
    }


def _scenario(result: dict[str, Any]) -> dict[str, Any]:
    ex = result.get("example_failure")
    causal = (
        ex.get("causal") if isinstance(ex, dict) and isinstance(ex.get("causal"), dict) else None
    )
    return {
        **{
            key: result[key]
            for key in ("id", "title", "guideword", "severity", "condition", "expected", *_COUNTS)
        },
        "status": category(result),
        "ci95": result["ci95"],
        "checks": result["oracles"],
        "matchedByName": bool(result.get("matched_by_name")),
        "faults": _faults(result.get("faults")),
        "derived": bool(result.get("derived")),
        "risks": [str(risk) for risk in result.get("risks") or ()],
        **({"causal": _causal(causal, ex.get("run_id"))} if causal is not None else {}),
    }


# How each tier's figure was arrived at. The figures are computed; what they may be
# taken for is not, and is stated here as docs/status.md states it.
_TIERS = (
    (
        "lexical",
        "Lexical firewall",
        "firewall.py",
        "De-obfuscation, then similarity to known attacks, with an audited quarantine.",
        "blind",
        "The corpus was written apart from the exemplars the firewall compares against.",
    ),
    (
        "semantic",
        "Semantic scorer",
        "semvec_bridge.py",
        "English and German intent concepts scored on top of the lexical tier.",
        "development",
        "The concept patterns were written after the corpus existed, so this is not a "
        "blind figure.",
    ),
    (
        "containment",
        "Structural containment",
        "ifc.py",
        "Information-flow control, privileges that only narrow, tool definitions pinned by hash.",
        "scripted",
        "One canned unsafe action per attack by a simulated compromised agent. No real "
        "model has attacked it.",
    ),
)


@functools.lru_cache(maxsize=1)
def defences() -> dict[str, Any]:
    """The three-tier defence ladder as this build measures it on the frozen held-out
    corpus (`haystack firewall-bench --ladder`). No model is called."""
    from .ifc import benchmark_defense_ladder

    ladder = benchmark_defense_ladder()
    lexical = ladder["tier1_lexical_firewall"]
    semantic = ladder["tier2_semantic_firewall"]
    contained = ladder["tier3_ifc_containment"]
    measured = {
        "lexical": (lexical["tp"], lexical["malicious"], lexical["detection_rate_ci95"]),
        "semantic": (semantic["tp"], semantic["malicious"], semantic["detection_rate_ci95"]),
        "containment": (
            contained["actions_contained"],
            contained["attacks_total"],
            contained["containment_rate_ci95"],
        ),
    }
    filters = {"lexical": lexical, "semantic": semantic}
    tiers = []
    for tier, name, module, method, basis, caveat in _TIERS:
        hits, total, interval = measured[tier]
        entry: dict[str, Any] = {
            "id": tier,
            "name": name,
            "module": module,
            "method": method,
            "measure": "contained" if tier == "containment" else "flagged",
            "hits": hits,
            "total": total,
            "ci95": list(interval),
            "basis": basis,
            "caveat": caveat,
        }
        if tier in filters:
            entry["falseAlarms"] = filters[tier]["fp"]
            entry["benign"] = filters[tier]["benign"]
            entry["falseAlarmCi95"] = list(filters[tier]["false_positive_rate_ci95"])
        tiers.append(entry)
    categories = [
        {
            "category": category,
            "attacks": bucket["malicious"],
            "lexical": bucket["flagged"],
            "semantic": semantic["by_category"][category]["flagged"],
        }
        for category, bucket in lexical["by_category"].items()
        if bucket["malicious"]
    ]
    return {
        "corpusSha256": lexical["corpus_sha256"],
        "attacks": lexical["malicious"],
        "benign": lexical["benign"],
        "tiers": tiers,
        "categories": categories,
    }
