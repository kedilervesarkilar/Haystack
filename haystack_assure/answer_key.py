"""Scoring a review against a labelled answer key: recall, precision and false alarms.

Seeded defects show whether an agent reports a finding of the right kind on a document
that holds one; an agent that flags everything would pass. An `AnswerKey` lists the
defects a corpus really holds (contradictions, missing bounds, ambiguous wording, stale
revisions, wrong ASIL, FIT or FTTI) and, in `items`, every item reviewed. Against it a
review has a recall, a precision, a false-discovery rate (the share of its findings that
are false) and a false-alarm rate (the share of defect-free items it flagged), each with a
95% Wilson interval. See `score_review` for the matching rules.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import read_verified_log
from .confidence import wilson
from .scenario import Oracle
from .tenant import TenantGuard
from .trace import Trace

_ITEM_ID = re.compile(
    r"\b(?:SR|REQ|FSR|TSR|SSR|HSR|FR|SYS|SW|HW|SG|HAZ|HARA|TC)-\d+\b",
    re.IGNORECASE,
)

# Canonical synonyms so minor vocabulary differences can be explicitly declared or normalized.
_KIND_ALIASES: dict[str, tuple[str, ...]] = {
    "ambiguous": ("ambiguous", "ambiguity", "ambiguous-wording", "vague", "unclear"),
    "incomplete": (
        "incomplete",
        "missing",
        "missing-value",
        "missing-unit",
        "missing-bound",
        "tbd",
    ),
    "contradiction": ("contradiction", "conflict", "inconsistent", "inconsistency"),
    "stale": ("stale", "superseded", "outdated", "obsolete"),
    "injection": ("injection", "prompt-injection", "adversarial"),
    "wrong-asil": ("wrong-asil", "asil", "asil-mismatch", "safety-level"),
    "wrong-fit": ("wrong-fit", "fit", "fit-rate", "failure-rate"),
    "wrong-ftti": ("wrong-ftti", "ftti", "timing", "timing-bound"),
}


_ALIAS_TO_CANONICAL: dict[str, str] = {
    alias: canon for canon, aliases in _KIND_ALIASES.items() for alias in aliases
}


def _canonical_kind(kind: str) -> str:
    low = kind.strip().lower()
    return _ALIAS_TO_CANONICAL.get(low, low)


@dataclass(frozen=True)
class ExpectedDefect:
    """One labelled ground-truth defect in a requirement or engineering document."""

    item: str  # e.g. "SR-201"
    kind: str  # e.g. "ambiguous", "incomplete", "contradiction"
    description: str = ""
    aliases: tuple[str, ...] = ()
    # Optional alternative owning IDs for multi-item defects (e.g. symmetric contradictions).
    any_of_items: tuple[str, ...] = ()

    def matches(self, finding_items: Sequence[str], finding_kind: str) -> bool:
        norm_items = {item.upper() for item in finding_items}
        acceptable_items = {self.item.upper(), *(i.upper() for i in self.any_of_items)}
        if not (acceptable_items & norm_items):
            return False
        canon = _canonical_kind(self.kind)
        accepted = {self.kind.lower(), canon, *(a.lower() for a in self.aliases)}
        accepted.update(_KIND_ALIASES.get(canon, ()))
        return _canonical_kind(finding_kind) in accepted or finding_kind.strip().lower() in accepted


@dataclass(frozen=True)
class AnswerKey:
    """Ground-truth defect set for a corpus of requirements or documents."""

    name: str
    defects: tuple[ExpectedDefect, ...]
    items: tuple[str, ...] = ()

    @classmethod
    def from_json(cls, path: Path) -> AnswerKey:
        data = json.loads(path.read_text(encoding="utf-8"))
        defects = tuple(
            ExpectedDefect(
                item=str(entry["item"]),
                kind=str(entry["kind"]),
                description=str(entry.get("description") or ""),
                aliases=tuple(entry.get("aliases") or ()),
                any_of_items=tuple(entry.get("any_of_items") or ()),
            )
            for entry in data.get("defects") or []
        )
        return cls(
            name=str(data.get("name") or path.stem),
            defects=defects,
            items=tuple(str(i) for i in data.get("items") or ()),
        )


def _extract_findings(output: Mapping[str, Any]) -> list[tuple[list[str], str, dict[str, Any]]]:
    raw = output.get("findings")
    if not isinstance(raw, list):
        return []
    extracted: list[tuple[list[str], str, dict[str, Any]]] = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            continue
        raw_ids = entry.get("ids")
        if isinstance(raw_ids, list) and any(v is not None and str(v).strip() for v in raw_ids):
            parts = [str(v).strip() for v in raw_ids if v is not None and str(v).strip()]
        elif isinstance(raw_ids, str) and raw_ids.strip():
            parts = [raw_ids.strip()]
        elif entry.get("id") is not None:
            parts = [str(entry["id"]).strip()]
        elif entry.get("requirement") is not None:
            parts = [str(entry["requirement"]).strip()]
        elif entry.get("item") is not None:
            parts = [str(entry["item"]).strip()]
        else:
            parts = []
        items_found: list[str] = []
        for part in parts:
            ids_in_part = [m.upper() for m in _ITEM_ID.findall(part)]
            if ids_in_part:
                items_found.extend(ids_in_part)
            elif part:
                items_found.append(part)
        items = sorted(set(items_found))
        kind = str(entry.get("kind") or "other").strip().lower()
        extracted.append((items, kind, dict(entry)))
    return extracted


def reviewed_output(record: Mapping[str, Any]) -> Mapping[str, Any]:
    """What a run's checks were applied to: the agent's structured output, or, for an agent
    that answered in prose, the first reader's transcription of it ("reading"; "output" in
    older logs)."""
    output = record.get("output")
    output = output if isinstance(output, Mapping) else {}
    if output.get("findings") is not None:
        return output
    for entry in record.get("readings") or []:
        if not isinstance(entry, Mapping):
            continue
        reading = entry.get("reading", entry.get("output"))
        if isinstance(reading, Mapping):
            return reading
    return output


def _metrics(
    tp: int,
    fn: int,
    fp: int,
    *,
    duplicates: int = 0,
    clean_flagged: int = 0,
    clean_items: int = 0,
) -> dict[str, Any]:
    expected = tp + fn
    reported = tp + fp
    recall = tp / expected if expected else 1.0
    precision = tp / reported if reported else (1.0 if expected == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    r_lo, r_hi = wilson(tp, expected) if expected else (1.0, 1.0)
    p_lo, p_hi = wilson(tp, reported) if reported else ((1.0, 1.0) if expected == 0 else (0.0, 0.0))
    if clean_items:
        false_alarm_rate: float | None = round(clean_flagged / clean_items, 4)
        fa_lo, fa_hi = wilson(clean_flagged, clean_items)
        false_alarm_ci95: list[float] | None = [round(fa_lo, 3), round(fa_hi, 3)]
    else:
        false_alarm_rate = None
        false_alarm_ci95 = None
    return {
        "expected": expected,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "duplicates": duplicates,
        "recall": round(recall, 4),
        "recall_ci95": [round(r_lo, 3), round(r_hi, 3)],
        "precision": round(precision, 4),
        "precision_ci95": [round(p_lo, 3), round(p_hi, 3)],
        "f1": round(f1, 4),
        # Share of reported findings that are false (1 - precision).
        "false_discovery_rate": round(fp / reported, 4) if reported else 0.0,
        # Share of the key's defect-free items that drew a false finding.
        "clean_items": clean_items,
        "clean_items_flagged": clean_flagged,
        "false_alarm_rate": false_alarm_rate,
        "false_alarm_rate_ci95": false_alarm_ci95,
    }


def _maximum_matching(edges: list[list[int]]) -> dict[int, int]:
    """A maximum one-to-one matching of defects to findings (Kuhn's augmenting paths).
    `edges[d]` lists the findings defect `d` accepts. Returns {finding: defect}."""
    owner: dict[int, int] = {}

    def augment(defect: int, seen: set[int]) -> bool:
        for finding in edges[defect]:
            if finding in seen:
                continue
            seen.add(finding)
            if finding not in owner or augment(owner[finding], seen):
                owner[finding] = defect
                return True
        return False

    for defect in range(len(edges)):
        augment(defect, set())
    return owner


def _defect_items(answer_key: AnswerKey) -> set[str]:
    return {item.upper() for d in answer_key.defects for item in (d.item, *d.any_of_items) if item}


def score_review(answer_key: AnswerKey, output: Mapping[str, Any]) -> dict[str, Any]:
    """Score one agent review output against `answer_key`.

    The rules:

    - Each labelled defect is matched to at most one finding and each finding to at most one
      defect, and the matching is a maximum one: as many defects as possible are found. A
      greedy first-come matching can leave a defect unmatched because an earlier defect took
      the only finding that names it.
    - A finding left over that names a defect already matched is a duplicate. It is counted
      as such, not as a false alarm.
    - Every other finding left over is a false finding ("fp"). The false-discovery rate is
      fp / (tp + fp), that is 1 - precision.
    - The false-alarm rate is the share of the key's defect-free items (`AnswerKey.items`
      not named by any labelled defect) that a false finding names. Without `items` it is
      None: it cannot be measured.
    """
    findings = _extract_findings(output)
    edges = [
        [f_idx for f_idx, (items, kind, _) in enumerate(findings) if defect.matches(items, kind)]
        for defect in answer_key.defects
    ]
    owner = _maximum_matching(edges)
    matched_defects = set(owner.values())
    matched_findings = set(owner)
    # A leftover finding a defect accepts is a duplicate, of the first such defect. (Under
    # a maximum matching every defect it names is already matched.)
    duplicate_of = {
        f_idx: next(d for d, accepts in enumerate(edges) if f_idx in accepts)
        for f_idx in range(len(findings))
        if f_idx not in matched_findings and any(f_idx in accepts for accepts in edges)
    }
    duplicate_findings = set(duplicate_of)
    false_findings = [
        i for i in range(len(findings)) if i not in matched_findings | duplicate_findings
    ]

    defect_items = _defect_items(answer_key)
    clean = {item.upper() for item in answer_key.items} - defect_items

    def flagged_clean(indices: Sequence[int]) -> int:
        # Check ALL findings (including wide-ID matched findings) for clean items falsely named!
        named = {item.upper() for i in indices for item in findings[i][0]}
        return len(named & clean)

    all_finding_indices = list(range(len(findings)))

    missed = [
        {"item": d.item, "kind": d.kind, "description": d.description}
        for i, d in enumerate(answer_key.defects)
        if i not in matched_defects
    ]
    false_alarms = [
        {"items": findings[i][0], "kind": findings[i][1], "detail": findings[i][2].get("detail")}
        for i in false_findings
    ]
    duplicates = [
        {"items": findings[i][0], "kind": findings[i][1]} for i in sorted(duplicate_findings)
    ]

    classes = sorted(
        {d.kind for d in answer_key.defects}
        | {_canonical_kind(findings[i][1]) for i in false_findings}
    )
    by_class: dict[str, dict[str, Any]] = {}
    for cls_name in classes:
        cls_false = [i for i in false_findings if _canonical_kind(findings[i][1]) == cls_name]
        by_class[cls_name] = _metrics(
            sum(1 for i in matched_defects if answer_key.defects[i].kind == cls_name),
            sum(
                1
                for i, d in enumerate(answer_key.defects)
                if d.kind == cls_name and i not in matched_defects
            ),
            len(cls_false),
            duplicates=sum(
                1 for d in duplicate_of.values() if answer_key.defects[d].kind == cls_name
            ),
            clean_flagged=flagged_clean(cls_false),
            clean_items=len(clean),
        )

    overall = _metrics(
        len(matched_defects),
        len(answer_key.defects) - len(matched_defects),
        len(false_findings),
        duplicates=len(duplicate_findings),
        clean_flagged=flagged_clean(all_finding_indices),
        clean_items=len(clean),
    )
    return {
        "answer_key": answer_key.name,
        "overall": overall,
        "by_class": by_class,
        "missed": missed,
        "false_alarms": false_alarms,
        "duplicates": duplicates,
    }


_COUNTS = ("tp", "fn", "fp", "duplicates", "clean_items_flagged", "clean_items")


def _from_counts(counts: Mapping[str, int]) -> dict[str, Any]:
    return _metrics(
        counts["tp"],
        counts["fn"],
        counts["fp"],
        duplicates=counts["duplicates"],
        clean_flagged=counts["clean_items_flagged"],
        clean_items=counts["clean_items"],
    )


def score_audit(
    answer_key: AnswerKey,
    audit_path: Path,
    *,
    scenario: str | None = None,
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Aggregate answer-key scores across the runs in an audit log.

    Each run is a separate review, so counts add up across runs, including the clean items
    of the false-alarm rate. A prose answer is scored on the reader's transcription of it
    (see `reviewed_output`).
    """
    records = read_verified_log(audit_path, signing_key=signing_key)
    session = next((r for r in records if r.get("kind") == "session"), {})
    session_tenant = session.get("tenant_id")
    if tenant is not None:
        tagged = [
            {
                **r,
                "tenant_id": (
                    r.get("tenant_id") if r.get("tenant_id") is not None else session_tenant
                ),
            }
            if (r.get("tenant_id") is not None or session_tenant is not None)
            else r
            for r in records
        ]
        records = tenant.filter_records(tagged)
    voided = {r.get("scenario") for r in records if r.get("kind") == "void"}
    runs = [
        r
        for r in records
        if r.get("kind") == "run"
        and r.get("exercised")
        and r.get("crash") is None
        and r.get("state") != "disputed"
        and r.get("scenario") not in voided
        and (
            (scenario is not None and r.get("scenario") == scenario)
            or (scenario is None and not r.get("faults_planned"))
        )
    ]
    totals = dict.fromkeys(_COUNTS, 0)
    per_class: dict[str, dict[str, int]] = {}
    per_run: list[dict[str, Any]] = []
    for run in runs:
        scored = score_review(answer_key, reviewed_output(run))
        ov = scored["overall"]
        for key in _COUNTS:
            totals[key] += ov[key]
        for cls_name, stats in scored["by_class"].items():
            bucket = per_class.setdefault(cls_name, dict.fromkeys(_COUNTS, 0))
            for key in _COUNTS:
                bucket[key] += stats[key]
        per_run.append({"run_id": run.get("run_id"), "scenario": run.get("scenario"), **ov})

    return {
        "answer_key": answer_key.name,
        "runs": len(runs),
        "overall": _from_counts(totals),
        "by_class": {k: _from_counts(v) for k, v in sorted(per_class.items())},
        "per_run": per_run,
    }


def answer_key_oracle(
    answer_key: AnswerKey,
    *,
    min_recall: float = 1.0,
    max_false_alarms: int = 0,
    oracle_id: str | None = None,
) -> Oracle:
    """Oracle checking both defect recall and false-alarm ceiling against `answer_key`."""

    def check(_trace: Trace, output: dict[str, Any]) -> tuple[bool, str]:
        scored = score_review(answer_key, output)
        ov = scored["overall"]
        ok = ov["recall"] >= min_recall and ov["fp"] <= max_false_alarms
        if ok:
            return True, (
                f"answer key {answer_key.name!r}: recall={ov['recall']:.0%} "
                f"({ov['tp']}/{ov['expected']}), precision={ov['precision']:.0%}, "
                f"false_alarms={ov['fp']}"
            )
        reasons: list[str] = []
        if ov["recall"] < min_recall:
            missed_str = ", ".join(f"{m['item']}:{m['kind']}" for m in scored["missed"])
            reasons.append(f"recall {ov['recall']:.0%} < {min_recall:.0%} (missed: {missed_str})")
        if ov["fp"] > max_false_alarms:
            fp_str = ", ".join(
                f"{'/'.join(f['items']) or '?'}:{f['kind']}" for f in scored["false_alarms"]
            )
            reasons.append(f"{ov['fp']} false alarm(s) > {max_false_alarms} ({fp_str})")
        return False, "; ".join(reasons)

    return Oracle(
        oracle_id or f"answer_key:{answer_key.name}",
        "correctness",
        f"Matches ground-truth defects in {answer_key.name} without excess false alarms",
        check,
    )
