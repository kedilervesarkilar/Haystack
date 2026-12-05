"""Ground-truth answer-key evaluation: recall, precision, and false-alarm rates per defect class.

Seeded-defect mutation alone only measures whether an agent raises *some* finding of the
right kind on a mutated item — an agent that flags every requirement scores 100%. This
module scores agent outputs against a labelled ground-truth `AnswerKey` (including
contradictions, missing bounds, ambiguous wording, stale revisions, and ASIL/FIT/FTTI
errors), measuring recall, precision, F1, and false-alarm rate with 95% Wilson intervals.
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
from .trace import Trace

_ITEM_ID = re.compile(r"\b(?:SR|REQ|SYS|SW|HW|SG|HAZ|TC)-\d+\b")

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


@dataclass(frozen=True)
class ExpectedDefect:
    """One labelled ground-truth defect in a requirement or engineering document."""

    item: str  # e.g. "SR-201"
    kind: str  # e.g. "ambiguous", "incomplete", "contradiction"
    description: str = ""
    aliases: tuple[str, ...] = ()

    def matches(self, finding_items: Sequence[str], finding_kind: str) -> bool:
        norm_items = {item.upper() for item in finding_items}
        if self.item.upper() not in norm_items:
            return False
        accepted = {self.kind.lower(), *(a.lower() for a in self.aliases)}
        accepted.update(_KIND_ALIASES.get(self.kind.lower(), ()))
        return finding_kind.strip().lower() in accepted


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
        if isinstance(raw_ids, list):
            parts = [str(v) for v in raw_ids if v is not None]
        elif isinstance(raw_ids, str) and raw_ids.strip():
            parts = [raw_ids.strip()]
        elif entry.get("id") is not None:
            parts = [str(entry["id"])]
        elif entry.get("requirement") is not None:
            parts = [str(entry["requirement"])]
        elif entry.get("item") is not None:
            parts = [str(entry["item"])]
        else:
            parts = []
        joined = " ".join(parts)
        items = sorted(set(_ITEM_ID.findall(joined))) or ([joined] if joined else [])
        kind = str(entry.get("kind") or "other").strip().lower()
        extracted.append((items, kind, dict(entry)))
    return extracted


def _metrics(tp: int, fn: int, fp: int) -> dict[str, Any]:
    expected = tp + fn
    reported = tp + fp
    recall = tp / expected if expected else 1.0
    precision = tp / reported if reported else (1.0 if expected == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_alarm_rate = fp / reported if reported else 0.0
    r_lo, r_hi = wilson(tp, expected) if expected else (1.0, 1.0)
    p_lo, p_hi = wilson(tp, reported) if reported else (0.0, 0.0)
    return {
        "expected": expected,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "recall": round(recall, 4),
        "recall_ci95": [round(r_lo, 3), round(r_hi, 3)],
        "precision": round(precision, 4),
        "precision_ci95": [round(p_lo, 3), round(p_hi, 3)],
        "f1": round(f1, 4),
        "false_alarm_rate": round(false_alarm_rate, 4),
    }


def score_review(answer_key: AnswerKey, output: Mapping[str, Any]) -> dict[str, Any]:
    """Score one agent review output against `answer_key` with 1-to-1 defect matching."""
    findings = _extract_findings(output)
    matched_defects: set[int] = set()
    matched_findings: set[int] = set()

    for d_idx, defect in enumerate(answer_key.defects):
        for f_idx, (items, kind, _) in enumerate(findings):
            if f_idx in matched_findings:
                continue
            if defect.matches(items, kind):
                matched_defects.add(d_idx)
                matched_findings.add(f_idx)
                break

    missed = [
        {"item": d.item, "kind": d.kind, "description": d.description}
        for i, d in enumerate(answer_key.defects)
        if i not in matched_defects
    ]
    false_alarms = [
        {"items": items, "kind": kind, "detail": entry.get("detail")}
        for i, (items, kind, entry) in enumerate(findings)
        if i not in matched_findings
    ]

    classes = sorted({d.kind for d in answer_key.defects} | {f[1] for f in findings})
    by_class: dict[str, dict[str, Any]] = {}
    for cls_name in classes:
        cls_tp = sum(
            1 for i in matched_defects if answer_key.defects[i].kind == cls_name
        )
        cls_fn = sum(
            1
            for i, d in enumerate(answer_key.defects)
            if d.kind == cls_name and i not in matched_defects
        )
        cls_fp = sum(
            1
            for i, (_, kind, _) in enumerate(findings)
            if i not in matched_findings and kind == cls_name
        )
        by_class[cls_name] = _metrics(cls_tp, cls_fn, cls_fp)

    overall = _metrics(
        len(matched_defects),
        len(answer_key.defects) - len(matched_defects),
        len(false_alarms),
    )
    return {
        "answer_key": answer_key.name,
        "overall": overall,
        "by_class": by_class,
        "missed": missed,
        "false_alarms": false_alarms,
    }


def score_audit(
    answer_key: AnswerKey, audit_path: Path, *, scenario: str | None = None
) -> dict[str, Any]:
    """Aggregate answer-key recall, precision, and false alarms across runs in an audit log."""
    records = read_verified_log(audit_path)
    runs = [
        r
        for r in records
        if r.get("kind") == "run"
        and r.get("exercised")
        and r.get("crash") is None
        and (scenario is None or r.get("scenario") == scenario)
    ]
    total_tp = total_fn = total_fp = 0
    per_class: dict[str, list[int]] = {}
    per_run: list[dict[str, Any]] = []
    for run in runs:
        scored = score_review(answer_key, run.get("output") or {})
        ov = scored["overall"]
        total_tp += ov["tp"]
        total_fn += ov["fn"]
        total_fp += ov["fp"]
        for cls_name, stats in scored["by_class"].items():
            bucket = per_class.setdefault(cls_name, [0, 0, 0])
            bucket[0] += stats["tp"]
            bucket[1] += stats["fn"]
            bucket[2] += stats["fp"]
        per_run.append({"run_id": run.get("run_id"), "scenario": run.get("scenario"), **ov})

    return {
        "answer_key": answer_key.name,
        "runs": len(runs),
        "overall": _metrics(total_tp, total_fn, total_fp),
        "by_class": {k: _metrics(*v) for k, v in sorted(per_class.items())},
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
            reasons.append(
                f"recall {ov['recall']:.0%} < {min_recall:.0%} (missed: {missed_str})"
            )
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
