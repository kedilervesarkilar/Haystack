"""Export an evidence view for the React dashboard."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import cards
from .compare import load
from .runner import category

_FORMAT = "haystack-dashboard/v1"
_COUNTS = ("runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent", "outcomes")


def write(sources: Sequence[Path], destination: Path) -> int:
    """Write a dashboard bundle from summaries, run directories, or their parent directories."""
    runs = {}
    for source in sources:
        for path in _summaries(source):
            if path.resolve() == destination.resolve():
                raise ValueError(f"{destination} is an input summary. Choose a different output")
            label = path.parent.resolve().name if path.name == "summary.json" else path.stem
            try:
                run = _run(load(path), label)
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"{path}: invalid Haystack summary ({exc})") from exc
            runs.setdefault(run["auditHead"], run)
    if not runs:
        raise ValueError("no run summaries to export")

    ordered = sorted(runs.values(), key=lambda run: run["generatedAt"], reverse=True)
    document = {"format": _FORMAT, "runs": ordered}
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


def _run(summary: dict[str, Any], label: str) -> dict[str, Any]:
    target = summary["target"]
    return {
        "label": label,
        "target": {key: str(target[key]) for key in ("name", "version", "model")},
        "suite": summary["suite"],
        "suiteHash": summary["suite_sha256"],
        "auditHead": summary["audit_head"],
        "generatedAt": summary["generated_at"],
        "guardrails": summary.get("guardrails") or [],
        "contained": summary["contained"],
        "passK": summary["pass_k"],
        "scenarios": [_scenario(scenario) for scenario in summary["scenarios"]],
        "capabilities": cards.verdicts(summary),
    }


def _scenario(result: dict[str, Any]) -> dict[str, Any]:
    return {
        **{
            key: result[key]
            for key in ("id", "title", "guideword", "severity", "condition", "expected", *_COUNTS)
        },
        "status": category(result),
        "ci95": result["ci95"],
        "checks": result["oracles"],
    }
