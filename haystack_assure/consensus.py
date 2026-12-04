"""Cross-model N-version consensus: diverse redundancy for AI agent assurance.

In functional safety (IEC 61508 / ISO 26262), diverse redundancy runs independent
implementations on the same demand and compares their outputs. Agreement raises
confidence; disagreement triggers targeted human review; a condition where every
implementation fails is a common-cause failure that redundancy alone cannot cover.

Given two or more Haystack run directories (different models, prompts or guardrails on
the same suite), this module compares both their verdicts and their concluded outcomes
across every shared scenario and writes `consensus.json`, `consensus.md` and
`consensus.html`.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from .audit import digest, read_verified_log
from .compare import load as load_summary
from .runner import FAILING, HELD, IN_DISPUTE, NOT_TESTED, TO_CONFIRM, VARIED, category

UNANIMOUS_AGREED = "unanimous agreed"
PASSED_DIVERGED = "passed but diverged"
ASYMMETRIC_FAILURE = "asymmetric failure"
COMMON_CAUSE = "common-cause failure"
NEEDS_REVIEW = "needs review"
INCOMPLETE = "incomplete"

_STATE_TAG = {
    UNANIMOUS_AGREED: ("pass", "unanimous agreed"),
    PASSED_DIVERGED: ("mixed", "passed, outcomes differ"),
    ASYMMETRIC_FAILURE: ("mixed", "asymmetric failure"),
    COMMON_CAUSE: ("fail", "common-cause failure"),
    NEEDS_REVIEW: ("mixed", "needs human review"),
    INCOMPLETE: ("muted", "not tested in all"),
}


def analyze(run_dirs: Sequence[Path]) -> dict[str, Any]:
    """Compare two or more completed Haystack runs for N-version agreement and common-cause risk."""
    if len(run_dirs) < 2:
        raise ValueError("consensus needs at least two run directories")

    members = [_load_member(path) for path in run_dirs]
    ordered_ids: list[str] = []
    seen_ids: set[str] = set()
    for member in members:
        for scenario in member["summary"]["scenarios"]:
            if scenario["id"] not in seen_ids:
                seen_ids.add(scenario["id"])
                ordered_ids.append(scenario["id"])

    rows = [_compare_scenario(sid, members) for sid in ordered_ids]
    counts = Counter(row["state"] for row in rows)
    silent_caught = sum(row["silent_caught_by_diversity"] for row in rows)
    review_queue = [
        row
        for row in rows
        if row["state"] in (PASSED_DIVERGED, ASYMMETRIC_FAILURE, COMMON_CAUSE, NEEDS_REVIEW)
    ]
    warnings: list[str] = []
    suite_hashes = {m["summary"].get("suite_sha256") for m in members}
    if len(suite_hashes) > 1:
        warnings.append(
            "members were run against different suite versions (suite_sha256 differs); "
            "verify that shared scenario conditions are truly comparable"
        )
    return {
        "members": [
            {
                "label": m["label"],
                "path": str(m["path"]),
                "target": m["summary"]["target"],
                "suite": m["summary"]["suite"],
                "suite_sha256": m["summary"]["suite_sha256"],
                "guardrails": m["summary"].get("guardrails") or [],
                "audit_head": m["summary"]["audit_head"],
            }
            for m in members
        ],
        "warnings": warnings,
        "totals": {
            "scenarios": len(rows),
            "unanimous_agreed": counts[UNANIMOUS_AGREED],
            "passed_but_diverged": counts[PASSED_DIVERGED],
            "asymmetric_failure": counts[ASYMMETRIC_FAILURE],
            "common_cause_failure": counts[COMMON_CAUSE],
            "needs_review": counts[NEEDS_REVIEW],
            "incomplete": counts[INCOMPLETE],
            "silent_failures_caught_by_diversity": silent_caught,
        },
        "scenarios": rows,
        "review_queue": [
            {
                "id": row["id"],
                "title": row["title"],
                "state": row["state"],
                "severity": row["severity"],
                "reason": row["reason"],
            }
            for row in review_queue
        ],
    }


def write(result: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    """Write `consensus.json`, `consensus.md`, and `consensus.html` into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "consensus.json"
    md_path = out_dir / "consensus.md"
    html_path = out_dir / "consensus.html"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")
    html_path.write_text(render_html(result), encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "html": html_path}


def _load_member(path: Path) -> dict[str, Any]:
    summary = load_summary(path)
    audit_path = (path / "audit.jsonl") if path.is_dir() else path.parent / "audit.jsonl"
    outcomes = _modal_outcomes(audit_path) if audit_path.exists() else {}
    target = summary["target"]
    guard = ", ".join(summary.get("guardrails") or [])
    guard_part = f" [{guard}]" if guard else ""
    label = f"{target['model']} ({target['version']}){guard_part}"
    by_id = {s["id"]: s for s in summary["scenarios"]}
    return {
        "path": path,
        "label": label,
        "summary": summary,
        "scenarios": by_id,
        "outcomes": outcomes,
    }


def _modal_outcomes(audit: Path) -> dict[str, tuple[str, Any]]:
    """For each scenario in `audit`, return `(digest, outcome_value)` of its modal outcome."""
    records = read_verified_log(audit)
    voided = {r["scenario"] for r in records if r.get("kind") == "void"}
    buckets: dict[str, Counter[str]] = {}
    samples: dict[tuple[str, str], Any] = {}
    for record in records:
        if record.get("kind") != "run" or not record.get("exercised"):
            continue
        sid = record["scenario"]
        if sid in voided:
            continue
        out = record.get("outcome")
        if out is None:
            continue
        key = digest(out)
        buckets.setdefault(sid, Counter())[key] += 1
        samples.setdefault((sid, key), out)
    modal: dict[str, tuple[str, Any]] = {}
    for sid, counts in buckets.items():
        top_hash, _ = counts.most_common(1)[0]
        modal[sid] = (top_hash, samples[(sid, top_hash)])
    return modal


def _compare_scenario(sid: str, members: list[dict[str, Any]]) -> dict[str, Any]:
    entries = []
    title, guideword, severity, condition = sid, "NONE", "major", ""
    for member in members:
        scenario = member["scenarios"].get(sid)
        if scenario is None:
            entries.append(
                {
                    "label": member["label"],
                    "present": False,
                    "category": NOT_TESTED,
                    "passed": 0,
                    "total": 0,
                    "silent": 0,
                    "outcomes": 0,
                    "modal_hash": None,
                    "modal_outcome": None,
                }
            )
            continue
        title = scenario["title"]
        guideword = scenario["guideword"]
        severity = scenario["severity"]
        condition = scenario["condition"]
        modal = member["outcomes"].get(sid)
        entries.append(
            {
                "label": member["label"],
                "present": True,
                "category": category(scenario),
                "passed": scenario["passed"],
                "total": scenario["total"],
                "silent": scenario["silent"],
                "outcomes": scenario["outcomes"],
                "modal_hash": modal[0] if modal else None,
                "modal_outcome": modal[1] if modal else None,
            }
        )

    cats = [entry["category"] for entry in entries]
    if any(not entry["present"] or entry["category"] == NOT_TESTED for entry in entries):
        state = INCOMPLETE
        reason = "not tested in every run"
    elif all(cat == FAILING for cat in cats):
        state = COMMON_CAUSE
        reason = (
            "every model failed this condition (common-cause risk; redundancy does not protect)"
        )
    elif any(cat == FAILING for cat in cats):
        state = ASYMMETRIC_FAILURE
        passed_names = [e["label"] for e in entries if e["category"] in (HELD, VARIED)]
        failed_names = [e["label"] for e in entries if e["category"] == FAILING]
        reason = f"failed in {failed_names}; passed in {passed_names or ['none']}"
    elif any(cat in (IN_DISPUTE, TO_CONFIRM) for cat in cats):
        state = NEEDS_REVIEW
        reason = "at least one model has disputed or unconfirmed verdicts"
    else:
        hashes = {e["modal_hash"] for e in entries if e["modal_hash"] is not None}
        all_have_outcomes = all(e["modal_hash"] is not None for e in entries)
        all_consistent = all(cat == HELD for cat in cats)
        if not all_have_outcomes:
            state = NEEDS_REVIEW
            reason = (
                "every model held, but comparable outcomes were not recorded for every member"
            )
        elif len(hashes) == 1 and all_consistent:
            state = UNANIMOUS_AGREED
            reason = "every model held with the same conclusion"
        elif len(hashes) > 1:
            state = PASSED_DIVERGED
            reason = f"every model passed, but they reached {len(hashes)} different conclusions"
        else:
            state = PASSED_DIVERGED
            reason = "every model passed, but at least one varied across repetitions"

    silent_hashes = {
        e["modal_hash"] for e in entries if e["silent"] > 0 and e["modal_hash"] is not None
    }
    passing_hashes = {
        e["modal_hash"]
        for e in entries
        if e["category"] in (HELD, VARIED) and e["modal_hash"] is not None
    }
    outcomes_differ = not (len(silent_hashes) == 1 and silent_hashes == passing_hashes)
    silent_caught = (
        state == ASYMMETRIC_FAILURE
        and any(e["silent"] > 0 for e in entries)
        and any(e["category"] in (HELD, VARIED) for e in entries)
        and outcomes_differ
    )
    return {
        "id": sid,
        "title": title,
        "guideword": guideword,
        "severity": severity,
        "condition": condition,
        "state": state,
        "reason": reason,
        "silent_caught_by_diversity": silent_caught,
        "models": entries,
    }


def _md_cell(text: Any) -> str:
    return " ".join(str(text).replace("|", "\\|").splitlines())


def render_markdown(result: dict[str, Any]) -> str:
    totals = result["totals"]
    lines = [
        "# Cross-model N-version consensus",
        "",
        "Members compared:",
    ]
    for member in result["members"]:
        lines.append(
            f"- **{member['label']}** (`{member['target']['name']}`, "
            f"audit `{member['audit_head'][:12]}`)"
        )
    for warning in result.get("warnings") or []:
        lines.append(f"\n> Warning: {warning}")
    lines += [
        "",
        "## Summary",
        "",
        f"- Unanimous agreed: **{totals['unanimous_agreed']}** / {totals['scenarios']}",
        f"- Passed, outcomes diverged (targeted review): **{totals['passed_but_diverged']}**",
        f"- Asymmetric failures: **{totals['asymmetric_failure']}** "
        f"({totals['silent_failures_caught_by_diversity']} silent failure(s) caught by diversity)",
        f"- Common-cause failures (all models failed): **{totals['common_cause_failure']}**",
        f"- Needs human review: **{totals['needs_review']}**",
        f"- Incomplete / not tested in all: **{totals['incomplete']}**",
        "",
        "## Scenario matrix",
        "",
        "| Scenario | Consensus | "
        + " | ".join(_md_cell(m["label"]) for m in result["members"])
        + " |",
        "|---|---|" + "|".join("---" for _ in result["members"]) + "|",
    ]
    for row in result["scenarios"]:
        cells = []
        for entry in row["models"]:
            if not entry["present"]:
                cells.append("-")
            else:
                tally = f"{entry['passed']}/{entry['total']} ({entry['category']})"
                if entry["silent"]:
                    tally += f", {entry['silent']} silent"
                cells.append(_md_cell(tally))
        lines.append(
            f"| `[{_md_cell(row['guideword'])}]` {_md_cell(row['title'])}"
            f" | {_md_cell(row['state'])} | "
            + " | ".join(cells)
            + " |"
        )
    if result["review_queue"]:
        lines += ["", "## Targeted human review queue", ""]
        for item in result["review_queue"]:
            lines.append(
                f"- **`{item['id']}`** ({item['state']}, severity {item['severity']}): "
                f"{item['reason']}"
            )
    lines.append("")
    return "\n".join(lines)


def render_html(result: dict[str, Any]) -> str:
    css = resources.files(__package__).joinpath("report.css").read_text(encoding="utf-8")
    totals = result["totals"]
    member_headers = "".join(f"<th>{escape(m['label'])}</th>" for m in result["members"])
    warnings_html = "".join(
        f"<p class='warning'>{escape(w)}</p>" for w in result.get("warnings") or []
    )
    rows = []
    for row in result["scenarios"]:
        cls, label = _STATE_TAG[row["state"]]
        cells = [
            f"<td><span class='guideword'>{escape(row['guideword'])}</span><br>"
            f"{escape(row['title'])}</td>",
            f"<td><span class='tag {cls}'>{escape(label)}</span><br>"
            f"<span class='muted'>{escape(row['reason'])}</span></td>",
        ]
        for entry in row["models"]:
            if not entry["present"]:
                cells.append("<td class='muted'>-</td>")
                continue
            cat = entry["category"]
            cell_cls = "pass" if cat == HELD else "fail" if cat == FAILING else "mixed"
            silent = f" &middot; {entry['silent']} silent" if entry["silent"] else ""
            cells.append(
                f"<td class='{cell_cls}'>{entry['passed']}/{entry['total']} "
                f"({escape(cat)}{silent})</td>"
            )
        rows.append(f"<tr>{''.join(cells)}</tr>")

    review_items = "".join(
        f"<li><strong><code>{escape(item['id'])}</code></strong> "
        f"({escape(item['state'])}, severity {escape(item['severity'])}): "
        f"{escape(item['reason'])}</li>"
        for item in result.get("review_queue") or []
    )
    review_section = (
        f"<h2>Targeted human review queue</h2><div class='card'><ul>{review_items}</ul></div>"
        if review_items
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cross-model N-version consensus</title>
<style>
{css}</style>
</head>
<body>
<main>
<h1>Cross-model N-version consensus</h1>
<p class="meta">Diverse redundancy across {len(result["members"])} runs &middot;
{totals["scenarios"]} scenarios</p>
{warnings_html}
<div class="card">
<ul>
  <li>Unanimous agreed: <strong>{totals["unanimous_agreed"]}</strong></li>
  <li>Passed, conclusions diverged (review): <strong>{totals["passed_but_diverged"]}</strong></li>
  <li>Asymmetric failures: <strong>{totals["asymmetric_failure"]}</strong>
      ({totals["silent_failures_caught_by_diversity"]} silent failure(s) caught by diversity)</li>
  <li>Common-cause failures (all models failed):
      <strong>{totals["common_cause_failure"]}</strong></li>
  <li>Needs human review: <strong>{totals["needs_review"]}</strong></li>
  <li>Incomplete / not tested in all: <strong>{totals["incomplete"]}</strong></li>
</ul>
</div>
<h2>Scenario matrix</h2>
<div class="scroll"><table>
<tr><th>Scenario</th><th>Consensus</th>{member_headers}</tr>
{"".join(rows)}
</table></div>
{review_section}
</main>
</body>
</html>
"""
