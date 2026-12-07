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
import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from .audit import AuditLog, digest, read_verified_log
from .compare import load as load_summary
from .runner import FAILING, HELD, IN_DISPUTE, NOT_TESTED, TO_CONFIRM, VARIED, category

MAJORITY = "majority"
QUALIFIED = "qualified"
UNANIMOUS = "unanimous"
WEIGHTED = "weighted"
PROTOCOLS = (MAJORITY, QUALIFIED, UNANIMOUS, WEIGHTED)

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
    outcomes = _modal_outcomes(audit_path, summary=summary) if audit_path.exists() else {}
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


def _modal_outcomes(
    audit: Path, *, summary: Mapping[str, Any] | None = None
) -> dict[str, tuple[str, Any]]:
    """For each scenario in `audit`, return `(digest, outcome_value)` of its modal outcome."""
    records = read_verified_log(audit)
    if summary is not None and summary.get("audit_head"):
        summary_recs = [r for r in records if r.get("kind") == "summary"]
        if summary_recs and summary_recs[-1].get("hash") != summary["audit_head"]:
            raise ValueError(
                f"{audit}: summary.json audit_head ({str(summary['audit_head'])[:12]}) "
                "does not match verified audit summary hash "
                f"({str(summary_recs[-1].get('hash'))[:12]})"
            )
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
            reason = "every model held, but comparable outcomes were not recorded for every member"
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
    outcomes_differ = bool(silent_hashes and passing_hashes) and not (
        len(silent_hashes) == 1 and silent_hashes == passing_hashes
    )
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
            f" | {_md_cell(row['state'])} | " + " | ".join(cells) + " |"
        )
    if result.get("protocol"):
        lines += ["", f"## Voting protocol (`{result['protocol']}`)", ""]
        for dec in result.get("protocol_decisions") or []:
            verdict = "ACCEPTED" if dec.get("accepted") else "REJECTED"
            lines.append(
                f"- **`{dec['proposal_id']}`** — {verdict} "
                f"({dec.get('support_ratio', 0):.0%}, {dec.get('reason', '')})"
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

    proto_items = "".join(
        f"<li><strong><code>{escape(str(dec['proposal_id']))}</code></strong> "
        f"({'ACCEPTED' if dec.get('accepted') else 'REJECTED'}, "
        f"{dec.get('support_ratio', 0):.0%}): {escape(str(dec.get('reason', '')))}</li>"
        for dec in result.get("protocol_decisions") or []
    )
    proto_section = (
        f"<h2>Voting protocol ({escape(str(result.get('protocol', '')))})</h2>"
        f"<div class='card'><ul>{proto_items}</ul></div>"
        if proto_items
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
{proto_section}
{review_section}
</main>
</body>
</html>
"""


@dataclass(frozen=True)
class Vote:
    """One voter's (model / agent / oracle) proposal vote."""

    voter: str
    value: Any
    weight: float = 1.0
    confidence: float | None = None
    abstain: bool = False

    def __post_init__(self) -> None:
        if not math.isfinite(self.weight) or self.weight < 0:
            raise ValueError(f"vote weight must be finite and >= 0, got {self.weight!r}")
        if self.confidence is not None and (
            not math.isfinite(self.confidence) or not 0.0 <= self.confidence <= 1.0
        ):
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence!r}")


@dataclass(frozen=True)
class VoteResult:
    """Auditable outcome of a multi-voter consensus round."""

    proposal_id: str
    protocol: str
    accepted: bool
    winner: Any
    winner_hash: str | None
    support_ratio: float
    threshold: float
    quorum_met: bool
    votes_cast: int
    dissenters: tuple[str, ...]
    tally: Mapping[str, float]
    reason: str
    audit_hash: str | None = None
    abstentions: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ConsensusEngine:
    """N-version voting under a named protocol, for runtime and offline redundancy.

    Support for a value is its share of everyone entitled to vote, abstainers included:
    an abstention is a vote not cast for any value, so it can never help a value win.
    For `weighted` the share is of the total weight, abstainers' weight included.

    - `majority`: support more than half, and at least `threshold` if one is given.
    - `qualified`: support more than half and at least `threshold` (default 2/3).
    - `unanimous`: every voter votes, and all for the same value. One abstention, or one
      different value, and there is no unanimity.
    - `weighted`: weighted support more than half and at least `threshold` (default 1/2).

    A threshold below 0.5 is rejected for `majority`, `qualified` and `weighted`: two values
    could then both reach it. `unanimous` takes no threshold but 1.0. Ties: if two or more
    values share the highest support, no value wins, whatever the protocol. Fewer active
    votes than `quorum` decide nothing.

    Every round can be appended to a hash-chained `AuditLog` (`audit_path`).
    """

    def __init__(
        self,
        protocol: str = QUALIFIED,
        *,
        threshold: float | None = None,
        quorum: int = 2,
        weights: Mapping[str, float] | None = None,
        audit_path: Path | None = None,
        signing_key: str | None = None,
    ) -> None:
        if protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {PROTOCOLS}, got {protocol!r}")
        if quorum < 1:
            raise ValueError(f"quorum must be >= 1, got {quorum!r}")
        if threshold is not None and (not math.isfinite(threshold) or not 0.0 < threshold <= 1.0):
            raise ValueError(f"threshold must be finite and in (0, 1], got {threshold!r}")
        if threshold is not None and protocol == UNANIMOUS and threshold != 1.0:
            raise ValueError(
                f"the unanimous protocol takes no threshold but 1.0, got {threshold!r}"
            )
        if threshold is not None and protocol != UNANIMOUS and threshold < 0.5:
            raise ValueError(
                f"a {protocol} threshold must be at least 0.5, got {threshold!r}: below it two "
                "different values could both reach it"
            )
        self.protocol = protocol
        self.threshold = (
            threshold
            if threshold is not None
            else (1.0 if protocol == UNANIMOUS else (2 / 3 if protocol == QUALIFIED else 0.5))
        )
        self.quorum = quorum
        self.weights: dict[str, float] = {}
        for voter_name, w_val in (weights or {}).items():
            wf = float(w_val)
            if not math.isfinite(wf) or wf < 0:
                raise ValueError(f"invalid weight for voter {voter_name!r}: {w_val!r}")
            self.weights[voter_name] = wf
        self.audit_path = audit_path
        self._signing_key = signing_key

    def decide(
        self,
        proposal_id: str,
        votes: Sequence[Vote],
        *,
        tenant_id: str | None = None,
    ) -> VoteResult:
        """Evaluate `votes` under `self.protocol` and optionally append a logged vote."""
        seen_voters: set[str] = set()
        for vote in votes:
            if vote.voter in seen_voters:
                raise ValueError(f"duplicate vote from voter {vote.voter!r}")
            seen_voters.add(vote.voter)
        active = [v for v in votes if not v.abstain]
        abstentions = len(votes) - len(active)
        if len(active) < self.quorum:
            result = VoteResult(
                proposal_id=proposal_id,
                protocol=self.protocol,
                accepted=False,
                winner=None,
                winner_hash=None,
                support_ratio=0.0,
                threshold=round(self.threshold, 4),
                quorum_met=False,
                votes_cast=len(active),
                dissenters=tuple(v.voter for v in active),
                tally={},
                reason=f"quorum not met: {len(active)} active vote(s) < quorum {self.quorum}",
                abstentions=abstentions,
            )
            return self._log(result, votes, tenant_id=tenant_id)

        totals: dict[str, float] = {}
        values: dict[str, Any] = {}
        voters_by_hash: dict[str, list[str]] = {}
        total_weight = 0.0

        entitled_weight = 0.0
        for vote in votes:
            w = self._weight(vote)
            if not math.isfinite(w) or w < 0:
                raise ValueError(f"invalid weight for voter {vote.voter!r}: {w}")
            entitled_weight += w
            if vote.abstain:
                continue
            h = digest(vote.value)
            totals[h] = totals.get(h, 0.0) + w
            values[h] = vote.value
            voters_by_hash.setdefault(h, []).append(vote.voter)
            total_weight += w

        if total_weight <= 0.0:
            result = VoteResult(
                proposal_id=proposal_id,
                protocol=self.protocol,
                accepted=False,
                winner=None,
                winner_hash=None,
                support_ratio=0.0,
                threshold=round(self.threshold, 4),
                quorum_met=True,
                votes_cast=len(active),
                dissenters=tuple(v.voter for v in active),
                tally={},
                reason="total vote weight is zero",
                abstentions=abstentions,
            )
            return self._log(result, votes, tenant_id=tenant_id)

        ranked = sorted(totals.items(), key=lambda pair: pair[1], reverse=True)
        top_hash, top_weight = ranked[0]
        tied = len(ranked) > 1 and abs(ranked[1][1] - top_weight) < 1e-12
        # Support is measured against everyone entitled to vote, abstainers included.
        ratio = top_weight / entitled_weight
        over_half = ratio > 0.5 + 1e-12
        reaches = ratio + 1e-12 >= self.threshold
        absent = f", {abstentions} abstention(s)" if abstentions else ""

        if tied:
            accepted = False
            reason = f"tie between the top values at {ratio:.1%} support{absent}"
        elif self.protocol == UNANIMOUS:
            accepted = len(totals) == 1 and abstentions == 0
            if accepted:
                reason = "unanimous agreement"
            elif abstentions:
                reason = f"no unanimity: {abstentions} voter(s) abstained"
            else:
                reason = f"no unanimity ({len(totals)} values)"
        else:
            accepted = over_half and reaches
            label = {
                MAJORITY: "majority",
                QUALIFIED: "qualified majority",
                WEIGHTED: "weighted consensus",
            }[self.protocol]
            reason = (
                f"{label} reached ({ratio:.1%} support, threshold {self.threshold:.1%}{absent})"
                if accepted
                else f"{label} not reached ({ratio:.1%} support, more than 50% and at least "
                f"{self.threshold:.1%} needed{absent})"
            )

        winners = set(voters_by_hash[top_hash]) if accepted else set()
        dissenters = tuple(v.voter for v in active if v.voter not in winners)
        result = VoteResult(
            proposal_id=proposal_id,
            protocol=self.protocol,
            accepted=accepted,
            winner=values[top_hash] if accepted else None,
            winner_hash=top_hash if accepted else None,
            support_ratio=round(ratio, 4),
            threshold=round(self.threshold, 4),
            quorum_met=True,
            votes_cast=len(active),
            dissenters=dissenters,
            tally={k[:12]: round(v, 4) for k, v in ranked},
            reason=reason,
            abstentions=abstentions,
        )
        return self._log(result, votes, tenant_id=tenant_id)

    def _weight(self, vote: Vote) -> float:
        if self.protocol != WEIGHTED:
            return 1.0
        return float(self.weights.get(vote.voter, vote.weight))

    def _log(
        self, result: VoteResult, votes: Sequence[Vote], *, tenant_id: str | None = None
    ) -> VoteResult:
        if self.audit_path is None:
            return result
        body: dict[str, Any] = {
            **result.to_dict(),
            "votes": [
                {
                    "voter": v.voter,
                    "value_hash": digest(v.value),
                    "weight": self._weight(v),
                    "confidence": v.confidence,
                    "abstain": v.abstain,
                }
                for v in votes
            ],
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        rec = AuditLog.resume(self.audit_path, signing_key=self._signing_key).append(
            "consensus_vote", body
        )
        return VoteResult(**{**result.to_dict(), "audit_hash": rec["hash"]})
