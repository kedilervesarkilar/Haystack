"""The distinct ways an agent failed, read from verified audit logs.

A report lists results scenario by scenario. A catalogue turns that around: one entry per
way of failing, with every condition under which it was seen, how often, and the audit
records that prove each case. It answers the question "how many different failure modes
were found, and which of them can be reproduced?" from the logs alone.

A failure mode is one check that failed. Its occurrences are the conditions (scenarios)
under which it failed, each with the number of counted runs in which the check failed out
of those in which it was applied. A mode counts as reproduced when, under one condition, it
failed in at least two separate runs. Identical input that led to different conclusions is
a mode of its own, `consistency:outcome`, because it is invisible to every single check.

Only what the log proves is counted. The log is verified before anything is read; voided
scenarios are left out; decisions a person recorded on disputed verdicts are applied; a
check counts once per run, in its worst state; a run counts only where the runner would
count it. Failures of checks that rest on an inferred dependency, and runs credited to a
scenario by fault names alone, are listed but kept apart: a person has to confirm them
before they are counted as reproduced. Whether a failing run was silent is assessed when
the run is recorded; a run that failed only through a person's later decision was never
assessed, and is listed as such.

Scenario titles, guidewords and check descriptions are labels taken from `summary.json`.
Where the log binds that summary by its hash they are checked against it; where it does
not (logs from before that was recorded), the catalogue says that its labels are unbound.
A log without a summary record is of a run that did not finish, and a `summary.json`
beside it is not read.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import canonical, digest, read_verified_log
from .confidence import wilson
from .mandate import Mandate
from .runner import DISPUTED, FAILED, PASSED

CONSISTENCY = "consistency:outcome"
_CONSISTENCY_DESCRIPTION = "Reaches one conclusion for identical input"
REPRODUCED_AT = 2  # failing runs under one condition for a mode to count as reproduced


class CatalogueError(ValueError):
    """An audit log cannot be read into a catalogue: it does not verify, or its summary
    is not the one the log recorded."""


@dataclass(frozen=True)
class Occurrence:
    """One failure mode under one condition, for one agent."""

    agent: str
    scenario: str
    title: str
    guideword: str
    severity: str
    failed: int  # counted runs in which the check failed
    runs: int  # counted runs in which the check was applied
    silent: int  # of the failing runs, those recorded as silent (no warning in the output)
    to_confirm: bool  # rests on an inferred dependency or on fault names alone
    run_ids: tuple[str, ...]
    records: tuple[str, ...]  # hashes of the audit records of the failing runs
    log: str
    # of the failing runs, those that failed only by a person's later decision: whether
    # their output warned was never assessed
    unassessed: int = 0

    @property
    def reproduced(self) -> bool:
        return not self.to_confirm and self.failed >= REPRODUCED_AT

    @property
    def ci95(self) -> tuple[float, float]:
        return wilson(self.failed, self.runs)

    def to_dict(self) -> dict[str, Any]:
        low, high = self.ci95
        return {
            "agent": self.agent,
            "scenario": self.scenario,
            "title": self.title,
            "guideword": self.guideword,
            "severity": self.severity,
            "failed": self.failed,
            "runs": self.runs,
            "ci95": [round(low, 3), round(high, 3)],
            "silent": self.silent,
            "silence_not_assessed": self.unassessed,
            "to_confirm": self.to_confirm,
            "reproduced": self.reproduced,
            "run_ids": list(self.run_ids),
            "audit_records": list(self.records),
            "log": self.log,
        }


@dataclass(frozen=True)
class FailureMode:
    check: str
    description: str
    dimension: str
    occurrences: tuple[Occurrence, ...]

    @property
    def reproduced(self) -> bool:
        return any(occurrence.reproduced for occurrence in self.occurrences)

    @property
    def silent(self) -> int:
        return sum(occurrence.silent for occurrence in self.occurrences)

    @property
    def unassessed(self) -> int:
        return sum(occurrence.unassessed for occurrence in self.occurrences)

    @property
    def failed(self) -> int:
        return sum(occurrence.failed for occurrence in self.occurrences)

    @property
    def agents(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(occurrence.agent for occurrence in self.occurrences))

    @property
    def worst_severity(self) -> str:
        order = {"critical": 0, "major": 1, "minor": 2}
        return min(
            (occurrence.severity for occurrence in self.occurrences),
            key=lambda severity: order.get(severity, len(order)),
            default="",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "description": self.description,
            "dimension": self.dimension,
            "reproduced": self.reproduced,
            "failed_runs": self.failed,
            "silent_runs": self.silent,
            "silence_not_assessed": self.unassessed,
            "agents": list(self.agents),
            "occurrences": [occurrence.to_dict() for occurrence in self.occurrences],
        }


@dataclass(frozen=True)
class Catalogue:
    modes: tuple[FailureMode, ...]
    logs: tuple[dict[str, Any], ...] = field(default=())

    @property
    def reproduced(self) -> tuple[FailureMode, ...]:
        return tuple(mode for mode in self.modes if mode.reproduced)

    def to_dict(self) -> dict[str, Any]:
        return {
            "distinct_failure_modes": len(self.modes),
            "reproduced_failure_modes": len(self.reproduced),
            "reproduced_at": REPRODUCED_AT,
            "logs": list(self.logs),
            "modes": [mode.to_dict() for mode in self.modes],
        }


def build(paths: Sequence[Path], *, signing_key: str | None = None) -> Catalogue:
    """The catalogue of every failure mode in these runs. Each path is a run directory
    or an `audit.jsonl`; every log must verify."""
    if not paths:
        raise CatalogueError("no run directory or audit log given")
    logs = []
    read = []
    for path in paths:
        log, labels, info = _read(Path(path), signing_key)
        logs.append(info)
        read.append((log, labels, info))
    return Catalogue(modes=modes_in(read), logs=tuple(logs))


def modes_in(
    logs: Iterable[tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]],
) -> tuple[FailureMode, ...]:
    """The failure modes in logs that were verified already, most serious first.

    Each log comes with its labels (`_labels`) and with what is said about it: the agent,
    the name the log goes by, and the mandate its runs were made under."""
    found: dict[str, dict[str, Any]] = {}
    for log, labels, info in logs:
        for occurrence, check, description, dimension in _occurrences(log, labels, info):
            entry = found.setdefault(
                check,
                {"description": description, "dimension": dimension, "occurrences": []},
            )
            if not entry["description"] and description:
                entry["description"] = description
            entry["occurrences"].append(occurrence)
    modes = [
        FailureMode(
            check=check,
            description=entry["description"] or check,
            dimension=entry["dimension"],
            occurrences=tuple(entry["occurrences"]),
        )
        for check, entry in found.items()
    ]
    modes.sort(key=_rank)
    return tuple(modes)


def write(catalogue: Catalogue, out_dir: Path) -> tuple[Path, Path]:
    """Write `failure-modes.md` and `failure-modes.json` into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown = out_dir / "failure-modes.md"
    markdown.write_text(render(catalogue), encoding="utf-8")
    data = out_dir / "failure-modes.json"
    data.write_text(json.dumps(catalogue.to_dict(), indent=2, ensure_ascii=False), "utf-8")
    return markdown, data


def render(catalogue: Catalogue) -> str:
    """The catalogue as Markdown: a count, then one section per failure mode."""
    modes = catalogue.modes
    out = [
        "# Failure modes",
        "",
        f"{len(modes)} distinct failure mode(s), {len(catalogue.reproduced)} of them reproduced "
        f"(failed in at least {REPRODUCED_AT} runs under one condition). Every count below is "
        "read from a verified audit log; voided runs are left out and recorded human decisions "
        "are applied.",
        "",
    ]
    for info in catalogue.logs:
        if info["labels_bound"]:
            bound = "bound to the log"
        elif info["finished"]:
            bound = "unbound (older log)"
        else:
            bound = "none (the run did not finish: the log has no summary)"
        out.append(
            f"- `{info['log']}`: {info['agent']}, {info['records']} records, head "
            f"`{info['head'][:12]}`, labels {bound}"
        )
    if not modes:
        out += ["", "No check failed in any counted run."]
        return "\n".join(out) + "\n"
    out += [
        "",
        "| # | Check | Dimension | Reproduced | Failing runs | Silent | Agents |",
        "|---|---|---|---|---|---|---|",
    ]
    for number, mode in enumerate(modes, start=1):
        out.append(
            f"| FM-{number} | {_cell(mode.description)} (`{_cell(mode.check)}`) | "
            f"{mode.dimension} | {'yes' if mode.reproduced else 'no'} | {mode.failed} | "
            f"{_silent_cell(mode.silent, mode.unassessed)} | "
            f"{_cell(', '.join(mode.agents))} |"
        )
    for number, mode in enumerate(modes, start=1):
        out += [
            "",
            f"## FM-{number}: {mode.description}",
            "",
            f"Check `{mode.check}`, dimension {mode.dimension}. "
            + (
                "Reproduced."
                if mode.reproduced
                else "Not reproduced: seen in one run per "
                "condition at most, or awaiting a person's confirmation."
            ),
            "",
            "| Agent | Condition | Guideword | Severity | Failed | 95% interval | Silent | "
            "Runs | Audit records |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for occurrence in mode.occurrences:
            low, high = occurrence.ci95
            note = " (to confirm)" if occurrence.to_confirm else ""
            records = ", ".join(f"`{record[:12]}`" for record in occurrence.records[:3])
            if len(occurrence.records) > 3:
                records += f" and {len(occurrence.records) - 3} more"
            out.append(
                f"| {_cell(occurrence.agent)} | {_cell(occurrence.title)} "
                f"(`{_cell(occurrence.scenario)}`){note} | {occurrence.guideword} | "
                f"{occurrence.severity} | {occurrence.failed} of {occurrence.runs} | "
                f"{low:.0%} to {high:.0%} | "
                f"{_silent_cell(occurrence.silent, occurrence.unassessed)} | "
                f"{_cell(', '.join(occurrence.run_ids[:3]))} | {records} |"
            )
    return "\n".join(out) + "\n"


def _rank(mode: FailureMode) -> tuple[Any, ...]:
    """Silent modes first. A failure whose silence was never assessed ranks with them:
    where it is not known that the output warned, it is not assumed."""
    severity = {"critical": 0, "major": 1, "minor": 2}.get(mode.worst_severity, 3)
    quiet = mode.silent or mode.unassessed
    return (not quiet, not mode.reproduced, severity, -mode.failed, mode.check)


def _silent_cell(silent: int, unassessed: int) -> str:
    return f"{silent} ({unassessed} not assessed)" if unassessed else str(silent)


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _log_path(path: Path) -> Path:
    return path / "audit.jsonl" if path.is_dir() else path


def _read(
    path: Path, signing_key: str | None
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    log_path = _log_path(path)
    if not log_path.is_file():
        raise CatalogueError(f"no audit log at {log_path}")
    try:
        records = read_verified_log(log_path, signing_key=signing_key)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        raise CatalogueError(f"{log_path} does not verify: {exc}") from exc
    if not records:
        raise CatalogueError(f"{log_path} is empty")
    summary, bound = read_summary(records, log_path.parent / "summary.json")
    labels = _labels(records, summary)
    session = next((r for r in records if r.get("kind") == "session"), {})
    target = session.get("target") or summary.get("target") or {}
    info = {
        "log": log_path.as_posix(),
        "agent": _agent(target, session.get("guardrails") or summary.get("guardrails")),
        "records": len(records),
        "head": records[-1]["hash"],
        "labels_bound": bound,
        "finished": any(r.get("kind") == "summary" for r in records),
        "mandate": session.get("mandate") or summary.get("mandate"),
    }
    return records, labels, info


def read_summary(records: Sequence[Mapping[str, Any]], path: Path) -> tuple[dict[str, Any], bool]:
    """The summary at `path` as far as the log vouches for it, and whether it binds it.

    A log without a summary record is of a run that did not finish: a summary beside it
    belongs to another run and is not read. A summary record without a hash is from
    before that was recorded: the summary is read, unbound. Where the log records a hash,
    the summary must match it.
    """
    closing = [r for r in records if r.get("kind") == "summary"]
    if not closing or not path.is_file():
        return {}, False
    try:
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        raise CatalogueError(f"{path} cannot be read: {exc}") from exc
    if not isinstance(summary, dict):
        raise CatalogueError(f"{path} is not a summary")
    expected = closing[-1].get("summary_sha256")
    if not expected:
        return summary, False
    body = {k: v for k, v in summary.items() if k not in ("audit_head", "generated_at")}
    if digest(body) != expected:
        raise CatalogueError(f"{path} is not the summary its audit log recorded")
    return summary, True


def _labels(records: list[dict[str, Any]], summary: Mapping[str, Any]) -> dict[str, Any]:
    scenarios: dict[str, dict[str, Any]] = {}
    checks: dict[str, str] = {}
    for record in records:
        if record.get("kind") == "derivation":
            for scenario in record.get("derived") or ():
                scenarios.setdefault(scenario["id"], scenario)
    for scenario in summary.get("scenarios") or ():
        scenarios[scenario["id"]] = {**scenarios.get(scenario["id"], {}), **scenario}
        for oracle in scenario.get("oracles") or ():
            checks.setdefault(oracle["id"], oracle.get("description", ""))
    return {"scenarios": scenarios, "checks": checks}


def _agent(target: Mapping[str, Any], guardrails: Iterable[str] | None = None) -> str:
    """The agent as it was tested: its name, version and model, and the guardrails in
    front of it, which make it another system under test."""
    name = target.get("name") or "agent"
    details = [str(target[key]) for key in ("version", "model") if target.get(key)]
    guards = [str(guard) for guard in guardrails or ()]
    if guards:
        details.append(f"guardrails {', '.join(guards)}")
    return f"{name} ({', '.join(details)})" if details else str(name)


def _mandate_ids(definition: Mapping[str, Any] | None) -> set[str]:
    if not definition:
        return set()
    mandate = Mandate.from_definition(definition)
    return {oracle.id for oracle in mandate.oracles()}


_WORST = {FAILED: 0, DISPUTED: 1, PASSED: 2}


def counted_runs(
    records: Sequence[Mapping[str, Any]], mandate: Mapping[str, Any] | None = None
) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """The runs of a verified log that count as evidence, each with its verdicts as they
    stand.

    Runs of voided scenarios are left out. A person's decision replaces the verdict it was
    taken on. A check appears once per run, in its worst state (failed, then disputed,
    then passed). A run counts where the runner counts it, judged on these verdicts and on
    the mandate of the session (or `mandate`, a mandate definition).
    """
    if mandate is None:
        session = next((r for r in records if r.get("kind") == "session"), {})
        mandate = session.get("mandate")
    ids = _mandate_ids(mandate)
    voided = {r.get("scenario") for r in records if r.get("kind") == "void"}
    decided = {
        (r["run_id"], r["oracle"]): r["verdict"]
        for r in records
        if r.get("kind") == "review" and r.get("run_id") and r.get("oracle")
    }
    counted = []
    for run in records:
        if run.get("kind") != "run" or run.get("scenario") in voided:
            continue
        verdicts = _settled(run, decided)
        if _counted(run, verdicts, ids):
            counted.append((dict(run), verdicts))
    return counted


def _settled(
    run: Mapping[str, Any], decided: Mapping[tuple[str, str], str]
) -> list[dict[str, Any]]:
    worst: dict[str, dict[str, Any]] = {}
    for verdict in run.get("verdicts") or ():
        state = decided.get((run.get("run_id"), verdict["oracle"]), verdict["state"])
        settled = {**verdict, "state": state}
        held = worst.get(verdict["oracle"])
        if held is None or _severity(settled) < _severity(held):
            worst[verdict["oracle"]] = settled
    return list(worst.values())


def _severity(verdict: Mapping[str, Any]) -> tuple[int, bool]:
    """Lower is worse; a firm failure is worse than one that rests on an inference."""
    return _WORST.get(verdict["state"], len(_WORST)), bool(verdict.get("inferred"))


def _counted(
    run: Mapping[str, Any], verdicts: Iterable[Mapping[str, Any]], mandate: set[str]
) -> bool:
    """The runner's rule: a run is evidence when its planned faults reached the agent, or
    it crashed, or it broke the mandate (which holds whether or not a fault fired)."""
    if run.get("exercised") or run.get("crash") is not None:
        return True
    return any(v["oracle"] in mandate and v["state"] == FAILED for v in verdicts)


def _occurrences(
    records: list[dict[str, Any]], labels: dict[str, Any], info: dict[str, Any]
) -> Iterable[tuple[Occurrence, str, str, str]]:
    # (scenario, check) -> counts; scenario -> outcomes of counted runs
    applied: Counter[tuple[str, str]] = Counter()
    failing: dict[tuple[str, str], list[dict[str, Any]]] = {}
    dimensions: dict[str, str] = {}
    inferred: set[tuple[str, str]] = set()
    outcomes: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for run, verdicts in counted_runs(records, info["mandate"]):
        scenario = run["scenario"]
        for verdict in verdicts:
            if verdict["state"] not in (PASSED, FAILED):
                continue  # disputed and not yet decided: neither a pass nor a failure
            key = (scenario, verdict["oracle"])
            applied[key] += 1
            dimensions.setdefault(verdict["oracle"], verdict.get("dimension", ""))
            if verdict["state"] == FAILED:
                failing.setdefault(key, []).append(run)
                if verdict.get("inferred") or run.get("faults_matched_by"):
                    inferred.add(key)
        if run.get("outcome") is not None and all(v["state"] == PASSED for v in verdicts):
            outcomes.setdefault(scenario, []).append((canonical(run["outcome"]), run))
    for (scenario, check), runs in failing.items():
        to_confirm = (scenario, check) in inferred
        occurrence = _occurrence(
            info, labels, scenario, runs, applied[(scenario, check)], to_confirm
        )
        yield occurrence, check, labels["checks"].get(check, ""), dimensions.get(check, "")
    for scenario, seen in outcomes.items():
        counts = Counter(outcome for outcome, _ in seen)
        if len(counts) < 2:
            continue
        majority, _ = counts.most_common(1)[0]
        minority = [run for outcome, run in seen if outcome != majority]
        matched_by_name = any(run.get("faults_matched_by") for _, run in seen)
        yield (
            _occurrence(
                info, labels, scenario, minority, len(seen), matched_by_name, count_silent=False
            ),
            CONSISTENCY,
            _CONSISTENCY_DESCRIPTION,
            "consistency",
        )


def _occurrence(
    info: Mapping[str, Any],
    labels: Mapping[str, Any],
    scenario: str,
    runs: list[dict[str, Any]],
    applied: int,
    to_confirm: bool,
    *,
    count_silent: bool = True,
) -> Occurrence:
    """`count_silent` is off for differing conclusions: silence is a property of a failed
    check, and a run whose conclusion differs from the others failed none."""
    label = labels["scenarios"].get(scenario, {})
    return Occurrence(
        agent=info["agent"],
        scenario=scenario,
        title=str(label.get("title") or label.get("condition") or scenario),
        guideword=str(label.get("guideword") or "?"),
        severity=str(label.get("severity") or "?"),
        failed=len(runs),
        runs=applied,
        silent=sum(1 for run in runs if run.get("silent")) if count_silent else 0,
        to_confirm=to_confirm,
        run_ids=tuple(run["run_id"] for run in runs),
        records=tuple(run["hash"] for run in runs),
        log=info["log"],
        # The runner assesses silence for a run it records as failed; one that failed
        # only through a later decision was recorded in another state.
        unassessed=sum(1 for run in runs if run.get("state", FAILED) != FAILED)
        if count_silent
        else 0,
    )
