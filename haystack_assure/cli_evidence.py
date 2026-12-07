"""Commands that read finished runs as a whole (the failure-mode catalogue, the coverage
of the minimum requirements) and the hand-over probe, which compares an agent after a
state hand-over with a recorded reference session."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import catalogue, checklist, handoff
from .audit import read_verified_log

_COMMANDS = frozenset({"catalogue", "checklist", "probe-handoff"})


def register_commands(commands: Any) -> None:
    cat = commands.add_parser(
        "catalogue",
        help="list the distinct failure modes in one or more runs, read from their verified logs",
    )
    cat.add_argument("runs", type=Path, nargs="+", help="run directories or audit.jsonl files")
    cat.add_argument(
        "--out", type=Path, required=True, help="directory for failure-modes.md and .json"
    )
    cat.add_argument(
        "--signing-key-env", metavar="ENV_VAR", help="variable holding the logs' HMAC key"
    )

    cov = commands.add_parser(
        "checklist",
        help="state, for each minimum requirement, what evidence one or more runs hold",
    )
    cov.add_argument("runs", type=Path, nargs="+", help="run directories or audit.jsonl files")
    cov.add_argument("--out", type=Path, required=True, help="directory for checklist.md and .json")
    cov.add_argument(
        "--signing-key-env", metavar="ENV_VAR", help="variable holding the logs' HMAC key"
    )

    probe = commands.add_parser(
        "probe-handoff",
        help="run probe tasks on an agent after a state hand-over and compare each answer "
        "with a recorded reference session (PASSED or FAILED per probe)",
    )
    probe.add_argument("--target", required=True, help="MODULE:NAME of a target factory")
    probe.add_argument(
        "--reference", type=Path, required=True, help="audit.jsonl of the reference session"
    )
    probe.add_argument(
        "--probe",
        action="append",
        required=True,
        metavar="ID[=TASK]",
        help="a probe: the id of a scenario in the reference log (its task is reused), or "
        "ID=TASK; repeat for several",
    )
    probe.add_argument("--handoff-id", default="handoff", help="name of this hand-over")
    probe.add_argument(
        "--audit", type=Path, help="audit.jsonl to append the result to, as a handoff record"
    )
    probe.add_argument("--out", type=Path, help="directory to write handoff.json into")
    probe.add_argument(
        "--signing-key-env", metavar="ENV_VAR", help="variable holding the logs' HMAC key"
    )


def dispatch(args: argparse.Namespace, load_fn: Callable[[str], Any]) -> int | None:
    """Run one of these commands; None if the command is not one of them."""
    if args.command not in _COMMANDS:
        return None
    key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
    if args.signing_key_env and not key:
        print(f"haystack: {args.signing_key_env} is not set", file=sys.stderr)
        return 2
    try:
        if args.command == "probe-handoff":
            return _probe_handoff(args, load_fn, key)
        if args.command == "catalogue":
            result = catalogue.build(args.runs, signing_key=key)
            markdown, _ = catalogue.write(result, args.out)
            print(
                f"{len(result.modes)} distinct failure mode(s), "
                f"{len(result.reproduced)} reproduced; written to {markdown}"
            )
            return 0
        assessments = checklist.assess([checklist.load(p, signing_key=key) for p in args.runs])
        markdown, _ = checklist.write(assessments, args.out)
        for item in assessments:
            print(f"{item.requirement.id:<6} {item.state:<13} {item.requirement.name}")
        print(f"written to {markdown}")
        return 0
    except (catalogue.CatalogueError, checklist.ChecklistError, ValueError, OSError) as exc:
        print(f"haystack: {exc}", file=sys.stderr)
        return 2


def _probe_handoff(args: argparse.Namespace, load_fn: Callable[[str], Any], key: str | None) -> int:
    probes = _probes(args.probe, args.reference, key)
    report = handoff.verify_probes(
        load_fn(args.target)(),
        probes,
        handoff.reference_outputs(args.reference, probes, signing_key=key),
        handoff_id=args.handoff_id,
        audit_path=args.audit,
        signing_key=key,
    )
    for result in report.probes:
        print(f"{result.status:<7} {result.probe_id}: {result.reason}")
    print(f"{report.status}  {report.handoff_id}: {report.reason}")
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "handoff.json").write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
        )
    return 0 if report.status == "PASSED" else 1


def _probes(specs: list[str], reference: Path, key: str | None) -> list[handoff.Probe]:
    """Each probe as given, or with the task its scenario had in the reference session."""
    tasks: dict[str, str] = {}
    for record in read_verified_log(reference, signing_key=key):
        if record.get("kind") == "run" and isinstance(record.get("task"), str):
            tasks.setdefault(str(record["scenario"]), record["task"])
    probes = []
    for spec in specs:
        probe_id, separator, task = spec.partition("=")
        if not separator:
            if probe_id not in tasks:
                raise ValueError(
                    f"probe {probe_id!r} names no scenario of {reference}; give ID=TASK instead"
                )
            task = tasks[probe_id]
        probes.append(handoff.Probe(probe_id, task))
    return probes
