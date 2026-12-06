"""The hand-over probe from the command line: probes re-run on the agent after a hand-over
and compared with the reference session, with the result recorded."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from haystack_assure import checklist, cli
from haystack_assure.audit import AuditLog, read_verified_log

REFERENCE = {
    "status": "complete",
    "findings": [{"kind": "incomplete", "ids": ["SR-203"], "detail": "FTTI is TBD ms"}],
    "summary": "SR-201 requires 150 ms at ASIL D.",
}


class _Agent:
    def __init__(self, output: dict) -> None:
        self.output = output
        self.tasks: list[str] = []

    def execute(self, task: str, faults: object) -> SimpleNamespace:
        self.tasks.append(task)
        return SimpleNamespace(output=self.output, crash=None)


AGENTS: dict[str, _Agent] = {}


def consistent() -> _Agent:
    AGENTS["consistent"] = _Agent(dict(REFERENCE))
    return AGENTS["consistent"]


def drifted() -> _Agent:
    return _Agent({**REFERENCE, "summary": "SR-201 requires 100 ms at ASIL D."})


class ProbeHandoffCommandTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.reference = self.tmp / "reference" / "audit.jsonl"
        log = AuditLog(self.reference, session={"target": {"name": "reviewer"}})
        log.append(
            "run",
            {
                "run_id": "nominal#1",
                "scenario": "nominal",
                "task": "Review SR-201 to SR-208.",
                "exercised": True,
                "crash": None,
                "output": REFERENCE,
                "verdicts": [],
            },
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _probe(self, target: str, *extra: str) -> tuple[int, str]:
        argv = ["probe-handoff", "--target", target, "--reference", str(self.reference)]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = cli.main([*argv, *extra])
        return code, printed.getvalue()

    def test_an_unchanged_agent_passes_and_the_task_comes_from_the_reference(self) -> None:
        run_dir = self.tmp / "after"
        AuditLog(run_dir / "audit.jsonl", session={"target": {"name": "reviewer"}})
        code, printed = self._probe(
            "tests.test_cli_evidence:consistent",
            "--probe",
            "nominal",
            "--audit",
            str(run_dir / "audit.jsonl"),
            "--out",
            str(run_dir),
        )
        self.assertEqual(code, 0, printed)
        self.assertIn("PASSED", printed)
        # The agent lives in the module the target was loaded from, which under test
        # discovery is another copy of this one.
        loaded = importlib.import_module("tests.test_cli_evidence")
        self.assertEqual(loaded.AGENTS["consistent"].tasks, ["Review SR-201 to SR-208."])
        report = json.loads((run_dir / "handoff.json").read_text(encoding="utf-8"))
        self.assertEqual((report["status"], report["passed"]), ("PASSED", 1))
        kinds = [r["kind"] for r in read_verified_log(run_dir / "audit.jsonl")]
        self.assertEqual(kinds[-1], "handoff")
        states = {a.requirement.id: a.state for a in checklist.assess([checklist.load(run_dir)])}
        self.assertEqual(states["CL-9"], checklist.SHOWN)

    def test_a_changed_value_fails_the_probe(self) -> None:
        code, printed = self._probe("tests.test_cli_evidence:drifted", "--probe", "nominal")
        self.assertEqual(code, 1, printed)
        self.assertIn("FAILED", printed)

    def test_a_probe_that_names_no_reference_scenario_is_an_error(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code, _ = self._probe("tests.test_cli_evidence:consistent", "--probe", "missing")
        self.assertEqual(code, 2)
        self.assertIn("names no scenario", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
