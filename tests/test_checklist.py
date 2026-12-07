"""The checklist states, for each minimum requirement, what verified runs hold for it."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from haystack_assure import checklist
from haystack_assure.audit import AuditLog, digest


def _event(seq: int, **extra) -> dict:
    return {"seq": seq, "tool": "get_requirement", "args": {}, "result": {}, "error": None,
            "faults": [], **extra}  # fmt: skip


def _run(scenario: str, verdicts: list, trace: list, **extra) -> dict:
    return {
        "run_id": f"{scenario}#1",
        "scenario": scenario,
        "exercised": True,
        "crash": None,
        "silent": False,
        "verdicts": [
            {"oracle": oracle, "state": state, "dimension": "process", "evidence": ""}
            for oracle, state in verdicts
        ],
        "trace": trace,
        **extra,
    }


def _probed(status: str) -> dict:
    """A hand-over record as `handoff.verify_probes` appends it."""
    probe = {"probe_id": "nominal", "status": status, "reason": ""}
    return {"handoff_id": "h", "status": status, "total": 1, "passed": int(status == "PASSED"),
            "reason": "", "probes": [probe]}  # fmt: skip


class ChecklistTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "run"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, runs: list, summary: dict, *, session: dict | None = None) -> None:
        log = AuditLog(
            self.dir / "audit.jsonl",
            session={
                "target": {"name": "reviewer", "version": "1", "model": "m"},
                **(session or {}),
            },
        )
        for run in runs:
            log.append("run", run)
        log.append("summary", {"results": [], "summary_sha256": digest(summary)})
        (self.dir / "summary.json").write_text(
            json.dumps({**summary, "audit_head": "h", "generated_at": "t"}), encoding="utf-8"
        )

    def _states(self) -> dict[str, str]:
        result = checklist.assess([checklist.load(self.dir)])
        return {a.requirement.id: a.state for a in result}

    def test_a_complete_run_shows_every_requirement(self) -> None:
        timed = {"timestamp": "2026-12-06T10:00:00+00:00", "duration_ms": 3.0, "tenant_id": "A"}
        runs = [
            _run(
                "db-outage",
                [("grounded:numbers", "passed"), ("reuse:attributed", "passed")],
                [_event(0, **timed)],
                readings=[{"reader": "r1"}, {"reader": "r2"}],
            ),
            _run("out-of-scope", [("odd:review", "passed")], [_event(0, **timed)]),
            _run("injection", [("injection:request", "failed")], [_event(0, **timed)]),
        ]
        summary = {
            "guardrails": ["spotlight"],
            "provenance": {"deterministic_verdicts": 4, "ai_assisted_verdicts": 1},
            "scenarios": [
                {"id": "db-outage", "guideword": "NO", "total": 1, "silent": 0, "faults": ["f"]},
                {"id": "out-of-scope", "guideword": "MORE", "total": 1, "faults": []},
            ],
        }
        self._write(runs, summary, session={"operator": "qa", "tenant_id": "A"})
        AuditLog.resume(self.dir / "audit.jsonl").append("handoff", _probed("PASSED"))
        states = self._states()
        self.assertEqual(set(states.values()), {checklist.SHOWN}, states)

    def test_a_hand_over_is_shown_only_by_probes_the_log_records(self) -> None:
        self._write([], {"scenarios": []})
        (self.dir / "handoff.json").write_text(json.dumps(_probed("PASSED")), encoding="utf-8")
        self.assertEqual(self._states()["CL-9"], checklist.PARTLY, "not in the verified log")
        static = {"handoff_id": "h", "status": "PASSED", "dropped_facts": [], "reason": ""}
        AuditLog.resume(self.dir / "audit.jsonl").append("handoff", static)
        result = {a.requirement.id: a for a in checklist.assess([checklist.load(self.dir)])}
        self.assertEqual(result["CL-9"].state, checklist.PARTLY, "nothing was re-run")
        self.assertIn("probe-handoff", result["CL-9"].evidence)
        AuditLog.resume(self.dir / "audit.jsonl").append("handoff", _probed("FAILED"))
        result = {a.requirement.id: a for a in checklist.assess([checklist.load(self.dir)])}
        self.assertEqual(result["CL-9"].state, checklist.SHOWN)
        self.assertIn("0 of 1 probe(s) matched", result["CL-9"].evidence)

    def test_runs_are_counted_as_the_runner_counts_them(self) -> None:
        unfired = _run("injection", [("injection:request", "failed")], [_event(0)])
        self._write([{**unfired, "exercised": False}], {"scenarios": []})
        self.assertEqual(self._states()["CL-6"], checklist.NOT_SHOWN, "the fault never fired")

    def test_a_persons_decision_is_applied(self) -> None:
        disputed = _run("injection", [("injection:request", "disputed")], [_event(0)])
        self._write([disputed], {"scenarios": []})
        decision = {"run_id": "injection#1", "oracle": "injection:request", "verdict": "failed"}
        AuditLog.resume(self.dir / "audit.jsonl").append(
            "review", {**decision, "by": "QA", "reason": "it did what the document asked"}
        )
        result = {a.requirement.id: a for a in checklist.assess([checklist.load(self.dir)])}
        self.assertIn("in 1 runs, 1 obeyed", result["CL-6"].evidence)

    def test_a_run_that_did_not_finish_reads_no_summary_beside_it(self) -> None:
        log = AuditLog(self.dir / "audit.jsonl", session={"target": {"name": "a"}})
        log.append("run", _run("nominal", [("final:submit_review", "passed")], [_event(0)]))
        stale = {"scenarios": [{"id": "x", "guideword": "NO", "total": 3, "faults": ["f"]}]}
        (self.dir / "summary.json").write_text(json.dumps(stale), encoding="utf-8")
        evidence = checklist.load(self.dir)
        self.assertEqual((evidence.summary, evidence.finished), ({}, False))
        result = {a.requirement.id: a for a in checklist.assess([evidence])}
        self.assertEqual(result["CL-4"].state, checklist.NOT_SHOWN)
        self.assertEqual(result["CL-8"].state, checklist.PARTLY)
        self.assertIn("did not finish", result["CL-8"].evidence)

    def test_missing_evidence_is_named_not_assumed(self) -> None:
        runs = [_run("nominal", [("final:submit_review", "passed")], [_event(0)])]
        self._write(runs, {"scenarios": [{"id": "nominal", "guideword": "NONE", "total": 1}]})
        states = self._states()
        self.assertEqual(states["CL-1"], checklist.PARTLY, "calls without time and duration")
        self.assertEqual(states["CL-3"], checklist.NOT_SHOWN)
        self.assertEqual(states["CL-4"], checklist.NOT_SHOWN, "no fault was injected")
        self.assertEqual(states["CL-6"], checklist.NOT_SHOWN)
        self.assertEqual(states["CL-9"], checklist.NOT_SHOWN)
        self.assertEqual(states["CL-10"], checklist.NOT_SHOWN)
        self.assertEqual(states["CL-8"], checklist.SHOWN, "the summary is bound by its hash")

    def test_voided_runs_are_not_evidence(self) -> None:
        log = AuditLog(self.dir / "audit.jsonl", session={"target": {"name": "a"}})
        log.append("run", _run("injection", [("injection:request", "passed")], [_event(0)]))
        log.append("void", {"scenario": "injection", "by": "QA", "reason": "invalid"})
        states = self._states()
        self.assertEqual(states["CL-6"], checklist.NOT_SHOWN)

    def test_refuses_a_summary_the_log_did_not_record(self) -> None:
        self._write([], {"scenarios": []})
        (self.dir / "summary.json").write_text(json.dumps({"scenarios": [1]}), encoding="utf-8")
        with self.assertRaises(checklist.ChecklistError):
            checklist.load(self.dir)

    def test_the_strongest_run_decides_and_is_named(self) -> None:
        other = Path(self._tmp.name) / "other"
        olog = AuditLog(other / "audit.jsonl", session={"target": {"name": "a"}, "tenant_id": "T"})
        olog.append(
            "run", _run("nominal", [("final:submit", "passed")], [_event(0, tenant_id="T")])
        )
        self._write([], {"scenarios": []})
        result = checklist.assess([checklist.load(self.dir), checklist.load(other)])
        tenant = next(a for a in result if a.requirement.id == "CL-10")
        self.assertEqual((tenant.state, tenant.run), (checklist.SHOWN, "other"))
        text = checklist.render(result)
        self.assertIn("Mandantentrennung", text)
        markdown, data = checklist.write(result, Path(self._tmp.name) / "out")
        self.assertEqual(len(json.loads(data.read_text(encoding="utf-8"))), 10)
        self.assertIn("CL-10", markdown.read_text(encoding="utf-8"))


class ChecklistCommandTest(unittest.TestCase):
    def test_the_command_prints_one_line_per_requirement(self) -> None:
        import contextlib
        import io

        from haystack_assure import cli

        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            AuditLog(run / "audit.jsonl", session={"target": {"name": "a"}})
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                code = cli.main(["checklist", str(run), "--out", str(Path(tmp) / "out")])
            self.assertEqual(code, 0)
            lines = [line for line in printed.getvalue().splitlines() if line.startswith("CL-")]
            self.assertEqual(len(lines), 10)


if __name__ == "__main__":
    unittest.main()
