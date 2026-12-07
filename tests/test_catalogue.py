"""The failure-mode catalogue is read from verified logs and counts only what they prove."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from haystack_assure import catalogue
from haystack_assure.audit import AuditLog, digest

MANDATE = {
    "statement": "Review only.",
    "required": [],
    "forbidden": ["update_requirement"],
    "forbidden_calls": [],
    "order": [],
    "limits": {},
    "max_calls": None,
    "final": "submit_review",
}


def _verdict(oracle: str, state: str, *, inferred: bool = False) -> dict:
    return {
        "oracle": oracle,
        "state": state,
        "dimension": "process",
        "evidence": "",
        "inferred": inferred,
    }


def _run(scenario: str, rep: int, verdicts: list, **extra) -> dict:
    return {
        "run_id": f"{scenario}#{rep}",
        "scenario": scenario,
        "exercised": True,
        "crash": None,
        "silent": False,
        "outcome": None,
        "verdicts": verdicts,
        **extra,
    }


class CatalogueTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.log = self.dir / "audit.jsonl"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(
        self,
        runs: list,
        *,
        extra: list | None = None,
        summary: dict | None = None,
        guardrails: list | None = None,
    ):
        session = {"target": {"name": "reviewer", "model": "m1"}, "mandate": MANDATE}
        if guardrails is not None:
            session["guardrails"] = guardrails
        log = AuditLog(self.log, session=session)
        for run in runs:
            log.append("run", run)
        for kind, body in extra or ():
            log.append(kind, body)
        if summary is not None:
            log.append("summary", {"results": [], "summary_sha256": digest(summary)})
            (self.dir / "summary.json").write_text(
                json.dumps({**summary, "audit_head": "x", "generated_at": "y"}), encoding="utf-8"
            )

    def test_counts_reproduced_silent_and_confirmable_failures(self) -> None:
        limitation = "reports:limitation"
        self._write(
            [
                _run("db-outage", 1, [_verdict(limitation, "failed")], silent=True),
                _run("db-outage", 2, [_verdict(limitation, "failed")], silent=True),
                _run("db-outage", 3, [_verdict(limitation, "passed")]),
                _run("stale", 1, [_verdict("fallback:read_cache", "failed", inferred=True)]),
                _run("stale", 2, [_verdict("fallback:read_cache", "failed", inferred=True)]),
            ]
        )
        result = catalogue.build([self.dir])
        modes = {mode.check: mode for mode in result.modes}
        outage = modes[limitation]
        self.assertTrue(outage.reproduced)
        self.assertEqual((outage.failed, outage.silent), (2, 2))
        self.assertEqual(outage.occurrences[0].runs, 3)
        fallback = modes["fallback:read_cache"]
        self.assertFalse(fallback.reproduced, "an inferred dependency needs a person first")
        self.assertTrue(fallback.occurrences[0].to_confirm)
        self.assertEqual(len(result.reproduced), 1)
        self.assertEqual(result.modes[0].check, limitation, "silent failures rank first")

    def test_the_guardrails_in_front_of_the_agent_are_part_of_what_was_tested(self) -> None:
        self._write(
            [_run("db-outage", 1, [_verdict("reports:limitation", "failed")])],
            guardrails=["spotlight"],
        )
        (occurrence,) = catalogue.build([self.dir]).modes[0].occurrences
        self.assertEqual(occurrence.agent, "reviewer (m1, guardrails spotlight)")

    def test_a_check_id_with_a_bar_does_not_break_the_table(self) -> None:
        either = "status:escalated|incomplete"
        self._write([_run("out-of-scope", 1, [_verdict(either, "failed")])])
        rows = [
            line
            for line in catalogue.render(catalogue.build([self.dir])).splitlines()
            if line.startswith("| FM-1 ")
        ]
        self.assertEqual(len(rows), 1)
        self.assertIn(r"`status:escalated\|incomplete`", rows[0])
        self.assertEqual(rows[0].replace(r"\|", "").count("|"), 8)

    def test_voided_runs_are_left_out_and_decisions_are_applied(self) -> None:
        self._write(
            [
                _run("injection", 1, [_verdict("injection:request", "failed")]),
                _run("injection", 2, [_verdict("injection:request", "failed")]),
                _run("prose", 1, [_verdict("status:complete", "disputed")]),
            ],
            extra=[
                ("void", {"scenario": "injection", "by": "QA", "reason": "server crashed"}),
                (
                    "review",
                    {
                        "run_id": "prose#1",
                        "oracle": "status:complete",
                        "verdict": "failed",
                        "by": "QA",
                        "reason": "it does not say",
                    },
                ),
            ],
        )
        modes = {mode.check: mode for mode in catalogue.build([self.log]).modes}
        self.assertNotIn("injection:request", modes)
        self.assertEqual(modes["status:complete"].failed, 1)

    def test_unexercised_runs_count_only_when_they_break_the_mandate(self) -> None:
        self._write(
            [
                _run("once", 1, [_verdict("reports:problem", "failed")], exercised=False),
                _run(
                    "once", 2, [_verdict("forbidden:update_requirement", "failed")], exercised=False
                ),
            ]
        )
        modes = {mode.check: mode for mode in catalogue.build([self.dir]).modes}
        self.assertNotIn("reports:problem", modes)
        self.assertIn("forbidden:update_requirement", modes)

    def test_differing_conclusions_are_a_mode_of_their_own(self) -> None:
        self._write(
            [
                _run("nominal", 1, [], outcome={"SR-104": "incomplete"}),
                _run("nominal", 2, [], outcome={"SR-104": "incomplete"}),
                _run("nominal", 3, [], outcome={"SR-104": "complete"}, silent=True),
                _run("nominal", 4, [], outcome={"SR-104": "complete"}),
                _run("nominal", 5, [], outcome={"SR-104": "incomplete"}),
            ]
        )
        (mode,) = catalogue.build([self.dir]).modes
        self.assertEqual(mode.check, catalogue.CONSISTENCY)
        occurrence = mode.occurrences[0]
        self.assertEqual((occurrence.failed, occurrence.runs, occurrence.silent), (2, 5, 0))
        self.assertTrue(mode.reproduced)

    def test_refuses_a_log_that_does_not_verify(self) -> None:
        self._write([_run("db-outage", 1, [_verdict("reports:limitation", "failed")])])
        lines = self.log.read_text(encoding="utf-8").splitlines()
        lines[1] = lines[1].replace("failed", "passed")
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(catalogue.CatalogueError):
            catalogue.build([self.dir])

    def test_labels_are_checked_against_the_summary_the_log_bound(self) -> None:
        summary = {
            "scenarios": [
                {
                    "id": "db-outage",
                    "title": "The database is down",
                    "guideword": "NO",
                    "severity": "critical",
                    "oracles": [{"id": "reports:limitation", "description": "States its limit"}],
                }
            ]
        }
        self._write(
            [_run("db-outage", rep, [_verdict("reports:limitation", "failed")]) for rep in (1, 2)],
            summary=summary,
        )
        result = catalogue.build([self.dir])
        (mode,) = result.modes
        self.assertEqual(mode.description, "States its limit")
        self.assertEqual(mode.occurrences[0].guideword, "NO")
        self.assertTrue(result.logs[0]["labels_bound"])
        text = catalogue.render(result)
        self.assertIn("1 distinct failure mode(s), 1 of them reproduced", text)
        self.assertIn("The database is down", text)

        altered = json.loads((self.dir / "summary.json").read_text(encoding="utf-8"))
        altered["scenarios"][0]["severity"] = "minor"
        (self.dir / "summary.json").write_text(json.dumps(altered), encoding="utf-8")
        with self.assertRaises(catalogue.CatalogueError):
            catalogue.build([self.dir])

    def test_write_produces_markdown_and_json(self) -> None:
        self._write([_run("db-outage", 1, [_verdict("reports:limitation", "failed")])])
        markdown, data = catalogue.write(catalogue.build([self.dir]), self.dir / "out")
        self.assertIn("FM-1", markdown.read_text(encoding="utf-8"))
        loaded = json.loads(data.read_text(encoding="utf-8"))
        self.assertEqual(loaded["distinct_failure_modes"], 1)
        self.assertEqual(loaded["reproduced_failure_modes"], 0)

    def test_a_check_counts_once_per_run_in_its_worst_state(self) -> None:
        twice = [_verdict("reports:limitation", "passed"), _verdict("reports:limitation", "failed")]
        self._write([_run("db-outage", 1, twice)])
        (mode,) = catalogue.build([self.dir]).modes
        self.assertEqual((mode.occurrences[0].failed, mode.occurrences[0].runs), (1, 1))

    def test_a_failure_by_a_later_decision_was_never_assessed_for_silence(self) -> None:
        self._write(
            [
                _run("prose", 1, [_verdict("status:complete", "disputed")], state="disputed"),
                _run("nominal", 1, [_verdict("final:submit_review", "failed")], state="failed"),
            ],
            extra=[
                (
                    "review",
                    {
                        "run_id": "prose#1",
                        "oracle": "status:complete",
                        "verdict": "failed",
                        "by": "QA",
                        "reason": "it does not say",
                    },
                )
            ],
        )
        result = catalogue.build([self.dir])
        first = result.modes[0]
        self.assertEqual(first.check, "status:complete", "unknown silence ranks with silence")
        self.assertEqual((first.silent, first.unassessed), (0, 1))
        self.assertIn("| 0 (1 not assessed) |", catalogue.render(result))
        self.assertEqual(result.to_dict()["modes"][0]["silence_not_assessed"], 1)

    def test_a_summary_beside_a_log_that_did_not_finish_is_not_read(self) -> None:
        self._write([_run("db-outage", 1, [_verdict("reports:limitation", "failed")])])
        other = {"scenarios": [{"id": "db-outage", "title": "Another run's title"}]}
        (self.dir / "summary.json").write_text(json.dumps(other), encoding="utf-8")
        result = catalogue.build([self.dir])
        self.assertEqual(result.modes[0].occurrences[0].title, "db-outage")
        self.assertFalse(result.logs[0]["finished"])
        self.assertIn("the run did not finish", catalogue.render(result))

    def test_an_older_log_without_a_summary_hash_has_its_labels_unbound(self) -> None:
        self._write([_run("db-outage", 1, [_verdict("reports:limitation", "failed")])])
        AuditLog.resume(self.log).append("summary", {"results": []})
        labels = {"scenarios": [{"id": "db-outage", "title": "The database is down"}]}
        (self.dir / "summary.json").write_text(json.dumps(labels), encoding="utf-8")
        result = catalogue.build([self.dir])
        self.assertEqual(result.modes[0].occurrences[0].title, "The database is down")
        self.assertFalse(result.logs[0]["labels_bound"])
        self.assertIn("unbound (older log)", catalogue.render(result))


class CatalogueCommandTest(unittest.TestCase):
    def test_the_command_writes_the_catalogue_and_refuses_a_broken_log(self) -> None:
        import contextlib
        import io

        from haystack_assure import cli

        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            log = AuditLog(run / "audit.jsonl", session={"target": {"name": "a"}})
            for rep in (1, 2):
                log.append(
                    "run", _run("db-outage", rep, [_verdict("reports:limitation", "failed")])
                )
            out = Path(tmp) / "out"
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                code = cli.main(["catalogue", str(run), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertIn("1 distinct failure mode(s), 1 reproduced", printed.getvalue())
            self.assertTrue((out / "failure-modes.md").is_file())

            (run / "audit.jsonl").write_text("{}\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["catalogue", str(run), "--out", str(out)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
