"""Runs found to be invalid are voided on record, and never deleted."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import eager
from haystack_assure import cli
from haystack_assure.audit import read_log, verify_chain
from haystack_assure.runner import rejudge, run_suite, void_runs


class VoidedRuns(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        self.audit = self.out / "audit.jsonl"
        run_suite(eager(), SUITE, 2, self.out)

    def test_they_stay_in_the_log_and_the_log_stays_intact(self):
        before = len(read_log(self.audit))
        void_runs(self.audit, "db-outage", by="A. Engineer", reason="the test database was down")
        records = read_log(self.audit)
        self.assertEqual(len(records), before + 1)
        self.assertEqual(records[-1]["runs"], ["db-outage#1", "db-outage#2"])
        self.assertTrue(verify_chain(self.audit)[0])

    def test_they_are_not_judged_again_and_the_reason_is_carried_along(self):
        void_runs(self.audit, "db-outage", by="A. Engineer", reason="the test database was down")
        again = rejudge(self.audit, SUITE, self.out / "again")
        self.assertNotIn("db-outage", [scenario["id"] for scenario in again["scenarios"]])
        self.assertIn("injection", [scenario["id"] for scenario in again["scenarios"]])
        self.assertEqual(again["voided"][0]["by"], "A. Engineer")
        # Judging that log again must not bring the voided runs back.
        kinds = [record["kind"] for record in read_log(self.out / "again" / "audit.jsonl")]
        self.assertIn("void", kinds)

    def test_a_scenario_with_no_runs_cannot_be_voided(self):
        with self.assertRaisesRegex(ValueError, "no runs of 'no-such-scenario'"):
            void_runs(self.audit, "no-such-scenario", by="A. Engineer", reason="none")

    def test_from_the_command_line(self):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            cli.main(["void", str(self.audit), "--scenario", "stale", "--by", "A. Engineer",
                      "--reason", "wrong revision loaded"])  # fmt: skip
            cli.main(["rejudge", str(self.audit), "--suite", "examples.reqreview.suite:SUITE",
                      "--out", str(self.out / "again")])  # fmt: skip
        self.assertIn("2 run(s) voided", printed.getvalue())
        self.assertIn("2 run(s) of stale voided by A. Engineer", printed.getvalue())
        report = (self.out / "again" / "report.html").read_text(encoding="utf-8")
        self.assertIn("wrong revision loaded", report)
        summary = json.loads((self.out / "again" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["voided"][0]["scenario"], "stale")


if __name__ == "__main__":
    unittest.main()
