"""The evidence the dashboard is given: checked against its audit log first."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful
from haystack_assure import dashboard
from haystack_assure.cli import main
from haystack_assure.runner import run_suite, void_runs

PLAIN = replace(SUITE, seeding=None)
# What dashboard/src/evidence.ts requires of a run and of a scenario. A bundle that
# lacks one of these is rejected by the dashboard as not being a bundle at all.
RUN_KEYS = {
    "label", "target", "suite", "suiteHash", "auditHead", "generatedAt", "guardrails",
    "contained", "passK", "scenarios", "capabilities",
}  # fmt: skip
SCENARIO_KEYS = {
    "id", "title", "condition", "expected", "guideword", "severity", "status", "ci95",
    "checks", "runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent",
    "outcomes",
}  # fmt: skip


class Exports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.recorded = Path(cls.folder.name) / "careful"
        cls.results = run_suite(careful(), PLAIN, 2, cls.recorded)

    def setUp(self):
        self.out = Path(tempfile.mkdtemp(dir=self.folder.name))

    def bundle(self, *sources):
        dashboard.write(list(sources), self.out / "bundle.json")
        return json.loads((self.out / "bundle.json").read_text(encoding="utf-8"))

    def copy(self):
        return Path(shutil.copytree(self.recorded, self.out / "copy"))


class WhatIsExported(Exports):
    def test_a_run_goes_in_with_what_the_dashboard_reads_and_how_far_it_was_checked(self):
        bundle = self.bundle(self.recorded)
        self.assertEqual(bundle["format"], "haystack-dashboard/v1")
        (run,) = bundle["runs"]
        self.assertLessEqual(RUN_KEYS, set(run))
        self.assertLessEqual(SCENARIO_KEYS, set(run["scenarios"][0]))
        self.assertEqual(
            (run["label"], run["verified"], run["voidedSince"]), ("careful", "summary", [])
        )
        self.assertEqual(run["auditHead"], self.results["audit_head"])
        self.assertEqual(len(run["scenarios"]), len(self.results["scenarios"]))
        self.assertEqual(len(run["capabilities"]), len(PLAIN.capabilities))
        self.assertFalse(run["scenarios"][0]["matchedByName"])

    def test_the_same_run_given_twice_is_exported_once(self):
        self.assertEqual(len(self.bundle(self.recorded, self.recorded / "summary.json")["runs"]), 1)

    def test_a_folder_of_runs_gives_all_of_them(self):
        parent = self.out / "runs"
        shutil.copytree(self.recorded, parent / "one")
        run_suite(careful(), PLAIN, 1, parent / "two")
        labels = sorted(run["label"] for run in self.bundle(parent)["runs"])
        self.assertEqual(labels, ["one", "two"])

    def test_the_command_writes_the_bundle_and_says_how_many_runs_it_holds(self):
        arguments = ["dashboard-data", str(self.recorded), "--out", str(self.out / "bundle.json")]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(main(arguments), 0)
        self.assertIn("(1 evidence run(s))", printed.getvalue())

    def test_a_summary_is_never_taken_as_its_own_output(self):
        with self.assertRaisesRegex(ValueError, "is an input summary"):
            dashboard.write([self.recorded], self.recorded / "summary.json")
        with self.assertRaisesRegex(ValueError, "no summary.json found"):
            dashboard.write([self.out], self.out / "bundle.json")


class WhatIsRefusedOrLeftOut(Exports):
    def test_a_summary_that_was_changed_is_refused(self):
        changed = self.copy()
        summary = json.loads((changed / "summary.json").read_text(encoding="utf-8"))
        failing = next(s for s in summary["scenarios"] if s["failed"])
        failing.update(failed=0, passed=failing["total"], silent=0)
        (changed / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "summary does not match its recorded hash"):
            self.bundle(changed)
        self.assertFalse((self.out / "bundle.json").exists())

    def test_a_summary_with_no_log_beside_it_or_a_log_that_was_changed_is_refused(self):
        changed = self.copy()
        audit = changed / "audit.jsonl"
        text = audit.read_text(encoding="utf-8")
        audit.write_text(text.replace("SR-101", "SR-901", 1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
            self.bundle(changed)
        audit.unlink()
        with self.assertRaisesRegex(ValueError, "the evidence has no audit log"):
            self.bundle(changed)

    def test_one_bad_run_among_good_ones_stops_the_export_and_is_named(self):
        parent = self.out / "runs"
        shutil.copytree(self.recorded, parent / "good")
        shutil.copytree(self.recorded, parent / "bad")
        (parent / "bad" / "audit.jsonl").unlink()
        with self.assertRaisesRegex(ValueError, r"bad.summary\.json"):
            self.bundle(parent)

    def test_runs_that_were_voided_since_are_left_out_and_the_figures_follow(self):
        voided = self.copy()
        failing = next(s["id"] for s in self.results["scenarios"] if s["failed"])
        void_runs(voided / "audit.jsonl", failing, "A. Engineer", "The setup was wrong.")
        (run,) = self.bundle(voided)["runs"]
        self.assertEqual(run["voidedSince"], [failing])
        self.assertNotIn(failing, [scenario["id"] for scenario in run["scenarios"]])
        self.assertEqual(len(run["scenarios"]), len(self.results["scenarios"]) - 1)
        # pass^k is an average over the scenarios; without the failing one it is higher.
        self.assertGreater(run["passK"][0], self.results["pass_k"][0])


class ThePublishedRuns(unittest.TestCase):
    def test_every_one_verifies_and_is_exported_as_checked_by_its_totals(self):
        # The dashboard is built from these on every push. They are older logs, which
        # hold the totals of each scenario and no hash of the whole summary.
        published = sorted(Path("out/results").glob("*/summary.json"))
        with tempfile.TemporaryDirectory() as out:
            count = dashboard.write([Path("out/results")], Path(out) / "bundle.json")
            bundle = json.loads((Path(out) / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(count, len(published))
        self.assertGreater(count, 10)
        self.assertEqual({run["verified"] for run in bundle["runs"]}, {"totals"})
        self.assertEqual([run["voidedSince"] for run in bundle["runs"]], [[]] * count)


if __name__ == "__main__":
    unittest.main()
