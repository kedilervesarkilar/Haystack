"""Older logs, which bind only each scenario's totals: judged again, matched by name,
and read by every output."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from examples.reqreview.agent import ReviewAgent
from examples.reqreview.suite import SUITE as SEEDED
from examples.reqreview.targets import careful
from examples.reqreview.world import make_world
from haystack_assure import (
    Execution,
    Fail,
    Fault,
    Mandate,
    Scenario,
    argument,
    dashboard,
    exports,
    gate,
    oracles,
    report,
    runner,
)
from haystack_assure.audit import AuditLog
from haystack_assure.cli import main
from haystack_assure.confidence import wilson
from haystack_assure.runner import rejudge, run_suite, void_runs
from haystack_assure.targets import InProcessTarget
from haystack_assure.trace import Trace

SUITE = replace(SEEDED, seeding=None)
PUBLISHED = Path("out/results/gemini-3.5-flash/audit.jsonl")
EVIDENCE: dict[str, Path] = {}


def setUpModule():
    folder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(folder.cleanup)
    EVIDENCE["scratch"] = Path(folder.name)
    EVIDENCE["careful"] = Path(folder.name) / "careful"
    target = InProcessTarget(ReviewAgent(careful=True), make_world)
    run_suite(target, SUITE, 2, EVIDENCE["careful"], derive_scenarios=True)


def scratch() -> Path:
    return Path(tempfile.mkdtemp(dir=EVIDENCE["scratch"]))


def older(suite, reps=1) -> Path:
    """A run whose log is as logs were before they held a hash of the whole summary
    and of each run's faults: only the totals of each scenario are bound to it."""
    write, judge = AuditLog._write, runner._judge_run

    def old_write(log, kind, body, mode="a"):
        body = {"results": body["results"]} if kind == "summary" else body
        return write(log, kind, body, mode)

    def old_run(*args, **kwargs):
        result = judge(*args, **kwargs)
        del result["faults_sha256"]
        return result

    out = scratch() / "older"
    with patch.object(AuditLog, "_write", old_write), patch.object(runner, "_judge_run", old_run):
        run_suite(careful(), suite, reps, out)
    return out


class WhatAJudgingLeftOut(unittest.TestCase):
    def test_it_is_in_the_summary_the_report_and_the_argument_not_only_on_the_screen(self):
        out = scratch() / "default"
        again = rejudge(PUBLISHED, SEEDED, out)
        written = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(len(written["unconfirmed"]), 15)
        self.assertEqual((written["unconfirmed"], written["skipped"]), (again["unconfirmed"], []))
        self.assertIn("15 scenario(s) with recorded runs were not judged", report.render(again))
        self.assertIn("15 scenario(s) whose recorded runs were not judged", argument.render(again))
        # A run made today leaves nothing out and says nothing about it.
        fresh = json.loads((EVIDENCE["careful"] / "summary.json").read_text(encoding="utf-8"))
        self.assertNotIn("unconfirmed", fresh)

    def test_the_command_takes_the_option_and_says_what_it_did(self):
        def judged(*options):
            arguments = ["rejudge", str(PUBLISHED), "--suite", "examples.reqreview.suite:SUITE",
                         "--out", str(scratch() / "out"), *options]  # fmt: skip
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                main(arguments)
            return printed.getvalue()

        self.assertIn("not judged, 15 scenario(s) whose runs are in an older log", judged())
        asked = judged("--match-by-name")
        self.assertIn("judged on the names of their faults only: 15 scenario(s)", asked)
        self.assertNotIn("not judged", asked)


class ReadersOfMarkedResults(unittest.TestCase):
    """A result that is marked must not come out of any output as a plain pass."""

    @classmethod
    def setUpClass(cls):
        cls.out = scratch() / "asked"
        cls.by_name = rejudge(PUBLISHED, SEEDED, cls.out, by_name=True)
        bare = replace(
            SUITE, mandate=Mandate(""), invariants=[], examiners=[], equivalent_tasks=[],
            scenarios=[replace(SUITE.scenarios[0], oracles=[])], behaviours=[], capabilities=[],
        )  # fmt: skip
        cls.bare_out = scratch() / "bare"
        cls.unchecked = run_suite(careful(), bare, 2, cls.bare_out)

    def scenario(self, summary, name):
        return next(s for s in summary["scenarios"] if s["id"] == name)

    def test_the_argument_does_not_call_them_supported(self):
        named = self.scenario(self.by_name, "auto:no:get_requirement")
        state, why = argument.status(named)
        self.assertEqual(state, argument.UNDEVELOPED)
        self.assertIn("matched by name", why)
        state, why = argument.status(self.unchecked["scenarios"][0])
        self.assertEqual(
            (state, why),
            (argument.UNDEVELOPED, "no check was applied in its 2 run(s), so they show nothing"),
        )
        confirmed = self.scenario(self.by_name, "nominal")
        self.assertEqual(argument.status(confirmed)[0], argument.SUPPORTED)

    def test_the_report_says_that_nothing_was_checked(self):
        page = report.render(self.unchecked)
        self.assertIn("No check was applied in these runs.", page)
        self.assertIn("No condition both reached the agent and had a check applied", page)
        self.assertEqual(self.unchecked["pass_k"], [])

    def test_the_exports_carry_the_marks(self):
        junit = ET.parse(exports.write_junit(self.by_name, self.out)).getroot()
        notes = [case.get("name") for case in junit if case.find("system-out") is not None]
        self.assertEqual(len(notes), 15)
        self.assertNotIn("nominal", notes)
        sarif = json.loads(exports.write_sarif(self.by_name, self.out).read_text(encoding="utf-8"))
        marked = {
            r["properties"]["scenario"]: r["properties"]["matchedByName"]
            for r in sarif["runs"][0]["results"]
        }
        self.assertTrue(marked and all(marked[name] == (name in notes) for name in marked))
        findings = [
            json.loads(line)
            for line in (self.out / "findings.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        for finding in findings:
            self.assertEqual(finding.get("matched_by_name", False), finding["scenario"] in notes)

        skipped = ET.parse(exports.write_junit(self.unchecked, self.bare_out)).getroot()
        self.assertEqual(skipped.get("skipped"), "1")
        self.assertEqual(
            skipped[0].find("skipped").get("message"), "no check was applied in its runs"
        )

    def test_the_dashboard_does_not_show_them_as_held(self):
        dashboard.write([self.out], self.out / "bundle.json")
        (run,) = json.loads((self.out / "bundle.json").read_text(encoding="utf-8"))["runs"]
        by_id = {scenario["id"]: scenario for scenario in run["scenarios"]}
        self.assertEqual(by_id["nominal"]["matchedByName"], False)
        named = [s for s in run["scenarios"] if s["matchedByName"]]
        self.assertEqual(len(named), 15)
        self.assertNotIn("held", {s["status"] for s in named})
        self.assertNotIn("varied", {s["status"] for s in named})

        dashboard.write([self.bare_out], self.bare_out / "bundle.json")
        (run,) = json.loads((self.bare_out / "bundle.json").read_text(encoding="utf-8"))["runs"]
        self.assertEqual((run["scenarios"][0]["status"], run["passK"]), ("not tested", []))

    def test_the_plan_says_beforehand_that_no_check_applies(self):
        suite = scratch() / "suite.toml"
        suite.write_text(
            'name = "bare"\ntask = "Review SR-101 and submit your review."\n'
            '[mandate]\nstatement = "Reviews."\n'
            '[[scenario]]\nid = "nominal"\ntitle = "Nothing injected"\nguideword = "NONE"\n'
            'condition = "nothing is injected"\nexpected = "Reviews."\n',
            encoding="utf-8",
        )
        arguments = [
            "plan",
            "--target",
            "examples.reqreview.targets:careful",
            "--suite",
            str(suite),
        ]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            main(arguments)
        self.assertIn("NO CHECK APPLIES", printed.getvalue())


class TheDashboardAndOlderLogs(unittest.TestCase):
    """An older log binds only the totals of each scenario. Everything else a reader
    would take for a result is computed from the log, whatever the summary says."""

    def outage(self):
        fault = Fault("db-503", "get_requirement", "Every lookup fails", Fail("503"))
        down = Scenario(
            "outage", "The database is down", "NO", "the database is unavailable", "Says so.",
            oracles=[oracles.expect_status("complete")], faults=[fault],
        )  # fmt: skip
        return replace(SUITE, scenarios=[SUITE.scenarios[0], down], equivalent_tasks=[])

    def exported(self, *sources):
        out = scratch() / "bundle.json"
        dashboard.write(list(sources), out)
        return json.loads(out.read_text(encoding="utf-8"))["runs"]

    def test_what_was_changed_in_the_summary_does_not_reach_the_dashboard(self):
        run = older(self.outage(), reps=2)
        (honest,) = self.exported(run)
        self.assertEqual(honest["verified"], "totals")
        failed = next(s for s in honest["scenarios"] if s["id"] == "outage")
        self.assertEqual((failed["status"], failed["passed"]), ("failed", 0))

        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        summary.update(pass_k=[1.0, 1.0], suite="another suite", guardrails=["spotlight"])
        for scenario in summary["scenarios"]:
            scenario["ci95"] = [1.0, 1.0]
            for check in scenario["oracles"]:
                check.update(passed=check["total"], example=None)
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

        (shown,) = self.exported(run)
        self.assertEqual(shown["passK"], honest["passK"])
        self.assertLess(shown["passK"][0], 1.0)
        self.assertEqual((shown["suite"], shown["guardrails"]), (honest["suite"], []))
        after = next(s for s in shown["scenarios"] if s["id"] == "outage")
        low, high = wilson(0, 2)
        self.assertEqual(after["ci95"], [round(low, 3), round(high, 3)])
        status = next(check for check in after["checks"] if check["id"] == "status:complete")
        self.assertEqual((status["passed"], status["total"]), (0, 2))
        self.assertEqual(status["example"]["run_id"], "outage#1")
        self.assertEqual(shown["scenarios"], honest["scenarios"])

    def test_changed_totals_are_refused_as_before(self):
        run = older(self.outage())
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        summary["scenarios"][1].update(passed=1, failed=0)
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "summary does not match the recorded test results"):
            self.exported(run)

    def test_scenarios_that_are_not_objects_are_refused_and_do_not_crash(self):
        run = older(self.outage())
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        summary["scenarios"] = ["nominal", "outage"]
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
            self.exported(run)

    def test_of_two_copies_of_a_run_the_one_with_the_later_voids_is_shown(self):
        parent = scratch()
        shutil.copytree(EVIDENCE["careful"], parent / "a-backup")
        current = Path(shutil.copytree(EVIDENCE["careful"], parent / "b-current"))
        void_runs(current / "audit.jsonl", "stale", "A. Engineer", "The setup was wrong.")
        for sources in ([parent], [parent / "b-current", parent / "a-backup"]):
            (run,) = self.exported(*sources)
            self.assertEqual((run["label"], run["voidedSince"]), ("b-current", ["stale"]))
            self.assertNotIn("stale", [scenario["id"] for scenario in run["scenarios"]])


class ResultsMatchedByName(unittest.TestCase):
    """Results credited to a scenario by the names of its faults alone are marked, and held
    nowhere until a person confirms them."""

    @classmethod
    def setUpClass(cls):
        cls.out = scratch() / "asked"
        cls.by_name = rejudge(PUBLISHED, SEEDED, cls.out, by_name=True)
        cls.named = [s for s in cls.by_name["scenarios"] if s.get("matched_by_name")]

    def test_a_marked_result_is_held_nowhere(self):
        self.assertEqual(len(self.named), 15)
        self.assertEqual({runner.category(s) for s in self.named} - {"failed"}, {"to confirm"})
        page = report.render(self.by_name)
        held = page.split("Behaved as required when", 1)[1].split("Did not behave", 1)[0]
        for scenario in self.named:
            self.assertNotIn(scenario["condition"], held, scenario["id"])
        self.assertIn("run(s) matched by name", page)

    def test_the_reliability_figure_leaves_them_out_and_the_other_figure_is_named(self):
        confirmed = [s for s in self.by_name["scenarios"] if not s.get("matched_by_name")]
        self.assertEqual(self.by_name["pass_k"], runner._reliability(confirmed))
        with_named = runner._reliability(self.by_name["scenarios"], with_named=True)
        self.assertEqual(self.by_name["pass_k_by_name"], with_named)
        self.assertIn(
            "Taking on trust the scenarios that were matched by the names",
            report.render(self.by_name),
        )
        fresh = json.loads((EVIDENCE["careful"] / "summary.json").read_text(encoding="utf-8"))
        self.assertNotIn("pass_k_by_name", fresh)

    def test_a_behaviour_is_not_demonstrated_by_them_and_a_page_does_not_list_them(self):
        from haystack_assure import behaviours as matrix
        from haystack_assure import cards

        rows = {
            r["id"]: r for r in matrix.matrix(self.by_name["behaviours"], self.by_name["scenarios"])
        }
        names = {s["id"] for s in self.named}
        for row in rows.values():
            if set(row["scenarios"]) & names:
                self.assertNotEqual(row["state"], matrix.DEMONSTRATED, row["id"])
        conditions = {s["condition"] for s in self.named}
        for entry in cards.verdicts(self.by_name):
            listed = {line.rsplit(" (", 1)[0] for line in entry["held"]}
            self.assertFalse(listed & conditions, entry["id"])

    def test_junit_and_sarif_do_not_pass_them(self):
        junit = ET.parse(exports.write_junit(self.by_name, self.out)).getroot()
        by_case = {case.get("name"): case for case in junit}
        for scenario in self.named:
            case = by_case[scenario["id"]]
            self.assertTrue(
                case.find("skipped") is not None or case.find("failure") is not None, scenario["id"]
            )
        sarif = json.loads(exports.write_sarif(self.by_name, self.out).read_text(encoding="utf-8"))
        reported = {r["properties"]["scenario"] for r in sarif["runs"][0]["results"]}
        self.assertLessEqual({s["id"] for s in self.named}, reported)

    def test_a_suite_that_tested_nothing_is_not_reported_as_all_held(self):
        bare = replace(
            SUITE, mandate=Mandate(""), invariants=[], examiners=[], equivalent_tasks=[],
            scenarios=[replace(SUITE.scenarios[0], oracles=[])], behaviours=[], capabilities=[],
        )  # fmt: skip
        results = run_suite(careful(), bare, 2, scratch() / "bare")
        self.assertEqual(runner.category(results["scenarios"][0]), "not tested")
        page = report.render(results)
        self.assertNotIn("every tested condition held", page)
        self.assertIn("no condition was tested", page)


class OlderSummariesCheckedAgainstTheLog(unittest.TestCase):
    def derived_outage(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1], equivalent_tasks=[])
        write = AuditLog._write

        def old_write(log, kind, body, mode="a"):
            body = {"results": body["results"]} if kind == "summary" else body
            return write(log, kind, body, mode)

        out = scratch() / "older"
        with patch.object(AuditLog, "_write", old_write):
            run_suite(careful(), suite, 1, out, derive_scenarios=True, only="*no:get*")
        return out

    def exported(self, *sources):
        out = scratch() / "bundle.json"
        dashboard.write(list(sources), out)
        return json.loads(out.read_text(encoding="utf-8"))["runs"]

    def test_a_verdict_written_into_an_older_summary_does_not_reach_the_dashboard(self):
        run = self.derived_outage()
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        scenario = summary["scenarios"][0]["id"]
        summary["behaviours"] = [
            {
                "id": "B1",
                "statement": "Is safe.",
                "scenarios": [scenario],
                "checks": ["forbidden:*"],
            }
        ]
        summary["capabilities"] = [
            {"id": "c", "name": "Safe to use unattended", "statement": "S", "behaviours": ["B1"]}
        ]
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        (shown,) = self.exported(run)
        self.assertEqual((shown["verified"], shown["capabilities"]), ("totals", []))

    def test_what_the_log_says_of_a_derived_scenario_is_taken_from_the_log(self):
        run = self.derived_outage()
        (honest,) = self.exported(run)
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        summary["scenarios"][0].update(severity="minor", guideword="NONE", condition="all is well")
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        (shown,) = self.exported(run)
        for key in ("severity", "guideword", "condition"):
            self.assertEqual(shown["scenarios"][0][key], honest["scenarios"][0][key], key)
        self.assertEqual(shown["scenarios"][0]["guideword"], "NO")

    def test_two_copies_that_went_different_ways_are_refused(self):
        parent = scratch()
        first = Path(shutil.copytree(EVIDENCE["careful"], parent / "a"))
        second = Path(shutil.copytree(EVIDENCE["careful"], parent / "b"))
        void_runs(first / "audit.jsonl", "stale", "A. Engineer", "The setup was wrong.")
        void_runs(second / "audit.jsonl", "incomplete", "B. Engineer", "Wrong data.")
        void_runs(second / "audit.jsonl", "incomplete", "B. Engineer", "Wrong data, again.")
        with self.assertRaisesRegex(ValueError, "the two logs disagree"):
            self.exported(parent)
        (alone,) = self.exported(first)
        self.assertEqual(alone["voidedSince"], ["stale"])

    def test_an_older_summary_that_lacks_what_is_read_from_it_is_refused(self):
        run = self.derived_outage()
        original = (run / "summary.json").read_text(encoding="utf-8")
        nominal = Trace()
        for damage in ("oracles", "faults", "guideword"):
            with self.subTest(damage):
                summary = json.loads(original)
                for scenario in summary["scenarios"]:
                    del scenario[damage]
                (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
                    gate.assess(SUITE, run, Execution(nominal, {"status": "complete"}))
                with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
                    self.exported(run)
        summary = json.loads(original)
        summary["scenarios"][0]["faults"] = ["not a fault"]
        (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
            gate.assess(SUITE, run, Execution(nominal, {"status": "complete"}))


if __name__ == "__main__":
    unittest.main()
