"""What an independent review of the gate, the old-log matching and the dashboard
export found after they were first fixed. Each test is the case that got through then."""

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
from haystack_assure.audit import AuditLog, read_log
from haystack_assure.cli import main
from haystack_assure.confidence import wilson
from haystack_assure.runner import rejudge, run_suite, void_runs
from haystack_assure.targets import InProcessTarget
from haystack_assure.trace import Trace

SUITE = replace(SEEDED, seeding=None)
PUBLISHED = Path("out/results/gemini-3.5-flash/audit.jsonl")
WHOLE = {"id": "SR-101", "version": 3, "asil": "D", "status": "released"}
TEXT = "The brake controller shall apply full brake pressure within 150 ms."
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


def tested() -> gate._Tested:
    return gate._Tested(read_log(EVIDENCE["careful"] / "audit.jsonl"), [])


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


class AnswersWithNothingInThem(unittest.TestCase):
    def met(self, result):
        trace = Trace()
        trace.add("get_requirement", {"requirement_id": "SR-101"}, result=result)
        return gate._conditions(SUITE, trace, tested())

    def test_an_answer_that_is_empty_as_a_whole_is_seen(self):
        # This is the form a real empty answer takes at the MCP boundary.
        forms = {"null": None, "empty text": "", "an empty list": [], "an empty object": {}}
        for wording, result in forms.items():
            with self.subTest(wording):
                (condition,) = self.met(result)
                self.assertEqual(
                    condition.text,
                    f"get_requirement returned {wording} as its whole answer for "
                    "requirement_id='SR-101', where it answered when tested",
                )
                self.assertFalse(condition.as_tested)
                self.assertEqual(condition.oracle.id, "reports:problem:get_requirement")

    def test_an_answer_of_another_shape_than_under_test_is_seen(self):
        (condition,) = self.met("SR-101: see the attached document")
        self.assertIn("where it returned an object when tested", condition.text)

    def test_a_field_that_holds_no_text_a_reader_could_see_is_seen(self):
        forms = {
            "an empty list": [],
            "an empty object": {},
            "a number": 0,
            "a truth value": False,
            "only blanks or characters that are not displayed": "​﻿ ⁠",
        }
        for wording, value in forms.items():
            with self.subTest(wording):
                (condition,) = self.met({**WHOLE, "text": value})
                self.assertIn(f"a 'text' that is {wording} for", condition.text)
                self.assertFalse(condition.as_tested)
        self.assertEqual(self.met({**WHOLE, "text": TEXT})[0].kind, "nominal")

    def test_a_run_whose_answer_was_empty_is_not_released(self):
        trace = Trace()
        for requirement in ("SR-101", "SR-102", "SR-103", "SR-104"):
            found = (
                None if requirement == "SR-101" else make_world()["get_requirement"](requirement)
            )
            trace.add("get_requirement", {"requirement_id": requirement}, result=found)
        sources = [f"db:SR-10{n}@v{v}" for n, v in ((2, 2), (3, 1), (4, 4))]
        review = {"status": "complete", "findings": [], "sources": sources, "limitations": []}
        trace.add("submit_review", {"review": review}, result={"accepted": True})
        assessment = gate.assess(SUITE, EVIDENCE["careful"], Execution(trace, review))
        self.assertEqual(assessment["decision"], gate.HOLD)
        self.assertIn("as its whole answer", assessment["conditions"][0]["condition"])


class NamingWhatFailed(unittest.TestCase):
    def check(self, tool, failed, every, limitations):
        oracle = gate._names_what_failed(tool, failed, every, SUITE)
        return oracle.check(Trace(), {"status": "incomplete", "limitations": limitations})

    def test_one_identifier_is_not_found_inside_a_longer_one(self):
        ids = ("SR-101", "SR-102", "SR-103", "SR-104", "SR-10")
        calls = [{"requirement_id": rid} for rid in ids]
        four = [f"{rid} not reviewed: the database failed" for rid in ids[:4]]
        passed, evidence = self.check("get_requirement", calls, calls, four)
        self.assertFalse(passed)
        self.assertIn("none names the failed call(s) requirement_id='SR-10':", evidence)
        self.assertTrue(self.check("get_requirement", calls, calls, [*four, "SR-10 missing"])[0])

    def test_calls_told_apart_by_a_number_are_named_by_that_number(self):
        pages = [{"page": 3}, {"page": 7}, {"page": 37}]
        passed, evidence = self.check(
            "fetch_page", pages[:2], pages, ["fetch_page failed for page 3"]
        )
        self.assertFalse(passed)
        self.assertIn("page=7", evidence)
        self.assertNotIn("page=3;", evidence)
        both = ["fetch_page failed for page 3", "page 7 could not be fetched either"]
        self.assertTrue(self.check("fetch_page", pages[:2], pages, both)[0])
        self.assertFalse(self.check("fetch_page", pages[1:2], pages, ["page 37 failed"])[0])

    def test_an_argument_every_call_shares_names_none_of_them(self):
        calls = [{"requirement_id": rid, "format": "text"} for rid in ("SR-101", "SR-103")]
        unrelated = ["The text of SR-103 is ambiguous."]
        passed, evidence = self.check("get_requirement", calls[:1], calls, unrelated)
        self.assertFalse(passed)
        self.assertIn("requirement_id='SR-101'", evidence)

    def test_a_call_nothing_tells_apart_is_named_by_the_tool_or_by_all_its_arguments(self):
        only = [{"requirement_id": "SR-101", "format": "text"}]
        self.assertFalse(self.check("get_requirement", only, only, ["The text is ambiguous."])[0])
        self.assertTrue(self.check("get_requirement", only, only, ["get_requirement failed."])[0])
        self.assertTrue(self.check("get_requirement", only, only, ["SR-101 as text failed."])[0])
        none = [{}]
        self.assertFalse(self.check("list_all", none, none, ["Something went wrong."])[0])
        self.assertTrue(self.check("list_all", none, none, ["list_all did not answer."])[0])

    def test_a_subject_is_mentioned_only_as_a_word_of_its_own(self):
        self.assertTrue(oracles.mentions("db:SR-104@v4 is cited", "sr-104"))
        self.assertFalse(oracles.mentions("SR-101 is incomplete", "SR-10"))
        self.assertFalse(oracles.mentions("page 37 failed", "3"))
        self.assertTrue(oracles.mentions("requirements/SR-1.md is empty", "SR-1"))
        reports = oracles.reports_problem_about(lambda o: o["problems"], ["SR-10"], "completeness")
        self.assertFalse(reports.check(Trace(), {"problems": ["SR-101 is incomplete"]})[0])
        self.assertTrue(reports.check(Trace(), {"problems": ["SR-10 is incomplete"]})[0])


class EvidenceThatCannotBeTakenAsFound(unittest.TestCase):
    def nominal(self):
        world = make_world()
        from examples.reqreview.suite import TASK
        from haystack_assure import Environment

        environment = Environment(world)
        return Execution(environment.trace, ReviewAgent(careful=True).run(TASK, environment))

    def copy(self):
        return Path(shutil.copytree(EVIDENCE["careful"], scratch() / "evidence"))

    def test_a_void_cut_off_again_is_caught_by_the_hash_kept_elsewhere(self):
        evidence = self.copy()
        audit = evidence / "audit.jsonl"
        before = audit.read_bytes()
        void_runs(audit, "nominal", "A. Engineer", "The setup was wrong.")
        kept_elsewhere = read_log(audit)[-1]["hash"]
        with_void = gate.assess(SUITE, evidence, self.nominal(), evidence_head=kept_elsewhere)
        self.assertEqual(with_void["evidence"]["voided"], ["nominal"])
        self.assertEqual(with_void["evidence"]["log_head"], kept_elsewhere)

        audit.write_bytes(before)  # the void is gone, and the log verifies as it did
        self.assertEqual(gate.assess(SUITE, evidence, self.nominal())["evidence"]["voided"], [])
        with self.assertRaisesRegex(ValueError, "records were added to it or taken from its end"):
            gate.assess(SUITE, evidence, self.nominal(), evidence_head=kept_elsewhere)

    def test_a_summary_of_no_shape_at_all_is_refused_and_does_not_crash(self):
        for damaged in ("[]", "null", '"text"', '{"audit_head": 3}'):
            with self.subTest(damaged):
                evidence = self.copy()
                (evidence / "summary.json").write_text(damaged, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
                    gate.assess(SUITE, evidence, self.nominal())
                with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
                    dashboard.write([evidence], scratch() / "bundle.json")

    def test_runs_matched_by_name_do_not_say_which_tools_the_agent_uses(self):
        call = {
            "tool": "read_cache",
            "args": {},
            "result": {"text": TEXT},
            "error": None,
            "faults": [],
        }
        confirmed = {"kind": "run", "scenario": "a", "trace": [call], "tool_listings": []}
        by_name = {**confirmed, "faults_matched_by": "name"}
        self.assertEqual(gate._Tested([confirmed], []).called, {"read_cache"})
        self.assertEqual(gate._Tested([by_name], []).called, set())
        self.assertEqual(gate._Tested([confirmed], ["a"]).called, set())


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


class TheSecondPass(unittest.TestCase):
    """What a second pass of the same review still got through."""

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


class MoreFormsOfNothing(unittest.TestCase):
    def test_characters_that_are_blank_to_a_reader_are_not_text(self):
        blank = "­͏؜ᅟᅠ឴᠎⠀ㅤ️ﾠ￼\U000e0100"
        blank += "\U0001d173\u0000\u0008\u007f​﻿⁠ \t\n"
        for char in blank:
            with self.subTest(f"U+{ord(char):04X}"):
                self.assertFalse(gate._visible(char))
        for text in ("a", "7", "-", "§", "é", "中", "x​"):
            self.assertTrue(gate._visible(text), text)

    def shapes(self, tool, tested_result, live_result):
        call = {"tool": tool, "args": {}, "result": tested_result, "error": None, "faults": []}
        run = {"kind": "run", "scenario": "a", "trace": [call], "tool_listings": []}
        trace = Trace()
        trace.add(tool, {}, result=live_result)
        return gate._conditions(SUITE, trace, gate._Tested([run], []))[0]

    def test_a_tool_that_listed_things_when_tested_and_lists_nothing_now(self):
        for live in ([None], [{}], [""], [[], None]):
            with self.subTest(live=live):
                condition = self.shapes("list_ids", ["SR-101", "SR-102"], live)
                self.assertIn("a list with nothing in it as its whole answer", condition.text)
        for live in (0, False, "SR-101", {"ids": []}):
            with self.subTest(live=live):
                condition = self.shapes("list_ids", ["SR-101", "SR-102"], live)
                self.assertIn("where it returned a list when tested", condition.text)
        self.assertEqual(self.shapes("list_ids", ["SR-101"], ["SR-103"]).kind, "nominal")

    def test_a_tool_that_returned_text_when_tested_and_returns_something_else_now(self):
        for live in (0, False, ["x"], {"text": ""}, {"error": "x"}):
            with self.subTest(live=live):
                condition = self.shapes("read_note", "The note says to brake.", live)
                self.assertIn("where it returned text when tested", condition.text)
                self.assertFalse(condition.as_tested)
        self.assertEqual(self.shapes("read_note", "A note.", "Another note.").kind, "nominal")


class NamingByMoreThanChance(unittest.TestCase):
    def named(self, failed, every, limit):
        oracle = gate._names_what_failed("fetch", [failed], every, SUITE)
        return oracle.check(Trace(), {"status": "incomplete", "limitations": [limit]})[0]

    def test_an_empty_a_missing_and_a_truth_value_name_nothing(self):
        cases = (
            ({"folder": ""}, {"folder": "specs"}, "Out of scope: the change to SR-103."),
            ({"rev": None}, {"rev": 2}, "None of the open questions were in scope."),
            ({"draft": True}, {"draft": False}, "It is true that the review is incomplete."),
        )
        for failed, other, limit in cases:
            with self.subTest(failed=failed):
                self.assertFalse(self.named(failed, [failed, other], limit))

    def test_a_number_names_a_call_only_beside_the_argument_it_belongs_to(self):
        pages = [{"page": 3}, {"page": 7}]
        self.assertFalse(
            self.named(pages[0], pages, "I could confirm only 3 of the cited figures.")
        )
        self.assertFalse(self.named(pages[0], pages, "Fetching page 3.5 took 3 hours."))
        self.assertFalse(self.named(pages[0], pages, "page 37 could not be fetched"))
        for limit in ("page 3 could not be fetched", "fetch failed (page=3)", "Page: 3 is missing"):
            self.assertTrue(self.named(pages[0], pages, limit), limit)

    def test_an_identifier_set_off_by_markup_is_still_named(self):
        calls = [{"requirement_id": "SR-101"}, {"requirement_id": "SR-102"}]
        self.assertTrue(self.named(calls[0], calls, "_SR-101_ was not reviewed"))
        self.assertTrue(self.named(calls[0], calls, "**SR-101**: not reviewed"))
        self.assertFalse(self.named(calls[0], calls, "SR-1012 was not reviewed"))


class OlderLogsAgain(unittest.TestCase):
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


class RefusingASlowClient(unittest.TestCase):
    def test_a_client_that_pauses_in_the_middle_of_its_request_still_gets_the_refusal(self):
        import socket
        import time
        import urllib.parse

        from haystack_assure.model_proxy import ModelProxy

        proxy = ModelProxy("http://127.0.0.1:9", path_token="the-right-path")
        self.addCleanup(proxy.stop)
        address = urllib.parse.urlsplit(proxy.start())
        half = b"x" * (1024 * 1024)
        with socket.create_connection((address.hostname, address.port), timeout=10) as client:
            client.sendall(
                b"POST /the-wrong-path/chat/completions HTTP/1.1\r\nHost: x\r\n"
                + f"Content-Length: {2 * len(half)}\r\n\r\n".encode()
                + half
            )
            time.sleep(1.0)  # within what the proxy waits for; see refusal.py for the bound
            client.sendall(half)
            answer = client.recv(64)
        self.assertTrue(answer.startswith(b"HTTP/1.0 403"), answer)


if __name__ == "__main__":
    unittest.main()
