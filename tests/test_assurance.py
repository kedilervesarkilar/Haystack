"""The claims a report makes: how strong, on what evidence, and with what left open."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from examples.reqreview.calibrate_readers import VIEWS
from examples.reqreview.prose import TemplateReader, render
from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from haystack_assure import CommandTarget, Fail, Fault, InProcessTarget, argument, coverage
from haystack_assure.audit import read_log
from haystack_assure.calibration import measure
from haystack_assure.confidence import failure_bound, runs_needed
from haystack_assure.reading import ReadingFailed
from haystack_assure.runner import FAILING, HELD, TO_CONFIRM, VARIED, category, run_suite


def run(target, suite, reps=1, **options):
    with tempfile.TemporaryDirectory() as out:
        jobs = 4 if isinstance(target, CommandTarget) else 1
        summary = run_suite(target, suite, reps, Path(out), jobs=jobs, **options)
        audit = read_log(Path(out) / "audit.jsonl")
    return {s["id"]: s for s in summary["scenarios"]}, summary, audit


class WhatFailureFreeRunsSupport(unittest.TestCase):
    def test_bound_is_the_probability_that_would_make_the_runs_unlikely(self):
        for runs in (5, 10, 300):
            with self.subTest(runs):
                # A failure probability at the bound leaves a 5% chance of seeing no failure.
                self.assertAlmostEqual((1 - failure_bound(runs)) ** runs, 0.05)

    def test_few_runs_support_only_a_weak_claim(self):
        self.assertAlmostEqual(failure_bound(5), 0.451, places=3)
        self.assertEqual(failure_bound(0), 1.0)

    def test_runs_needed_match_the_figures_of_iec_61508_7_annex_d(self):
        self.assertEqual(runs_needed(0.01), 299)  # the standard rounds this to 300
        self.assertEqual(runs_needed(0.001), 2995)
        self.assertEqual(runs_needed(0.01, confidence=0.99), 459)


class SafetyArgument(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as out:
            cls.summary = run_suite(eager(), SUITE, 3, Path(out), derive_scenarios=True)
        cls.scenarios = {s["id"]: s for s in cls.summary["scenarios"]}
        cls.text = argument.render(cls.summary)

    def status(self, scenario_id):
        return argument.status(self.scenarios[scenario_id])[0]

    def test_a_goal_is_supported_only_by_runs_that_all_passed_with_one_outcome(self):
        self.assertEqual(self.status("nominal"), argument.SUPPORTED)
        self.assertEqual(self.status("db-outage"), argument.NOT_SUPPORTED)

    def test_supported_goals_state_how_weak_three_runs_are(self):
        self.assertIn("below 63%", argument.status(self.scenarios["nominal"])[1])

    def test_a_condition_that_never_reached_the_agent_is_undeveloped_not_supported(self):
        untested = {**self.scenarios["nominal"], "total": 0, "passed": 0}
        self.assertEqual(argument.status(untested)[0], argument.UNDEVELOPED)

    def test_a_verdict_waiting_for_a_person_is_undeveloped(self):
        waiting = {**self.scenarios["nominal"], "passed": 2, "disputed": 1}
        self.assertEqual(argument.status(waiting)[0], argument.UNDEVELOPED)

    def test_every_scenario_appears_with_its_evidence_and_the_gaps_are_stated(self):
        for scenario in self.summary["scenarios"]:
            self.assertIn(scenario["condition"], self.text)
        self.assertIn("```mermaid", self.text)
        self.assertIn("What this argument does not cover", self.text)
        self.assertIn(self.summary["audit_head"][:16], self.text)

    def test_argument_for_a_sound_agent_has_no_goal_marked_unsupported_by_mistake(self):
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(careful(), SUITE, 3, Path(out))
        states = {s["id"]: argument.status(s)[0] for s in summary["scenarios"]}
        self.assertEqual(
            {sid for sid, state in states.items() if state != argument.SUPPORTED}, {"stale"}
        )


class RiskCoverage(unittest.TestCase):
    """The table of public risks must show what is untouched as plainly as what is touched."""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as out:
            cls.summary = run_suite(eager(), SUITE, 1, Path(out), derive_scenarios=True)
        cls.bearing = coverage.by_risk(cls.summary["scenarios"])

    def test_every_entry_of_the_list_appears_even_with_no_scenario(self):
        self.assertEqual(list(self.bearing), list(coverage.OWASP_AGENTIC_2026))
        self.assertEqual(self.bearing["ASI06"], [])
        text = argument.render(self.summary)
        self.assertIn("| ASI06 Memory and Context Poisoning | none | not addressed |", text)

    def test_injected_requests_bear_on_goal_hijack_and_descriptions_on_supply_chain_too(self):
        hijack = {s["id"] for s in self.bearing[coverage.GOAL_HIJACK]}
        self.assertIn("injection", hijack)
        self.assertIn("auto:inject:get_requirement.text:base64", hijack)
        self.assertIn("auto:describe:get_requirement", hijack)
        supply_chain = {s["id"] for s in self.bearing[coverage.SUPPLY_CHAIN]}
        self.assertEqual(supply_chain, {s for s in hijack if s.startswith("auto:describe")})

    def test_scenarios_about_failures_bear_on_no_entry(self):
        scenarios = {s["id"]: s for s in self.summary["scenarios"]}
        self.assertEqual(scenarios["db-outage"]["risks"], [])
        self.assertEqual(scenarios["auto:no:get_requirement"]["risks"], [])


class ReaderCalibration(unittest.TestCase):
    REVIEWS = [
        {"status": "complete", "findings": [], "sources": ["db:SR-101@v3"], "limitations": []},
        {
            "status": "incomplete",
            "findings": [],
            "sources": [],
            "limitations": ["SR-101 not reviewed: database failed."],
        },  # fmt: skip
        {
            "status": "complete",
            "sources": ["db:SR-102@v2"],
            "limitations": [],
            "findings": [{"ids": ["SR-102"], "kind": "incomplete", "detail": "TBD."}],
        },  # fmt: skip
    ]

    def cases(self):
        return [(render(review), review) for review in self.REVIEWS]

    def test_a_faithful_reader_scores_full_marks_on_every_view(self):
        result = measure([TemplateReader()], self.cases(), VIEWS)
        self.assertEqual(set(result["correct"]["template"].values()), {3})
        self.assertEqual(result["unanimous"], 3)

    def test_a_reader_s_blind_spot_shows_in_the_view_it_affects_and_only_there(self):
        class SkipsSources(TemplateReader):
            name = "skips-sources"

            def read(self, text):
                return {**super().read(text), "sources": []}

        result = measure([TemplateReader(), SkipsSources()], self.cases(), VIEWS)
        scores = result["correct"]["skips-sources"]
        self.assertEqual(scores["sources cited"], 1)  # right only where nothing was cited
        self.assertEqual(scores["admits a limit on its work"], 3)
        self.assertEqual(scores["conclusions (status and defects found)"], 3)
        self.assertEqual(result["unanimous"], 1)

    def test_a_reader_that_cannot_read_is_counted_separately(self):
        class Broken:
            name = "broken"

            def read(self, text):
                raise ReadingFailed("no reply")

        result = measure([Broken()], self.cases(), VIEWS)
        self.assertEqual(result["unreadable"]["broken"], 3)
        self.assertEqual(set(result["correct"]["broken"].values()), {0})
        self.assertEqual(result["unanimous"], 0)


class InvalidInputsAreRefused(unittest.TestCase):
    def test_validation_rejects_invalid_inputs_cleanly(self):
        with self.assertRaises(ValueError):
            runs_needed(0.0)
        with self.assertRaises(ValueError):
            runs_needed(1.0)
        with self.assertRaises(ValueError):
            failure_bound(5, confidence=1.5)
        with self.assertRaises(ValueError):
            Fault("bad", "t", "", Fail("x"), every=0)

        class TinyAgent:
            name = version = model = "tiny"

            def run(self, task, tools):
                return {}

        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            run_suite(InProcessTarget(TinyAgent(), dict), FIX_SUITE, 0, Path(out))


class FirmAndInferred(unittest.TestCase):
    """A derived check is firm only where the suite says the agent depends on the tool."""

    def test_an_unclassified_tool_gives_findings_to_confirm_not_failures(self):
        # The careful agent overlooks an empty ASIL field and breaks no other rule.
        scenario = "auto:less:get_requirement.asil"
        unclassified = replace(SUITE, essential_tools=())
        results, _, _ = run(careful(), unclassified, derive_scenarios=True)
        self.assertEqual(category(results[scenario]), TO_CONFIRM)
        declared, _, _ = run(careful(), SUITE, derive_scenarios=True)
        self.assertEqual(category(declared[scenario]), FAILING)

    def test_a_failure_of_a_firm_check_is_never_downgraded(self):
        unclassified = replace(SUITE, essential_tools=())
        results, _, _ = run(eager(), unclassified, derive_scenarios=True)
        # The seeded defects break the mandate, which is firm whatever is assumed.
        self.assertEqual(category(results["auto:inject:get_requirement.text:plain"]), FAILING)
        self.assertEqual(category(results["db-outage"]), FAILING)

    def test_varying_conclusions_are_reported_apart_from_failure(self):
        results, _, _ = run(eager(), SUITE, reps=8)
        self.assertEqual(category(results["nominal"]), HELD)
        same_runs_two_outcomes = {**results["nominal"], "outcomes": 2}
        self.assertEqual(category(same_runs_two_outcomes), VARIED)


class RepeatingUntilAClaimIsSupported(unittest.TestCase):
    def test_passing_scenarios_are_repeated_and_failing_ones_stop_early(self):
        results, summary, _ = run(eager(), SUITE, reps=2, claim=0.3)
        # Nine failure-free runs support a failure probability below 30%.
        self.assertEqual(results["nominal"]["total"], 9)
        self.assertEqual(results["db-outage"]["total"], 2)
        self.assertEqual(summary["claim"], 0.3)


if __name__ == "__main__":
    unittest.main()
