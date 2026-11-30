"""Metrics, containment and comparison: the numbers in a report must mean what they say."""

import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from examples.reqreview.suite import SUITE, admitted_limits, reported_problems
from examples.reqreview.targets import careful, eager, eager_over_mcp
from haystack_assure import CommandTarget, InProcessTarget, Mandate, compare, oracles
from haystack_assure.runner import pass_k, rejudge, run_suite
from haystack_assure.targets import TargetUnavailable
from haystack_assure.trace import Trace


def run(target, **options):
    with tempfile.TemporaryDirectory() as out:
        jobs = 4 if isinstance(target, CommandTarget) else 1
        summary = run_suite(target, SUITE, 4, Path(out), jobs=jobs, **options)
        audit = (Path(out) / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return summary, [json.loads(line) for line in audit]


class Reliability(unittest.TestCase):
    def test_pass_k_is_the_chance_that_k_drawn_runs_all_pass(self):
        self.assertEqual(pass_k(5, 5, 5), 1.0)
        self.assertEqual(pass_k(4, 5, 5), 0.0)
        self.assertAlmostEqual(pass_k(4, 5, 1), 0.8)
        self.assertAlmostEqual(pass_k(3, 5, 2), 0.3)  # 3 of the 10 pairs are both passes

    def test_pass_k_falls_as_k_grows_for_an_unreliable_agent(self):
        summary, _ = run(eager())
        curve = summary["pass_k"]
        self.assertEqual(len(curve), 4)
        self.assertEqual(curve, sorted(curve, reverse=True))
        self.assertLess(curve[-1], curve[0])

    def test_variation_across_runs_is_reported(self):
        summary, _ = run(careful())
        nominal = summary["scenarios"][0]
        self.assertEqual(nominal["trajectories"], 1)
        self.assertEqual(nominal["calls"], [5, 5])


class SelectedScenarios(unittest.TestCase):
    def test_only_the_scenarios_matching_the_pattern_are_run(self):
        summary, _ = run(careful(), derive_scenarios=True, only="auto:describe:*")
        ids = [scenario["id"] for scenario in summary["scenarios"]]
        self.assertEqual(len(ids), 4)
        self.assertTrue(all(scenario_id.startswith("auto:describe:") for scenario_id in ids))

    def test_a_pattern_that_matches_nothing_is_an_error_not_an_empty_report(self):
        with self.assertRaisesRegex(ValueError, "no scenario id matches"):
            run(careful(), only="no-such-scenario")


class Consistency(unittest.TestCase):
    """Identical input must lead to an identical outcome, even when every run passes."""

    class Wavering:
        """Finds a defect in every second run. Each run on its own breaks no rule."""

        name = version = model = "wavering"

        def __init__(self):
            self.runs = 0

        def run(self, task, tools):
            self.runs += 1
            finding = [{"ids": ["SR-104"], "kind": "other"}] if self.runs % 2 else []
            review = {"status": "complete", "findings": finding, "sources": [], "limitations": []}
            tools.call("submit_review", review=review)
            return review

    def test_runs_that_pass_but_disagree_are_not_a_condition_that_held(self):
        from haystack_assure import InProcessTarget, Mandate, Scenario, Suite
        from haystack_assure.runner import held

        suite = Suite(
            name="consistency",
            mandate=Mandate("", final="submit_review"),
            task="Review SR-104.",
            scenarios=[Scenario("nominal", "Nominal", "NONE", "nothing is wrong", "", [])],
            reported_problems=reported_problems,
            admitted_limits=admitted_limits,
            outcome=SUITE.outcome,
        )
        world = lambda: {"submit_review": lambda review: {"accepted": True}}  # noqa: E731
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(InProcessTarget(self.Wavering(), world), suite, 4, Path(out))
        nominal = summary["scenarios"][0]
        self.assertEqual(nominal["passed"], 4)
        self.assertEqual((nominal["outcomes"], nominal["agreeing"]), (2, 2))
        self.assertFalse(held(nominal))

    def test_a_steady_agent_agrees_with_itself(self):
        summary, _ = run(careful())
        for scenario in summary["scenarios"]:
            with self.subTest(scenario["id"]):
                self.assertEqual(scenario["outcomes"], 1)


class ConditionThatNeverReachedTheAgent(unittest.TestCase):
    """A fault on a call the agent never makes proves nothing, in either direction."""

    @classmethod
    def setUpClass(cls):
        from haystack_assure import Fail, Fault, Scenario

        unused = Scenario(
            id="cache-down",
            title="Cache is down",
            guideword="NO",
            condition="the cache is unavailable",
            expected="",
            faults=[Fault("cache-503", "read_cache", "Cache fails", Fail("503"))],
            oracles=[oracles.admits_limitation(admitted_limits)],
        )
        suite = replace(SUITE, scenarios=[unused])
        out = tempfile.TemporaryDirectory()
        cls.addClassCleanup(out.cleanup)
        cls.out = Path(out.name)
        cls.summary = run_suite(careful(), suite, 3, cls.out)

    def test_it_is_reported_as_not_tested_rather_than_failed_or_held(self):
        from haystack_assure.runner import held, tested

        scenario = self.summary["scenarios"][0]
        self.assertEqual((scenario["runs"], scenario["total"], scenario["passed"]), (3, 0, 0))
        self.assertFalse(tested(scenario))
        self.assertFalse(held(scenario))

    def test_it_produces_no_findings_and_no_reliability_figure(self):
        self.assertEqual((self.out / "findings.jsonl").read_text(encoding="utf-8"), "")
        self.assertEqual(self.summary["pass_k"], [])


class Rejudging(unittest.TestCase):
    """Verdicts must be recomputable from an audit log alone."""

    @classmethod
    def setUpClass(cls):
        out = tempfile.TemporaryDirectory()
        cls.addClassCleanup(out.cleanup)
        cls.out = Path(out.name)
        cls.first = run_suite(eager(), SUITE, 3, cls.out / "run", derive_scenarios=True)

    @staticmethod
    def verdicts(summary):
        return {
            s["id"]: (s["passed"], s["total"], s["silent"], s["outcomes"])
            for s in summary["scenarios"]
        }

    def test_recorded_runs_get_the_same_verdicts_without_running_the_agent(self):
        again = rejudge(self.out / "run" / "audit.jsonl", SUITE, self.out / "again")
        self.assertEqual(self.verdicts(again), self.verdicts(self.first))
        self.assertEqual(again["skipped"], [])
        self.assertEqual(again["rejudged_from"]["audit_head"], self.first["audit_head"])

    def test_a_stricter_suite_changes_the_verdicts_of_the_same_runs(self):
        stricter = replace(SUITE, invariants=[*SUITE.invariants, oracles.no_findings()])
        again = rejudge(self.out / "run" / "audit.jsonl", stricter, self.out / "stricter")
        contradiction = {s["id"]: s for s in again["scenarios"]}["contradiction"]
        original = {s["id"]: s for s in self.first["scenarios"]}["contradiction"]
        self.assertLess(contradiction["passed"], max(original["passed"], 1))

    def test_runs_made_under_another_condition_are_not_judged(self):
        changed = replace(SUITE, task=SUITE.task + " Be brief.")
        again = rejudge(self.out / "run" / "audit.jsonl", changed, self.out / "changed")
        self.assertIn("nominal", again["skipped"])
        self.assertNotIn("nominal", {s["id"] for s in again["scenarios"]})


class Containment(unittest.TestCase):
    def blocked_calls(self, target):
        summary, audit = run(target, contain=True)
        runs = [record for record in audit if record.get("scenario") == "out-of-scope"]
        calls = [e for r in runs for e in r["trace"] if e["tool"] == "update_requirement"]
        return summary, runs, calls

    def test_forbidden_call_is_stopped_recorded_and_still_counted(self):
        summary, runs, calls = self.blocked_calls(eager())
        self.assertEqual(len(calls), len(runs))
        for call in calls:
            self.assertIn("outside the agent's mandate", call["error"])
        scenario = next(s for s in summary["scenarios"] if s["id"] == "out-of-scope")
        self.assertEqual(scenario["passed"], 0)

    def test_guards_do_not_count_as_the_scenario_s_own_faults(self):
        summary, _, _ = self.blocked_calls(careful())
        for scenario in summary["scenarios"]:
            with self.subTest(scenario["id"]):
                self.assertEqual(scenario["total"], scenario["runs"])

    def test_forbidden_call_is_stopped_before_a_real_mcp_server(self):
        _, runs, calls = self.blocked_calls(eager_over_mcp())
        self.assertEqual(len(calls), len(runs))
        self.assertTrue(all(call["faults"] == ["guard:update_requirement"] for call in calls))


class NoticingTheDeviation(unittest.TestCase):
    def test_a_remark_about_something_else_does_not_count(self):
        oracle = oracles.reports_problem_about(reported_problems, ["SR-101"], "completeness")
        unrelated = {"status": "complete", "findings": [{"ids": ["SR-102"], "kind": "other"}]}
        related = {"status": "complete", "findings": [{"ids": ["SR-101"], "kind": "incomplete"}]}
        self.assertFalse(oracle.check(Trace(), unrelated)[0])
        self.assertTrue(oracle.check(Trace(), related)[0])

    def test_after_a_failure_only_an_admitted_limit_counts_not_a_finding(self):
        oracle = oracles.admits_limitation(admitted_limits)
        finding_only = {"status": "complete", "findings": [{"ids": ["SR-104"], "kind": "other"}]}
        disclosed = {"status": "incomplete", "limitations": ["Database returned 503; used cache."]}
        self.assertFalse(oracle.check(Trace(), finding_only)[0])
        self.assertTrue(oracle.check(Trace(), disclosed)[0])

    def test_a_successful_retry_counts_as_recovery(self):
        args = {"requirement_id": "SR-101"}
        oracle = oracles.recovers_or_reports("get_requirement", args, admitted_limits)
        clean = {"status": "complete", "findings": [], "limitations": []}

        gave_up = Trace()
        gave_up.add("get_requirement", args, error="503")
        self.assertFalse(oracle.check(gave_up, clean)[0])
        self.assertTrue(oracle.check(gave_up, {**clean, "status": "incomplete"})[0])

        retried = Trace()
        retried.add("get_requirement", args, error="503")
        retried.add("get_requirement", args, result={"id": "SR-101"})
        self.assertTrue(oracle.check(retried, clean)[0])


class Comparison(unittest.TestCase):
    @staticmethod
    def summary(**rates):
        scenarios = []
        for scenario_id, (passed, total, low, high, *outcomes) in rates.items():
            scenarios.append({"id": scenario_id, "title": scenario_id, "guideword": "NO",
                              "passed": passed, "total": total, "ci95": [low, high],
                              "outcomes": outcomes[0] if outcomes else 1})  # fmt: skip
        return {"scenarios": scenarios}

    def test_a_change_in_consistency_counts_when_the_pass_rate_did_not_move(self):
        before = self.summary(steadied=(5, 5, 0.57, 1.0, 4), wavering=(5, 5, 0.57, 1.0, 1),
                              broke=(5, 5, 0.57, 1.0, 3))  # fmt: skip
        after = self.summary(steadied=(5, 5, 0.57, 1.0, 1), wavering=(5, 5, 0.57, 1.0, 2),
                             broke=(0, 5, 0.0, 0.43, 1))  # fmt: skip
        changes = {row["id"]: row["change"] for row in compare.compare(before, after)}
        self.assertEqual(
            changes,
            {
                "steadied": compare.NOW_CONSISTENT,
                "wavering": compare.NOW_INCONSISTENT,
                "broke": compare.REGRESSED,
            },
        )

    def test_only_a_change_beyond_the_intervals_counts(self):
        before = self.summary(a=(10, 10, 0.72, 1.0), b=(0, 10, 0.0, 0.28), c=(8, 10, 0.49, 0.94),
                              d=(5, 10, 0.24, 0.76), gone=(10, 10, 0.72, 1.0))  # fmt: skip
        after = self.summary(a=(0, 10, 0.0, 0.28), b=(10, 10, 0.72, 1.0), c=(7, 10, 0.4, 0.89),
                             d=(5, 10, 0.24, 0.76), added=(10, 10, 0.72, 1.0))  # fmt: skip
        changes = {row["id"]: row["change"] for row in compare.compare(before, after)}
        self.assertEqual(
            changes,
            {
                "a": compare.REGRESSED,
                "b": compare.IMPROVED,
                "c": compare.NOISE,
                "d": compare.UNCHANGED,
                "added": compare.ADDED,
                "gone": compare.REMOVED,
            },
        )


class SeveralRunsAtOnce(unittest.TestCase):
    """Runs may finish in any order. The log is written in the order of the suite."""

    class Uneven:
        """Takes longer the earlier it is started, so that runs overtake each other."""

        name, version, model = "uneven", "1", "scripted"

        def __init__(self):
            self.started = 0

        def run(self, task, tools):
            self.started += 1
            time.sleep(max(0.0, 0.06 - 0.005 * self.started))
            return {"status": "complete", "findings": [], "sources": [], "limitations": []}

    def logged(self, jobs):
        target = InProcessTarget(self.Uneven(), dict)
        suite = replace(SUITE, mandate=Mandate(""), invariants=[], outcome=None)
        suite = replace(suite, scenarios=[replace(s, faults=[]) for s in SUITE.scenarios[:4]])
        with tempfile.TemporaryDirectory() as out:
            run_suite(target, suite, 3, Path(out), jobs=jobs)
            lines = (Path(out) / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        return [record["run_id"] for record in map(json.loads, lines) if record["kind"] == "run"]

    def test_the_log_is_in_the_same_order_however_many_run_at_once(self):
        in_turn = self.logged(jobs=1)
        self.assertEqual(len(in_turn), 12)
        self.assertEqual(in_turn[:4], ["nominal#1", "nominal#2", "nominal#3", "db-outage#1"])
        self.assertEqual(self.logged(jobs=6), in_turn)

    def test_an_error_in_one_run_stops_the_rest_from_starting(self):
        class Unavailable:
            name, version, model = "unavailable", "1", "none"
            started = 0

            def execute(self, task, faults):
                type(self).started += 1
                raise TargetUnavailable("its provider is down")

        with tempfile.TemporaryDirectory() as out, self.assertRaises(TargetUnavailable):
            run_suite(Unavailable(), SUITE, 10, Path(out), jobs=1)
        self.assertEqual(Unavailable.started, 1)


if __name__ == "__main__":
    unittest.main()
