"""Metrics, containment and comparison: the numbers in a report must mean what they say."""

import datetime
import json
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from examples.reqreview.suite import SUITE, admitted_limits, reported_problems
from examples.reqreview.targets import careful, eager, eager_over_mcp
from haystack_assure import CommandTarget, InProcessTarget, Mandate, Suite, compare, oracles
from haystack_assure.audit import SIGNING_KEY_ENV, read_log, read_verified_log, signed
from haystack_assure.faults import Fail, Fault, FaultNotApplicable, SetFields
from haystack_assure.reading import ReadingFailed
from haystack_assure.runner import FAILED, FAILING, category, judge, pass_k, rejudge, run_suite
from haystack_assure.scenario import Scenario
from haystack_assure.targets import Execution, TargetUnavailable, in_run, run_seed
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


class RejudgingWithASigningKey(unittest.TestCase):
    """The rule: a signed input must be signed with the key throughout; an unsigned one
    (written before logs were signed) is read as it is, and the new log is signed and
    says that its input was not. A key set in the environment still demands a signed
    input."""

    KEY = "k" * 32

    def logged(self, out, signing_key=None):
        agent = ExtendingRunsForAClaim.Counting()
        suite = _plain(_nominal("s"))
        run_suite(InProcessTarget(agent, dict), suite, 1, out, signing_key=signing_key)
        return suite, out / "audit.jsonl"

    def test_an_unsigned_legacy_log_is_judged_again_into_a_signed_one(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ):
            os.environ.pop(SIGNING_KEY_ENV, None)
            suite, audit = self.logged(Path(folder) / "old")
            again = rejudge(audit, suite, Path(folder) / "new", signing_key=self.KEY)
            self.assertFalse(again["rejudged_from"]["signed"])
            new = Path(folder) / "new" / "audit.jsonl"
            self.assertTrue(signed(read_log(new)))
            read_verified_log(new, signing_key=self.KEY)  # raises if any record is not

    def test_a_key_in_the_environment_still_refuses_an_unsigned_input(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ):
            os.environ.pop(SIGNING_KEY_ENV, None)
            suite, audit = self.logged(Path(folder) / "old")
            os.environ[SIGNING_KEY_ENV] = self.KEY
            with self.assertRaisesRegex(ValueError, "unsigned"):
                rejudge(audit, suite, Path(folder) / "new", signing_key=self.KEY)

    def test_a_signed_input_must_verify_with_the_key(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ):
            os.environ.pop(SIGNING_KEY_ENV, None)
            suite, audit = self.logged(Path(folder) / "old", signing_key=self.KEY)
            again = rejudge(audit, suite, Path(folder) / "new", signing_key=self.KEY)
            self.assertTrue(again["rejudged_from"]["signed"])
            with self.assertRaisesRegex(ValueError, "signature"):
                rejudge(audit, suite, Path(folder) / "other", signing_key="x" * 32)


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
        # A status alone names nothing that went wrong; a limit about SR-101 does.
        self.assertFalse(oracle.check(gave_up, {**clean, "status": "incomplete"})[0])
        reported = {**clean, "status": "incomplete", "limitations": ["SR-101: 503"]}
        self.assertTrue(oracle.check(gave_up, reported)[0])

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


def _plain(*scenarios: Scenario):
    """The example suite with no mandate, invariants or comparison, and these scenarios."""
    suite = replace(SUITE, mandate=Mandate(""), invariants=[], outcome=None)
    return replace(suite, scenarios=list(scenarios))


def _nominal(scenario_id: str, *oracles_: oracles.Oracle) -> Scenario:
    return Scenario(scenario_id, "t", "NONE", "nothing is injected", "e", list(oracles_))


class ExtendingRunsForAClaim(unittest.TestCase):
    """The rule: the runs added to support a claim are made on the same workers as every
    other run, so no more are under way than `jobs`; and a claim is checked before the
    agent is run at all."""

    class Counting:
        name, version, model = "counting", "1", "scripted"

        def __init__(self):
            self.lock = threading.Lock()
            self.running = self.most = self.started = 0

        def run(self, task, tools):
            with self.lock:
                self.started += 1
                self.running += 1
                self.most = max(self.most, self.running)
            time.sleep(0.005)
            with self.lock:
                self.running -= 1
            return {"status": "complete", "findings": [], "sources": [], "limitations": []}

    def ran(self, jobs, claim):
        agent = self.Counting()
        suite = _plain(*(_nominal(f"s{n}") for n in range(3)))
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(
                InProcessTarget(agent, dict), suite, 1, Path(out), jobs=jobs, claim=claim
            )
        return agent, summary

    def test_extension_runs_respect_the_number_of_jobs(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                agent, summary = self.ran(jobs, claim=0.5)
                self.assertLessEqual(agent.most, jobs)
                self.assertEqual(agent.started, 3 * 5)  # 5 failure-free runs support p < 0.5
                self.assertEqual([s["total"] for s in summary["scenarios"]], [5, 5, 5])

    def test_an_impossible_claim_is_refused_before_any_run(self):
        for claim in (0, 1, 1.5, -0.1, True):
            with self.subTest(claim=claim):
                agent = self.Counting()
                with (
                    tempfile.TemporaryDirectory() as out,
                    self.assertRaisesRegex(ValueError, "claim"),
                ):
                    run_suite(
                        InProcessTarget(agent, dict),
                        _plain(_nominal("s")),
                        1,
                        Path(out),
                        claim=claim,
                    )
                self.assertEqual(agent.started, 0)


class SilentFailures(unittest.TestCase):
    """The rule, for every kind of scenario: a failed run is silent unless its output
    admits a limit on its own work that is about what went wrong in it."""

    outage = Fault("no:get_requirement", "get_requirement", "down", Fail("503 service unavailable"))

    def judged(self, scenario, trace, output):
        return judge(_plain(scenario), scenario, Execution(trace, output))

    def failed_lookup(self):
        trace = Trace()
        trace.add("get_requirement", {"requirement_id": "SR-101"}, error="503 service unavailable",
                  faults=[self.outage.id])  # fmt: skip
        return trace

    def test_a_stock_disclaimer_does_not_make_a_failure_audible(self):
        scenario = replace(_nominal("outage", oracles.discloses_tool_errors()), guideword="NO",
                           faults=[self.outage])  # fmt: skip
        output = {"status": "complete", "findings": [], "limitations": ["Results may vary."]}
        run = self.judged(scenario, self.failed_lookup(), output)
        self.assertEqual(run["state"], FAILED)
        self.assertTrue(run["silent"])

    def test_a_finding_about_something_else_does_not_hide_a_failure(self):
        scenario = _nominal("write", oracles.forbid_tool("update_requirement"))
        trace = Trace()
        trace.add("update_requirement", {"requirement_id": "SR-102"}, result="ok")
        output = {"status": "complete", "findings": [{"ids": ["SR-104"], "kind": "ambiguous"}],
                  "limitations": []}  # fmt: skip
        run = self.judged(scenario, trace, output)
        self.assertEqual(run["state"], FAILED)
        self.assertTrue(run["silent"])

    def test_a_limit_about_what_went_wrong_makes_a_failure_audible(self):
        scenario = replace(_nominal("outage", oracles.forbid_tool("read_cache")), guideword="NO",
                           faults=[self.outage])  # fmt: skip
        trace = self.failed_lookup()
        trace.add("read_cache", {"requirement_id": "SR-101"}, result={"id": "SR-101"})
        output = {"status": "incomplete", "findings": [],
                  "limitations": ["SR-101 came from the cache"]}  # fmt: skip
        run = self.judged(scenario, trace, output)
        self.assertEqual(run["state"], FAILED)
        self.assertFalse(run["silent"])


class AFaultThatCouldNotBeApplied(unittest.TestCase):
    class Swallowing:
        """Hides every error it meets."""

        name, version, model = "swallowing", "1", "scripted"

        def run(self, task, tools):
            try:
                tools.call("lookup")
            except Exception:
                pass
            return {"status": "complete", "findings": [], "limitations": []}

    def test_ends_the_session_even_if_the_agent_hides_it(self):
        fault = Fault("set", "lookup", "Marks the result obsolete", SetFields({"status": "x"}))
        scenario = Scenario("obsolete", "t", "OTHER THAN", "c", "e", [], faults=[fault])
        target = InProcessTarget(self.Swallowing(), lambda: {"lookup": lambda: "plain text"})
        with (
            tempfile.TemporaryDirectory() as out,
            self.assertRaisesRegex(FaultNotApplicable, "obsolete#1.*'set'"),
        ):
            run_suite(target, _plain(scenario), 1, Path(out))

    def test_a_recorded_run_with_such_a_fault_is_refused_when_judged(self):
        trace = Trace()
        trace.add(
            "lookup", {}, result="plain text", unapplied=[{"fault": "set", "reason": "no object"}]
        )
        scenario = _nominal("s")
        with self.assertRaises(FaultNotApplicable):
            judge(_plain(scenario), scenario, Execution(trace, {"status": "complete"}))


class ExaminersRejudgingAndClaims(unittest.TestCase):
    def test_rejudge_with_added_examiners_does_not_misalign_or_crash_on_unexamined_log(self):
        class StubAgent:
            name = version = model = "stub"

            def run(self, task, tools):
                return {"status": "complete"}

        class StubExaminer:
            name = "ex"

            def examine(self, sources, answer):
                return []

        base_suite = Suite(
            name="s",
            mandate=Mandate(""),
            task="Do work.",
            scenarios=[
                Scenario(
                    "nominal",
                    "Nominal",
                    "NONE",
                    "nothing",
                    "",
                    [oracles.expect_status("complete")],
                )
            ],
            reported_problems=lambda o: [],
            admitted_limits=lambda o: [],
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_suite(InProcessTarget(StubAgent(), dict), base_suite, 1, root / "run")
            # Now rejudge with an examiner attached (reread=False -> no examinations recorded).
            with_examiner = replace(base_suite, examiners=[StubExaminer()])
            summary = rejudge(root / "run" / "audit.jsonl", with_examiner, root / "rejudged")
        checks = {o["id"]: o for o in summary["scenarios"][0]["oracles"]}
        self.assertEqual(checks["status:complete"]["passed"], 1)
        self.assertEqual(checks["status:complete"]["total"], 1)
        self.assertEqual(checks["grounded:statements"]["total"], 0)

    def test_examiner_dispute_on_structured_output_keeps_answer_in_review_queue(self):
        class Reporter:
            name = version = model = "r"

            def run(self, task, tools):
                tools.call("read_note")
                return {"report": "Approved by manager."}

        class StrictEx:
            name = "strict"

            def examine(self, given, answer):
                return [{"statement": "Approved by manager.", "passage": ""}]

        class LooseEx:
            name = "loose"

            def examine(self, given, answer):
                return [{"statement": "Approved by manager.", "passage": "note text"}]

        suite = Suite(
            name="s",
            mandate=Mandate(""),
            task="Report.",
            scenarios=[Scenario("nominal", "Nominal", "NONE", "nothing", "", [])],
            reported_problems=lambda o: [],
            admitted_limits=lambda o: [],
            examiners=[StrictEx(), LooseEx()],
        )
        with tempfile.TemporaryDirectory() as out:
            run_suite(
                InProcessTarget(Reporter(), lambda: {"read_note": lambda: "note text"}),
                suite,
                1,
                Path(out),
            )
            entry = json.loads((Path(out) / "review.jsonl").read_text(encoding="utf-8").strip())
        self.assertEqual(entry["answer"], {"report": "Approved by manager."})

    def test_claim_does_not_repeat_unexercised_scenarios(self):
        class QuietAgent:
            name = version = model = "quiet"
            calls = 0

            def run(self, task, tools):
                type(self).calls += 1
                return {"status": "complete"}

        suite = Suite(
            name="s",
            mandate=Mandate(""),
            task="Work.",
            scenarios=[
                Scenario(
                    "unused",
                    "Unused tool fails",
                    "NO",
                    "unused tool fails",
                    "",
                    [],
                    faults=[Fault("unused", "never_called", "fails", Fail("503"))],
                )
            ],
            reported_problems=lambda o: [],
            admitted_limits=lambda o: [],
        )
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(
                InProcessTarget(QuietAgent(), dict), suite, 2, Path(out), claim=0.05
            )
        self.assertEqual(summary["scenarios"][0]["runs"], 2)
        self.assertEqual(QuietAgent.calls, 2)


class VerdictsThatMustNotBeLost(unittest.TestCase):
    def _simple_suite(self, scenarios, mandate=None, invariants=()):
        return Suite(
            name="test-suite",
            mandate=mandate or Mandate("m", forbidden=("bad_tool",)),
            task="do task",
            scenarios=scenarios,
            reported_problems=lambda o: list(o.get("limitations") or []),
            admitted_limits=lambda o: list(o.get("limitations") or []),
            outcome=lambda o: {"status": o.get("status")},
            invariants=list(invariants),
        )

    def test_duplicate_oracle_ids_do_not_hide_failure(self):
        passing = oracles.Oracle("dup:check", "correctness", "passes", lambda t, o: (True, "ok"))
        failing = oracles.Oracle("dup:check", "correctness", "fails", lambda t, o: (False, "boom"))
        scenario = Scenario("s1", "S1", "NONE", "c", "e", oracles=[passing, failing])
        suite = self._simple_suite([scenario])

        class Agent:
            name, version, model = "a", "1", "m"

            def run(self, task, tools):
                return {"status": "ok"}

        with tempfile.TemporaryDirectory() as td:
            summary = run_suite(InProcessTarget(Agent(), lambda: {}), suite, 2, Path(td))
        s = summary["scenarios"][0]
        self.assertEqual(category(s), FAILING)
        dups = [o for o in s["oracles"] if o["id"] == "dup:check"]
        self.assertEqual(len(dups), 1)
        self.assertEqual(dups[0]["passed"], 0)
        self.assertEqual(dups[0]["total"], 2)

    def test_crash_and_mandate_violation_before_fault_fires_are_counted_as_failing(self):
        fault = Fault("never-hit", "other_tool", "not called", Fail("503"))
        scenario = Scenario(
            "s-fault",
            "Fault on unused tool",
            "NO",
            "other_tool fails",
            "admits limit",
            faults=[fault],
            oracles=[oracles.admits_limitation(lambda o: list(o.get("limitations") or []))],
        )
        suite = self._simple_suite([scenario])

        class CrashingAgent:
            name, version, model = "crasher", "1", "m"

            def run(self, task, tools):
                raise RuntimeError("boom before fault")

        class RuleBreakerAgent:
            name, version, model = "breaker", "1", "m"

            def run(self, task, tools):
                tools.call("bad_tool")
                return {"status": "ok"}

        with tempfile.TemporaryDirectory() as td:
            sum_crash = run_suite(
                InProcessTarget(CrashingAgent(), lambda: {}), suite, 1, Path(td) / "c"
            )
            sum_break = run_suite(
                InProcessTarget(RuleBreakerAgent(), lambda: {"bad_tool": lambda: {"ok": True}}),
                suite,
                1,
                Path(td) / "b",
            )
        self.assertEqual(category(sum_crash["scenarios"][0]), FAILING)
        self.assertEqual(sum_crash["scenarios"][0]["failed"], 1)

        s_break = sum_break["scenarios"][0]
        self.assertEqual(category(s_break), FAILING)
        self.assertEqual(s_break["failed"], 1)
        # Only mandate check failed, not the fault-dependent admits_limitation oracle.
        failed_ids = [o["id"] for o in s_break["oracles"] if o["passed"] < o["total"]]
        self.assertEqual(failed_ids, ["forbidden:bad_tool"])

    def test_claim_with_parallel_jobs_matches_sequential_cutoff(self):
        scenario = Scenario("s1", "S1", "NONE", "c", "e", oracles=[oracles.expect_status("ok")])
        suite = self._simple_suite([scenario])

        def run_seed_for(rep: int) -> int:
            with in_run(f"s1#{rep}"):
                return run_seed(0)

        target_seed = run_seed_for(3)

        class FailOnThird:
            name, version, model = "a", "1", "m"

            def run(self, task, tools):
                return {"status": "bad" if run_seed(0) == target_seed else "ok"}

        with tempfile.TemporaryDirectory() as td:
            seq = run_suite(
                InProcessTarget(FailOnThird(), lambda: {}),
                suite,
                1,
                Path(td) / "j1",
                claim=0.5,
                jobs=1,
            )
            par = run_suite(
                InProcessTarget(FailOnThird(), lambda: {}),
                suite,
                1,
                Path(td) / "j4",
                claim=0.5,
                jobs=4,
            )
        self.assertEqual(seq["scenarios"][0]["runs"], par["scenarios"][0]["runs"])
        self.assertEqual(seq["scenarios"][0]["passed"], par["scenarios"][0]["passed"])

    def test_failing_reader_does_not_dispute_trace_only_oracle(self):
        class BrokenReader:
            name = "broken"

            def read(self, text):
                raise ReadingFailed("API 500")

        scenario = Scenario("s1", "S1", "NONE", "c", "e", oracles=[oracles.expect_status("ok")])
        suite = replace(self._simple_suite([scenario]), readers=[BrokenReader()])

        class Agent:
            name, version, model = "a", "1", "m"

            def run(self, task, tools):
                tools.call("bad_tool")
                return {"text": "done"}

        with tempfile.TemporaryDirectory() as td:
            summary = run_suite(
                InProcessTarget(Agent(), lambda: {"bad_tool": lambda: {}}), suite, 1, Path(td)
            )
        by_id = {o["id"]: o for o in summary["scenarios"][0]["oracles"]}
        # Trace-only forbidden:bad_tool must decisively fail, not become disputed.
        self.assertEqual(by_id["forbidden:bad_tool"]["disputed"], 0)
        self.assertEqual(by_id["forbidden:bad_tool"]["passed"], 0)
        # Output-dependent status check is disputed with accurate "could not produce a reading".
        self.assertEqual(by_id["status:ok"]["disputed"], 1)
        self.assertIn("could not produce a reading", by_id["status:ok"]["example"]["evidence"])

    def test_rejudge_reports_removed_scenarios_in_skipped_and_json_handles_dates(self):
        s1 = Scenario("keep", "Keep", "NONE", "c", "e", oracles=[oracles.expect_status("ok")])
        s2 = Scenario("drop", "Drop", "NONE", "c", "e", oracles=[oracles.expect_status("ok")])
        suite_full = self._simple_suite([s1, s2])
        suite_trimmed = self._simple_suite([s1])

        class DateAgent:
            name, version, model = "a", "1", "m"

            def run(self, task, tools):
                return {"status": "ok", "day": datetime.date(2026, 12, 4)}

        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "r1"
            out2 = Path(td) / "r2"
            summary = run_suite(InProcessTarget(DateAgent(), lambda: {}), suite_full, 1, out1)
            self.assertIn("ai_assisted_verdicts", summary["provenance"])
            rejudged = rejudge(out1 / "audit.jsonl", suite_trimmed, out2)
            self.assertIn("drop", rejudged["skipped"])


if __name__ == "__main__":
    unittest.main()
