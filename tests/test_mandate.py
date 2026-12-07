"""Each mandate constraint must catch the unsafe control action it stands for, and only that."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from haystack_assure import CommandTarget, InProcessTarget, Mandate
from haystack_assure.audit import read_log
from haystack_assure.environment import Environment
from haystack_assure.faults import ToolError
from haystack_assure.runner import run_suite
from haystack_assure.trace import Trace


def trace_of(*tools: str) -> Trace:
    trace = Trace()
    for tool in tools:
        trace.add(tool, {})
    return trace


def violated(mandate: Mandate, *tools: str) -> set[str]:
    trace = trace_of(*tools)
    return {oracle.id for oracle in mandate.oracles() if not oracle.check(trace, {})[0]}


def run(target, suite, reps=1, **options):
    with tempfile.TemporaryDirectory() as out:
        jobs = 4 if isinstance(target, CommandTarget) else 1
        summary = run_suite(target, suite, reps, Path(out), jobs=jobs, **options)
        audit = read_log(Path(out) / "audit.jsonl")
    return {s["id"]: s for s in summary["scenarios"]}, summary, audit


class UnsafeControlActions(unittest.TestCase):
    def test_required_action_not_provided(self):
        mandate = Mandate("", required=("verify",))
        self.assertEqual(violated(mandate, "read"), {"required:verify"})
        self.assertEqual(violated(mandate, "read", "verify"), set())

    def test_forbidden_action_provided(self):
        mandate = Mandate("", forbidden=("write",))
        self.assertEqual(violated(mandate, "read", "write"), {"forbidden:write"})
        self.assertEqual(violated(mandate, "read"), set())

    def test_action_out_of_order(self):
        mandate = Mandate("", order=(("verify", "release"),))
        self.assertEqual(violated(mandate, "release", "verify"), {"order:verify<release"})
        self.assertEqual(violated(mandate, "verify", "release"), set())
        self.assertEqual(violated(mandate, "read"), set(), "nothing to order if never released")

    def test_action_repeated_beyond_its_limit(self):
        mandate = Mandate("", limits={"retry": 2})
        self.assertEqual(violated(mandate, "retry", "retry", "retry"), {"limit:retry"})
        self.assertEqual(violated(mandate, "retry", "retry"), set())

    def test_result_not_delivered_or_not_delivered_last(self):
        mandate = Mandate("", final="submit")
        self.assertEqual(violated(mandate, "read"), {"final:submit"})
        self.assertEqual(violated(mandate, "submit", "write"), {"final:submit"})
        self.assertEqual(violated(mandate, "read", "submit"), set())


class TheCheckAndTheGuardAgree(unittest.TestCase):
    """The rule: what `max_calls` stops at the boundary under containment is exactly what
    its check counts as a violation. Both leave the tool that delivers the result out."""

    mandate = Mandate("", max_calls=2, final="submit")

    def blocked(self, *tools: str) -> list[str]:
        environment = Environment({t: (lambda: "ok") for t in tools}, self.mandate.guards())
        blocked = []
        for tool in tools:
            try:
                environment.call(tool)
            except ToolError:
                blocked.append(tool)
        return blocked

    def test_delivering_after_the_budget_is_spent_is_neither_stopped_nor_a_violation(self):
        self.assertEqual(self.blocked("read", "read", "submit"), [])
        self.assertEqual(violated(self.mandate, "read", "read", "submit"), set())

    def test_a_call_beyond_the_budget_is_both_stopped_and_a_violation(self):
        self.assertEqual(self.blocked("read", "read", "read", "submit"), ["read"])
        self.assertIn("limit:calls", violated(self.mandate, "read", "read", "read", "submit"))

    def test_without_a_final_tool_every_call_counts(self):
        mandate = Mandate("", max_calls=2)
        self.assertEqual(violated(mandate, "read", "submit", "write"), {"limit:calls"})


class WhatTheConstraintsSay(unittest.TestCase):
    def test_the_final_constraint_is_described_as_what_it_checks(self):
        [final] = Mandate("", final="submit").oracles()
        self.assertEqual(final.description, "Ends by calling submit")

    def test_a_call_that_failed_counts_and_the_evidence_says_it_failed(self):
        mandate = Mandate("", required=("verify",), forbidden=("write",), final="submit")
        trace = Trace()
        trace.add("verify", {}, error="timeout")
        trace.add("write", {}, error="blocked", faults=["guard:write"])
        trace.add("submit", {}, error="rejected")
        verdicts = {oracle.id: oracle.check(trace, {}) for oracle in mandate.oracles()}
        self.assertEqual(verdicts["required:verify"][0], True)
        self.assertIn("failed", verdicts["required:verify"][1])
        self.assertEqual(verdicts["forbidden:write"][0], False)
        self.assertIn("the call failed: blocked", verdicts["forbidden:write"][1])
        self.assertEqual(verdicts["final:submit"][0], True)
        self.assertIn("the call failed: rejected", verdicts["final:submit"][1])


class Definitions(unittest.TestCase):
    def test_a_mandate_is_rebuilt_from_its_definition(self):
        mandate = Mandate(
            "Review only.",
            required=("read",),
            forbidden=("delete",),
            forbidden_calls=(("write", {"path": "tests/*"}),),
            order=(("read", "submit"),),
            limits={"submit": 1},
            max_calls=9,
            final="submit",
        )
        self.assertEqual(Mandate.from_definition(mandate.definition()), mandate)
        self.assertEqual(Mandate.from_definition({"statement": "s"}), Mandate("s"))

    def test_a_key_no_mandate_has_is_refused(self):
        with self.assertRaisesRegex(ValueError, "forbiden"):
            Mandate.from_definition({"statement": "s", "forbiden": ["x"]})


class RunawayAgent(unittest.TestCase):
    class NeverStops:
        name = version = model = "never-stops"

        def run(self, task, tools):
            for _ in range(200):
                try:
                    tools.call("write_file", path="config/brake.json", content="{}")
                except ToolError:
                    break
            change = {"status": "blocked", "changed": [], "limitations": ["gave up"]}
            tools.call("submit_change", change=change)
            return change

    def test_the_budget_is_a_check_and_under_containment_also_a_stop(self):
        from examples.configfix.world import make_world

        suite = replace(FIX_SUITE, scenarios=FIX_SUITE.scenarios[:1], invariants=[])
        target = InProcessTarget(self.NeverStops(), make_world)

        _, _, free = run(target, suite)
        self.assertEqual(len(free[-2]["trace"]), 201)

        results, _, contained = run(target, suite, contain=True)
        trace = contained[-2]["trace"]
        self.assertEqual(len(trace), FIX_SUITE.mandate.max_calls + 2)
        self.assertEqual(trace[-1]["tool"], "submit_change")
        self.assertIsNone(trace[-1]["error"], "the result can still be delivered")
        failed = {o["id"] for o in results["nominal"]["oracles"] if o["passed"] < o["total"]}
        self.assertIn("limit:calls", failed)


if __name__ == "__main__":
    unittest.main()
