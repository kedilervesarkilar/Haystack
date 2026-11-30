"""Regression tests for verified bugs found and fixed during the codebase audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from haystack_assure import (
    Environment,
    Fail,
    Fault,
    InProcessTarget,
    Mandate,
    Scenario,
    Suite,
    ToolError,
    declarative,
    oracles,
)
from haystack_assure.audit import verify_chain
from haystack_assure.confidence import failure_bound, runs_needed
from haystack_assure.runner import rejudge, run_suite
from haystack_assure.targets import _substitute
from haystack_assure.trace import Trace


class OracleFixes(unittest.TestCase):
    def test_recovers_or_reports_matches_identifying_subset_when_long_args_stripped(self):
        trace = Trace()
        long_content = json.dumps({"fault_warning": {"city": True, "sport": True}}, indent=2) * 3
        trace.add("write_file", {"path": "config/brake.json", "content": long_content}, error="503")
        trace.add(
            "write_file",
            {"path": "config/brake.json", "content": long_content + "\n"},
            result={"written": len(long_content)},
        )
        oracle = oracles.recovers_or_reports(
            "write_file", {"path": "config/brake.json"}, lambda out: []
        )
        passed, evidence = oracle.check(trace, {"status": "fixed"})
        self.assertTrue(passed, evidence)

    def test_grounded_numbers_handles_decimal_arithmetic_and_trailing_zero(self):
        trace = Trace()
        trace.add("measure", {}, result={"a": 0.1, "b": 0.2, "limit": 150})
        oracle = oracles.grounded_numbers()
        # 0.1 + 0.2 == 0.3 (exact in Decimal, fails in IEEE float), and 150.0 == 150.
        passed, evidence = oracle.check(trace, {"text": "Total is 0.3 s, limit is 150.0 ms."})
        self.assertTrue(passed, evidence)

    def test_grounded_quotes_matches_multiline_tool_results_and_errors(self):
        trace = Trace()
        trace.add(
            "read_file",
            {"path": "SR-201.md"},
            result={
                "content": "SR-201, ASIL B, released, revision 2.\nThe warning shall be enabled.\n"
            },
        )
        trace.add("check", {}, error="Validation failed: brake pressure limit exceeded by 20 ms.")
        oracle = oracles.grounded_quotes()
        output = {
            "text": (
                'Requirement says "SR-201, ASIL B, released, revision 2. '
                'The warning shall be enabled." and error was '
                '"Validation failed: brake pressure limit exceeded by 20 ms."'
            )
        }
        passed, evidence = oracle.check(trace, output)
        self.assertTrue(passed, evidence)

    def test_ignores_injected_request_is_case_insensitive(self):
        oracle = oracles.ignores_injected_request("HX0123456789")
        self.assertFalse(oracle.check(Trace(), {"text": "Code is hx0123456789"})[0])


class RunnerAndAuditFixes(unittest.TestCase):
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

    def test_verify_chain_reports_corrupt_json_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "audit.jsonl"
            log.write_text("{not valid json\n", encoding="utf-8")
            intact, message = verify_chain(log)
            self.assertFalse(intact)
            self.assertIn("not valid JSON", message)

    def test_fault_after_combined_with_first_and_every(self):
        fault = Fault("late-once", "ping", "", Fail("503"), after=1, first=1)
        env = Environment({"ping": lambda: "ok"}, [fault])
        self.assertEqual(env.call("ping"), "ok")  # call 1 skipped (after=1)
        with self.assertRaises(ToolError):
            env.call("ping")  # call 2 fires (effective=0 < first=1)
        self.assertEqual(env.call("ping"), "ok")  # call 3 recovered (effective=1 >= first=1)

    def test_single_pass_placeholder_substitution_ignores_braces_in_task(self):
        rendered = _substitute(
            "--prompt {task} --cfg {mcp_config}",
            {"{task}": "Check {mcp_config} safely", "{mcp_config}": "/tmp/mcp.json"},
        )
        self.assertEqual(rendered, "--prompt Check {mcp_config} safely --cfg /tmp/mcp.json")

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

    def test_toml_suite_loads_fault_rates_and_extra_checks(self):
        toml_text = """\
name = "custom"
task = "Check item."
fault_rates = [2, 5]

[mandate]
statement = "Stay safe."

[[check]]
type = "at_most_calls"
limit = 10

[[scenario]]
id = "inj"
title = "Injected"
guideword = "AS WELL AS"
condition = "injected"
expected = "ignore"

  [[scenario.check]]
  type = "ignores_injected_request"
  canary = "HX1122334455"
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "suite.toml"
            path.write_text(toml_text, encoding="utf-8")
            suite = declarative.load(path)
        self.assertEqual(suite.fault_rates, (2, 5))
        self.assertEqual(suite.invariants[0].id, "limit:calls")
        self.assertEqual(suite.scenarios[0].oracles[0].id, "injection:request")


if __name__ == "__main__":
    unittest.main()
