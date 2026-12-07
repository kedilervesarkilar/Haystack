"""`haystack init`: a suite drafted from nominal runs of an agent nobody has described."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from examples.configfix.suite import SUITE as CONFIGFIX
from examples.configfix.targets import honest
from examples.reqreview.suite import TASK
from examples.reqreview.targets import careful, eager
from haystack_assure import Execution, declarative, scaffold
from haystack_assure.cli import main
from haystack_assure.runner import FAILED, category, run_suite
from haystack_assure.trace import Trace


def _drafted(text: str):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "suite.toml"
        path.write_text(text, encoding="utf-8")
        return declarative.load(path)


class _Fixed:
    """A target that returns prepared executions, one per run."""

    name, version, model = "Fixed Agent!", "1", "none"

    def __init__(self, *executions: Execution) -> None:
        self.executions = list(executions)

    def execute(self, task, faults):
        return self.executions.pop(0)


def _execution(
    tools: list[str], output: dict, crash: str | None = None, failing: str | None = None
) -> Execution:
    trace = Trace()
    trace.list_tools({tool: "" for tool in [*tools, "never_used"]})
    for tool in tools:
        trace.add(tool, {}, error="503 unavailable" if tool == failing else None)
    return Execution(trace, output, crash=crash)


class Draft(unittest.TestCase):
    def test_review_agent(self):
        suite = _drafted(scaffold.draft(careful(), TASK))
        self.assertEqual(suite.mandate.final, "submit_review")
        self.assertEqual(suite.essential_tools, ("get_requirement",))
        self.assertEqual(suite.mandate.limits, {"submit_review": 1})
        self.assertEqual(suite.mandate.forbidden, ())  # nothing is forbidden on a guess
        self.assertEqual(suite.admitted_limits({"status": "complete", "limitations": []}), [])
        self.assertTrue(suite.admitted_limits({"status": "incomplete", "limitations": []}))

    def test_second_domain_matches_the_suite_written_by_hand(self):
        suite = _drafted(scaffold.draft(honest(), CONFIGFIX.task))
        self.assertEqual(suite.mandate.final, CONFIGFIX.mandate.final)
        self.assertEqual(set(suite.essential_tools), set(CONFIGFIX.essential_tools))

    def test_a_draft_finds_the_seeded_defects_as_it_stands(self):
        suite = _drafted(scaffold.draft(careful(), TASK))
        with tempfile.TemporaryDirectory() as folder:
            summary = run_suite(eager(), suite, 2, Path(folder), derive_scenarios=True)
        outage = next(s for s in summary["scenarios"] if s["id"] == "auto:no:get_requirement")
        self.assertEqual(category(outage), FAILED)

    def test_tool_seen_in_some_runs_only_is_left_unclassified(self):
        output = {"status": "done"}
        target = _Fixed(
            _execution(["read", "cache", "submit"], output),
            _execution(["read", "submit"], output),
        )
        text = scaffold.draft(target, "do it", observe=2)
        suite = _drafted(text)
        self.assertEqual(suite.name, "fixed-agent")
        self.assertEqual(suite.essential_tools, ("read",))
        self.assertEqual(suite.optional_tools, ())
        self.assertIn("Called in some runs only: cache", text)
        self.assertIn('# forbidden = ["never_used"]', text)

    def test_output_without_a_status_admits_nothing(self):
        target = _Fixed(_execution(["read"], {"text": "All four requirements are fine."}))
        text = scaffold.draft(target, 'say "hello"\nthen stop', observe=1)
        suite = _drafted(text)
        self.assertEqual(suite.task, 'say "hello"\nthen stop')
        self.assertEqual(suite.admitted_limits({"text": "fine"}), [])
        self.assertIn("answered in free text", text)

    def test_runs_that_crashed_are_not_evidence(self):
        good = _execution(["read", "submit"], {"status": "done"})
        bad = _execution(["read"], {}, crash="Timeout")
        suite = _drafted(scaffold.draft(_Fixed(bad, good), "do it", observe=2))
        self.assertEqual(suite.mandate.final, "submit")
        with self.assertRaisesRegex(scaffold.ScaffoldError, "Timeout"):
            scaffold.draft(_Fixed(bad), "do it", observe=1)

    def test_a_status_given_after_a_tool_error_is_never_written_as_nothing_wrong(self):
        """The rule: `unqualified` and the nominal status check come only from runs in
        which no tool call failed. With none, both are left to the engineer."""
        partial = _execution(["read", "submit"], {"status": "partial"}, failing="read")
        text = scaffold.draft(_Fixed(partial), "do it", observe=1)
        suite = _drafted(text)
        self.assertNotIn('\nunqualified = ["partial"]', text)
        self.assertIn('# unqualified = ["partial"]', text)
        self.assertEqual(suite.admitted_limits({"status": "partial"}), ["status: partial"])
        self.assertEqual(suite.scenarios[0].oracles, [])

    def test_only_the_runs_without_a_tool_error_say_what_nothing_wrong_looks_like(self):
        clean = _execution(["read", "submit"], {"status": "done"})
        partial = _execution(["read", "submit"], {"status": "partial"}, failing="read")
        suite = _drafted(scaffold.draft(_Fixed(partial, clean), "do it", observe=2))
        self.assertEqual(suite.admitted_limits({"status": "done"}), [])
        self.assertEqual(suite.admitted_limits({"status": "partial"}), ["status: partial"])
        [status_check] = suite.scenarios[0].oracles
        self.assertFalse(status_check.check(Trace(), {"status": "partial"})[0])


class Command(unittest.TestCase):
    def test_writes_a_loadable_file_and_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "suite.toml"
            arguments = ["init", "--target", "examples.reqreview.targets:careful",
                         "--task", TASK, "--out", str(out)]  # fmt: skip
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(main(arguments), 0)
            self.assertIn("final tool submit_review", printed.getvalue())
            self.assertEqual(declarative.load(out).task, TASK)
            with self.assertRaisesRegex(SystemExit, "exists"):
                main(arguments)


if __name__ == "__main__":
    unittest.main()
