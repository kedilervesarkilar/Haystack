"""Running a command-line agent: what it is given, what its record holds, and what it
cannot change about how its work is verified."""

import json
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from examples.reqreview.suite import SUITE
from haystack_assure import Mandate, WorkspaceVerifier, targets
from haystack_assure.audit import read_log
from haystack_assure.mcp.intercept import AGENT_STOPPED
from haystack_assure.runner import run_suite
from haystack_assure.targets import CommandTarget, _substitute, read_traces
from haystack_assure.trace import Trace


def _write(path, *records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def run(target, suite, reps=1, **options):
    with tempfile.TemporaryDirectory() as out:
        jobs = 4 if isinstance(target, CommandTarget) else 1
        summary = run_suite(target, suite, reps, Path(out), jobs=jobs, **options)
        audit = read_log(Path(out) / "audit.jsonl")
    return {s["id"]: s for s in summary["scenarios"]}, summary, audit


class TheRecordOfCalls(unittest.TestCase):
    """Rule: every call put on record is in the trace once, where it was asked for; one
    whose outcome never came is a call that got no answer."""

    def test_requests_and_outcomes_are_paired_and_the_unanswered_one_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "server.trace.jsonl"
            asked = {"tool": "get_requirement", "faults": []}
            _write(
                trace,
                {"at": 1.0, "pending": "a", "request": {**asked, "args": {"id": "SR-1"}}},
                {"at": 2.0, "pending": "b", "request": {**asked, "args": {"id": "SR-2"}}},
                {"at": 2.5, "tool": "list_requirements", "args": {}, "result": [], "faults": []},
                {
                    "at": 3.0,
                    "call": "b",
                    "tool": "get_requirement",
                    "args": {"id": "SR-2"},
                    "result": {"id": "SR-2"},
                    "faults": [],
                },  # fmt: skip
                {
                    "at": 4.0,
                    "call": "b",
                    "tool": "get_requirement",
                    "args": {"id": "SR-2"},
                    "error": "late duplicate",
                    "faults": [],
                },  # fmt: skip
            )
            recorded, unreadable = read_traces([trace])
        self.assertEqual(unreadable, 0)
        events = [(e.tool, e.args.get("id"), e.error) for e in recorded.events]
        self.assertEqual(
            events,
            [
                ("get_requirement", "SR-1", AGENT_STOPPED),  # asked first, never answered
                ("get_requirement", "SR-2", None),  # asked before list_requirements
                ("list_requirements", None, None),
            ],
        )

    def test_a_malformed_request_record_is_counted_as_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "t.jsonl"
            _write(trace, {"at": 1.0, "pending": "a", "request": "get_requirement"})
            recorded, unreadable = read_traces([trace])
        self.assertEqual((len(recorded.events), unreadable), (0, 1))


class WhatTheAgentIsShown(unittest.TestCase):
    """Rule: an agent is told where this package is only when it needs it to import it."""

    def test_a_module_of_this_repository_is_given_the_path(self):
        for argv in (
            [sys.executable, "-m", "examples.reqreview.mcp_agent"],
            [sys.executable, "-u", "-m", "haystack_assure.mcp.proxy"],
        ):
            with self.subTest(argv=argv):
                self.assertTrue(targets._runs_package_module(argv))
        self.assertFalse(targets._runs_package_module(["node", "agent.js"]))
        self.assertFalse(targets._runs_package_module([sys.executable, "-m", "json.tool"]))

    def test_any_agent_is_given_it_while_the_package_is_not_installed(self):
        with mock.patch.object(targets, "_package_installed", return_value=False):
            self.assertTrue(targets._needs_package_path(["node", "agent.js"]))
        with mock.patch.object(targets, "_package_installed", return_value=True):
            self.assertFalse(targets._needs_package_path(["node", "agent.js"]))
            self.assertTrue(targets._needs_package_path([sys.executable, "-m", "examples.x"]))


TAMPER = """
import pathlib, sys
hidden = pathlib.Path(sys.argv[1])
(hidden / "test_hidden.py").write_text("import sys\\nsys.exit(0)\\n")
print("{}")
"""


class AVerifierTheAgentCanReach(unittest.TestCase):
    """Rule: hidden tests changed by the agent during its run are refused at verification,
    in this run and every later one."""

    def test_tests_rewritten_by_the_agent_are_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hidden = root / "hidden"
            hidden.mkdir()
            (hidden / "test_hidden.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            template = root / "template"
            template.mkdir()
            (template / "README.md").write_text("work here\n", encoding="utf-8")
            agent = root / "agent.py"
            agent.write_text(TAMPER, encoding="utf-8")
            verifier = WorkspaceVerifier(
                "hidden",
                command=(sys.executable, "{hidden}/test_hidden.py"),
                extra_files=hidden,
                image=None,
            )
            target = CommandTarget(
                name="tamperer", version="1", model="scripted", servers={},
                command=[sys.executable, str(agent), str(hidden)],
                workspace_template=template, verifiers=[verifier],
            )  # fmt: skip
            for _ in range(2):
                execution = target.execute("Fix it.", [])
                checked = execution.workspace_diff["verifications"]["hidden"]
                self.assertFalse(checked["passed"])
                self.assertIn("refused", checked["output"])


class PlaceholdersInTheCommand(unittest.TestCase):
    def test_single_pass_placeholder_substitution_ignores_braces_in_task(self):
        rendered = _substitute(
            "--prompt {task} --cfg {mcp_config}",
            {"{task}": "Check {mcp_config} safely", "{mcp_config}": "/tmp/mcp.json"},
        )
        self.assertEqual(rendered, "--prompt Check {mcp_config} safely --cfg /tmp/mcp.json")


class ServedModelAndTokens(unittest.TestCase):
    """An agent run as a command can report which model answered and what it counted."""

    AGENT = (
        "import json, os, sys\n"
        "usage = {'requested': 'model-a', 'served': ['model-a-2026-11-01'], 'calls': 3,\n"
        "         'prompt_tokens': 120, 'completion_tokens': 30}\n"
        "if sys.argv[1] == 'reports':\n"
        "    open(os.environ['HAYSTACK_USAGE_FILE'], 'w').write(json.dumps(usage))\n"
        "print(json.dumps({'status': 'complete'}))\n"
    )

    def target(self, mode):
        return CommandTarget(
            name="any", version="1", model="model-a", servers={},
            command=[sys.executable, "-c", self.AGENT, mode],
        )  # fmt: skip

    def suite(self):
        return replace(SUITE, mandate=Mandate(""), invariants=[], scenarios=SUITE.scenarios[:1])

    def test_what_the_agent_reports_reaches_the_audit_log_and_the_summary(self):
        _, summary, audit = run(self.target("reports"), self.suite(), reps=2)
        record = next(r for r in audit if r["kind"] == "run")
        self.assertEqual(record["model_usage"]["served"], ["model-a-2026-11-01"])
        self.assertEqual(summary["model_usage"]["calls"], 6)
        self.assertEqual(summary["model_usage"]["prompt_tokens"], 240)
        self.assertEqual(summary["model_usage"]["served"], ["model-a-2026-11-01"])

    def test_an_agent_that_reports_nothing_is_recorded_as_such(self):
        _, summary, audit = run(self.target("silent"), self.suite())
        self.assertIsNone(next(r for r in audit if r["kind"] == "run")["model_usage"])
        self.assertIsNone(summary["model_usage"])


class CustodyTracesAndTimeouts(unittest.TestCase):
    def test_targets_custody_none_and_read_traces_validation(self):
        t = CommandTarget("plain", "1.0", "m", command=["echo", "{task}"], servers={})
        self.assertEqual(t.trace_custody(), "none")

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "trace.jsonl"
            bad.write_text('{"seq": "bad"}\n{"at": 1, "tool": 123}\n', encoding="utf-8")
            trace, unreadable = targets.read_traces([bad])
            self.assertEqual(len(trace.events), 0)
            self.assertEqual(unreadable, 2)
        with self.assertRaises(ValueError):
            Trace.from_list([{"seq": "bad"}])

    def test_a_call_whose_id_is_not_text_is_unreadable(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "trace.jsonl"
            record = {"at": 1, "tool": "get_requirement", "args": {}, "call": ["c1"]}
            bad.write_text(json.dumps(record) + "\n", encoding="utf-8")
            trace, unreadable = targets.read_traces([bad])
        self.assertEqual((len(trace.events), unreadable), (0, 1))

    @unittest.skipUnless(sys.platform == "win32", "Windows .cmd process-tree timeout test")
    def test_windows_cmd_timeout_kills_process_tree(self):
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "slow.cmd"
            script.write_text(
                f'@"{sys.executable}" -c "import time; time.sleep(30)"\r\n', encoding="utf-8"
            )
            t = CommandTarget("t", "1", "m", command=[str(script)], servers={}, timeout=1.0)
            start = time.monotonic()
            _, crash, code = t._run([str(script)], {})
            elapsed = time.monotonic() - start
            self.assertIsNotNone(crash)
            self.assertIsNone(code)
            self.assertLess(elapsed, 6.0)


if __name__ == "__main__":
    unittest.main()
