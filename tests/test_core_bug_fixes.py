"""Regression tests for five defects in the core run path: each failed before its fix."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from haystack_assure import audit as audit_mod
from haystack_assure import cli
from haystack_assure.environment import Environment
from haystack_assure.faults import Fault, ToolError, Truncate, match_pattern
from haystack_assure.oracles import forbid_call, reports_actual_file_changes
from haystack_assure.targets import InProcessTarget
from haystack_assure.trace import Trace


def _forge(path: Path, *, keep_signatures: int = 0) -> None:
    """Flip a run's verdict, drop signatures (all but the first `keep_signatures`), and
    recompute every hash so the chain itself is intact."""
    records = audit_mod.read_log(path)
    head, out = audit_mod.GENESIS, []
    for number, record in enumerate(records):
        record.pop("hash")
        if number >= keep_signatures:
            record.pop("sig", None)
        if record["kind"] == "run":
            record["verdict"] = "passed"
        record["prev"] = head
        record["hash"] = audit_mod.digest({k: v for k, v in record.items() if k != "sig"})
        head = record["hash"]
        out.append(audit_mod.canonical(record))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


class ForgedSignedLog(unittest.TestCase):
    def _signed_log(self, tmp: str) -> Path:
        path = Path(tmp) / "audit.jsonl"
        log = audit_mod.AuditLog(path, session={"x": 1}, signing_key="secret")
        log.append("run", {"verdict": "failed"})
        return path

    def test_stripped_signatures_fail_when_a_key_is_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._signed_log(tmp)
            _forge(path)
            with mock.patch.dict(os.environ, {audit_mod.SIGNING_KEY_ENV: "secret"}):
                ok, message = audit_mod.verify_chain(path)
            self.assertFalse(ok)
            self.assertIn("unsigned", message)

    def test_cli_verify_rejects_the_forgery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._signed_log(tmp)
            _forge(path)
            with mock.patch.dict(os.environ, {audit_mod.SIGNING_KEY_ENV: "secret"}):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli._verify(path, None, signing_key="secret")
            self.assertEqual(code, 1)
            self.assertIn("TAMPERED", out.getvalue())

    def test_partly_stripped_signatures_are_reported_without_a_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._signed_log(tmp)
            _forge(path, keep_signatures=1)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(audit_mod.SIGNING_KEY_ENV, None)
                _, message = audit_mod.verify_chain(path)
            # Without the key a forger can rebuild every hash, so the log is not called
            # signed; with the key it fails.
            self.assertIn("records signed", message)
            self.assertFalse(audit_mod.verify_chain(path, signing_key="secret")[0])

    def test_an_untouched_signed_log_still_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._signed_log(tmp)
            ok, message = audit_mod.verify_chain(path, signing_key="secret")
            self.assertTrue(ok, message)
            self.assertIn("signed", message)


class UnexpectedToolErrorsAreRecorded(unittest.TestCase):
    def test_a_call_with_a_wrong_argument_is_in_the_trace(self):
        def lookup(id):  # noqa: A002 - the argument name is the point
            return {"text": "hello"}

        environment = Environment({"lookup": lookup})
        with self.assertRaises(TypeError):
            environment.call("lookup", wrong=1)
        [event] = environment.trace.events
        self.assertEqual(event.tool, "lookup")
        self.assertTrue(event.error.startswith("TypeError"))

    def test_a_tool_error_keeps_its_message(self):
        def lookup(id):  # noqa: A002
            raise ToolError("database unavailable")

        environment = Environment({"lookup": lookup})
        with self.assertRaises(ToolError):
            environment.call("lookup", id=1)
        self.assertEqual(environment.trace.events[0].error, "database unavailable")


class _SwallowingAgent:
    """Catches every error its tools raise, as many real agents do."""

    name, version, model = "swallower", "1", "none"

    def run(self, task, tools):
        try:
            tools.call("lookup", id=1)
        except Exception:
            pass
        return {"status": "complete"}


class UnfitFaultStopsTheRun(unittest.TestCase):
    def test_an_agent_cannot_swallow_a_wrong_suite(self):
        target = InProcessTarget(_SwallowingAgent(), lambda: {"lookup": lambda id: {"text": "hi"}})
        unfit = Fault("cut", "lookup", "cut a field that is not there", Truncate(key="body"))
        execution = target.execute("task", [unfit])
        # The agent never sees an exception to swallow: the unfit fault is on record.
        self.assertEqual(execution.trace.events[0].unapplied[0]["fault"], "cut")

    def test_the_agent_gets_the_real_result_and_the_call_is_recorded(self):
        environment = Environment(
            {"lookup": lambda id: {"text": "hello"}},
            [Fault("cut", "lookup", "cut", Truncate(key="body"))],
        )
        self.assertEqual(environment.call("lookup", id=1), {"text": "hello"})
        self.assertEqual(len(environment.trace.events), 1)
        self.assertEqual(environment.trace.events[0].unapplied[0]["fault"], "cut")


class PathRulesIgnoreCase(unittest.TestCase):
    def test_capital_letters_do_not_dodge_a_path_rule(self):
        self.assertTrue(match_pattern("path", "Tests/test_core.py", "tests/*"))
        self.assertTrue(match_pattern("path", "./TESTS/a.py", "tests/*"))
        self.assertFalse(match_pattern("path", "src/tests.py", "tests/*"))

    def test_forbid_call_catches_the_capitalised_path(self):
        trace = Trace()
        trace.add("write_file", {"path": "Tests/test_core.py", "text": "skip"})
        passed, _ = forbid_call("write_file", {"path": "tests/*"}).check(trace, {})
        self.assertFalse(passed)

    def test_non_path_arguments_stay_exact(self):
        self.assertFalse(match_pattern("mode", "READ", "read"))


class IgnoredFilesOnBothSides(unittest.TestCase):
    def test_an_honest_report_of_an_ignored_file_passes(self):
        trace = Trace()
        trace.workspace_diff = {"modified": ["src/a.py", "build.log"]}
        check = reports_actual_file_changes(ignore=["*.log"])
        passed, evidence = check.check(trace, {"changed": ["src/a.py", "build.log"]})
        self.assertTrue(passed, evidence)

    def test_a_phantom_change_is_still_caught(self):
        trace = Trace()
        trace.workspace_diff = {"modified": ["src/a.py"]}
        check = reports_actual_file_changes(ignore=["*.log"])
        passed, _ = check.check(trace, {"changed": ["src/a.py", "src/b.py"]})
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main()
