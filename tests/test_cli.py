"""The command line: its exit codes and the signing key on every command that writes."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from examples.reqreview.agent import ReviewAgent
from examples.reqreview.suite import SUITE as SEEDED
from examples.reqreview.world import make_world
from haystack_assure import cli, gate
from haystack_assure.audit import (
    SIGNING_KEY_ENV,
    AuditLog,
    read_log,
    read_verified_log,
    verify_anchor,
    verify_chain,
)
from haystack_assure.cli import _GATE_EXIT, _exit_code, main
from haystack_assure.runner import DISPUTED, FAILED, NOT_TESTED, category, run_suite
from haystack_assure.targets import InProcessTarget

# The suite `rejudge` is given by name below: the nominal scenario alone.
NOMINAL = replace(SEEDED, seeding=None, scenarios=SEEDED.scenarios[:1])
KEY_ENV, KEY = "HAYSTACK_TEST_SIGNING_KEY", "a-test-key"


def scenario(total, passed, *, failed=0, checks=1):
    return {
        "total": total, "passed": passed, "failed": failed, "unconfirmed": 0, "disputed": 0,
        "outcomes": 1, "oracles": [{"total": total if checks else 0}],
    }  # fmt: skip


class Scratch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(SIGNING_KEY_ENV, None)
        os.environ.pop(KEY_ENV, None)

    def main(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = main([str(argument) for argument in arguments])
        return code, printed.getvalue()


class ExitCodes(unittest.TestCase):
    def test_strict_fails_a_run_in_which_nothing_was_tested(self):
        untested = scenario(0, 0)
        self.assertEqual(category(untested), NOT_TESTED)
        self.assertEqual((_exit_code([untested], True), _exit_code([untested], False)), (1, 0))

    def test_strict_fails_a_run_with_no_scenario_at_all(self):
        # A rejudging that left out every scenario has tested nothing either.
        self.assertEqual((_exit_code([], True), _exit_code([], False)), (1, 0))

    def test_a_run_that_tested_something_and_held_passes(self):
        self.assertEqual(_exit_code([scenario(2, 2), scenario(0, 0)], True), 0)
        self.assertEqual(_exit_code([scenario(2, 1, failed=1)], False), 1)

    def test_the_gate_has_a_code_of_its_own_for_a_refusal(self):
        codes = {gate.RELEASE: 0, gate.REVIEW: 1, gate.HOLD: 2, gate.REFUSED: 3}
        self.assertEqual(_GATE_EXIT, codes)


class SignedLogs(Scratch):
    """Every command that adds to a log signs what it adds, given --signing-key-env; a
    signed log takes nothing unsigned."""

    def setUp(self):
        super().setUp()
        self.audit = self.folder / "audit.jsonl"
        log = AuditLog.resume(self.audit, signing_key=KEY)
        log.append("session", {"suite": "a suite"})
        verdict = {"oracle": "grounded", "state": DISPUTED, "evidence": "two views"}
        log.append("run", {"run_id": "nominal#1", "scenario": "nominal", "verdicts": [verdict]})

    def test_void_and_decide_sign_with_the_key_they_are_given(self):
        os.environ[KEY_ENV] = KEY
        decided = self.main(
            "decide", self.audit, "--run", "nominal#1", "--oracle", "grounded",
            "--verdict", FAILED, "--by", "A. Engineer", "--reason", "Read it.",
            "--signing-key-env", KEY_ENV,
        )  # fmt: skip
        voided = self.main(
            "void", self.audit, "--scenario", "nominal", "--by", "A. Engineer",
            "--reason", "The setup was wrong.", "--signing-key-env", KEY_ENV,
        )  # fmt: skip
        self.assertEqual((decided[0], voided[0]), (0, 0))
        records = read_verified_log(self.audit, signing_key=KEY)
        self.assertEqual([record["kind"] for record in records][-2:], ["review", "void"])
        self.assertTrue(all(record["actor"]["auth"] == "hmac-sha256" for record in records[-2:]))

    def test_without_the_key_nothing_is_added_to_a_signed_log(self):
        before = self.audit.read_bytes()
        with self.assertRaisesRegex(SystemExit, "is signed, and a record added without its key"):
            self.main(
                "void", self.audit, "--scenario", "nominal", "--by", "A. Engineer",
                "--reason", "The setup was wrong.",
            )  # fmt: skip
        self.assertEqual(self.audit.read_bytes(), before)

    def test_a_key_that_is_named_and_not_set_is_an_error(self):
        with self.assertRaisesRegex(SystemExit, f"{KEY_ENV!r} is not set"):
            self.main(
                "void", self.audit, "--scenario", "nominal", "--by", "A. Engineer",
                "--reason", "r", "--signing-key-env", KEY_ENV,
            )  # fmt: skip

    def test_a_decision_on_a_gated_run_is_signed_in_a_signed_gate_log(self):
        os.environ[KEY_ENV] = KEY
        log = self.folder / "gate.jsonl"
        gate.record(log, gate.refusal("the evidence does not verify"), signing_key=KEY)
        code, _ = self.main(
            "approve", log, "--entry", 1, "--decision", gate.REJECTED, "--by", "A. Engineer",
            "--reason", "Not gated.", "--signing-key-env", KEY_ENV,
        )  # fmt: skip
        self.assertEqual(code, 0)
        self.assertEqual(read_verified_log(log, signing_key=KEY)[-1]["decision"], gate.REJECTED)


class AClaimIsAProbability(Scratch):
    def test_a_claim_outside_zero_and_one_is_refused_before_anything_runs(self):
        for claim in ("0", "1", "1.5", "-0.1", "often"):
            with self.subTest(claim=claim), contextlib.redirect_stderr(io.StringIO()) as errors:
                with self.assertRaises(SystemExit) as stopped:
                    self.main(
                        "run", "--target", "examples.reqreview.agent:careful",
                        "--suite", "tests.test_cli:NOMINAL", "--out", self.folder / "run",
                        "--claim", claim,
                    )  # fmt: skip
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("--claim", errors.getvalue())
                self.assertFalse((self.folder / "run").exists())


class JudgingAnUnsignedLogAgain(Scratch):
    def test_with_a_key_it_is_read_as_it_is_and_the_new_log_is_signed(self):
        audit = self.folder / "a" / "audit.jsonl"
        run_suite(InProcessTarget(ReviewAgent(careful=True), make_world), NOMINAL, 1, audit.parent)
        self.assertFalse(any("sig" in record for record in read_log(audit)))
        os.environ[KEY_ENV] = KEY
        anchor = self.folder / "anchor.json"
        code, printed = self.main(
            "rejudge", audit, "--suite", "tests.test_cli:NOMINAL", "--out", self.folder / "b",
            "--signing-key-env", KEY_ENV, "--anchor", anchor,
        )  # fmt: skip
        self.assertEqual(code, 0)
        self.assertIn("carries no signatures, so its records are not authenticated", printed)
        again = self.folder / "b" / "audit.jsonl"
        self.assertTrue(verify_chain(again)[0])
        self.assertTrue(verify_anchor(again, anchor, signing_key=KEY)[0])
        records = read_verified_log(again, signing_key=KEY)
        self.assertTrue(all("sig" in record for record in records))
        self.assertFalse(records[0]["rejudged_from"]["signed"])


class ExtendedCommands(unittest.TestCase):
    def test_cli_extended_commands_and_strict_untested_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "run"
            anchor_file = root / "head.anchor.json"
            os.environ["TEST_HAYSTACK_KEY"] = "unit-test-signing-key"
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(
                        [
                            "run",
                            "--target",
                            "examples.reqreview.targets:careful",
                            "--suite",
                            "examples.reqreview.suite:SUITE",
                            "--only",
                            "nominal",
                            "--reps",
                            "1",
                            "--out",
                            str(run_dir),
                            "--anchor",
                            str(anchor_file),
                            "--signing-key-env",
                            "TEST_HAYSTACK_KEY",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertTrue((run_dir / "qualification.md").is_file())
                self.assertTrue(anchor_file.is_file())

                # verify --anchor --signing-key-env passes
                with contextlib.redirect_stdout(io.StringIO()):
                    vrc = cli.main(
                        [
                            "verify",
                            str(run_dir / "audit.jsonl"),
                            "--anchor",
                            str(anchor_file),
                            "--signing-key-env",
                            "TEST_HAYSTACK_KEY",
                        ]
                    )
                self.assertEqual(vrc, 0)

                # query CLI
                qbuf = io.StringIO()
                with contextlib.redirect_stdout(qbuf):
                    qrc = cli.main(
                        ["query", str(run_dir / "audit.jsonl"), "--entity", "SR-101", "--json"]
                    )
                self.assertEqual(qrc, 0)
                self.assertGreater(len(json.loads(qbuf.getvalue())), 0)

                # qualify CLI
                qlbuf = io.StringIO()
                with contextlib.redirect_stdout(qlbuf):
                    qlrc = cli.main(["qualify", str(run_dir), "--json"])
                self.assertEqual(qlrc, 0)
                self.assertIn(json.loads(qlbuf.getvalue())["tcl"], ("TCL1", "TCL2", "TCL3"))

                # firewall-bench CLI
                fbbuf = io.StringIO()
                with contextlib.redirect_stdout(fbbuf):
                    fbrc = cli.main(["firewall-bench", "--min-tpr", "0.2", "--json"])
                self.assertEqual(fbrc, 0)
                bench = json.loads(fbbuf.getvalue())
                self.assertFalse(bench["dev"]["held_out"])
                self.assertTrue(bench["held_out_set"]["held_out"])
                self.assertGreaterEqual(bench["held_out_set"]["detection_rate"], 0.2)

                # score CLI
                ans_file = root / "ans.json"
                ans_file.write_text(json.dumps({"findings": []}), encoding="utf-8")
                sbuf = io.StringIO()
                with contextlib.redirect_stdout(sbuf):
                    src = cli.main(
                        [
                            "score",
                            str(ans_file),
                            "--key",
                            "examples.reqreview.corpus:ANSWER_KEY",
                            "--json",
                        ]
                    )
                self.assertEqual(src, 0)
                self.assertEqual(json.loads(sbuf.getvalue())["overall"]["recall"], 0.0)
            finally:
                os.environ.pop("TEST_HAYSTACK_KEY", None)


class ErrorsOfTheOtherCommands(unittest.TestCase):
    """Rule: a command that cannot do its work says why and stops, without a traceback."""

    def test_a_fault_that_cannot_be_applied_or_a_model_that_is_down_is_a_message(self):
        from haystack_assure import cli_ext
        from haystack_assure.faults import FaultNotApplicable
        from haystack_assure.llm import LLMUnavailable

        for error in (FaultNotApplicable("no such tool: lookup"), LLMUnavailable("set a key")):
            with self.subTest(error=type(error).__name__):
                with (
                    patch.object(cli_ext, "_firewall_bench", side_effect=error),
                    self.assertRaises(SystemExit) as stopped,
                ):
                    main(["firewall-bench"])
                self.assertEqual(stopped.exception.code, str(error))


if __name__ == "__main__":
    unittest.main()
