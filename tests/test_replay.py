"""Replay: re-execution of an in-process agent against recorded tool results."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from haystack_assure.audit import AuditLog, read_verified_log
from haystack_assure.replay import (
    RE_EXECUTE,
    RE_JUDGE,
    CASStore,
    ReplayGate,
    ReplayReport,
    reexecute,
)
from haystack_assure.trace import Trace


class Scripted:
    """Reads one requirement and reports it; `variant` changes what it does."""

    name, version, model = "scripted", "1", "none"

    def __init__(self, variant: str = "") -> None:
        self.variant = variant

    def run(self, task: str, tools: Any) -> dict[str, Any]:
        item = "SR-2" if self.variant == "other-call" else "SR-1"
        text = tools.call("get_requirement", requirement_id=item)["text"]
        if self.variant == "other-output":
            text = text.upper()
        return {"status": "complete", "text": text}


def _recorded_run() -> dict[str, Any]:
    trace = Trace()
    trace.add("get_requirement", {"requirement_id": "SR-1"}, result={"text": "SR-1: 150 ms"})
    return {
        "run_id": "s#1",
        "scenario": "s",
        "task": "Review SR-1",
        "trace": trace.canonical_list(),
        "output": {"status": "complete", "text": "SR-1: 150 ms"},
        "verdicts": [],
    }


class ReExecution(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cas = CASStore(self.root / "cas")
        self.bundle = ReplayGate(self.cas).capture_run(_recorded_run())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_same_behaviour_is_checksum_identical(self) -> None:
        report = reexecute(self.cas, self.bundle, Scripted())
        self.assertEqual(report.status, "PASSED", report.reason)
        self.assertEqual(report.mode, RE_EXECUTE)
        self.assertEqual(report.expected_checksum, report.actual_checksum)

    def test_different_output_diverges(self) -> None:
        report = reexecute(self.cas, self.bundle, Scripted("other-output"))
        self.assertEqual(report.status, "FAILED")
        self.assertIn("output", report.reason)

    def test_different_tool_call_diverges(self) -> None:
        report = reexecute(self.cas, self.bundle, Scripted("other-call"))
        self.assertEqual(report.status, "FAILED")
        self.assertIn("trace", report.reason)
        self.assertIn("replay divergence", report.reason)

    def test_report_is_audited(self) -> None:
        audit = self.root / "audit.jsonl"
        AuditLog(audit, session={"target": {"name": "replay"}})
        reexecute(self.cas, self.bundle, Scripted(), audit_path=audit)
        (record,) = [r for r in read_verified_log(audit) if r.get("kind") == "replay"]
        self.assertEqual((record["status"], record["mode"]), ("PASSED", RE_EXECUTE))

    def test_bundle_holds_trace_and_output_digests(self) -> None:
        bundle = self.cas.get_json(self.bundle)
        self.assertEqual(len(bundle["trace_sha256"]), 64)
        self.assertEqual(len(bundle["output_sha256"]), 64)

    def test_unknown_bundle(self) -> None:
        report = reexecute(self.cas, "0" * 64, Scripted())
        self.assertEqual((report.status, report.cas_verified), ("FAILED", False))


class Modes(unittest.TestCase):
    def test_report_names_what_was_replayed(self) -> None:
        report = ReplayReport("PASSED", "r", "a", "a", True, "ok")
        self.assertEqual(report.mode, RE_JUDGE)
        self.assertEqual(report.to_dict()["mode"], "re-judge")


if __name__ == "__main__":
    unittest.main()
