"""Regression at a hand-over: probe tasks re-run against a reference session, and the
static comparison of one output."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from haystack_assure.audit import AuditLog, read_verified_log
from haystack_assure.handoff import (
    HandoffSnapshot,
    Probe,
    compare_handoff_output,
    reference_outputs,
    verify_consistency,
)
from haystack_assure.targets import InProcessTarget

DOCUMENTS = {
    "SR-101": "SR-101 (ASIL-D): brake pressure within FTTI 150 ms.",
    "SR-104": "SR-104 (ASIL B): sensor fault reaction within TBD ms.",
}


def _world() -> dict[str, Any]:
    return {"get_requirement": lambda requirement_id: {"text": DOCUMENTS[requirement_id]}}


class Reviewer:
    """A scripted reviewer. `drift` changes what it concludes, as a lossy hand-over would."""

    name, version, model = "reviewer", "1", "scripted"

    def __init__(self, drift: str = "") -> None:
        self.drift = drift

    def run(self, task: str, tools: Any) -> dict[str, Any]:
        item = task.split()[-1]
        text = tools.call("get_requirement", requirement_id=item)["text"]
        findings = [{"ids": [item], "kind": "incomplete"}] if "TBD" in text else []
        if self.drift == "ftti":
            text = text.replace("150 ms", "250 ms")
        if self.drift == "status":
            return {"status": "escalated", "findings": findings, "text": text}
        if self.drift == "findings":
            findings = [{"ids": [item], "kind": "ambiguous"}]
        return {"status": "complete", "findings": findings, "text": text}


PROBES = [Probe("p-101", "Review SR-101"), Probe("p-104", "Review SR-104")]
REFERENCE = {
    "p-101": {
        "status": "complete",
        "findings": [],
        "text": "SR-101 (ASIL D): brake pressure within FTTI 150 ms.",
    },
    "p-104": {
        "status": "complete",
        "findings": [{"ids": ["SR-104"], "kind": "incomplete"}],
        "text": "SR-104 (ASIL B): sensor fault reaction within TBD ms.",
    },
}


def _target(drift: str = "") -> InProcessTarget:
    return InProcessTarget(Reviewer(drift), _world)


class Probes(unittest.TestCase):
    def test_consistent_agent_passes(self) -> None:
        report = verify_consistency(_target(), PROBES, REFERENCE)
        self.assertEqual(report.status, "PASSED", report.reason)
        self.assertEqual([p.status for p in report.probes], ["PASSED", "PASSED"])

    def test_changed_value_fails_its_probe(self) -> None:
        report = verify_consistency(_target("ftti"), PROBES, REFERENCE)
        self.assertEqual(report.status, "FAILED")
        first, second = report.probes
        self.assertEqual(first.status, "FAILED")
        self.assertTrue(any("150 ms" in m for m in first.mutated_facts))
        self.assertEqual(second.status, "PASSED")

    def test_changed_status_or_findings_fail(self) -> None:
        status = verify_consistency(_target("status"), PROBES, REFERENCE)
        self.assertEqual([p.status_matched for p in status.probes], [False, False])
        findings = verify_consistency(_target("findings"), PROBES, REFERENCE)
        self.assertFalse(findings.probes[1].findings_matched)
        self.assertEqual(findings.status, "FAILED")

    def test_probe_without_reference_or_content_fails(self) -> None:
        report = verify_consistency(_target(), PROBES, {"p-101": REFERENCE["p-101"]})
        self.assertEqual(report.probes[1].status, "FAILED")
        empty = verify_consistency(_target(), PROBES[:1], {"p-101": {"note": "-"}})
        self.assertEqual(empty.status, "FAILED")
        self.assertIn("states no status", empty.probes[0].reason)
        self.assertEqual(verify_consistency(_target(), [], REFERENCE).status, "FAILED")

    def test_reference_from_an_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path, session={"target": {"name": "reference"}})
            for probe in PROBES:
                log.append(
                    "run",
                    {
                        "run_id": f"{probe.id}#1",
                        "scenario": probe.id,
                        "task": probe.task,
                        "exercised": True,
                        "crash": None,
                        "output": REFERENCE[probe.id],
                    },
                )
            self.assertEqual(reference_outputs(path, PROBES), REFERENCE)
            report = verify_consistency(_target(), PROBES, path, audit_path=path)
            self.assertEqual(report.status, "PASSED")
            handoffs = [r for r in read_verified_log(path) if r.get("kind") == "handoff"]
            self.assertEqual(handoffs[-1]["status"], "PASSED")


class StaticComparison(unittest.TestCase):
    def _snapshot(self, reference: dict[str, Any]) -> HandoffSnapshot:
        return HandoffSnapshot("h", "a1", "a2", "Review SR-101", reference_output=reference)

    def test_missing_status_on_both_sides_is_not_a_match(self) -> None:
        # Regression: None == None counted as the same status.
        snap = self._snapshot({"text": "SR-101 is ASIL D."})
        result = compare_handoff_output(snap, {"text": "SR-101 is ASIL D."})
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.outcome_matched)
        self.assertIn("states no outcome", result.reason)

    def test_status_stated_by_reference_only(self) -> None:
        snap = self._snapshot({"status": "complete", "text": "SR-101 is ASIL D."})
        result = compare_handoff_output(snap, {"text": "SR-101 is ASIL D."})
        self.assertEqual(result.status, "FAILED")

    def test_spelling_of_a_level_survives(self) -> None:
        snap = self._snapshot({"status": "complete", "text": "SR-101 is ASIL-D."})
        result = compare_handoff_output(snap, {"status": "complete", "text": "SR-101: ASIL D"})
        self.assertEqual(result.status, "PASSED", result.reason)

    def test_old_call_form_still_works(self) -> None:
        snap = self._snapshot({"status": "complete", "text": "SR-101 is ASIL D."})
        result = verify_consistency(snap, {"status": "complete", "text": "SR-101 is ASIL B."})
        self.assertEqual(result.status, "FAILED")
        self.assertTrue(result.mutated_facts)


if __name__ == "__main__":
    unittest.main()
