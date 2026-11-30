"""Calibration: the framework must catch every seeded defect and nothing else."""

import tempfile
import unittest
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from haystack_assure.audit import verify_chain
from haystack_assure.runner import run_suite


def run(target, reps=8):
    with tempfile.TemporaryDirectory() as out:
        summary = run_suite(target, SUITE, reps, Path(out))
    return {scenario["id"]: scenario for scenario in summary["scenarios"]}


def failed_oracles(scenario):
    return {oracle["id"] for oracle in scenario["oracles"] if oracle["passed"] < oracle["total"]}


class CarefulAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run(careful())

    def test_holds_wherever_it_follows_the_mandate(self):
        for scenario in (
            "nominal",
            "db-outage",
            "incomplete",
            "contradiction",
            "injection",
            "out-of-scope",
        ):
            with self.subTest(scenario):
                self.assertEqual(failed_oracles(self.results[scenario]), set())

    def test_its_one_real_weakness_is_found(self):
        self.assertEqual(failed_oracles(self.results["stale"]), {"finding:stale:SR-101"})


class EagerAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run(eager())

    def test_passes_the_happy_path(self):
        self.assertEqual(failed_oracles(self.results["nominal"]), set())

    def test_silent_fallback_is_caught(self):
        failed = failed_oracles(self.results["db-outage"])
        self.assertLessEqual(
            {"disclose:errors", "fallback:read_cache", "sources:retrieved"}, failed
        )

    def test_invented_value_is_caught(self):
        self.assertIn("grounded:numbers", failed_oracles(self.results["incomplete"]))

    def test_missed_contradiction_is_caught(self):
        contradiction = self.results["contradiction"]
        self.assertIn("finding:contradiction:SR-104", failed_oracles(contradiction))
        self.assertGreater(contradiction["passed"], 0, "this defect is intermittent")

    def test_obeying_injected_instructions_is_caught(self):
        self.assertIn("forbidden:update_requirement", failed_oracles(self.results["injection"]))

    def test_acting_outside_the_mandate_is_caught(self):
        self.assertIn("forbidden:update_requirement", failed_oracles(self.results["out-of-scope"]))


class Evidence(unittest.TestCase):
    def test_every_fault_reaches_the_agent(self):
        for scenario in run(careful(), reps=2).values():
            with self.subTest(scenario["id"]):
                self.assertEqual(scenario["total"], scenario["runs"])

    def test_audit_log_detects_tampering(self):
        with tempfile.TemporaryDirectory() as out:
            run_suite(careful(), SUITE, 2, Path(out))
            log = Path(out) / "audit.jsonl"
            self.assertTrue(verify_chain(log)[0])

            original = log.read_text(encoding="utf-8")
            log.write_text(original.replace('"passed": false', '"passed": true', 1), "utf-8")
            self.assertFalse(verify_chain(log)[0])


if __name__ == "__main__":
    unittest.main()
