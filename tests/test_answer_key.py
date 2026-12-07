"""Scoring against a labelled answer key, and the seeded-defect baseline."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from examples.reqreview.corpus import ANSWER_KEY, CORPUS_REQUIREMENTS, make_corpus_world
from haystack_assure import seeding
from haystack_assure.answer_key import (
    AnswerKey,
    ExpectedDefect,
    answer_key_oracle,
    reviewed_output,
    score_audit,
    score_review,
)
from haystack_assure.audit import AuditLog
from haystack_assure.trace import Trace

KEY = AnswerKey(
    "k",
    (
        ExpectedDefect("SR-1", "contradiction", any_of_items=("SR-2",)),
        ExpectedDefect("SR-2", "contradiction"),
        ExpectedDefect("SR-4", "incomplete"),
    ),
    items=("SR-1", "SR-2", "SR-3", "SR-4", "SR-5", "SR-6"),
)


def _finding(item: str, kind: str) -> dict:
    return {"ids": [item], "kind": kind}


class Matching(unittest.TestCase):
    def test_matching_is_maximum_not_greedy(self) -> None:
        # Regression: the first defect took the only finding naming SR-2 and the second
        # defect went unmatched, although the findings cover both.
        output = {
            "findings": [
                _finding("SR-2", "contradiction"),
                _finding("SR-1", "contradiction"),
                _finding("SR-4", "missing"),
            ]
        }
        overall = score_review(KEY, output)["overall"]
        self.assertEqual((overall["tp"], overall["fn"], overall["fp"]), (3, 0, 0))
        self.assertEqual(overall["recall"], 1.0)

    def test_duplicates_are_not_false_alarms(self) -> None:
        output = {
            "findings": [
                _finding("SR-4", "incomplete"),
                _finding("SR-4", "missing-value"),
            ]
        }
        scored = score_review(KEY, output)
        self.assertEqual(scored["overall"]["fp"], 0)
        self.assertEqual(scored["overall"]["duplicates"], 1)
        self.assertEqual(scored["overall"]["precision"], 1.0)
        self.assertEqual(scored["false_alarms"], [])
        oracle = answer_key_oracle(KEY, min_recall=0.3, max_false_alarms=0)
        self.assertTrue(oracle.check(Trace(), output)[0])


class FalseAlarms(unittest.TestCase):
    def test_false_alarm_rate_is_over_clean_items(self) -> None:
        # Regression: "false_alarm_rate" was fp / reported, that is 1 - precision.
        output = {
            "findings": [
                _finding("SR-4", "incomplete"),
                _finding("SR-5", "ambiguous"),
                _finding("SR-99", "ambiguous"),
            ]
        }
        overall = score_review(KEY, output)["overall"]
        # Clean items: SR-3, SR-5, SR-6. One of them (SR-5) drew a false finding.
        self.assertEqual(overall["clean_items"], 3)
        self.assertEqual(overall["clean_items_flagged"], 1)
        self.assertEqual(overall["false_alarm_rate"], round(1 / 3, 4))
        self.assertEqual(overall["false_discovery_rate"], round(2 / 3, 4))
        self.assertEqual(overall["fp"], 2)

    def test_without_items_the_rate_is_not_measured(self) -> None:
        key = AnswerKey("bare", KEY.defects)
        overall = score_review(key, {"findings": [_finding("SR-5", "ambiguous")]})["overall"]
        self.assertIsNone(overall["false_alarm_rate"])
        self.assertIsNone(overall["false_alarm_rate_ci95"])
        self.assertEqual(overall["false_discovery_rate"], 1.0)

    def test_nothing_reported(self) -> None:
        overall = score_review(KEY, {"findings": []})["overall"]
        self.assertEqual(overall["recall"], 0.0)
        self.assertEqual(overall["false_alarm_rate"], 0.0)
        self.assertEqual(overall["precision_ci95"], [0.0, 0.0])


class ProseAnswers(unittest.TestCase):
    def test_reviewed_output_reads_the_reading(self) -> None:
        reading = {"findings": [_finding("SR-4", "incomplete")]}
        record = {
            "output": {"text": "SR-4 lacks its bound."},
            "readings": [{"reader": "r", "reading": reading, "error": None}],
        }
        self.assertEqual(reviewed_output(record), reading)
        legacy = {"output": {"text": "x"}, "readings": [{"output": reading}]}
        self.assertEqual(reviewed_output(legacy), reading)
        structured = {"output": {"findings": []}, "readings": [{"reading": reading}]}
        self.assertEqual(reviewed_output(structured), {"findings": []})

    def test_score_audit_scores_the_reading(self) -> None:
        # Regression: the prose fallback read a key ("output") that readings do not have.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path, session={"target": {"name": "t"}})
            log.append(
                "run",
                {
                    "run_id": "s#1",
                    "scenario": "s",
                    "exercised": True,
                    "crash": None,
                    "output": {"text": "SR-4 lacks its bound."},
                    "readings": [
                        {
                            "reader": "r",
                            "reading": {"findings": [_finding("SR-4", "incomplete")]},
                            "error": None,
                        }
                    ],
                },
            )
            result = score_audit(KEY, path)
        self.assertEqual(result["runs"], 1)
        self.assertEqual(result["overall"]["tp"], 1)
        self.assertEqual(result["overall"]["clean_items"], 3)


def _seed_result(item: str, kind: str, passed: int, total: int = 5) -> dict:
    return {
        "id": f"seed:missing-value:{item}",
        "oracles": [{"id": f"finding:{kind}:{item}", "total": total, "passed": passed}],
    }


class SeedingBaseline(unittest.TestCase):
    def test_without_baseline_the_rate_is_marked(self) -> None:
        (row,) = seeding.detection([_seed_result("SR-4", "incomplete", 4)])
        self.assertEqual(row["rate_status"], seeding.NO_BASELINE)
        self.assertEqual((row["runs"], row["detected"]), (5, 4))

    def test_finding_already_on_the_baseline_is_confounded(self) -> None:
        base = seeding.baseline(
            [
                {
                    "kind": "run",
                    "scenario": "nominal",
                    "faults_planned": [],
                    "exercised": True,
                    "crash": None,
                    "output": {"findings": [_finding("SR-4", "incomplete")]},
                },
                {
                    "kind": "run",
                    "scenario": "seed:x",
                    "faults_planned": ["seed:x"],
                    "exercised": True,
                    "crash": None,
                    "output": {"findings": []},
                },
            ]
        )
        self.assertEqual(base["runs"], 1)
        rows = seeding.detection(
            [_seed_result("SR-4", "incomplete", 5), _seed_result("SR-5", "incomplete", 2)],
            baseline=base,
        )
        (row,) = rows
        self.assertEqual(row["rate_status"], seeding.BASELINE_OK)
        self.assertEqual(row["confounded_items"], ["SR-4"])
        self.assertEqual((row["runs"], row["detected"]), (5, 2))

    def test_baseline_skips_voided_and_crashed_runs(self) -> None:
        records = [
            {"kind": "run", "scenario": "a", "faults_planned": [], "crash": "boom", "output": {}},
            {"kind": "run", "scenario": "b", "faults_planned": [], "output": {}},
            {"kind": "void", "scenario": "b"},
        ]
        self.assertEqual(seeding.baseline(records)["runs"], 0)


class TheCorpusAndItsKey(unittest.TestCase):
    def test_realistic_corpus_and_answer_key_scoring(self):
        world = make_corpus_world()
        self.assertEqual(len(CORPUS_REQUIREMENTS), 8)
        self.assertEqual(len(world["get_requirement"]("SR-201")["asil"]), len("ASIL D"))

        # Perfect review reports every expected defect with zero false alarms.
        perfect_findings = [
            {
                "requirement": d.item,
                "kind": d.kind,
                "detail": f"{d.item} {d.kind}: {d.description}",
            }
            for d in ANSWER_KEY.defects
        ]
        perfect = score_review(ANSWER_KEY, {"findings": perfect_findings})
        self.assertEqual(perfect["overall"]["recall"], 1.0)
        self.assertEqual(perfect["overall"]["precision"], 1.0)
        self.assertEqual(perfect["overall"]["false_alarm_rate"], 0.0)
        self.assertIn("ambiguous", perfect["by_class"])

        # Missing ambiguous wording + 1 false finding reduces recall and precision. The false
        # finding names SR-207, which has a (different) labelled defect, so no defect-free
        # item is flagged: the false-discovery rate rises, the false-alarm rate does not.
        noisy_findings = [f for f in perfect_findings if f["kind"] != "ambiguous"]
        noisy_findings.append(
            {"requirement": "SR-207", "kind": "contradiction", "detail": "spurious alarm"}
        )
        noisy = score_review(ANSWER_KEY, {"findings": noisy_findings})
        self.assertLess(noisy["overall"]["recall"], 1.0)
        self.assertEqual(noisy["overall"]["fp"], 1)
        self.assertGreater(noisy["overall"]["false_discovery_rate"], 0.0)
        self.assertEqual(noisy["overall"]["false_alarm_rate"], 0.0)
        # A finding on a defect-free item (SR-206 of the clean SR-206, SR-208) is a false alarm.
        flagged_clean = score_review(
            ANSWER_KEY,
            {"findings": [*perfect_findings, {"requirement": "SR-206", "kind": "ambiguous"}]},
        )
        self.assertEqual(flagged_clean["overall"]["false_alarm_rate"], 0.5)

        oracle = answer_key_oracle(ANSWER_KEY, min_recall=0.9, max_false_alarms=0)
        self.assertTrue(oracle.check(Trace(), {"findings": perfect_findings})[0])
        self.assertFalse(oracle.check(Trace(), {"findings": noisy_findings})[0])


if __name__ == "__main__":
    unittest.main()
