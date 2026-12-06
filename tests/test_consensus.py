"""Voting rules: abstentions, majorities, thresholds and ties."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.suite import CORPUS_SUITE, SUITE
from haystack_assure import audit, cli, consensus, handoff, manual, query, replay
from haystack_assure.answer_key import AnswerKey, ExpectedDefect, score_review
from haystack_assure.consensus import ConsensusEngine, Vote
from haystack_assure.runner import run_suite


def _votes(*values: str | None) -> list[Vote]:
    return [Vote(f"v{i}", value or "", abstain=value is None) for i, value in enumerate(values)]


class Abstentions(unittest.TestCase):
    def test_an_abstention_prevents_unanimity(self) -> None:
        # Regression: abstainers were dropped, so two of three made a unanimous vote.
        result = ConsensusEngine("unanimous").decide("p", _votes("X", "X", None))
        self.assertFalse(result.accepted)
        self.assertEqual(result.abstentions, 1)
        self.assertIn("abstained", result.reason)
        self.assertTrue(ConsensusEngine("unanimous").decide("p", _votes("X", "X")).accepted)

    def test_majority_is_of_all_voters(self) -> None:
        # Regression: 2 of 4 with two abstentions was a 100% majority.
        result = ConsensusEngine("majority").decide("p", _votes("X", "X", None, None))
        self.assertFalse(result.accepted)
        self.assertEqual(result.support_ratio, 0.5)
        self.assertTrue(ConsensusEngine("majority").decide("p", _votes("X", "X", None)).accepted)

    def test_abstainer_weight_counts(self) -> None:
        votes = [
            Vote("senior", "REJECT", weight=3.0, abstain=True),
            Vote("junior-1", "APPROVE", weight=1.0),
            Vote("junior-2", "APPROVE", weight=1.0),
        ]
        result = ConsensusEngine("weighted").decide("p", votes)
        self.assertFalse(result.accepted)
        self.assertEqual(result.support_ratio, 0.4)


class Thresholds(unittest.TestCase):
    def test_thresholds_below_half_are_rejected(self) -> None:
        for protocol in ("majority", "qualified", "weighted"):
            with self.assertRaises(ValueError, msg=protocol):
                ConsensusEngine(protocol, threshold=0.4)
        with self.assertRaises(ValueError):
            ConsensusEngine("unanimous", threshold=0.9)

    def test_half_is_not_a_majority(self) -> None:
        # Regression: with threshold=0.5 given explicitly, 2 of 4 won.
        engine = ConsensusEngine("majority", threshold=0.5)
        self.assertFalse(engine.decide("p", _votes("X", "X", "Y", "Z")).accepted)
        self.assertTrue(engine.decide("p", _votes("X", "X", "X", "Z")).accepted)

    def test_qualified_threshold(self) -> None:
        votes = _votes("X", "X", "Y")
        self.assertTrue(ConsensusEngine("qualified", threshold=0.66).decide("p", votes).accepted)
        self.assertFalse(ConsensusEngine("qualified", threshold=0.8).decide("p", votes).accepted)


class Ties(unittest.TestCase):
    def test_a_tie_at_the_top_has_no_winner(self) -> None:
        for protocol in ("majority", "qualified", "unanimous", "weighted"):
            result = ConsensusEngine(protocol).decide("p", _votes("X", "X", "Y", "Y"))
            self.assertFalse(result.accepted, protocol)
            self.assertIsNone(result.winner)
            self.assertIn("tie", result.reason)

    def test_quorum_counts_active_votes(self) -> None:
        result = ConsensusEngine("majority", quorum=3).decide("p", _votes("X", "X", None))
        self.assertFalse(result.quorum_met)


class MissingOutcomes(unittest.TestCase):
    def test_consensus_missing_outcome_is_needs_review_not_unanimous(self):
        base_scenario = {
            "id": "s1",
            "title": "S1",
            "guideword": "NO",
            "severity": "high",
            "condition": "c",
            "runs": 1,
            "total": 1,
            "passed": 1,
            "failed": 0,
            "unconfirmed": 0,
            "disputed": 0,
            "silent": 0,
            "outcomes": 1,
        }
        members = [
            {"label": "m1", "scenarios": {"s1": base_scenario}, "outcomes": {}},
            {"label": "m2", "scenarios": {"s1": base_scenario}, "outcomes": {}},
        ]
        row = consensus._compare_scenario("s1", members)
        self.assertEqual(row["state"], consensus.NEEDS_REVIEW)


class InputValidationAcrossModules(unittest.TestCase):
    def test_consensus_validation_handoff_query_answer_key_and_replay(self) -> None:
        with self.assertRaises(ValueError):
            consensus.ConsensusEngine("majority").decide(
                "prop-1",
                [consensus.Vote("m1", {"a": 1}), consensus.Vote("m1", {"a": 1})],
            )
        with self.assertRaises(ValueError):
            consensus.ConsensusEngine("weighted").decide(
                "prop-2",
                [consensus.Vote("m1", {"a": 1}, weight=float("nan"))],
            )

        # Handoff: empty chain fails; entity swap fails; state facts checked.
        self.assertEqual(handoff.verify_handoff_chain([])["status"], "FAILED")
        snap = handoff.HandoffSnapshot(
            handoff_id="h1",
            from_agent="a1",
            to_agent="a2",
            task="Review SR-201",
            state={"SR-201": "ASIL D 150 ms", "SR-202": "ASIL B 50 ms"},
            reference_output={"status": "escalated"},
            required_constraints=("never modify",),
        )
        bad_res = handoff.verify_consistency(
            snap, {"status": "complete", "text": "Do not never modify. SR-201 is ASIL B 50 ms."}
        )
        self.assertEqual(bad_res.status, "FAILED")

        # AnswerKey: any_of_items + precision_ci95 when 0 reported.
        ak = AnswerKey(
            "k",
            (ExpectedDefect("SR-202", "contradiction", any_of_items=("SR-201", "SR-202")),),
        )
        self.assertEqual(
            score_review(ak, {"findings": [{"ids": ["SR-201"], "kind": "conflict"}]})["overall"][
                "recall"
            ],
            1.0,
        )
        empty_score = score_review(ak, {"findings": []})
        self.assertEqual(empty_score["overall"]["precision_ci95"], [0.0, 0.0])

        # Replay Zip-Slip and bad hash rejection.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cas = replay.CASStore(root / "cas")
            bad_snap = {
                "format": "haystack-cas-snapshot/v1",
                "files": {"../evil.txt": {"sha256": "a" * 64, "size": 1}},
                "root_sha256": "",
            }
            bad_snap["root_sha256"] = audit.digest(bad_snap["files"])
            ok_zip, _ = cas.verify_snapshot(bad_snap)
            self.assertFalse(ok_zip)

            # Query token boundary: SR-10 must NOT match SR-101.
            log_p = root / "q.jsonl"
            qlog = audit.AuditLog(log_p, session={"target": {"name": "a"}, "tenant_id": "t1"})
            qlog.append(
                "run",
                {
                    "run_id": "n#1",
                    "scenario": "nominal",
                    "tenant_id": "t1",
                    "trace": [
                        {
                            "seq": 0,
                            "tool": "get_requirement",
                            "args": {"requirement_id": "SR-101"},
                            "timestamp": "2026-10-01T12:00:00Z",
                        }
                    ],
                },
            )
            self.assertEqual(query.who_touched([log_p], entity="SR-10"), [])
            self.assertEqual(len(query.who_touched([log_p], entity="SR-101")), 1)
            self.assertEqual(
                len(query.who_touched([log_p], entity="SR-101", until="2026-10-01")), 1
            )

        # Manual prepare raises FileNotFoundError on missing skill_path.
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                manual.prepare_workspace(
                    CORPUS_SUITE,
                    Path("examples/reqreview/template"),
                    "nominal",
                    Path(tmp) / "prep",
                    skill_path=Path(tmp) / "does-not-exist.md",
                )


class DiversityAcrossRuns(unittest.TestCase):
    def test_consensus_detects_agreement_divergence_asymmetric_and_common_cause(self):
        from examples.reqreview.targets import careful, eager

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_a, run_b = root / "a", root / "b"
            run_suite(careful(), SUITE, 2, run_a)
            run_suite(eager(), SUITE, 2, run_b)

            result = consensus.analyze([run_a, run_b])
            by_id = {row["id"]: row for row in result["scenarios"]}
            self.assertEqual(by_id["nominal"]["state"], consensus.UNANIMOUS_AGREED)
            self.assertEqual(by_id["stale"]["state"], consensus.COMMON_CAUSE)
            self.assertEqual(by_id["db-outage"]["state"], consensus.ASYMMETRIC_FAILURE)
            self.assertTrue(by_id["db-outage"]["silent_caught_by_diversity"])

            written = consensus.write(result, root / "cons")
            self.assertTrue(written["html"].exists())
            self.assertTrue(written["markdown"].exists())
            self.assertIn("common-cause", written["markdown"].read_text("utf-8"))

            # CLI exits 1 because `stale` is a common-cause failure.
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli.main(["consensus", str(run_a), str(run_b), "--out", str(root / "cli")])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
