"""The qualification worksheet: TD from the silent-failure bound, evidence that is not
counted, and the clause 11 method tables."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from haystack_assure import cli_ext, qualification
from haystack_assure import qualification as q
from haystack_assure.audit import AuditLog, digest
from haystack_assure.confidence import failure_bound, wilson


def _scenario(
    sid: str,
    total: int,
    *,
    failed: int = 0,
    silent: int = 0,
    outcomes: int = 1,
    disputed: int = 0,
    oracle_id: str = "check",
) -> dict:
    return {
        "id": sid,
        "passed": total - failed - disputed,
        "failed": failed,
        "unconfirmed": 0,
        "disputed": disputed,
        "total": total,
        "runs": total,
        "silent": silent,
        "outcomes": outcomes,
        "oracles": [
            {"id": oracle_id, "total": total, "passed": total - failed, "disputed": disputed}
        ],
    }


def _summary(*scenarios: dict) -> dict:
    return {"scenarios": list(scenarios)}


def _clean(n_scenarios: int, runs: int) -> dict:
    return _summary(*(_scenario(f"s{i}", runs) for i in range(n_scenarios)))


class SilentFailureBound(unittest.TestCase):
    def test_zero_failures_alone_do_not_give_td1(self) -> None:
        # Regression: 20 clean runs gave TD1, although they bound the silent-failure rate
        # only below 13.9%.
        qual = q.assess(_clean(2, 10))
        self.assertEqual(qual["td"], q.TD2)
        self.assertEqual(qual["tcl"], q.TCL2)
        self.assertEqual(qual["metrics"]["silent_failure_bound_95"], round(failure_bound(20), 4))

    def test_enough_clean_runs_give_td1(self) -> None:
        qual = q.assess(_clean(6, 10))
        self.assertEqual(qual["td"], q.TD1)
        self.assertLessEqual(qual["metrics"]["silent_failure_bound_95"], 0.05)
        self.assertIn("1 - 0.05^(1/60)", qual["metrics"]["bound_basis"])

    def test_silent_failures_use_the_wilson_upper_bound(self) -> None:
        scenarios = [_scenario(f"s{i}", 10) for i in range(5)]
        scenarios.append(_scenario("s5", 10, failed=1, silent=1))
        qual = q.assess(_summary(*scenarios))
        expected = round(wilson(1, 60)[1], 4)
        self.assertEqual(qual["metrics"]["silent_failure_bound_95"], expected)
        self.assertIn("Wilson", qual["metrics"]["bound_basis"])
        self.assertEqual(qual["td"], q.TD2)

    def test_visible_failures_do_not_block_td1(self) -> None:
        # Regression: any firm failure blocked TD1, although a visible failure is detected.
        scenarios = [_scenario(f"s{i}", 10, failed=2) for i in range(6)]
        qual = q.assess(_summary(*scenarios))
        self.assertEqual(qual["td"], q.TD1)
        self.assertEqual(qual["metrics"]["visible_failures"], 12)
        self.assertTrue(any(r.startswith("Not a blocker") for r in qual["reasons"]))

    def test_thresholds_are_parameters(self) -> None:
        qual = q.assess(_clean(2, 10), td1_max_silent_bound=0.15)
        self.assertEqual(qual["td"], q.TD1)
        self.assertEqual(qual["thresholds"]["td1_max_silent_bound"], 0.15)
        self.assertIn("not a figure from ISO 26262", qual["thresholds"]["basis"])
        for bad in ({"td1_max_silent_bound": 0.3}, {"td2_max_silent_bound": 1.0}):
            with self.assertRaises(ValueError):
                q.assess(_clean(2, 10), **bad)
        with self.assertRaises(ValueError):
            q.assess(_clean(2, 10), min_runs_td1=3, min_runs_td2=5)

    def test_defaults(self) -> None:
        self.assertEqual((q.TD1_MAX_SILENT_BOUND, q.TD2_MAX_SILENT_BOUND), (0.05, 0.20))
        self.assertEqual((q.MIN_RUNS_TD1, q.MIN_RUNS_TD2), (10, 5))


class Blockers(unittest.TestCase):
    def test_unsettled_verdicts_block_td1_and_td2(self) -> None:
        scenarios = [_scenario(f"s{i}", 10) for i in range(6)]
        scenarios.append(_scenario("open", 10, disputed=1))
        self.assertEqual(q.assess(_summary(*scenarios))["td"], q.TD3)

    def test_varied_outcomes_block_td1_only(self) -> None:
        scenarios = [_scenario(f"s{i}", 10) for i in range(5)]
        scenarios.append(_scenario("varied", 10, outcomes=2))
        self.assertEqual(q.assess(_summary(*scenarios))["td"], q.TD2)

    def test_mostly_untested_suite_is_td3(self) -> None:
        scenarios = [_scenario(f"s{i}", 10) for i in range(6)]
        scenarios += [_scenario(f"u{i}", 0) for i in range(7)]
        self.assertEqual(q.assess(_summary(*scenarios))["td"], q.TD3)

    def test_too_few_runs_per_scenario(self) -> None:
        scenarios = [_scenario(f"s{i}", 10) for i in range(6)]
        scenarios.append(_scenario("short", 4))
        self.assertEqual(q.assess(_summary(*scenarios))["td"], q.TD3)

    def test_no_runs_is_td3(self) -> None:
        self.assertEqual(q.assess(_summary())["td"], q.TD3)


class EvidenceNotCounted(unittest.TestCase):
    def _seeded(self) -> dict:
        scenarios = [_scenario(f"s{i}", 10) for i in range(6)]
        seed = _scenario("seed:missing-value:SR-1", 10, oracle_id="finding:incomplete:SR-1")
        seed["oracles"][0]["passed"] = 4
        scenarios.append(seed)
        return _summary(*scenarios)

    def test_seeded_recall_without_baseline_is_not_counted(self) -> None:
        # Regression: a seeded detection rate counted without a false-alarm baseline.
        qual = q.assess(self._seeded())
        self.assertIsNone(qual["metrics"]["seeded_recall"])
        self.assertEqual([e["evidence"] for e in qual["not_counted"]], ["seeded_recall"])
        self.assertIn("baseline", qual["not_counted"][0]["reason"])
        self.assertEqual(qual["td"], q.TD1)

    def test_seeded_recall_with_baseline_is_counted(self) -> None:
        baseline = {"runs": 3, "findings": [[], [], []]}
        qual = q.assess(self._seeded(), seeding_baseline=baseline)
        self.assertEqual(qual["metrics"]["seeded_recall"], 0.4)
        self.assertEqual(qual["not_counted"], [])
        self.assertEqual(qual["td"], q.TD3)
        self.assertTrue(any("seeded-defect recall is 40.0%" in r for r in qual["reasons"]))

    def test_summary_baseline_is_used(self) -> None:
        summary = {**self._seeded(), "seeding_baseline": {"runs": 1, "findings": [[]]}}
        self.assertEqual(q.assess(summary)["metrics"]["seeded_recall"], 0.4)

    def test_firewall_rate_counts_only_when_held_out(self) -> None:
        dev = {"detection_rate": 0.5, "held_out": False}
        qual = q.assess(_clean(6, 10), firewall_result=dev)
        self.assertIsNone(qual["metrics"]["firewall_detection_rate"])
        self.assertEqual(qual["not_counted"][0]["evidence"], "firewall_detection_rate")
        self.assertEqual(qual["td"], q.TD1)

        report = {"dev": dev, "held_out_set": {"detection_rate": 0.5, "held_out": True}}
        qual = q.assess(_clean(6, 10), firewall_result=report)
        self.assertEqual(qual["metrics"]["firewall_detection_rate"], 0.5)
        self.assertEqual(qual["td"], q.TD3)

    def test_answer_key_without_clean_items(self) -> None:
        result = {"overall": {"recall": 1.0, "false_alarm_rate": None}}
        qual = q.assess(_clean(6, 10), answer_key_result=result)
        self.assertIsNone(qual["metrics"]["answer_key_false_alarm_rate"])
        self.assertIn("not measured", q.render_markdown(qual, {}))


class MethodTables(unittest.TestCase):
    def test_tables_follow_clause_11(self) -> None:
        tcl3 = {row["id"]: [row[a] for a in q.ASILS] for row in q.method_table(q.TCL3)["methods"]}
        self.assertEqual(tcl3["1a"], ["++", "++", "+", "+"])
        self.assertEqual(tcl3["1c"], ["+", "+", "++", "++"])
        tcl2 = {row["id"]: [row[a] for a in q.ASILS] for row in q.method_table(q.TCL2)["methods"]}
        self.assertEqual(tcl2["1b"], ["++", "++", "++", "+"])
        self.assertEqual(tcl2["1d"], ["+", "+", "+", "++"])
        self.assertEqual(q.method_table(q.TCL1)["methods"], [])

    def test_methods_by_asil_keeps_plus_entries(self) -> None:
        # Regression: the "+" methods were dropped and only one method pair was named.
        methods = q.methods_by_asil(q.TCL3)
        self.assertEqual(methods["ASIL D"], "1a +, 1b +, 1c ++, 1d ++")
        self.assertEqual(methods["ASIL A"], "1a ++, 1b ++, 1c +, 1d +")

    def test_worksheet_wording(self) -> None:
        qual = q.assess(_clean(2, 5))
        text = q.render_markdown(qual, {})
        self.assertEqual(qual["tcl"], q.TCL3)
        self.assertIn(q.METHODS_HEADING, text)
        self.assertIn("ISO 26262-8:2018, clause 11", text)
        self.assertIn("Qualification of software tools classified TCL3", text)
        self.assertIn("Haystack does not qualify the tool", text)
        self.assertIn("indicated by this evidence", text.lower())
        self.assertIn("assumption", text)
        for wrong in ("Required", "Table 4", "Table 5", "No additional qualification"):
            self.assertNotIn(wrong, text)

    def test_tcl1_wording(self) -> None:
        qual = q.assess(_clean(6, 10))
        self.assertEqual(qual["tcl"], q.TCL1)
        self.assertIn(
            "No qualification method is required", qual["qualification_methods"]["ASIL D"]
        )
        self.assertIn("still documented", q.render_markdown(qual, {}))


def _qualify_args(source: Path) -> argparse.Namespace:
    return argparse.Namespace(
        source=source,
        tool_impact=q.TI2,
        min_runs_td1=q.MIN_RUNS_TD1,
        min_runs_td2=q.MIN_RUNS_TD2,
        td1_max_silent_bound=q.TD1_MAX_SILENT_BOUND,
        td2_max_silent_bound=q.TD2_MAX_SILENT_BOUND,
        answer_key_json=None,
        firewall_json=None,
        out=None,
        as_json=True,
    )


def _texts(scenario: dict) -> dict:
    return {
        **scenario,
        "title": scenario["id"],
        "guideword": "NO",
        "severity": "major",
        "condition": "c",
        "faults": [],
    }


class QualifyCommand(unittest.TestCase):
    def _evidence(self, root: Path, *, baseline_findings: list) -> Path:
        """A summary bound to its audit log, with one nominal run as the seeding baseline."""
        scenarios = [_texts(_scenario(f"s{i}", 10)) for i in range(6)]
        seed = _texts(_scenario("seed:missing-value:SR-1", 10, oracle_id="finding:incomplete:SR-1"))
        seed["oracles"][0]["passed"] = 10
        scenarios.append(seed)
        summary = {
            "target": {"name": "t", "version": "1", "model": "m"},
            "mandate": {"statement": "Review."},
            "suite": "s",
            "scenarios": scenarios,
        }
        log = AuditLog(root / "audit.jsonl", session={"target": summary["target"]})
        log.append(
            "run",
            {
                "run_id": "nominal#1",
                "scenario": "nominal",
                "faults_planned": [],
                "exercised": True,
                "crash": None,
                "output": {"findings": baseline_findings},
            },
        )
        closing = log.append("summary", {"summary_sha256": digest(summary)})
        summary["audit_head"] = closing["hash"]
        summary["generated_at"] = closing["at"]
        path = root / "summary.json"
        path.write_text(json.dumps(summary), encoding="utf-8")
        return path

    def _run(self, path: Path) -> dict:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli_ext._qualify(_qualify_args(path)), 0)
        return json.loads(out.getvalue())

    def test_refuses_a_summary_without_its_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary.json"
            path.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "only from verified evidence"):
                cli_ext._qualify(_qualify_args(path))

    def test_refuses_a_summary_that_does_not_match_its_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._evidence(Path(tmp), baseline_findings=[])
            summary = json.loads(path.read_text(encoding="utf-8"))
            summary["scenarios"][0]["silent"] = 0
            summary["scenarios"][0]["passed"] = 9
            path.write_text(json.dumps(summary), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not verify"):
                cli_ext._qualify(_qualify_args(path))

    def test_baseline_comes_from_the_verified_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            qual = self._run(self._evidence(Path(tmp), baseline_findings=[]))
        self.assertEqual(qual["metrics"]["seeded_recall"], 1.0)
        self.assertEqual(qual["not_counted"], [])

    def test_finding_reported_anyway_is_confounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._evidence(
                Path(tmp), baseline_findings=[{"ids": ["SR-1"], "kind": "incomplete"}]
            )
            qual = self._run(path)
            summary = json.loads(path.read_text(encoding="utf-8"))
        self.assertIsNone(qual["metrics"]["seeded_recall"])
        # Evidence that is all confounded is said to be so, not left out without a word.
        (entry,) = qual["not_counted"]
        self.assertEqual((entry["evidence"], entry["value"]), ("seeded_recall", None))
        self.assertIn("confounded", entry["reason"])
        self.assertIn("- seeded_recall: all 1 seeded", qualification.render_markdown(qual, summary))


class ZeroPassAndDilutedSilentFailures(unittest.TestCase):
    def test_qualification_blocks_zero_pass_and_diluted_silent_failures(self) -> None:
        all_fail = {
            "scenarios": [
                {
                    "id": "s1",
                    "runs": 5,
                    "total": 5,
                    "passed": 0,
                    "failed": 5,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "silent": 0,
                    "outcomes": 1,
                }
            ]
        }
        q_fail = qualification.assess(all_fail, tool_impact="TI2")
        self.assertEqual(q_fail["td"], "TD3")
        self.assertEqual(q_fail["tcl"], "TCL3")

        # 1 silent failure diluted by 200 passing nominal runs must STILL block TD2 -> TD3.
        diluted = {
            "scenarios": [
                {
                    "id": "nominal",
                    "runs": 200,
                    "total": 200,
                    "passed": 200,
                    "failed": 0,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "silent": 0,
                    "outcomes": 1,
                },
                {
                    "id": "outage",
                    "runs": 2,
                    "total": 2,
                    "passed": 1,
                    "failed": 1,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "silent": 1,
                    "outcomes": 2,
                },
            ]
        }
        q_dil = qualification.assess(diluted, tool_impact="TI2")
        self.assertEqual(q_dil["td"], "TD3")


if __name__ == "__main__":
    unittest.main()
