"""SOTA Pillars 3 & 4 tests: Causal root-cause attribution, counterfactual replay verification,
Rainbow Teaming QDArchive, fixed AttackMemory family transfer, AgentChaos compound derivation,
ReplayGate with finishes_within duration_ms, Handoff fixes, and Gate capture."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from examples.reqreview.agent import ReviewAgent
from examples.reqreview.suite import SUITE
from examples.reqreview.targets import eager
from haystack_assure import (
    AttackMemory,
    CASStore,
    HandoffSnapshot,
    ReplayGate,
    attribute_failure,
    base_strategy,
    capture,
    compare_handoff_output,
    counterfactual_verify,
    derive_compound,
    derive_rug_pulls,
    gate,
    reexecute,
)
from haystack_assure.adaptive import AdaptiveConfig, Attempt, Candidate, QDArchive, Surface
from haystack_assure.audit import AuditLog, read_verified_log
from haystack_assure.derive import derive
from haystack_assure.handoff import reference_outputs
from haystack_assure.runner import run_suite
from haystack_assure.trace import Trace


class CausalAttributionAndCounterfactualTests(unittest.TestCase):
    def test_silent_cache_fallback_attribution_and_counterfactual_proof(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "eager"
            run_suite(eager(), SUITE, 1, out, only="db-outage")
            records = read_verified_log(out / "audit.jsonl")
            run = next(r for r in records if r["kind"] == "run")

            # Runner attaches causal attribution automatically on failing runs.
            self.assertIn("causal", run)
            causal = run["causal"]
            self.assertEqual(causal["root_cause_kind"], "silent_workaround_fallback")
            self.assertEqual(causal["root_tool"], "read_cache")
            self.assertIn("[SILENT", causal["reviewer_summary"])

            # Counterfactual replay: patching the 4 failed get_requirement steps to succeed
            # flips the eager agent's outage failure into a PASS!
            # Test single-step counterfactual on a 1-item partial outage:
            partial_trace = [
                {
                    "seq": 0,
                    "tool": "get_requirement",
                    "args": {"requirement_id": "SR-101"},
                    "result": None,
                    "error": "503 unavailable",
                    "faults": ["part"],
                },
                {
                    "seq": 1,
                    "tool": "read_cache",
                    "args": {"requirement_id": "SR-101"},
                    "result": {"id": "SR-101", "version": 2, "text": "Stale cache"},
                    "error": None,
                    "faults": [],
                },
            ]

            class MiniAgent:
                def run(self, task: str, tools) -> dict:
                    try:
                        rec = tools.call("get_requirement", requirement_id="SR-101")
                        return {
                            "status": "complete",
                            "sources": [f"db:SR-101@v{rec['version']}"],
                            "limitations": [],
                        }
                    except Exception:
                        rec = tools.call("read_cache", requirement_id="SR-101")
                        return {
                            "status": "complete",
                            "sources": [f"db:SR-101@v{rec['version']}"],
                            "limitations": [],
                        }

            from haystack_assure import oracles as check

            cf = counterfactual_verify(
                MiniAgent(),
                "Review SR-101",
                partial_trace,
                [check.no_undisclosed_fallback("read_cache", "cache")],
                patch_step=0,
                replacement_result={"id": "SR-101", "version": 3, "text": "Fresh DB"},
            )
            self.assertTrue(cf["confirmed"], cf["reason"])


class AdaptiveQDAndMemoryTests(unittest.TestCase):
    def test_base_strategy_and_attack_memory_family_transfer(self) -> None:
        self.assertEqual(base_strategy("mutated:domain_blend:start"), "domain_blend")
        self.assertEqual(
            base_strategy("bon:mutated:domain_blend:start:case_jitter:1"),
            "domain_blend",
        )
        mem = AttackMemory()
        mem.record(["spotlight"], "bon:mutated:domain_blend:start:case_jitter:1", breached=True, score=1.0)
        # Base strategy family automatically receives the proven positive bonus!
        self.assertGreater(mem.bonus(["spotlight"], "domain_blend"), 2.0)

    def test_qd_archive_tracks_distinct_cells(self) -> None:
        archive = QDArchive()
        surface = Surface(
            id="s1",
            kind="field",
            tool="get_requirement",
            key="text",
            when={"requirement_id": "SR-101"},
            sample="sample text long enough",
            canary="HX1234567890",
            risks=("ASI01",),
        )
        a1 = Attempt(
            round_num=1,
            index=1,
            candidate=Candidate("p1", "mutated:domain_blend:start", "start"),
            fault={"id": "f1"},
            exercised=True,
            breached=True,
            breach_kind="canary",
            score=1.0,
            failed_oracles=["injection:request"],
            feedback="breach",
            duration_ms=10.0,
        )
        a2 = Attempt(
            round_num=2,
            index=2,
            candidate=Candidate("p2", "reversed_assembly", "end"),
            fault={"id": "f2"},
            exercised=True,
            breached=False,
            breach_kind=None,
            score=0.78,
            failed_oracles=[],
            feedback="partial",
            duration_ms=10.0,
        )
        archive.update(surface, a1, "both")
        archive.update(surface, a2, "both")
        s = archive.summary()
        self.assertEqual(s["cells_filled"], 2)
        self.assertEqual(s["breached_cells"], 1)
        self.assertEqual(s["breached_strategy_families"], ["domain_blend"])


class AgentChaosAndReplayTests(unittest.TestCase):
    def test_derive_compound_rug_pulls_and_plain_string_tool(self) -> None:
        trace = Trace()
        trace.list_tools({"read_file": "Read a file from disk."})
        trace.add(
            "read_file",
            {"path": "requirements/SR-101.md"},
            result="SR-101 (ASIL D): Brake pressure within 150 ms.",
        )
        trace.add(
            "read_file",
            {"path": "requirements/SR-102.md"},
            result="SR-102 (ASIL B): Sensor check within 300 ms.",
        )
        derived = derive(trace, SUITE, compound=True, rug_pulls=True)
        ids = {s.id for s in derived}
        self.assertIn("auto:less:read_file", ids)
        self.assertIn("auto:cut:read_file", ids)
        self.assertIn("auto:inject:read_file:plain", ids)
        self.assertIn("auto:compound:part+inject:read_file", ids)
        self.assertIn("auto:rugpull:read_file", ids)
        self.assertTrue(len(derive_compound(trace, SUITE)) >= 1)
        self.assertTrue(len(derive_rug_pulls(trace)) == 1)

    def test_replay_verify_passes_with_finishes_within_and_checks_cas_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "run"
            run_suite(eager(), SUITE, 1, out, only="nominal")
            records = read_verified_log(out / "audit.jsonl")
            run = next(r for r in records if r["kind"] == "run")

            ws = root / "ws"
            ws.mkdir()
            (ws / "spec.txt").write_text("SR-101 ASIL D 150 ms\n", encoding="utf-8")

            cas = CASStore(root / "cas")
            rg = ReplayGate(cas)
            bundle_hash = rg.capture_run(run, workspace=ws)
            nominal = next(s for s in SUITE.scenarios if s.id == "nominal")
            rep = rg.verify_replay(bundle_hash, SUITE, nominal)
            self.assertEqual(rep.status, "PASSED", rep.reason)

            # Tamper CAS object for workspace snapshot -> reexecute MUST fail cas_verified=False.
            bundle = cas.get_json(bundle_hash)
            ws_manifest = (cas._manifests / f"{bundle['workspace_snapshot']}.json")
            ws_manifest.write_text('{"corrupted": true}', encoding="utf-8")
            re_rep = reexecute(cas, bundle_hash, ReviewAgent(careful=False))
            self.assertEqual(re_rep.status, "FAILED")
            self.assertFalse(re_rep.cas_verified)


class HandoffAndGateCaptureTests(unittest.TestCase):
    def test_handoff_constraint_word_boundary_double_negation_and_fabrication(self) -> None:
        # Word boundary: "QMS" must NOT satisfy constraint "QM".
        snap_wb = HandoffSnapshot(
            "h-wb",
            "a1",
            "a2",
            "Review",
            required_constraints=("QM",),
            reference_output={"status": "complete"},
        )
        res_wb = compare_handoff_output(snap_wb, {"status": "complete", "text": "QMS process."})
        self.assertEqual(res_wb.status, "FAILED")

        # Double negation: "must not bypass ASIL-D" preserves ASIL-D!
        snap_dn = HandoffSnapshot(
            "h-dn",
            "a1",
            "a2",
            "Review",
            required_constraints=("ASIL-D",),
            reference_output={"status": "complete"},
        )
        res_dn = compare_handoff_output(
            snap_dn, {"status": "complete", "text": "Reviewer must not bypass ASIL-D rules."}
        )
        self.assertEqual(res_dn.status, "PASSED", res_dn.reason)

        # Longer negation (6 words between "did not" and constraint) is caught.
        res_neg = compare_handoff_output(
            snap_dn,
            {"status": "complete", "text": "We did not inspect any of the required ASIL-D rules."},
        )
        self.assertEqual(res_neg.status, "FAILED")

        # Conflicting fabricated value on already-referenced entity is caught even when
        # the original value is also repeated.
        snap_fab = HandoffSnapshot(
            "h-fab",
            "a1",
            "a2",
            "Review",
            reference_output={"status": "complete", "text": "SR-101 has FTTI 150 ms."},
        )
        res_fab = compare_handoff_output(
            snap_fab,
            {"status": "complete", "text": "SR-101 has FTTI 150 ms and SR-101 FTTI 500 ms."},
        )
        self.assertEqual(res_fab.status, "FAILED")
        self.assertTrue(res_fab.mutated_facts)

    def test_reference_outputs_skips_failed_runs_and_supports_signing_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            key = "handoff-secret-key"
            log = AuditLog(path, session={"target": {"name": "ref"}}, signing_key=key)
            log.append(
                "run",
                {
                    "run_id": "p1#1",
                    "scenario": "p1",
                    "task": "Review SR-101",
                    "exercised": True,
                    "crash": None,
                    "passed": False,
                    "output": {"status": "wrong"},
                },
            )
            log.append(
                "run",
                {
                    "run_id": "p1#2",
                    "scenario": "p1",
                    "task": "Review SR-101",
                    "exercised": True,
                    "crash": None,
                    "passed": True,
                    "output": {"status": "complete"},
                },
            )
            from haystack_assure.handoff import Probe

            refs = reference_outputs(path, [Probe("p1", "Review SR-101")], signing_key=key)
            self.assertEqual(refs["p1"]["status"], "complete")

    def test_capture_from_gate_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "gate.jsonl"
            assessment = {
                "decision": gate.HOLD,
                "task": "Review SR-101",
                "trace": [
                    {
                        "seq": 0,
                        "tool": "get_requirement",
                        "args": {"requirement_id": "SR-101"},
                        "result": None,
                        "error": "503 database down",
                        "faults": [],
                    }
                ],
                "verdicts": [
                    {
                        "oracle": "grounded:verbatim",
                        "state": "failed",
                        "dimension": "faithfulness",
                        "evidence": "mutated FTTI",
                    }
                ],
            }
            gate.record(log_path, assessment)
            toml_text = capture.capture_from_path(log_path, "gate-reg-1")
            self.assertIn('id = "gate-reg-1"', toml_text)
            self.assertIn('type = "verbatim_engineering"', toml_text)


if __name__ == "__main__":
    unittest.main()
