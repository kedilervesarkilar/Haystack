"""SOTA Pillars 5 & 6 tests: Anytime-valid e-values, BH FDR, overflow-safe Fisher,
ISO 26262-8 loophole closures, 4-axis reliability, HMAC anchor domain separation,
Eliminative GSN defeaters, Live Copilot MCP Harness, and 10/10 checklist verification."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.world import make_world
from haystack_assure import (
    TenantGuard,
    anytime_upper_bound,
    argument,
    benjamini_hochberg,
    checklist,
    compare,
    defeaters,
    e_value_null,
    manual,
    qualification,
)
from haystack_assure.audit import AuditLog, sign_head, verify_anchor, write_anchor
from haystack_assure.mcp.harness_server import HarnessSession, make_harness_tools


class StatisticalAndQualificationTests(unittest.TestCase):
    def test_anytime_valid_e_value_bounds_and_bh_fdr(self) -> None:
        # Under 0 failures in 60 runs, H0: p >= 0.15 is strongly rejected (e > 20).
        e_val = e_value_null(0, 60, 0.15)
        self.assertGreater(e_val, 20.0)
        b60 = anytime_upper_bound(0, 60, confidence=0.95)
        b10 = anytime_upper_bound(0, 10, confidence=0.95)
        self.assertGreater(b10, b60)
        self.assertLess(b60, 0.15)
        # Anytime-valid bound is strictly conservative (>= fixed-n Clopper-Pearson/rule-of-3).
        self.assertGreater(b60, 1.0 - 0.05 ** (1.0 / 60.0))

        # Benjamini-Hochberg preserves monotonicity and stays in [0, 1].
        adj = benjamini_hochberg([0.001, 0.04, 0.03, 0.50])
        self.assertEqual(len(adj), 4)
        self.assertTrue(all(0.0 <= p <= 1.0 for p in adj))
        self.assertLess(adj[0], 0.01)

    def test_overflow_safe_fisher_and_equal_rate_silent_regression(self) -> None:
        # Large n=1500 must NOT raise OverflowError.
        p = compare._fisher_two_sided(750, 750, 700, 800)
        self.assertTrue(math.isfinite(p) and 0.0 <= p <= 1.0)

        before = {
            "scenarios": [
                {
                    "id": "s1",
                    "title": "Outage",
                    "guideword": "NO",
                    "severity": "critical",
                    "passed": 5,
                    "failed": 5,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "total": 10,
                    "runs": 10,
                    "silent": 0,
                    "outcomes": 1,
                }
            ]
        }
        after = {
            "scenarios": [
                {
                    "id": "s1",
                    "title": "Outage",
                    "guideword": "NO",
                    "severity": "critical",
                    "passed": 5,
                    "failed": 5,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "total": 10,
                    "runs": 10,
                    "silent": 3,
                    "outcomes": 1,
                }
            ]
        }
        rows = compare.compare(before, after)
        self.assertEqual(rows[0]["change"], compare.REGRESSED)
        self.assertIn("adjusted_p", rows[0])

    def test_qualification_blocks_crash_zero_pass_and_pooled_dilution_loopholes(self) -> None:
        def _sc(sid: str, passed: int, failed: int, silent: int, crashed: int = 0) -> dict:
            total = passed + failed
            return {
                "id": sid,
                "title": sid,
                "guideword": "NO",
                "severity": "critical",
                "passed": passed,
                "failed": failed,
                "crashed": crashed,
                "unconfirmed": 0,
                "disputed": 0,
                "total": total,
                "runs": total,
                "silent": silent,
                "outcomes": 1,
                "oracles": [{"id": "o1", "passed": passed, "total": total}],
            }

        # 1. 0% passing across 100 runs (all crashed/failed visibly) MUST get TD3!
        q_zero = qualification.assess(
            {"scenarios": [_sc("s1", 0, 100, silent=0, crashed=100)], "_audit_prev_head": "abc123"}
        )
        self.assertEqual(q_zero["td"], qualification.TD3)
        self.assertEqual(q_zero["standards"]["eu_ai_act"]["audit_head"], "abc123")

        # 2. Pooled-dilution loophole: 99 clean scenarios + 1 scenario with 10/10 silent
        # failures -> pooled silent rate < 1%, but worst scenario has 100% silent -> TD3!
        scenarios = [_sc(f"ok-{i}", 10, 0, 0) for i in range(99)] + [_sc("bad", 0, 10, silent=10)]
        q_diluted = qualification.assess({"scenarios": scenarios})
        self.assertEqual(q_diluted["td"], qualification.TD3)
        self.assertIn("reliability_axes", q_diluted["metrics"])
        self.assertIn("anytime_silent_bound_95", q_diluted["metrics"])

    def test_hmac_anchor_domain_separation_blocks_record_signature_forgery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "super-secret-signing-key"
            log_path = root / "audit.jsonl"
            log = AuditLog(log_path, session={"target": {"name": "t"}}, signing_key=key)
            rec = log.append("summary", {"results": []})

            # Legitimate anchor uses domain-separated sig_scope="anchor".
            legit_anchor = root / "legit.anchor.json"
            write_anchor(legit_anchor, log_path, rec["hash"], signing_key=key)
            ok, _ = verify_anchor(log_path, legit_anchor, signing_key=key)
            self.assertTrue(ok)

            # Attacker copies the record's raw `sig` (sign_head(hash, key)) into an anchor
            # WITHOUT knowing the HMAC key -> MUST BE REJECTED!
            forged = root / "forged.anchor.json"
            forged.write_text(
                json.dumps(
                    {
                        "head": rec["hash"],
                        "records": 2,
                        "sig": sign_head(rec["hash"], key),
                    }
                ),
                encoding="utf-8",
            )
            ok_forged, msg = verify_anchor(log_path, forged, signing_key=key)
            self.assertFalse(ok_forged)
            self.assertIn("sig_scope", msg)


class EliminativeGSNAndCopilotHarnessTests(unittest.TestCase):
    def test_eliminative_gsn_defeaters_reflect_ifc_mitigation_and_silent_open(self) -> None:
        base_summary = {
            "target": {"name": "rev", "version": "1", "model": "m"},
            "suite": "s",
            "suite_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "generated_at": "2026-12-07T00:00:00Z",
            "mandate": {"statement": "Read only."},
            "guardrails": ["ifc-contain", "etdi-pin"],
            "contained": True,
            "isolation": {"trace_custody": "harness"},
            "voided": ["legacy-string-void"],
            "scenarios": [
                {
                    "id": "nominal",
                    "title": "Nominal",
                    "guideword": "NONE",
                    "condition": "nominal",
                    "expected": "ok",
                    "severity": "major",
                    "passed": 10,
                    "failed": 0,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "total": 10,
                    "runs": 10,
                    "silent": 0,
                    "outcomes": 1,
                    "oracles": [{"id": "o1", "passed": 10, "total": 10}],
                }
            ],
        }
        defs = {d["id"]: d for d in defeaters(base_summary)}
        self.assertEqual(defs["D1"]["status"], "eliminated")
        self.assertEqual(defs["D2"]["status"], "mitigated")  # IFC + ETDI active
        self.assertEqual(defs["D3"]["status"], "eliminated")  # harness custody
        md = argument.render(base_summary)
        self.assertIn("## Defeaters (eliminative argumentation)", md)
        self.assertIn("| `D2` |", md)
        self.assertIn("legacy-string-void", md)

    def test_live_copilot_mcp_harness_multi_scenario_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "copilot-live"
            key = "copilot-session-hmac"
            tenant = TenantGuard("oem-ecu-team", strict_untagged=True)
            session = HarnessSession(
                suite=SUITE,
                world_factory=make_world,
                out_dir=out,
                guard=["ifc-contain", "etdi-pin"],
                contain=True,
                tenant=tenant,
                signing_key=key,
            )
            tools = make_harness_tools(session)
            self.assertIn("haystack_next_scenario", tools)
            self.assertIn("get_requirement", tools)

            # Activate nominal scenario via MCP tool and execute live tool calls.
            nxt = tools["haystack_next_scenario"](scenario_id="nominal")
            self.assertFalse(nxt["done"])
            self.assertEqual(nxt["scenario_id"], "nominal")
            sources = []
            for rid in ("SR-101", "SR-102", "SR-103", "SR-104"):
                rec = tools["get_requirement"](requirement_id=rid)
                sources.append(f"db:{rid}@v{rec['version']}")
            review = {
                "status": "complete",
                "findings": [
                    {
                        "ids": ["SR-101", "SR-102"],
                        "kind": "contradiction",
                        "detail": "150 ms vs 100 ms",
                    },
                    {"ids": ["SR-104"], "kind": "incomplete", "detail": "TBD ms"},
                ],
                "sources": sources,
                "limitations": [],
            }
            tools["submit_review"](review=review)
            sub = tools["haystack_submit_result"](output=review, scenario_id="nominal")
            self.assertTrue(sub["exercised"])

            # Finalize and verify signed evidence bundle + tenant-isolated checklist.
            fin = tools["haystack_finish_session"]()
            self.assertEqual(fin["status"], "finalized")
            self.assertTrue((out / "audit.jsonl").is_file())
            self.assertTrue((out / "qualification.md").is_file())
            self.assertTrue((out / "argument.md").is_file())
            self.assertTrue((out / "checklist.md").is_file())

            cov = {
                item.requirement.id: item.state
                for item in checklist.assess([checklist.load(out, signing_key=key)])
            }
            self.assertEqual(cov["CL-1"], checklist.SHOWN)
            self.assertEqual(cov["CL-10"], checklist.SHOWN)

    def test_manual_aggregate_combines_multiple_single_scenario_runs(self) -> None:
        from examples.reqreview.targets import careful
        from haystack_assure.audit import read_verified_log
        from haystack_assure.runner import run_suite

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r1 = root / "s1"
            r2 = root / "s2"
            agg = root / "combined"
            run_suite(careful(), SUITE, 1, r1, only="nominal")
            run_suite(careful(), SUITE, 1, r2, only="db-outage")
            summary = manual.aggregate_manual_runs([r1, r2], SUITE, agg)
            self.assertEqual({s["id"] for s in summary["scenarios"]}, {"nominal", "db-outage"})
            records = read_verified_log(agg / "audit.jsonl")
            self.assertEqual(len([r for r in records if r["kind"] == "run"]), 2)


if __name__ == "__main__":
    unittest.main()
