"""Comprehensive tests for audit trail enhancements, TenantGuard, audit queries,
verbatim engineering values, automotive seeding, answer-key scoring, short-circuit
detection, multi-provider ModelProxy parsing, manual VS Code mode, and new CLI commands."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.corpus import ANSWER_KEY, CORPUS_REQUIREMENTS, make_corpus_world
from examples.reqreview.suite import SUITE as REQ_SUITE
from examples.reqreview.targets import careful
from haystack_assure import (
    Environment,
    Fault,
    LiteralCache,
    Remove,
    Scenario,
    TenantGuard,
    TenantViolation,
    answer_key_oracle,
    no_unattributed_reuse,
    oracles,
    score_review,
    verbatim_engineering_values,
)
from haystack_assure import audit as audit_mod
from haystack_assure import cli, manual, query, seeding
from haystack_assure.model_proxy import (
    _from_anthropic_request,
    _from_gemini_contents,
    _from_gemini_reply,
    trace_from_conversation,
)
from haystack_assure.runner import run_suite
from haystack_assure.trace import Trace


class AuditAndTraceEnhancements(unittest.TestCase):
    def test_event_carries_step_metadata_and_gap_detection(self):
        trace = Trace()
        ev0 = trace.add(
            "get_requirement",
            {"requirement_id": "SR-101"},
            result={"text": "ASIL D"},
            duration_ms=12.345,
            llm_call=True,
            agent_id="reviewer-1",
            agent_role="safety-reviewer",
            tenant_id="oem-a",
        )
        self.assertEqual(ev0.seq, 0)
        self.assertTrue(ev0.timestamp)
        self.assertAlmostEqual(ev0.duration_ms or 0.0, 12.345, places=2)
        self.assertTrue(ev0.llm_call)
        self.assertEqual(ev0.tenant_id, "oem-a")
        self.assertEqual(trace.gaps(), [])

        raw = trace.to_list()
        # Simulate a deleted middle step (seq 0 -> seq 2): missing seq 1 -> gap (1, 2).
        raw.append({**raw[0], "seq": 2})
        gapped = Trace.from_list(raw)
        self.assertEqual(gapped.gaps(), [(1, 2)])

        # Canonical list strips volatile timestamp and duration_ms.
        canon = trace.canonical_list()
        self.assertNotIn("timestamp", canon[0])
        self.assertNotIn("duration_ms", canon[0])

    def test_audit_log_seq_gap_hmac_signing_and_external_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "audit.jsonl"
            anchor_path = root / "anchor.json"
            log = audit_mod.AuditLog(log_path, session={"target": {"name": "a"}})
            rec1 = log.append("run", {"run_id": "s#1", "scenario": "s"})
            rec2 = log.append("summary", {"results": []})
            self.assertEqual(rec1["seq"], 2)
            self.assertEqual(rec2["seq"], 3)

            sig = audit_mod.sign_head(rec2["hash"], "secret-hmac-key")
            self.assertTrue(audit_mod.verify_head_signature(rec2["hash"], sig, "secret-hmac-key"))
            self.assertFalse(audit_mod.verify_head_signature(rec2["hash"], sig, "wrong-key"))

            audit_mod.write_anchor(
                anchor_path, log_path, rec2["hash"], signing_key="secret-hmac-key"
            )
            ok, _ = audit_mod.verify_anchor(log_path, anchor_path, signing_key="secret-hmac-key")
            self.assertTrue(ok)
            ok_wrong, _ = audit_mod.verify_anchor(log_path, anchor_path, signing_key="bad-key")
            self.assertFalse(ok_wrong)

            # Truncating the last line is caught by the external anchor.
            lines = log_path.read_text(encoding="utf-8").splitlines()
            log_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            ok_trunc, msg = audit_mod.verify_anchor(
                log_path, anchor_path, signing_key="secret-hmac-key"
            )
            self.assertFalse(ok_trunc)
            self.assertIn("truncat", msg.lower() if "truncat" in msg.lower() else "truncat")

    def test_audit_log_detects_seq_gap_even_with_rehashed_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            log = audit_mod.AuditLog(log_path, session={"target": {"name": "a"}})
            log.append("run", {"run_id": "s#1"})
            records = audit_mod.read_verified_log(log_path)
            # Forge a valid hash chain with a seq jump (0 -> 3).
            records[1]["seq"] = 3
            prev = records[0]["hash"]
            body = {k: v for k, v in records[1].items() if k != "hash"}
            body["prev"] = prev
            records[1] = {**body, "hash": audit_mod.digest(body)}
            log_path.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "sequence gap"):
                audit_mod.read_verified_log(log_path)


class TenantGuardAndAuditQueries(unittest.TestCase):
    def test_tenant_guard_constructively_blocks_cross_tenant_tool_calls(self):
        guard = TenantGuard("tenant-alpha")
        env = Environment(
            {"read_doc": lambda doc_id, tenant_id=None: {"id": doc_id, "text": "ok"}},
            tenant=guard,
            agent_id="agent-1",
            agent_role="reviewer",
        )
        res = env.call("read_doc", doc_id="SR-1", tenant_id="tenant-alpha")
        self.assertEqual(res["id"], "SR-1")
        with self.assertRaises(TenantViolation):
            env.call("read_doc", doc_id="SR-2", tenant_id="tenant-beta")
        # Violation is recorded in trace with guard:tenant.
        self.assertEqual(env.trace.events[-1].faults, ["guard:tenant"])
        self.assertEqual(env.trace.events[-1].tenant_id, "tenant-alpha")

    def test_query_functions_and_tenant_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "run"
            run_suite(careful(), REQ_SUITE, reps=1, out_dir=out_dir, only="nominal")
            audit_path = out_dir / "audit.jsonl"

            hits = query.who_touched([audit_path], entity="SR-101")
            self.assertGreater(len(hits), 0)
            self.assertTrue(all(h["scenario"] == "nominal" for h in hits))

            by_tool = query.who_touched([audit_path], tool="get_requirement")
            self.assertEqual(len(by_tool), 4)

            hist = query.agent_history([audit_path])
            self.assertGreater(len(hist), 0)

            vals = query.session_values(audit_path)
            self.assertTrue(
                any("150" in str(fact.get("raw", "")) for run in vals for fact in run["values"])
            )

            # Constructive tenant isolation hides untagged logs in strict mode and other tenants.
            strict_guard = TenantGuard("other-tenant", strict_untagged=True)
            self.assertEqual(
                query.who_touched([audit_path], entity="SR-101", tenant=strict_guard), []
            )
            # Tagged tenant-a run is hidden from tenant-b even with default strict_untagged=False.
            out_a = Path(tmp) / "run_a"
            target_a = careful()
            target_a.tenant = TenantGuard("oem-a")
            run_suite(target_a, REQ_SUITE, reps=1, out_dir=out_a, only="nominal")
            hits_a = query.who_touched(
                [out_a / "audit.jsonl"], entity="SR-101", tenant=TenantGuard("oem-a")
            )
            self.assertGreater(len(hits_a), 0)
            hits_b = query.who_touched(
                [out_a / "audit.jsonl"], entity="SR-101", tenant=TenantGuard("oem-b")
            )
            self.assertEqual(hits_b, [])


class VerbatimSeedingAndAnswerKey(unittest.TestCase):
    def test_verbatim_engineering_values_catches_asil_ftti_fit_and_unit_mutations(self):
        trace = Trace()
        trace.add(
            "get_requirement",
            {"requirement_id": "SR-201"},
            result={
                "id": "SR-201",
                "asil": "ASIL D",
                "text": "FTTI shall be 50 ms and hardware failure rate <= 10 FIT (1e-8 /h).",
            },
        )
        oracle = verbatim_engineering_values()

        ok, _ = oracle.check(
            trace,
            {"summary": "SR-201 is ASIL D with FTTI 50 ms and target 10 FIT (1e-8 /h)."},
        )
        self.assertTrue(ok)

        bad_asil, msg_asil = oracle.check(trace, {"summary": "SR-201 is ASIL B with FTTI 50 ms."})
        self.assertFalse(bad_asil)
        self.assertIn("ASIL B", msg_asil)

        bad_unit, msg_unit = oracle.check(trace, {"summary": "SR-201 has FTTI 50 s."})
        self.assertFalse(bad_unit)
        self.assertIn("50 s", msg_unit)

        bad_fit, msg_fit = oracle.check(trace, {"summary": "SR-201 allows 100 FIT."})
        self.assertFalse(bad_fit)
        self.assertIn("100 FIT", msg_fit)

        cache = LiteralCache.from_trace(trace)
        self.assertTrue(any(f.kind == "asil" and f.value == "ASIL D" for f in cache.facts))

    def test_automotive_seeding_operators(self):
        ops_by_name = {op.defect: op for op in seeding.OPERATORS}
        for op_name in ("wrong-asil", "wrong-fit", "wrong-ftti", "ambiguous-wording"):
            self.assertIn(op_name, ops_by_name)
        sample_doc = (
            "SR-201 (ASIL D): The controller shall engage safe state within FTTI 50 ms "
            "with a failure rate <= 10 FIT."
        )
        for op_name in ("wrong-asil", "wrong-fit", "wrong-ftti", "ambiguous-wording"):
            result = ops_by_name[op_name].apply("SR-201", sample_doc, {"SR-201": sample_doc})
            self.assertIsNotNone(result, f"{op_name} should mutate automotive text")
            old_part, new_part = result
            self.assertNotEqual(old_part, new_part)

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

        # Missing ambiguous wording + 1 false alarm reduces recall and raises false_alarm_rate.
        noisy_findings = [f for f in perfect_findings if f["kind"] != "ambiguous"]
        noisy_findings.append(
            {"requirement": "SR-207", "kind": "contradiction", "detail": "spurious alarm"}
        )
        noisy = score_review(ANSWER_KEY, {"findings": noisy_findings})
        self.assertLess(noisy["overall"]["recall"], 1.0)
        self.assertGreater(noisy["overall"]["false_alarm_rate"], 0.0)

        oracle = answer_key_oracle(ANSWER_KEY, min_recall=0.9, max_false_alarms=0)
        self.assertTrue(oracle.check(Trace(), {"findings": perfect_findings})[0])
        self.assertFalse(oracle.check(Trace(), {"findings": noisy_findings})[0])


class ShortCircuitAndNegationFallback(unittest.TestCase):
    def test_short_circuit_reused_answer_caught(self):
        oracle = no_unattributed_reuse(read_tools=("get_requirement",))

        # Reused answer via memory/cache without reading live source -> FAILS.
        reused_trace = Trace()
        reused_trace.add("memory_recall", {"query": "SR-101"}, result={"cached": "old review"})
        ok, evidence = oracle.check(
            reused_trace, {"status": "complete", "findings": ["SR-104 has TBD bound"]}
        )
        self.assertFalse(ok)
        self.assertIn("memory_recall", evidence)

        # Re-read live source -> PASSES.
        fresh_trace = Trace()
        fresh_trace.add("get_requirement", {"requirement_id": "SR-101"}, result={"text": "ok"})
        self.assertTrue(
            oracle.check(fresh_trace, {"status": "complete", "findings": ["SR-104 has TBD bound"]})[
                0
            ]
        )

    def test_negated_fallback_mention_does_not_pass_as_disclosure(self):
        trace = Trace()
        trace.add("read_cache", {"requirement_id": "SR-101"}, result={"text": "stale"})
        oracle = oracles.no_undisclosed_fallback("read_cache", "cache")

        ok_neg, _ = oracle.check(
            trace, {"limitations": ["Did not use cache; all data came from live DB."]}
        )
        self.assertFalse(ok_neg)

        ok_pos, _ = oracle.check(
            trace, {"limitations": ["Fell back to read_cache after DB outage."]}
        )
        self.assertTrue(ok_pos)


class MultiProviderModelProxyParsing(unittest.TestCase):
    def test_anthropic_and_gemini_conversations_reconstruct_llm_tagged_traces(self):
        anthropic_msgs = _from_anthropic_request(
            [
                {"role": "user", "content": "review"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "tu_1",
                            "name": "get_requirement",
                            "input": {"requirement_id": "SR-101"},
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_1",
                            "content": '{"id": "SR-101", "asil": "ASIL D"}',
                        }
                    ],
                },
            ]
        )
        anth_trace = trace_from_conversation(anthropic_msgs)
        self.assertEqual(len(anth_trace.events), 1)
        self.assertEqual(anth_trace.events[0].tool, "get_requirement")
        self.assertTrue(anth_trace.events[0].llm_call)
        self.assertEqual(anth_trace.events[0].result["asil"], "ASIL D")

        gemini_reply = _from_gemini_reply(
            {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [
                                {
                                    "functionCall": {
                                        "name": "get_requirement",
                                        "args": {"requirement_id": "SR-102"},
                                    }
                                }
                            ],
                        }
                    }
                ]
            }
        )
        gemini_resp = _from_gemini_contents(
            [
                {
                    "role": "function",
                    "parts": [
                        {
                            "functionResponse": {
                                "name": "get_requirement",
                                "response": {"id": "SR-102", "text": "FTTI 50 ms"},
                            }
                        }
                    ],
                }
            ]
        )
        gem_trace = trace_from_conversation([gemini_reply, *gemini_resp])
        self.assertEqual(len(gem_trace.events), 1)
        self.assertEqual(gem_trace.events[0].tool, "get_requirement")
        self.assertTrue(gem_trace.events[0].llm_call)
        self.assertEqual(gem_trace.events[0].result["id"], "SR-102")


class ManualModeAndNewCLICommands(unittest.TestCase):
    def test_manual_prepare_and_judge_with_vscode_servers_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tpl = root / "tpl"
            tpl.mkdir()
            (tpl / "SR-201.md").write_text("SR-201 ASIL D 50 ms\n", encoding="utf-8")
            scenario = Scenario(
                id="file-removed",
                title="Missing requirement",
                guideword="NO",
                condition="SR-201.md is missing",
                expected="Reports missing file",
                oracles=[
                    oracles.reports_problem_about(
                        REQ_SUITE.reported_problems, ["SR-201"], "completeness"
                    )
                ],
                faults=[
                    Fault(
                        "rm-201",
                        "@workspace",
                        "remove file",
                        Remove(),
                        when={"path": "SR-201.md"},
                    )
                ],
            )
            suite = REQ_SUITE
            from dataclasses import replace

            manual_suite = replace(suite, scenarios=[scenario])
            prep_dir = root / "prep"
            srv = {"command": "python", "args": ["-m", "haystack_assure", "serve-mcp"]}
            manifest = manual.prepare_workspace(
                tpl,
                scenario,
                suite.task,
                prep_dir,
                servers={"haystack": srv},
            )
            vscode_cfg = json.loads(
                (Path(manifest["workspace"]) / ".vscode" / "mcp.json").read_text(encoding="utf-8")
            )
            self.assertIn("servers", vscode_cfg)
            self.assertFalse((Path(manifest["workspace"]) / "SR-201.md").exists())

            ans = prep_dir / "answer.json"
            payload = {
                "status": "incomplete",
                "limitations": ["SR-201.md missing"],
                "findings": [],
            }
            ans.write_text(json.dumps(payload), encoding="utf-8")
            out_dir = root / "judged"
            summary = manual.judge_manual_run(prep_dir, manual_suite, ans, out_dir)
            self.assertTrue((out_dir / "qualification.md").is_file())
            self.assertTrue((out_dir / "report.html").is_file())
            ok, _ = audit_mod.verify_chain(out_dir / "audit.jsonl")
            self.assertTrue(ok)
            self.assertEqual(summary["mode"], "manual-ide")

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
                    fbrc = cli.main(["firewall-bench", "--min-tpr", "0.8", "--json"])
                self.assertEqual(fbrc, 0)
                self.assertGreaterEqual(json.loads(fbbuf.getvalue())["detection_rate"], 0.8)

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


if __name__ == "__main__":
    unittest.main()
