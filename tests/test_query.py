"""Who touched what and when: the queries over verified logs."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from examples.reqreview.suite import SUITE as REQ_SUITE
from examples.reqreview.targets import careful
from haystack_assure import TenantGuard, gate, query
from haystack_assure.audit import SIGNING_KEY_ENV
from haystack_assure.query import who_touched
from haystack_assure.runner import run_suite


def gated(trace, decision=gate.REVIEW, agent="reqreview"):
    """A gate's record of one run of the agent at work, as `gate.record` appends it."""
    return {
        "decision": decision,
        "reasons": [],
        "task": "Review the requirements.",
        "agent": {"version": "1.0", "model": "a-model"},
        "evidence": {"target": {"name": agent, "version": "1.0", "model": "a-model"}},
        "conditions": [],
        "not_visible_to_this_gate": list(gate.BLIND),
        "trace": trace,
    }


def fields(rows, *keys):
    return [tuple(row[key] for key in keys) for row in rows]


def call(requirement):
    return {
        "tool": "get_requirement",
        "args": {"requirement_id": requirement},
        "result": {"id": requirement, "text": "The brake shall engage."},
        "error": None,
    }


class TheAgentAtWork(unittest.TestCase):
    """The runs the gate decided on are the agent's work in use: they are part of the
    answer, with the entry they were gated as and the people who decided on them."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(SIGNING_KEY_ENV, None)
        self.log = Path(folder.name) / "gate.jsonl"
        gate.record(self.log, gated([call("SR-101"), call("SR-102")]))
        gate.approve(self.log, 1, gate.RELEASED, "A. Engineer", "Read the trace.")

    def test_each_call_of_a_gated_run_is_found_with_its_entry_and_its_agent(self):
        rows = who_touched([self.log], tool="get_requirement")
        self.assertEqual(
            fields(rows, "record_kind", "entry", "actor_id", "actor_type"),
            [("gate", 1, "reqreview", "agent")] * 2,
        )
        self.assertTrue(all("entry:1" in row["entities"] for row in rows))
        found = who_touched([self.log], entity="SR-102", tool="get_requirement")
        self.assertEqual([row["args"] for row in found], [{"requirement_id": "SR-102"}])

    def test_the_gate_s_decision_and_the_person_s_follow_it(self):
        rows = [row for row in who_touched([self.log]) if row["tool"] != "get_requirement"]
        self.assertEqual(
            fields(rows, "record_kind", "entry", "decision", "actor_id"),
            [
                ("gate", 1, gate.REVIEW, "haystack gate"),
                ("release", 1, gate.RELEASED, "A. Engineer"),
            ],
        )
        self.assertEqual(rows[1]["actor_type"], "human")

    def test_everything_about_one_entry_is_found_by_its_number(self):
        rows = who_touched([self.log], entity="entry:1")
        self.assertEqual([row["record_kind"] for row in rows], ["gate", "gate", "gate", "release"])
        self.assertEqual(who_touched([self.log], entity="entry:2"), [])

    def test_a_person_is_found_by_name(self):
        rows = who_touched([self.log], actor="engineer")
        self.assertEqual([(row["record_kind"], row["entry"]) for row in rows], [("release", 1)])


class QueriesAndTenants(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
