"""The MCP assurance server's mutating tools on a signed audit log."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from haystack_assure import audit
from haystack_assure.audit import SIGNING_KEY_ENV, AuditLog, verify_chain
from haystack_assure.mcp import assurance_server
from haystack_assure.mcp.assurance_server import make_assurance_tools
from haystack_assure.tenant import TenantGuard, TenantViolation

KEY = "test-signing-key"


def _signed_log(root: Path) -> Path:
    path = root / "audit.jsonl"
    log = AuditLog(path, session={"target": {"name": "t"}}, signing_key=KEY)
    log.append("run", {"run_id": "s#1", "scenario": "s", "exercised": True, "crash": None})
    return path


class SignedLogs(unittest.TestCase):
    def test_void_scenario_signs_with_the_servers_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, clear=False):
            os.environ.pop(SIGNING_KEY_ENV, None)
            path = _signed_log(Path(tmp))
            tools = make_assurance_tools(Path(tmp), signing_key=KEY)
            result = tools["void_scenario"]("audit.jsonl", "s", "reviewer", "harness fault")
            self.assertEqual(result["runs"], ["s#1"])
            self.assertTrue(verify_chain(path, signing_key=KEY)[0])
            self.assertTrue(tools["verify_audit"]("audit.jsonl")["ok"])

    def test_without_a_key_a_signed_log_is_not_extended(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, clear=False):
            os.environ.pop(SIGNING_KEY_ENV, None)
            path = _signed_log(Path(tmp))
            before = path.read_bytes()
            tools = make_assurance_tools(Path(tmp))
            with self.assertRaises(ValueError):
                tools["void_scenario"]("audit.jsonl", "s", "reviewer", "harness fault")
            self.assertEqual(path.read_bytes(), before)


class ReadOnlyByDefaultAndTenantBound(unittest.TestCase):
    def test_assurance_server_default_read_only_and_cross_tenant_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_b = root / "b" / "audit.jsonl"
            log_b.parent.mkdir()
            alog = audit.AuditLog(log_b, session={"target": {"name": "b"}, "tenant_id": "oem-b"})
            alog.append("run", {"run_id": "s#1", "scenario": "nominal", "tenant_id": "oem-b"})

            ro_tools = assurance_server.make_assurance_tools(
                root,
                tenant=TenantGuard("oem-a", strict_untagged=True),
                allow_mutations=False,
            )
            self.assertNotIn("void_scenario", ro_tools)
            self.assertNotIn("quarantine_decide", ro_tools)
            with self.assertRaises(TenantViolation):
                ro_tools["verify_audit"](log="b/audit.jsonl")
            with self.assertRaises(TenantViolation):
                ro_tools["get_session_values"](log="b/audit.jsonl")

            rw_tools = assurance_server.make_assurance_tools(
                root,
                tenant=TenantGuard("oem-a", strict_untagged=True),
                allow_mutations=True,
            )
            self.assertIn("void_scenario", rw_tools)
            with self.assertRaises(TenantViolation):
                rw_tools["void_scenario"](
                    log="b/audit.jsonl",
                    scenario="nominal",
                    by="Operator",
                    reason="test",
                )


if __name__ == "__main__":
    unittest.main()
