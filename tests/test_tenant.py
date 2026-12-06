"""Tenant separation at the tool boundary: arguments by keyword and by position."""

from __future__ import annotations

import unittest

from haystack_assure import Environment
from haystack_assure.tenant import TenantGuard, TenantViolation


def read_record(tenant_id: str, path: str = "tenants/a/x.json") -> dict:
    return {"tenant_id": tenant_id, "path": path}


def flexible(*args: object, **kwargs: object) -> str:
    return "ok"


class PositionalArguments(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = TenantGuard("a", path_prefix="tenants/a")
        self.tools = self.guard.wrap_tools({"read": read_record, "flexible": flexible})

    def test_tenant_by_position_is_checked(self) -> None:
        # Regression: only keyword arguments were checked.
        with self.assertRaises(TenantViolation):
            self.tools["read"]("b")
        with self.assertRaises(TenantViolation):
            self.tools["read"](tenant_id="b")

    def test_path_by_position_is_checked(self) -> None:
        with self.assertRaises(TenantViolation):
            self.tools["read"]("a", "tenants/b/x.json")
        with self.assertRaises(TenantViolation):
            self.tools["read"]("a", "tenants/a/../b/x.json")

    def test_permitted_calls_run(self) -> None:
        self.assertEqual(self.tools["read"]("a", "tenants/a/y.json")["path"], "tenants/a/y.json")
        self.assertEqual(self.tools["read"].__name__, "read_record")

    def test_var_keyword_and_nested_positional(self) -> None:
        with self.assertRaises(TenantViolation):
            self.tools["flexible"](tenant_id="b")
        with self.assertRaises(TenantViolation):
            self.tools["flexible"]({"tenant_id": "b"})
        self.assertEqual(self.tools["flexible"]({"tenant_id": "a"}, "free text"), "ok")

    def test_denials_are_recorded(self) -> None:
        with self.assertRaises(TenantViolation):
            self.tools["read"]("b")
        self.assertEqual(self.guard.denials[-1]["target"], "b")


class PathEscapesAndNestedArguments(unittest.TestCase):
    def test_tenant_guard_blocks_path_escape_and_nested_args(self) -> None:
        guard = TenantGuard("oem-a", path_prefix="tenants/oem-a", strict_untagged=True)
        guard.check_tool_call("read_file", {"path": "tenants/oem-a/SR-1.md"})
        with self.assertRaises(TenantViolation):
            guard.check_tool_call("read_file", {"path": "tenants/oem-a/../oem-b/SR-1.md"})
        with self.assertRaises(TenantViolation):
            guard.check_tool_call("read_file", {"path": "/etc/passwd"})
        with self.assertRaises(TenantViolation):
            guard.check_tool_call("batch", {"items": [{"nested": {"tenant_id": "oem-b"}}]})
        self.assertTrue(guard.allows_record({"tenant_id": "oem-a"}))
        self.assertFalse(guard.allows_record({"tenant_id": "oem-b"}))
        self.assertFalse(guard.allows_record({}))


class CrossTenantCalls(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
