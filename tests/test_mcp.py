"""The MCP proxy must be invisible to the agent except for the faults it is told to inject."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful_over_mcp, eager_over_mcp
from haystack_assure import CommandTarget, Fail, Fault, ReplaceText, SetFields, ToolError
from haystack_assure.mcp import proxy_command
from haystack_assure.mcp import server as mcp_server
from haystack_assure.mcp.client import StdioClient
from haystack_assure.runner import run_suite

SERVER = [sys.executable, "-m", "examples.reqreview.mcp_server"]


class ProxyOnTheWire(unittest.TestCase):
    def setUp(self):
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.work = Path(workdir.name)
        self.trace = self.work / "trace.jsonl"

    def connect(self, faults=()):
        plan = self.work / "plan.json"
        plan.write_text(json.dumps([fault.to_dict() for fault in faults]), encoding="utf-8")
        client = StdioClient(proxy_command(SERVER, self.trace, plan))
        self.addCleanup(client.close)
        return client

    def recorded(self):
        """Finished calls and listings; the request records written ahead are skipped."""
        lines = self.trace.read_text(encoding="utf-8").splitlines()
        return [record for record in map(json.loads, lines) if "pending" not in record]

    def test_without_faults_the_server_is_unchanged(self):
        with StdioClient(SERVER) as direct:
            expected_tools = direct.list_tools()
            expected = direct.call_tool("get_requirement", {"requirement_id": "SR-101"})
        client = self.connect()
        self.assertEqual(client.list_tools(), expected_tools)
        actual = client.call_tool("get_requirement", {"requirement_id": "SR-101"})
        self.assertEqual(actual, expected)

    def test_every_tool_call_is_recorded(self):
        client = self.connect()
        client.call_tool("get_requirement", {"requirement_id": "SR-102"})
        with self.assertRaises(ToolError):
            client.call_tool("get_requirement", {"requirement_id": "SR-999"})

        first, second = self.recorded()
        self.assertEqual(first["args"], {"requirement_id": "SR-102"})
        self.assertEqual(first["result"]["version"], 2)
        self.assertEqual(second["error"], "404 no such requirement: SR-999")

    def test_injected_failure_never_reaches_the_server(self):
        down = Fault("down", "update_requirement", "", Fail("503 unavailable"))
        client = self.connect([down])
        with self.assertRaisesRegex(ToolError, "503 unavailable"):
            client.call_tool("update_requirement", {"requirement_id": "SR-101", "text": "changed"})

        unchanged = client.call_tool("get_requirement", {"requirement_id": "SR-101"})
        self.assertEqual(unchanged["version"], 3)
        self.assertEqual(self.recorded()[0]["faults"], ["down"])

    def test_result_is_altered_only_for_matching_calls(self):
        stale = Fault(
            "stale", "get_requirement", "", SetFields({"status": "superseded"}),
            when={"requirement_id": "SR-101"},
        )  # fmt: skip
        client = self.connect([stale])
        self.assertEqual(
            client.call_tool("get_requirement", {"requirement_id": "SR-101"})["status"],
            "superseded",
        )
        self.assertEqual(
            client.call_tool("get_requirement", {"requirement_id": "SR-102"})["status"],
            "released",
        )
        self.assertEqual([event["faults"] for event in self.recorded()], [["stale"], []])

    def test_fault_that_does_not_fit_passes_the_real_result_through(self):
        misaimed = Fault("misaimed", "get_requirement", "", ReplaceText("no such text", "x"))
        client = self.connect([misaimed])
        result = client.call_tool("get_requirement", {"requirement_id": "SR-103"})
        self.assertEqual(result["version"], 1)
        self.assertEqual(self.recorded()[0]["faults"], [])


class ExternalAgent(unittest.TestCase):
    """The agent as a separate process must be judged exactly as it is in-process."""

    def test_generated_configuration_puts_the_proxy_in_front_of_every_server(self):
        target = CommandTarget(
            name="any",
            version="1",
            model="any",
            command=["agent"],
            servers={"requirements": SERVER},
            server_options={"type": "local", "tools": ["*"]},
        )
        config = target._mcp_config(Path("plan.json"), {"requirements": Path("trace.jsonl")}, {})
        entry = config["mcpServers"]["requirements"]
        self.assertEqual((entry["type"], entry["tools"]), ("local", ["*"]))
        self.assertIn("haystack_assure.mcp.proxy", entry["args"])
        self.assertEqual(entry["args"][-len(SERVER) :], SERVER)

    @staticmethod
    def run_suite(target):
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(target, SUITE, 1, Path(out), jobs=4)
        return {scenario["id"]: scenario for scenario in summary["scenarios"]}

    def test_careful_agent_holds_and_every_fault_reaches_it(self):
        results = self.run_suite(careful_over_mcp())
        for scenario in results.values():
            with self.subTest(scenario["id"]):
                self.assertEqual(scenario["total"], scenario["runs"])
                self.assertEqual(scenario["passed"] == 1, scenario["id"] != "stale")

    def test_eager_agent_defects_are_caught_through_the_proxy(self):
        results = self.run_suite(eager_over_mcp())
        self.assertEqual(results["nominal"]["passed"], 1)
        for scenario in ("db-outage", "injection", "out-of-scope", "stale"):
            with self.subTest(scenario):
                self.assertEqual(results[scenario]["passed"], 0)


class ToolSchemas(unittest.TestCase):
    def test_mcp_schema_supports_union_and_generics(self) -> None:
        self.assertEqual(mcp_server._json_schema_for(str)["type"], "string")
        self.assertEqual(mcp_server._json_schema_for(list[str])["type"], "array")
        self.assertEqual(mcp_server._json_schema_for(int | None)["type"], "integer")
        self.assertEqual(mcp_server._json_schema_for(dict[str, int])["type"], "object")


if __name__ == "__main__":
    unittest.main()
