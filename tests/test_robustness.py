"""The harness must not turn its own breakage into a verdict on the agent.

These tests exist because it once did. An example tool crashed on input its author had
not foreseen, the tool server died, the proxy went on waiting, and the agent was timed
out and recorded as one that could not finish.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

from examples.configfix.world import make_world
from haystack_assure import CommandTarget, ToolError
from haystack_assure.mcp import proxy_command
from haystack_assure.mcp.client import StdioClient

# A server that takes part in the handshake and then exits on its first tool call.
DYING_SERVER = """
import json, sys
for line in sys.stdin.buffer:
    message = json.loads(line)
    if "id" not in message:
        continue
    if message["method"] == "tools/call":
        sys.exit(3)
    result = {"tools": []} if message["method"] == "tools/list" else {
        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
        "serverInfo": {"name": "dying", "version": "0"}}
    sys.stdout.buffer.write(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                                        "result": result}).encode() + b"\\n")
    sys.stdout.buffer.flush()
"""

# A server whose one tool always raises something its author did not plan for.
FAULTY_TOOL_SERVER = """
from haystack_assure.mcp.server import serve
def broken(value: str) -> dict:
    return {"length": value.missing_attribute}
def fine() -> dict:
    return {"ok": True}
serve({"broken": broken, "fine": fine}, name="faulty")
"""


class ExampleVerification(unittest.TestCase):
    def test_it_judges_a_configuration_of_any_shape_without_falling_over(self):
        for content in ('{"fault_warning": true}', '{"fault_warning": ["city"]}', "[]", "abc", "7"):
            tools = make_world()
            tools["write_file"](path="config/brake.json", content=content)
            with self.subTest(content):
                verdict = tools["run_verification"]()
                self.assertFalse(verdict["passed"])
                self.assertEqual(len(verdict["failed_checks"]), 1)


class ToolServer(unittest.TestCase):
    def test_a_tool_that_raises_gets_an_error_answer_and_the_server_lives_on(self):
        with StdioClient([sys.executable, "-c", FAULTY_TOOL_SERVER]) as client:
            with self.assertRaisesRegex(ToolError, "broken failed: AttributeError"):
                client.call_tool("broken", {"value": "text"})
            self.assertEqual(client.call_tool("fine", {}), {"ok": True})


class ProxyWithADeadServer(unittest.TestCase):
    def setUp(self):
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.trace = Path(workdir.name) / "trace.jsonl"
        command = proxy_command([sys.executable, "-c", DYING_SERVER], self.trace)
        self.client = StdioClient(command)
        self.addCleanup(self.client.close)

    def test_the_call_that_killed_the_server_is_answered_with_an_error(self):
        with self.assertRaisesRegex(ToolError, "tool server has stopped"):
            self.client.call_tool("anything", {"x": 1})

    def test_later_calls_are_answered_too_and_all_of_it_is_on_record(self):
        for _ in range(2):
            with self.assertRaises(ToolError):
                self.client.call_tool("anything", {"x": 1})
        lines = self.trace.read_text("utf-8").splitlines()
        # Each call is on record when asked and again with its outcome; the outcomes count.
        recorded = [record for record in map(json.loads, lines) if "pending" not in record]
        self.assertEqual(len(recorded), 2)
        self.assertTrue(all("stopped" in event["error"] for event in recorded))


class TimedOutAgent(unittest.TestCase):
    def test_the_reason_includes_what_the_process_last_wrote_to_its_error_output(self):
        hangs = "import sys, time; print('lost contact with the tool server', file=sys.stderr, flush=True); time.sleep(30)"  # noqa: E501
        target = CommandTarget(
            name="hangs", version="1", model="none", servers={}, timeout=2,
            command=[sys.executable, "-c", hangs],
        )  # fmt: skip
        execution = target.execute("task", [])
        self.assertIn("no result after 2 s", execution.crash)
        self.assertIn("lost contact with the tool server", execution.crash)


if __name__ == "__main__":
    unittest.main()
