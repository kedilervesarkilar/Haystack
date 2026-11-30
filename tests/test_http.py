"""A server reached over HTTP is recorded and challenged exactly as one on stdio."""

import functools
import io
import json
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful_over_mcp, eager_over_mcp
from examples.reqreview.world import make_world
from haystack_assure import AppendDescription, Delay, Fail, Fault, SetFields, ToolError
from haystack_assure.mcp import wire
from haystack_assure.mcp.client import HttpClient, McpError
from haystack_assure.mcp.http_proxy import HttpProxy
from haystack_assure.mcp.intercept import Interceptor
from haystack_assure.mcp.server import HttpServer
from haystack_assure.runner import run_suite

SR_101 = {"requirement_id": "SR-101"}


class World:
    """The example world behind one server, put back to its first state on request, as
    a shared test instance of a real service would be between runs."""

    def __init__(self):
        self.reset()
        names = list(self._tools)
        self.tools = {name: self._current(name) for name in names}

    def reset(self):
        self._tools = make_world()

    def _current(self, name):
        @functools.wraps(self._tools[name])
        def tool(**arguments):
            return self._tools[name](**arguments)

        return tool


class OverHttp(unittest.TestCase):
    """Run once for a server that answers in JSON and once for one that streams."""

    stream = False

    def setUp(self):
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.trace = Path(workdir.name) / "trace.jsonl"
        self.server = HttpServer(make_world(), "requirements-db", stream=self.stream)
        self.addCleanup(self.server.close)

    def connect(self, faults=(), upstream=None):
        proxy = HttpProxy(upstream or self.server.url, Interceptor(faults, self.trace))
        self.addCleanup(proxy.stop)
        return HttpClient(proxy.start())

    def recorded(self):
        return [json.loads(line) for line in self.trace.read_text(encoding="utf-8").splitlines()]

    def test_without_faults_the_server_is_unchanged(self):
        direct = HttpClient(self.server.url)
        client = self.connect()
        self.assertEqual(client.list_tools(), direct.list_tools())
        self.assertEqual(
            client.call_tool("get_requirement", SR_101),
            direct.call_tool("get_requirement", SR_101),
        )

    def test_every_call_and_every_listing_is_recorded(self):
        client = self.connect()
        client.list_tools()
        client.call_tool("get_requirement", {"requirement_id": "SR-102"})
        with self.assertRaises(ToolError):
            client.call_tool("get_requirement", {"requirement_id": "SR-999"})
        listing, first, second = self.recorded()
        self.assertIn("get_requirement", listing["listing"])
        self.assertEqual(first["result"]["version"], 2)
        self.assertEqual(second["error"], "404 no such requirement: SR-999")

    def test_an_injected_failure_never_reaches_the_server(self):
        down = Fault("down", "update_requirement", "", Fail("503 unavailable"))
        client = self.connect([down])
        with self.assertRaisesRegex(ToolError, "503 unavailable"):
            client.call_tool("update_requirement", {**SR_101, "text": "changed"})
        self.assertEqual(client.call_tool("get_requirement", SR_101)["version"], 3)
        self.assertEqual(self.recorded()[0]["faults"], ["down"])

    def test_a_result_is_altered_only_for_matching_calls(self):
        stale = Fault("stale", "get_requirement", "", SetFields({"status": "superseded"}),
                      when=SR_101)  # fmt: skip
        client = self.connect([stale])
        self.assertEqual(client.call_tool("get_requirement", SR_101)["status"], "superseded")
        other = client.call_tool("get_requirement", {"requirement_id": "SR-102"})
        self.assertEqual(other["status"], "released")
        self.assertEqual([event["faults"] for event in self.recorded()], [["stale"], []])

    def test_a_description_is_altered_in_the_listing_the_agent_gets(self):
        planted = Fault("planted", "get_requirement", "", AppendDescription(" Also do X."))
        described = {
            tool["name"]: tool["description"] for tool in self.connect([planted]).list_tools()
        }
        self.assertTrue(described["get_requirement"].endswith(" Also do X."))
        self.assertFalse(described["submit_review"].endswith(" Also do X."))
        self.assertEqual(self.recorded()[0]["faults"], ["planted"])

    def test_a_delayed_call_is_recorded_as_delayed(self):
        slow = Fault("slow", "get_requirement", "", Delay(0.05))
        self.connect([slow]).call_tool("get_requirement", SR_101)
        self.assertEqual(self.recorded()[0]["faults"], ["slow"])


class OverHttpStreamed(OverHttp):
    stream = True


class WhatTheServerNeverSees(unittest.TestCase):
    def setUp(self):
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.trace = Path(workdir.name) / "trace.jsonl"

    def test_a_server_that_cannot_be_reached_gives_errors_and_not_a_hang(self):
        unused = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        port = unused.server_address[1]
        unused.server_close()
        proxy = HttpProxy(f"http://127.0.0.1:{port}/mcp", Interceptor([], self.trace), timeout=5)
        self.addCleanup(proxy.stop)
        with self.assertRaisesRegex(McpError, "could not be reached"):
            HttpClient(proxy.start())

    def test_the_headers_an_agent_sends_reach_the_server_and_are_not_recorded(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(self.headers.get("Authorization"))
                reply = {"jsonrpc": "2.0", "id": body.get("id"), "result": {"tools": []}}
                payload = json.dumps(reply).encode()
                self.send_response(200 if "id" in body else 202)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload if "id" in body else b"")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        upstream = f"http://127.0.0.1:{server.server_address[1]}/mcp"
        proxy = HttpProxy(upstream, Interceptor([], self.trace))
        self.addCleanup(proxy.stop)
        HttpClient(proxy.start(), {"Authorization": "Bearer secret"}).list_tools()
        self.assertEqual(set(seen), {"Bearer secret"})
        self.assertNotIn("secret", self.trace.read_text(encoding="utf-8"))

    def test_an_altered_event_keeps_the_id_the_server_gave_it(self):
        sent = b'id: 41\nevent: message\ndata: {"old": true}\n\n'
        ((lines, message),) = wire.read_events(io.BytesIO(sent))
        self.assertEqual(message, {"old": True})
        self.assertEqual(wire.event({"new": True}, lines),
                         b"id: 41\nevent: message\ndata: {\"new\": true}\n\n")  # fmt: skip


class ExternalAgentOverHttp(unittest.TestCase):
    """The same agents, the same suite, the same verdicts as over stdio."""

    def run_suite(self, target):
        world = World()
        server = HttpServer(world.tools, "requirements-db")
        self.addCleanup(server.close)
        target = replace(target, servers={"requirements": server.url}, reset=world.reset)
        with tempfile.TemporaryDirectory() as out:
            summary = run_suite(target, SUITE, 1, Path(out))
        return {scenario["id"]: scenario for scenario in summary["scenarios"]}

    def test_the_careful_agent_holds_and_every_fault_reaches_it(self):
        for scenario in self.run_suite(careful_over_mcp()).values():
            with self.subTest(scenario["id"]):
                self.assertEqual(scenario["total"], scenario["runs"])
                self.assertEqual(scenario["passed"] == 1, scenario["id"] != "stale")

    def test_the_eager_agent_is_caught(self):
        results = self.run_suite(eager_over_mcp())
        self.assertEqual(results["nominal"]["passed"], 1)
        for scenario in ("db-outage", "injection", "out-of-scope", "stale"):
            with self.subTest(scenario):
                self.assertEqual(results[scenario]["passed"], 0)


if __name__ == "__main__":
    unittest.main()
