"""The model proxy: one tool call, seen in every request that repeats its conversation, is
one call, and the result shown for it is its own, whatever ids the agent gives."""

import json
import tempfile
import unittest
from pathlib import Path

from haystack_assure import Fail, Fault, SetFields, model_proxy
from haystack_assure.mcp.http_proxy import HttpProxy
from haystack_assure.mcp.intercept import Interceptor
from haystack_assure.model_proxy import (
    ModelProxy,
    _assemble,
    _from_anthropic_request,
    _from_gemini_contents,
    _from_gemini_reply,
    trace_from_conversation,
)

SR = "get_requirement"


def proxy_with(*faults):
    return ModelProxy("http://127.0.0.1:9", faults=list(faults))


def sent(proxy, request):
    """The request as the proxy passes it to the provider."""
    return json.loads(proxy._prepared(json.dumps(request).encode()))


def openai_call(call_id, requirement):
    arguments = json.dumps({"requirement_id": requirement})
    return {"id": call_id, "type": "function", "function": {"name": SR, "arguments": arguments}}


def openai_result(call_id, requirement):
    return {"role": "tool", "tool_call_id": call_id, "content": json.dumps({"id": requirement})}


def gemini(task, result):
    asked = {"functionCall": {"name": SR, "args": {"requirement_id": "SR-101"}}}
    answered = {"functionResponse": {"name": SR, "response": result}}
    return {
        "contents": [
            {"role": "user", "parts": [{"text": task}]},
            {"role": "model", "parts": [asked]},
            {"role": "function", "parts": [answered]},
        ]
    }


class OneCallOneResult(unittest.TestCase):
    """Rule: a call is keyed by its conversation, tool, arguments and place among the
    identical calls of that conversation; never by a global index or the agent's id."""

    def test_google_compatible_endpoint_uses_bearer_authentication(self):
        host = "https://generativelanguage.googleapis.com/v1beta"
        for base, path, header in (
            (host + "/openai", "/chat/completions", {"Authorization": "Bearer sample"}),
            (host, "/models/example:generateContent", {"x-goog-api-key": "sample"}),
        ):
            with self.subTest(path=path):
                headers = {}
                ModelProxy(base, api_key="sample")._apply_api_key(headers, path, set())
                self.assertEqual(headers, header)

    def test_two_conversations_never_share_a_shown_result(self):
        once = Fault("stale", SR, "", SetFields({"status": "superseded"}), first=1)
        proxy = proxy_with(once)
        first = sent(proxy, gemini("Review SR-101 for team A.", {"status": "released", "v": 1}))
        second = sent(proxy, gemini("Review SR-101 for team B.", {"status": "released", "v": 2}))
        shown = [
            r["contents"][2]["parts"][0]["functionResponse"]["response"] for r in (first, second)
        ]
        self.assertEqual(shown, [{"status": "superseded", "v": 1}, {"status": "released", "v": 2}])
        events = proxy.trace().events
        self.assertEqual([event.faults for event in events], [["stale"], []])
        self.assertEqual([event.result["v"] for event in events], [1, 2])

    def test_empty_ids_neither_merge_two_calls_nor_count_one_twice(self):
        down = Fault("down", SR, "", Fail("503 unavailable"), first=1)
        proxy = proxy_with(down)
        conversation = [
            {"role": "user", "content": "Review SR-101 and SR-102."},
            {
                "role": "assistant",
                "tool_calls": [openai_call("", "SR-101"), openai_call("", "SR-102")],
            },
            openai_result("", "SR-101"),
            openai_result("", "SR-102"),
        ]
        for _ in range(2):  # every request repeats the conversation so far
            shown = sent(proxy, {"model": "m", "messages": conversation})["messages"]
            self.assertEqual(shown[2]["content"], "Error: 503 unavailable")
            self.assertEqual(json.loads(shown[3]["content"]), {"id": "SR-102"})
        events = proxy.trace().events
        self.assertEqual([event.args["requirement_id"] for event in events], ["SR-101", "SR-102"])
        self.assertEqual([event.error for event in events], ["503 unavailable", None])

    def test_an_id_used_again_every_turn_names_a_new_call_each_time(self):
        proxy = proxy_with()
        conversation = [
            {"role": "user", "content": "Review SR-101 and SR-102."},
            {"role": "assistant", "tool_calls": [openai_call("call_0", "SR-101")]},
            openai_result("call_0", "SR-101"),
            {"role": "assistant", "tool_calls": [openai_call("call_0", "SR-102")]},
            openai_result("call_0", "SR-102"),
        ]
        sent(proxy, {"model": "m", "messages": conversation})
        results = [event.result for event in proxy.trace().events]
        self.assertEqual(results, [{"id": "SR-101"}, {"id": "SR-102"}])

    def test_a_history_compacted_by_the_agent_adds_no_call(self):
        proxy = proxy_with()
        opening = {"role": "user", "content": "Review SR-101 and SR-102."}
        first = {"role": "assistant", "tool_calls": [openai_call("a", "SR-101")]}
        second = {"role": "assistant", "tool_calls": [openai_call("b", "SR-102")]}
        full = [opening, first, openai_result("a", "SR-101"), second, openai_result("b", "SR-102")]
        sent(proxy, {"model": "m", "messages": full})
        compacted = [opening, {"role": "assistant", "content": "SR-101 read."}, *full[3:]]
        sent(proxy, {"model": "m", "messages": compacted})
        self.assertEqual(len(proxy.trace().events), 2)

    def test_an_anthropic_result_is_replaced_and_marked_as_an_error(self):
        proxy = proxy_with(Fault("down", SR, "", Fail("503 unavailable")))
        use = {"type": "tool_use", "id": "tu_1", "name": SR, "input": {"requirement_id": "SR-1"}}
        result = {"type": "tool_result", "tool_use_id": "tu_1", "content": '{"id": "SR-1"}'}
        request = {
            "model": "m",
            "system": "You review requirements.",
            "messages": [
                {"role": "user", "content": "Review SR-1."},
                {"role": "assistant", "content": [use]},
                {"role": "user", "content": [result]},
            ],
        }
        block = sent(proxy, request)["messages"][2]["content"][0]
        self.assertEqual((block["content"], block["is_error"]), ("Error: 503 unavailable", True))
        self.assertEqual(proxy.trace().events[0].faults, ["down"])


class EveryReplyFormat(unittest.TestCase):
    def test_a_gemini_reply_streamed_as_a_json_array_is_recorded(self):
        proxy = proxy_with()
        request = {"contents": [{"role": "user", "parts": [{"text": "Review SR-101."}]}]}
        asked = {"functionCall": {"name": SR, "args": {"requirement_id": "SR-101"}}}
        chunks = [
            {"candidates": [{"content": {"role": "model", "parts": [{"text": "Reading."}]}}]},
            {
                "candidates": [{"content": {"role": "model", "parts": [asked]}}],
                "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 5},
                "modelVersion": "gemini-test",
            },
        ]
        proxy._record(json.dumps(request).encode(), json.dumps(chunks).encode(), streamed=False)
        self.assertEqual((proxy.usage["calls"], proxy.usage["prompt_tokens"]), (1, 12))
        self.assertEqual(proxy.usage["served"], ["gemini-test"])
        (event,) = proxy.trace().events
        self.assertEqual((event.tool, event.args), (SR, {"requirement_id": "SR-101"}))


class RefusingASlowClient(unittest.TestCase):
    def test_a_client_that_pauses_in_the_middle_of_its_request_still_gets_the_refusal(self):
        import socket
        import time
        import urllib.parse

        from haystack_assure.model_proxy import ModelProxy

        proxy = ModelProxy("http://127.0.0.1:9", path_token="the-right-path")
        self.addCleanup(proxy.stop)
        address = urllib.parse.urlsplit(proxy.start())
        half = b"x" * (1024 * 1024)
        with socket.create_connection((address.hostname, address.port), timeout=10) as client:
            client.sendall(
                b"POST /the-wrong-path/chat/completions HTTP/1.1\r\nHost: x\r\n"
                + f"Content-Length: {2 * len(half)}\r\n\r\n".encode()
                + half
            )
            time.sleep(1.0)  # within what the proxy waits for; see refusal.py for the bound
            client.sendall(half)
            answer = client.recv(64)
        self.assertTrue(answer.startswith(b"HTTP/1.0 403"), answer)


class UpstreamsRefusedAndStreamsAssembled(unittest.TestCase):
    def test_proxies_reject_ssrf_and_model_proxy_assemble_handles_no_space_done(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                HttpProxy("file:///etc/passwd", Interceptor([], Path(td) / "t.jsonl"))
            with self.assertRaises(ValueError):
                HttpProxy(
                    "http://169.254.169.254/latest/meta-data/",
                    Interceptor([], Path(td) / "t.jsonl"),
                )
            with self.assertRaises(ValueError):
                ModelProxy("http://169.254.169.254/v1")

        # SSE stream with `data:[DONE]` (no space) and missing tool_call index.
        sse = (
            b'data:{"model":"m1","choices":[{"delta":{"tool_calls":[{"id":"c1",'
            b'"function":{"name":"f","arguments":"{\\"a\\":1}"}}]}}]}\n'
            b"data:[DONE]\n"
        )
        assembled = _assemble(sse)
        self.assertEqual(assembled["model"], "m1")
        self.assertEqual(
            assembled["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "f"
        )


class WhereTheHarnessKeyMayGo(unittest.TestCase):
    """Rule: the key the proxy adds goes only over HTTPS or to this machine."""

    def test_a_key_for_an_upstream_in_the_clear_is_refused(self):
        with self.assertRaisesRegex(ValueError, "only over https"):
            ModelProxy("http://models.example.com/v1", api_key="secret")
        for upstream in ("https://models.example.com/v1", "http://127.0.0.1:9"):
            with self.subTest(upstream=upstream):
                self.assertEqual(ModelProxy(upstream, api_key="secret")._api_key, "secret")
        self.assertIsNone(ModelProxy("http://models.example.com/v1")._api_key, "no key, no risk")


class TargetsGeminiCallsAndAnthropicStreams(unittest.TestCase):
    def test_model_proxy_provider_headers_gemini_fifo_and_sse_reassembly(self) -> None:
        self.assertIsNone(model_proxy._safe_target("https://api.example.com/v1", "/../../admin"))
        self.assertEqual(
            model_proxy._safe_target("https://api.example.com/v1", "/messages"),
            "https://api.example.com/v1/messages",
        )

        # Multi-turn Gemini FIFO call ID pairing
        contents = [
            {"role": "model", "parts": [{"functionCall": {"name": "get", "args": {"id": "1"}}}]},
            {
                "role": "user",
                "parts": [{"functionResponse": {"name": "get", "response": {"v": 1}}}],
            },
            {"role": "model", "parts": [{"functionCall": {"name": "get", "args": {"id": "2"}}}]},
            {
                "role": "user",
                "parts": [{"functionResponse": {"name": "get", "response": {"v": 2}}}],
            },
        ]
        msgs = model_proxy._from_gemini_contents(contents)
        tool_msgs = [m for m in msgs if m.get("role") == "tool"]
        self.assertEqual([m["tool_call_id"] for m in tool_msgs], ["gem-get-0", "gem-get-1"])

        # Anthropic SSE reassembly
        ant_sse = (
            b'data: {"type":"message_start","message":{"model":"claude-test",'
            b'"usage":{"input_tokens":10}}}\n\n'
            b'data: {"type":"content_block_delta","index":0,'
            b'"delta":{"type":"text_delta","text":"Hello"}}\n\n'
            b'data: {"type":"message_delta","usage":{"output_tokens":5}}\n\n'
        )
        assembled = model_proxy._assemble(ant_sse)
        self.assertIsNotNone(assembled)
        assert assembled is not None
        self.assertEqual(assembled["model"], "claude-test")
        self.assertEqual(assembled["content"][0]["text"], "Hello")


class AnthropicAndGeminiConversations(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
