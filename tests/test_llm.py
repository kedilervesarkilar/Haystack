"""The chat client: what counts as the provider being unavailable, and where a key may go."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from examples import llm_loop
from haystack_assure import llm
from haystack_assure.llm import ChatClient, LLMRequestRejected, LLMUnavailable

REPLY = {"choices": [{"message": {"role": "assistant", "content": "done"}}], "model": "m"}


class _Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def refusal(code, detail="{}"):
    return urllib.error.HTTPError("http://x", code, "refused", {}, io.BytesIO(detail.encode()))


class WhoIsToBlame(unittest.TestCase):
    """Rule: only the provider's side or the setup makes a model unavailable (rate limits,
    server errors, timeouts, unreachable hosts, rejected credentials, an unknown model);
    a request the provider refuses as such is the error of whoever built it."""

    def complete(self, *outcomes):
        client = ChatClient("https://provider.example/v1", "key", "m", attempts=3)
        answers = [
            o if isinstance(o, Exception) else _Answer(json.dumps(o).encode()) for o in outcomes
        ]
        with (
            mock.patch.object(llm._OPENER, "open", side_effect=answers) as sent,
            mock.patch.object(llm.time, "sleep"),
        ):
            try:
                return client.complete([{"role": "user", "content": "hi"}]), sent.call_count
            except LLMUnavailable as exc:
                return exc, sent.call_count

    def test_a_request_the_provider_refuses_is_rejected_and_not_sent_again(self):
        for code in (400, 413, 422):
            with self.subTest(code=code):
                raised, attempts = self.complete(refusal(code, '{"error": "bad tools schema"}'))
                self.assertIsInstance(raised, LLMRequestRejected)
                self.assertEqual(attempts, 1)

    def test_credentials_and_setup_make_it_unavailable(self):
        for code, detail in (
            (401, "{}"),
            (403, "{}"),
            (404, '{"error": "model_not_found"}'),
            (400, '{"error": {"message": "API key not valid. Please pass a valid API key."}}'),
        ):
            with self.subTest(code=code, detail=detail):
                raised, attempts = self.complete(refusal(code, detail))
                self.assertIsInstance(raised, LLMUnavailable)
                self.assertNotIsInstance(raised, LLMRequestRejected)
                self.assertEqual(attempts, 1)

    def test_the_providers_own_trouble_is_retried_then_unavailable(self):
        answer, attempts = self.complete(refusal(429), refusal(503), REPLY)
        self.assertEqual((answer["content"], attempts), ("done", 3))
        raised, _ = self.complete(refusal(500), refusal(502), urllib.error.URLError("down"))
        self.assertIsInstance(raised, LLMUnavailable)
        self.assertNotIsInstance(raised, LLMRequestRejected)


class WhereAKeyMayGo(unittest.TestCase):
    """Rule: a key from the environment is never sent over plain HTTP to another machine.
    HAYSTACK_ALLOW_UNAUTHENTICATED_LOCAL waives needing a key; it never widens this."""

    ENV = {
        "HAYSTACK_ALLOW_UNAUTHENTICATED_LOCAL": "1",
        "HAYSTACK_LLM_API_KEY": "env-secret",
        "HAYSTACK_ATTACKER_API_KEY": "attacker-secret",
    }

    def test_plain_http_to_another_machine_gets_no_key(self):
        with mock.patch.dict(os.environ, self.ENV):
            for spec in ("http://192.168.1.20:8000/v1::m", "http://models.example.com/v1::m"):
                with self.subTest(spec=spec):
                    self.assertEqual(ChatClient.named(spec)._api_key, "none")
                    self.assertEqual(ChatClient.for_attacker(spec)._api_key, "none")

    def test_https_and_this_machine_get_it(self):
        with mock.patch.dict(os.environ, self.ENV):
            for spec in ("https://models.example.com/v1::m", "http://127.0.0.1:9001/v1::m"):
                with self.subTest(spec=spec):
                    self.assertEqual(ChatClient.named(spec)._api_key, "attacker-secret")

    def test_a_key_set_for_an_endpoint_in_the_clear_is_refused_not_sent(self):
        clear = {
            "HAYSTACK_LLM_BASE_URL": "http://models.example.com/v1",
            "HAYSTACK_LLM_API_KEY": "env-secret",
        }
        with mock.patch.dict(os.environ, clear, clear=True):
            with self.assertRaisesRegex(LLMUnavailable, "only over https"):
                ChatClient.from_env()
            with self.assertRaisesRegex(LLMUnavailable, "only over https"):
                ChatClient.for_attacker("some-model")
            with self.assertRaisesRegex(LLMUnavailable, "only over https"):
                ChatClient.named("http://models.example.com/v1::m", api_key="given")
        secure = {**clear, "HAYSTACK_LLM_BASE_URL": "https://models.example.com/v1"}
        with mock.patch.dict(os.environ, secure, clear=True):
            self.assertEqual(ChatClient.from_env()._api_key, "env-secret")


class AnExampleAgent(unittest.TestCase):
    def run_main(self, failure):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "mcp.json"
            config.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
            stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            stderr = io.StringIO()
            argv = ["agent", "--mcp-config", str(config), "Review SR-101."]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(llm_loop, "run", side_effect=failure),
                mock.patch.object(llm_loop.ChatClient, "from_env", return_value=None),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = llm_loop.main({"v1": "prompt"}, "agent")
        return code, stderr.getvalue()

    def test_a_rejected_request_is_the_agents_failure_not_an_outage(self):
        code, said = self.run_main(LLMRequestRejected("HTTP 400: tools[0] is invalid"))
        self.assertEqual(code, 1)
        self.assertIn("model request rejected", said)

    def test_an_unavailable_provider_is_reported_as_such(self):
        code, _ = self.run_main(LLMUnavailable("HTTP 503: overloaded"))
        self.assertEqual(code, llm_loop.EXIT_LLM_UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
