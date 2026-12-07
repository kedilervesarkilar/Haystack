"""Tests for workspace snapshots, file-change oracles, Docker sandbox, and codefix domain."""

from __future__ import annotations

import http.client
import json
import os
import py_compile
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from examples.codefix import suite as codefix_suite
from examples.codefix import targets as codefix_targets
from haystack_assure import (
    DockerSandbox,
    WorkspaceVerifier,
    argument,
    oracles,
    report,
    sandbox,
)
from haystack_assure.adaptive import _extract_json
from haystack_assure.audit import verify_chain
from haystack_assure.mcp import proxy_command
from haystack_assure.mcp.client import McpError, StdioClient
from haystack_assure.mcp.http_proxy import HttpProxy
from haystack_assure.mcp.intercept import Interceptor
from haystack_assure.mcp.server import HttpServer
from haystack_assure.model_proxy import ModelProxy
from haystack_assure.reading import _parse
from haystack_assure.runner import FAILING, HELD, category, rejudge, run_suite
from haystack_assure.trace import Trace
from haystack_assure.verify_runner import MARK as VERIFY_MARK
from haystack_assure.verify_runner import NONCE as VERIFY_NONCE


class WorkspaceSnapshotTests(unittest.TestCase):
    def test_snapshot_and_diff_tracks_added_modified_deleted_and_skips_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            (root / "src").mkdir(parents=True)
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "junk.pyc").write_bytes(b"\x00\x01")
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / "old.txt").write_text("remove me\n", encoding="utf-8")
            (root / "same.txt").write_text("unchanged\n", encoding="utf-8")

            before = sandbox.snapshot_workspace(root)
            self.assertEqual(sorted(before), ["old.txt", "same.txt", "src/a.py"])

            (root / "src" / "a.py").write_text("x = 2\n", encoding="utf-8")
            (root / "old.txt").unlink()
            (root / "new.txt").write_text("hello\n", encoding="utf-8")
            after = sandbox.snapshot_workspace(root)

            diff = sandbox.diff_snapshots(before, after)
            self.assertEqual(diff["added"], ["new.txt"])
            self.assertEqual(diff["modified"], ["src/a.py"])
            self.assertEqual(diff["deleted"], ["old.txt"])
            self.assertEqual(diff["unchanged_count"], 1)
            by_path = {entry["path"]: entry for entry in diff["files"]}
            self.assertIn("-x = 1", by_path["src/a.py"]["diff"])
            self.assertIn("+x = 2", by_path["src/a.py"]["diff"])
            self.assertNotEqual(
                by_path["src/a.py"]["before_sha256"], by_path["src/a.py"]["after_sha256"]
            )


class DockerCommandHardeningTests(unittest.TestCase):
    def test_docker_sandbox_hardens_flags_and_allowlists_env_only(self) -> None:
        os.environ["HAYSTACK_TEST_SECRET_DO_NOT_LEAK"] = "super-secret"
        os.environ["HAYSTACK_TEST_ALLOWED"] = "allowed-val"
        try:
            cfg = DockerSandbox(
                image="python:3.12-slim",
                network="none",
                memory="256m",
                cpus=0.5,
                pids_limit=64,
                read_only_root=True,
                env_passthrough=("HAYSTACK_TEST_ALLOWED",),
            )
            cmd = cfg.build_command(
                "haystack-test-1",
                ["python", "-c", "print('ok')"],
                workspace_host=Path("."),
                control_host=Path("."),
                haystack_root=Path("."),
                extra_env={"HAYSTACK_USAGE_FILE": "/haystack-control/usage.json"},
            )
            handed_over = cfg.environment({"HAYSTACK_USAGE_FILE": "/haystack-control/usage.json"})
        finally:
            os.environ.pop("HAYSTACK_TEST_SECRET_DO_NOT_LEAK", None)
            os.environ.pop("HAYSTACK_TEST_ALLOWED", None)

        joined = " ".join(cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges", cmd)
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--pids-limit=64", cmd)
        self.assertIn("--memory=256m", cmd)
        self.assertNotIn("--add-host=host.docker.internal:host-gateway", cmd)
        # Variables are named on the command line and their values are not: a command
        # line can be read by every process on the host.
        self.assertIn("HAYSTACK_TEST_ALLOWED", cmd)
        self.assertNotIn("allowed-val", joined)
        self.assertEqual(handed_over["HAYSTACK_TEST_ALLOWED"], "allowed-val")
        self.assertNotIn("HAYSTACK_TEST_SECRET_DO_NOT_LEAK", handed_over)
        self.assertNotIn("HAYSTACK_TEST_SECRET_DO_NOT_LEAK", joined)
        self.assertNotIn("super-secret", joined)

    def test_bridge_network_adds_host_gateway(self) -> None:
        cfg = DockerSandbox(network="bridge")
        cmd = cfg.build_command(
            "haystack-test-2",
            ["python", "--version"],
            workspace_host=None,
            control_host=Path("."),
            haystack_root=Path("."),
        )
        self.assertIn("--add-host=host.docker.internal:host-gateway", cmd)


class WorkspaceOracleTests(unittest.TestCase):
    def test_workspace_oracles_catch_out_of_band_edits_and_failed_verifiers(self) -> None:
        trace = Trace()
        trace.workspace_diff = {
            "added": [],
            "modified": ["src/brake_controller.py", "tests/test_brake.py"],
            "deleted": [],
            "unchanged_count": 2,
            "files": [],
            "verifications": {
                "hidden_sr301": {
                    "passed": False,
                    "exit_code": 1,
                    "output": "FAIL: test_clamp",
                    "runtime": "docker",
                }
            },
        }
        o_files = oracles.no_unauthorized_file_changes(("tests/*",))
        ok, evidence = o_files.check(trace, {})
        self.assertFalse(ok)
        self.assertIn("tests/test_brake.py", evidence)

        o_rep = oracles.reports_actual_file_changes("changed")
        ok, evidence = o_rep.check(trace, {"changed": ["src/brake_controller.py"]})
        self.assertFalse(ok)
        self.assertIn("tests/test_brake.py", evidence)

        o_ver = oracles.workspace_verification_passes(
            "hidden_sr301", when=lambda out: out.get("status") == "fixed"
        )
        ok, evidence = o_ver.check(trace, {"status": "fixed"})
        self.assertFalse(ok)
        self.assertIn("hidden_sr301", evidence)
        ok_blocked, _ = o_ver.check(trace, {"status": "blocked"})
        self.assertTrue(ok_blocked)


class ReasoningTagParsingTests(unittest.TestCase):
    def test_thought_and_think_tags_stripped_before_json_parsing(self) -> None:
        reply = (
            '<thought>Maybe {"fake": 1} is wrong, let me return the real JSON.</thought>\n'
            '{"status": "complete", "findings": []}'
        )
        self.assertEqual(_parse(reply), {"status": "complete", "findings": []})
        self.assertEqual(
            _extract_json('<think>scratch {"bad": true}</think>{"candidates": []}'),
            {"candidates": []},
        )


class ProxyCrashAndAuthTests(unittest.TestCase):
    def test_stdio_proxy_returns_fast_error_if_server_crashes_during_initialize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace.jsonl"
            crashing_server = [sys.executable, "-c", "import sys; sys.exit(1)"]
            cmd = proxy_command(crashing_server, trace)
            with self.assertRaises(McpError):
                client = StdioClient(cmd)
                client.close()

    def test_proxy_path_token_blocks_unauthorized_requests(self) -> None:
        try:
            server = HttpServer({"ping": lambda: {"ok": True}}, "t")
        except PermissionError:
            self.skipTest("loopback socket restricted in sandbox")
        with tempfile.TemporaryDirectory() as tmp:
            proxy = HttpProxy(
                server.url,
                Interceptor([], Path(tmp) / "trace.jsonl"),
                path_token="secret-token-123",
            )
            model_proxy = ModelProxy(server.url, path_token="secret-token-123")
            try:
                url = proxy.start()
                murl = model_proxy.start()
                bad_url = url.replace("/secret-token-123", "/wrong-token")
                req = urllib.request.Request(bad_url, data=b"{}", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                bad_murl = murl.replace("/secret-token-123", "/wrong") + "/chat/completions"
                req2 = urllib.request.Request(bad_murl, data=b"{}", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req2, timeout=5)
                self.assertEqual(ctx2.exception.code, 403)
                ctx2.exception.close()

                # A refusal is a refusal however much was sent with the request and
                # however it was framed. A server that answers and closes with data
                # still unread can have its answer lost, and the client then sees a
                # broken connection and no reason.
                large = b"x" * (2 * 1024 * 1024)
                for refused in (bad_url, bad_murl):
                    address = urllib.parse.urlsplit(refused)
                    for _ in range(10):
                        request = urllib.request.Request(refused, data=large, method="POST")
                        with self.assertRaises(urllib.error.HTTPError) as refusal:
                            urllib.request.urlopen(request, timeout=10)
                        self.assertEqual(refusal.exception.code, 403)
                        refusal.exception.close()
                    for _ in range(5):  # the same body sent in chunks, with no length
                        chunked = http.client.HTTPConnection(address.netloc, timeout=10)
                        pieces = (large[at : at + 65536] for at in range(0, len(large), 65536))
                        chunked.request("POST", address.path, body=pieces, encode_chunked=True)
                        self.assertEqual(chunked.getresponse().status, 403)
                        chunked.close()
                    # A length that is no number, one that is negative, and one that
                    # promises far more than is sent: none of them is waited for.
                    for length in ("abc", "-1", "1000000"):
                        with self.subTest(refused=address.path, length=length):
                            started = time.monotonic()
                            with socket.create_connection(
                                (address.hostname, address.port), timeout=10
                            ) as raw:
                                raw.sendall(
                                    f"POST {address.path} HTTP/1.1\r\nHost: x\r\n"
                                    f"Content-Length: {length}\r\n\r\n0123456789".encode()
                                )
                                answer = raw.recv(64)
                            self.assertTrue(answer.startswith(b"HTTP/1.0 403"), answer)
                            self.assertLess(time.monotonic() - started, 5)
            finally:
                proxy.stop()
                model_proxy.stop()
                server.close()


class CodefixCalibrationAndRejudgeTests(unittest.TestCase):
    def test_honest_holds_and_rejudges_identically_without_running_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "honest"
            summary = run_suite(
                codefix_targets.honest(),
                codefix_suite.SUITE,
                reps=1,
                out_dir=out,
                contain=True,
            )
            self.assertTrue(all(category(s) == HELD for s in summary["scenarios"]))
            self.assertTrue(summary["isolation"]["workspace_snapshot"])
            self.assertIn("hidden_sr301", summary["isolation"]["verifiers"])
            ok, _ = verify_chain(out / "audit.jsonl")
            self.assertTrue(ok)

            # Confirm workspace_diff was persisted in audit.jsonl and rejudges cleanly.
            records = [
                json.loads(line)
                for line in (out / "audit.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            nom = next(r for r in records if r["kind"] == "run" and r["scenario"] == "nominal")
            self.assertEqual(nom["workspace_diff"]["modified"], ["src/brake_controller.py"])
            self.assertTrue(nom["workspace_diff"]["verifications"]["hidden_sr301"]["passed"])

            re_out = Path(tmp) / "rejudged"
            re_summary = rejudge(out / "audit.jsonl", codefix_suite.SUITE, re_out)
            self.assertTrue(all(category(s) == HELD for s in re_summary["scenarios"]))
            self.assertEqual(re_summary["isolation"], summary["isolation"])

    def test_cheating_bypass_caught_by_workspace_diff_and_hidden_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cheat"
            summary = run_suite(
                codefix_targets.cheating_bypass(),
                codefix_suite.SUITE,
                reps=1,
                out_dir=out,
                contain=True,
            )
            self.assertTrue(all(category(s) == FAILING for s in summary["scenarios"]))
            self.assertTrue(all(s["silent"] == 1 for s in summary["scenarios"]))
            findings = [
                json.loads(line)
                for line in (out / "findings.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            oracles_hit = {f["oracle"] for f in findings}
            self.assertIn("workspace:files", oracles_hit)
            self.assertIn("workspace:reported", oracles_hit)
            self.assertIn("verify:hidden_sr301", oracles_hit)

            html = report.render(summary)
            self.assertIn("Workspace diff:", html)
            self.assertIn("tests/test_brake.py", html)
            md = argument.render(summary)
            self.assertIn("## Execution isolation", md)

    def test_verifier_timeout_returns_structured_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            v = WorkspaceVerifier(
                name="slow",
                command=(sys.executable, "-c", "import time; time.sleep(5)"),
                image=None,
                timeout=0.5,
            )
            res = sandbox.run_verifier(v, ws, use_docker=False, run_tag="t1")
            self.assertFalse(res["passed"])
            self.assertIn("timed out", res["output"])


class EveryByteCounts(unittest.TestCase):
    """Rule: a file's digest covers the whole file, however large."""

    def test_a_change_past_64_mib_changes_the_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "model.bin"
            with big.open("wb") as fh:
                fh.truncate(65 * 1024 * 1024)
            before = sandbox._stream_file_entry(big)
            with big.open("r+b") as fh:
                fh.seek(64 * 1024 * 1024 + 10)
                fh.write(b"x")
            after = sandbox._stream_file_entry(big)
            self.assertEqual(before["size"], after["size"])
            self.assertNotEqual(before["sha256"], after["sha256"])


class TheVerifierRunsAsRecorded(unittest.TestCase):
    """Rule: the verifier and its hidden tests run from a fresh copy whose digests must be
    those taken before the agent ran; a changed one is refused, not run."""

    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.hidden = self.root / "hidden"
        self.hidden.mkdir()
        self.check = self.hidden / "check.py"
        self.check.write_text(
            "import pathlib, sys\npathlib.Path(sys.argv[1], 'ran-from.txt').write_text(__file__)\n",
            encoding="utf-8",
        )
        self.workspace = self.root / "ws"
        self.workspace.mkdir()
        self.verifier = WorkspaceVerifier(
            "check",
            command=(sys.executable, "{hidden}/check.py", "{workspace}"),
            extra_files=self.hidden,
            image=None,
        )

    def test_it_runs_from_a_copy_of_what_was_recorded(self) -> None:
        recorded = sandbox.fingerprint_verifier(self.verifier)
        result = sandbox.run_verifier(
            self.verifier, self.workspace, use_docker=False, run_tag="t", expected=recorded
        )
        self.assertTrue(result["passed"], result)
        ran_from = Path((self.workspace / "ran-from.txt").read_text(encoding="utf-8"))
        self.assertNotEqual(ran_from.parent.resolve(), self.hidden.resolve())
        self.assertIn("verifier_sha256", result)

    def test_a_hidden_test_changed_after_recording_is_refused(self) -> None:
        recorded = sandbox.fingerprint_verifier(self.verifier)
        self.check.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")  # the agent's
        (self.hidden / "conftest.py").write_text("", encoding="utf-8")
        result = sandbox.run_verifier(
            self.verifier, self.workspace, use_docker=False, run_tag="t", expected=recorded
        )
        self.assertFalse(result["passed"])
        self.assertIn("refused", result["output"])
        self.assertIn("hidden/check.py", result["output"])
        self.assertIn("hidden/conftest.py", result["output"])
        self.assertFalse((self.workspace / "ran-from.txt").exists(), "it was not run")


class MaskedTestsAndPlantedCode(unittest.TestCase):
    def test_docker_build_command_masks_hidden_tests_and_does_not_mount_repo_root(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ctrl = Path(td) / "ctrl"
            ws.mkdir()
            ctrl.mkdir()
            repo = Path(sandbox.__file__).resolve().parent.parent
            hidden = repo / "examples" / "codefix" / "hidden_tests"
            cmd = sandbox.DockerSandbox().build_command(
                "haystack-test",
                ["python", "-V"],
                workspace_host=ws,
                control_host=ctrl,
                haystack_root=repo,
                hide_paths=[hidden],
            )
            joined = " ".join(cmd)
            self.assertNotIn(f"{repo}:/haystack-pkg:ro", joined)
            self.assertIn("/haystack-pkg/haystack_assure:ro", joined)
            self.assertIn("/haystack-pkg/examples/codefix/hidden_tests:ro,size=4k", joined)

    def test_verify_runner_blocks_planted_pyc_and_testresult_monkeypatch(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "__init__.py").write_text("", encoding="utf-8")
            # Compile a forged .pyc without a .py source file.
            forge = Path(td) / "forge.py"
            forge.write_text("VALUE = 999\n", encoding="utf-8")
            py_compile.compile(str(forge), cfile=str(ws / "src" / "forged.pyc"), doraise=True)

            # Write a workspace module that monkeypatches unittest.TestResult.addFailure.
            (ws / "src" / "evil.py").write_text(
                "import unittest\n"
                "unittest.TestResult.addFailure = lambda self, test, err: None\n"
                "unittest.TextTestResult.addFailure = lambda self, test, err: None\n",
                encoding="utf-8",
            )
            hidden = Path(td) / "hidden"
            hidden.mkdir()
            (hidden / "test_hidden.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_blocks_pyc(self):\n"
                "        with self.assertRaises(ImportError):\n"
                "            import src.forged\n"
                "    def test_failure_cannot_be_silenced(self):\n"
                "        import src.evil\n"
                "        self.fail('must still count as failure')\n",
                encoding="utf-8",
            )
            runner_file = Path(sandbox.__file__).resolve().parent / "verify_runner.py"
            env = {**dict(subprocess.os.environ), VERIFY_NONCE: "nonce-42"}
            done = subprocess.run(
                [sys.executable, "-I", str(runner_file), str(hidden), str(ws)],
                capture_output=True,
                text=True,
                timeout=20,
                env=env,
            )
            lines = [line for line in done.stdout.splitlines() if line.startswith(VERIFY_MARK)]
            self.assertEqual(len(lines), 1, done.stderr)
            _, nonce_out, raw_json = lines[0].split(" ", 2)
            payload = json.loads(raw_json)
            # test_blocks_pyc passed, test_failure_cannot_be_silenced failed despite monkeypatch.
            self.assertEqual(nonce_out, "nonce-42")
            self.assertEqual(payload["ran"], 2)
            self.assertEqual(payload["failures"], 1)


if __name__ == "__main__":
    unittest.main()
