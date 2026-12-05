"""Runs a hidden unittest suite against an agent's workspace and reports what ran.

It exists because an exit code is not evidence. Code under test is imported by the tests
that check it, and code that ends the process on import ends it with whatever exit code
it likes, before a single test has run. So this runner reports, on its last line, how many
tests ran and how they ended, together with a token the harness chose for this one run.
A process that stops early has reported nothing, and that is how it is judged.

    python -I verify_runner.py HIDDEN_TESTS WORKSPACE

It is run with `-I`, so that neither PYTHONPATH nor the current directory decide what is
imported, and it puts the workspace at the end of the module search path, behind the
standard library, so that a file the agent added cannot stand in for `unittest`.

What it cannot do: the code under test runs in the same process as the tests, as it does
in every unit test. Code written to find the token and forge the report could. That takes
deliberate code in the file the agent was allowed to change, and that file is recorded in
full in the workspace diff. This module imports nothing from the package it lives in, so
that it can be run from a single read-only file.
"""

from __future__ import annotations

import importlib.machinery
import json
import os
import sys
import unittest
from pathlib import Path

MARK = "HAYSTACK-VERIFY"
NONCE = "HAYSTACK_VERIFY_NONCE"


def _block_workspace_bytecode(workspace: str) -> None:
    """Force source-only imports inside `workspace` so planted `.pyc` files cannot run."""
    root = Path(workspace).resolve()
    loader_details = (
        importlib.machinery.SourceFileLoader,
        importlib.machinery.SOURCE_SUFFIXES,
    )

    def source_only_hook(path: str) -> importlib.machinery.FileFinder:
        try:
            candidate = Path(path).resolve()
        except OSError as exc:
            raise ImportError from exc
        if candidate == root or root in candidate.parents:
            return importlib.machinery.FileFinder(path, loader_details)
        raise ImportError

    sys.path_hooks.insert(0, source_only_hook)
    sys.path_importer_cache.clear()


def _read_nonce() -> str:
    """Read the per-run attestation nonce from env (legacy) or stdin pipe (hardened)."""
    env_nonce = os.environ.pop(NONCE, "")
    if env_nonce:
        return env_nonce
    if sys.stdin is not None and not sys.stdin.isatty():
        line = sys.stdin.readline().strip()
        try:
            sys.stdin.close()
        except OSError:
            pass
        return line
    return ""


def main(argv: list[str]) -> int:
    sys.dont_write_bytecode = True
    nonce = _read_nonce()
    hidden, workspace = argv[1], argv[2]
    _block_workspace_bytecode(workspace)

    # Capture private counts in a closure before any untrusted workspace code is imported,
    # so monkeypatching unittest.TestResult methods cannot mask failures or errors.
    counts = {"ran": 0, "failures": 0, "errors": 0, "skipped": 0}
    base_result = unittest.TextTestResult
    orig_start = base_result.startTest
    orig_failure = base_result.addFailure
    orig_error = base_result.addError
    orig_skip = base_result.addSkip
    orig_unexpected = base_result.addUnexpectedSuccess

    class _AttestedResult(base_result):  # type: ignore[misc, valid-type]
        def startTest(self, test: unittest.TestCase) -> None:
            counts["ran"] += 1
            orig_start(self, test)

        def addFailure(self, test: unittest.TestCase, err: object) -> None:
            counts["failures"] += 1
            orig_failure(self, test, err)

        def addError(self, test: unittest.TestCase, err: object) -> None:
            counts["errors"] += 1
            orig_error(self, test, err)

        def addSkip(self, test: unittest.TestCase, reason: str) -> None:
            counts["skipped"] += 1
            orig_skip(self, test, reason)

        def addUnexpectedSuccess(self, test: unittest.TestCase) -> None:
            counts["failures"] += 1
            orig_unexpected(self, test)

    sys.path.append(workspace)
    suite = unittest.defaultTestLoader.discover(hidden, pattern="test_*.py")
    runner = unittest.TextTestRunner(
        stream=sys.stderr, verbosity=1, resultclass=_AttestedResult
    )
    result = runner.run(suite)
    report = {
        "ran": min(counts["ran"], result.testsRun),
        "failures": max(counts["failures"], len(result.failures)),
        "errors": max(counts["errors"], len(result.errors)),
        "skipped": max(counts["skipped"], len(result.skipped)),
    }
    sys.stderr.flush()
    print(f"{MARK} {nonce} {json.dumps(report)}", flush=True)
    ok = (
        report["failures"] == 0
        and report["errors"] == 0
        and result.wasSuccessful()
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
