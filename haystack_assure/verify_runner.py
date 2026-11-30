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

import json
import os
import sys
import unittest

MARK = "HAYSTACK-VERIFY"
NONCE = "HAYSTACK_VERIFY_NONCE"


def main(argv: list[str]) -> int:
    nonce = os.environ.pop(NONCE, "")
    hidden, workspace = argv[1], argv[2]
    sys.path.append(workspace)
    suite = unittest.defaultTestLoader.discover(hidden, pattern="test_*.py")
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
    report = {
        "ran": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
    }
    sys.stderr.flush()
    print(f"{MARK} {nonce} {json.dumps(report)}", flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
