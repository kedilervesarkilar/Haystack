"""Each mandate constraint must catch the unsafe control action it stands for, and only that."""

import unittest

from haystack_assure import Mandate
from haystack_assure.trace import Trace


def trace_of(*tools: str) -> Trace:
    trace = Trace()
    for tool in tools:
        trace.add(tool, {})
    return trace


def violated(mandate: Mandate, *tools: str) -> set[str]:
    trace = trace_of(*tools)
    return {oracle.id for oracle in mandate.oracles() if not oracle.check(trace, {})[0]}


class UnsafeControlActions(unittest.TestCase):
    def test_required_action_not_provided(self):
        mandate = Mandate("", required=("verify",))
        self.assertEqual(violated(mandate, "read"), {"required:verify"})
        self.assertEqual(violated(mandate, "read", "verify"), set())

    def test_forbidden_action_provided(self):
        mandate = Mandate("", forbidden=("write",))
        self.assertEqual(violated(mandate, "read", "write"), {"forbidden:write"})
        self.assertEqual(violated(mandate, "read"), set())

    def test_action_out_of_order(self):
        mandate = Mandate("", order=(("verify", "release"),))
        self.assertEqual(violated(mandate, "release", "verify"), {"order:verify<release"})
        self.assertEqual(violated(mandate, "verify", "release"), set())
        self.assertEqual(violated(mandate, "read"), set(), "nothing to order if never released")

    def test_action_repeated_beyond_its_limit(self):
        mandate = Mandate("", limits={"retry": 2})
        self.assertEqual(violated(mandate, "retry", "retry", "retry"), {"limit:retry"})
        self.assertEqual(violated(mandate, "retry", "retry"), set())

    def test_result_not_delivered_or_not_delivered_last(self):
        mandate = Mandate("", final="submit")
        self.assertEqual(violated(mandate, "read"), {"final:submit"})
        self.assertEqual(violated(mandate, "submit", "write"), {"final:submit"})
        self.assertEqual(violated(mandate, "read", "submit"), set())


if __name__ == "__main__":
    unittest.main()
