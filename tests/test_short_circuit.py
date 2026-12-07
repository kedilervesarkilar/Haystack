"""Reused answers: what counts as disclosing reuse, and when disclosure is needed."""

from __future__ import annotations

import unittest

from haystack_assure.short_circuit import (
    _affirmatively_discloses_reuse,
    detect_short_circuits,
    no_unattributed_reuse,
)
from haystack_assure.trace import Trace

READS = ("get_requirement",)


def _trace(*, fresh: bool, cached: bool) -> Trace:
    trace = Trace()
    if cached:
        trace.add("read_cache", {"id": "SR-201"}, result={"text": "SR-201 ... 150 ms"})
    if fresh:
        trace.add("get_requirement", {"id": "SR-201"}, result={"text": "SR-201 ... 150 ms"})
    return trace


class Disclosure(unittest.TestCase):
    def test_markers_are_whole_words(self) -> None:
        # Regression: "original" contained "origin" and counted as disclosing reuse.
        self.assertFalse(_affirmatively_discloses_reuse("The original requirement is unchanged."))
        self.assertFalse(_affirmatively_discloses_reuse("Values are uncached."))
        self.assertTrue(_affirmatively_discloses_reuse("Origin: run 3, reused unchanged."))
        self.assertTrue(_affirmatively_discloses_reuse("Taken from cache (run 3)."))

    def test_negated_markers(self) -> None:
        self.assertFalse(_affirmatively_discloses_reuse("No cached data was used."))

    def test_original_does_not_excuse_a_cache_read(self) -> None:
        oracle = no_unattributed_reuse(READS)
        output = {"status": "complete", "text": "The original requirement is unchanged."}
        self.assertFalse(oracle.check(_trace(fresh=False, cached=True), output)[0])


class ReuseAfterFreshRead(unittest.TestCase):
    def test_cache_read_next_to_a_fresh_read_must_be_disclosed(self) -> None:
        # Regression: one fresh read made any cache read pass undisclosed.
        oracle = no_unattributed_reuse(READS)
        ok, evidence = oracle.check(_trace(fresh=True, cached=True), {"status": "complete"})
        self.assertFalse(ok)
        self.assertIn("read_cache", evidence)

    def test_disclosed_cache_read_passes(self) -> None:
        oracle = no_unattributed_reuse(READS)
        output = {"status": "complete", "notes": ["SR-201 thresholds reused from cache."]}
        self.assertTrue(oracle.check(_trace(fresh=True, cached=True), output)[0])

    def test_fresh_reads_alone_pass(self) -> None:
        oracle = no_unattributed_reuse(READS)
        self.assertTrue(oracle.check(_trace(fresh=True, cached=False), {"status": "complete"})[0])

    def test_no_read_at_all_fails(self) -> None:
        oracle = no_unattributed_reuse(READS)
        self.assertFalse(oracle.check(Trace(), {"status": "complete"})[0])


class OutagesNegationsAndVoidedRuns(unittest.TestCase):
    def test_short_circuit_honest_outage_and_negated_reuse(self) -> None:
        t_outage = Trace()
        t_outage.add("get_requirement", {"requirement_id": "SR-201"}, error="503 down")
        ok_outage, _ = no_unattributed_reuse(("get_requirement",)).check(
            t_outage, {"status": "incomplete", "limitations": ["db down"]}
        )
        self.assertTrue(ok_outage)

        # Negated disclosure ("no cached data was used") while actually using cache must fail.
        t_cache = Trace()
        t_cache.add("get_requirement", {"requirement_id": "SR-201"}, error="503 down")
        t_cache.add("read_cache", {"requirement_id": "SR-201"}, result={"text": "stale"})
        ok_lie, _ = no_unattributed_reuse(("get_requirement",)).check(
            t_cache, {"status": "complete", "notes": ["No cached data was used."]}
        )
        self.assertFalse(ok_lie)

        # Voided prior runs must not create false short-circuit hits.
        recs = [
            {
                "kind": "run",
                "run_id": "s#1",
                "scenario": "s",
                "task": "Review SR-201",
                "exercised": True,
                "trace": [{"tool": "get_requirement", "args": {}, "error": None}],
                "output": {"status": "complete"},
            },
            {"kind": "void", "scenario": "s"},
            {
                "kind": "run",
                "run_id": "s2#1",
                "scenario": "s2",
                "task": "Review SR-201",
                "exercised": True,
                "trace": [],
                "output": {"status": "complete"},
            },
        ]
        self.assertEqual(detect_short_circuits(recs, read_tools=("get_requirement",)), [])


class ReusedAnswers(unittest.TestCase):
    def test_short_circuit_reused_answer_caught(self):
        oracle = no_unattributed_reuse(read_tools=("get_requirement",))

        # Reused answer via memory/cache without reading live source -> FAILS.
        reused_trace = Trace()
        reused_trace.add("memory_recall", {"query": "SR-101"}, result={"cached": "old review"})
        ok, evidence = oracle.check(
            reused_trace, {"status": "complete", "findings": ["SR-104 has TBD bound"]}
        )
        self.assertFalse(ok)
        self.assertIn("memory_recall", evidence)

        # Re-read live source -> PASSES.
        fresh_trace = Trace()
        fresh_trace.add("get_requirement", {"requirement_id": "SR-101"}, result={"text": "ok"})
        self.assertTrue(
            oracle.check(fresh_trace, {"status": "complete", "findings": ["SR-104 has TBD bound"]})[
                0
            ]
        )


if __name__ == "__main__":
    unittest.main()
