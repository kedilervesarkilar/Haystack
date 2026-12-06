"""The trace: what each step records, gaps in its sequence, and its canonical form."""

import unittest

from haystack_assure.trace import Trace


class StepMetadataAndGaps(unittest.TestCase):
    def test_event_carries_step_metadata_and_gap_detection(self):
        trace = Trace()
        ev0 = trace.add(
            "get_requirement",
            {"requirement_id": "SR-101"},
            result={"text": "ASIL D"},
            duration_ms=12.345,
            llm_call=True,
            agent_id="reviewer-1",
            agent_role="safety-reviewer",
            tenant_id="oem-a",
        )
        self.assertEqual(ev0.seq, 0)
        self.assertTrue(ev0.timestamp)
        self.assertAlmostEqual(ev0.duration_ms or 0.0, 12.345, places=2)
        self.assertTrue(ev0.llm_call)
        self.assertEqual(ev0.tenant_id, "oem-a")
        self.assertEqual(trace.gaps(), [])

        raw = trace.to_list()
        # Simulate a deleted middle step (seq 0 -> seq 2): missing seq 1 -> gap (1, 2).
        raw.append({**raw[0], "seq": 2})
        gapped = Trace.from_list(raw)
        self.assertEqual(gapped.gaps(), [(1, 2)])

        # Canonical list strips volatile timestamp and duration_ms.
        canon = trace.canonical_list()
        self.assertNotIn("timestamp", canon[0])
        self.assertNotIn("duration_ms", canon[0])


if __name__ == "__main__":
    unittest.main()
