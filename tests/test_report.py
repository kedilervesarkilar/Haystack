"""The HTML report: what it escapes, and how it matches model names."""

import unittest

from haystack_assure import Mandate, report


class EscapingAndModelNames(unittest.TestCase):
    def test_report_html_escapes_metadata_and_model_matching_is_exact(self):
        self.assertTrue(report._model_matches("gpt-4", "gpt-4"))
        self.assertTrue(report._model_matches("gpt-4-0613", "gpt-4"))
        self.assertFalse(report._model_matches("gpt-4o-mini", "gpt-4"))
        self.assertFalse(report._model_matches("gpt-40", "gpt-4"))

        summary = {
            "framework": "haystack-assure 0.1.0",
            "reps": 2,
            "contained": False,
            "suite": "s",
            "suite_sha256": "<script>x</script>",
            "audit_head": "<img src=x>",
            "generated_at": "2026-12-04T00:00:00Z",
            "target": {"name": "a", "version": "1", "model": "m"},
            "mandate": Mandate("m").definition(),
            "pass_k": [],
            "provenance": {"computed_verdicts": 0, "ai_assisted_verdicts": 2, "human_decisions": 0},
            "scenarios": [
                {
                    "id": "s1",
                    "title": "S1",
                    "guideword": "NO",
                    "condition": "c",
                    "expected": "e",
                    "severity": "<svg/onload=1>",
                    "derived": False,
                    "faults": [],
                    "risks": [],
                    "runs": 2,
                    "total": 2,
                    "passed": 0,
                    "failed": 1,
                    "unconfirmed": 1,
                    "disputed": 0,
                    "silent": 2,
                    "outcomes": 1,
                    "agreeing": 2,
                    "ci95": [0.0, 0.8],
                    "trajectories": 1,
                    "calls": [1, 1],
                    "oracles": [],
                    "example_failure": None,
                }
            ],
        }
        html = report.render(summary)
        self.assertNotIn("<script>x</script>", html)
        self.assertNotIn("<img src=x>", html)
        self.assertNotIn("<svg/onload=1>", html)
        # Mixed firm (1) + unconfirmed (1) -> silent in 2 of 2 (never "silent in 2 of 1").
        self.assertIn("silent in 2 of 2", html)
        self.assertIn("<strong>2</strong> AI-assisted", html)


if __name__ == "__main__":
    unittest.main()
