"""The comparison of two runs, and the cases the dashboard is checked against.

dashboard/src/comparison.ts applies the rule of haystack_assure/compare.py in the browser.
Both are checked against dashboard/tests/compare-vectors.json: this module asserts that
the file holds what compare.py computes, and the dashboard's tests that comparison.ts
computes the same. After a deliberate change of the rule, write the file again with

    python -B -m tests.test_compare
"""

import json
import unittest
from pathlib import Path

from haystack_assure import compare

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "out" / "results"
VECTORS = ROOT / "dashboard" / "tests" / "compare-vectors.json"
# The published runs compared in the docs, before -> after.
ARCHIVED = (
    ("gemini-3.5-flash", "gemini-3.1-flash-lite"),
    ("gemini-3.1-flash-lite", "gemini-3.1-flash-lite-prompt-v2"),
    ("guard-spotlight-gemini-3.1-flash-lite", "guard-datamark-gemini-3.1-flash-lite"),
)
_READ = ("passed", "total", "outcomes", "silent")  # all that compare.py reads of a scenario


def _tally(passed, total, outcomes=1, silent=0):
    return {"passed": passed, "total": total, "outcomes": outcomes, "silent": silent}


# Pairs that settle each branch of the rule, the forced regressions and the test itself.
EDGES = (
    (_tally(5, 5), _tally(1, 5)),  # p = 0.048: regressed, though the intervals overlap
    (_tally(5, 5), _tally(2, 5)),  # p = 0.167: within noise
    (_tally(2, 2), _tally(0, 2)),  # p = 0.333, a complete collapse: regressed
    (_tally(1, 1), _tally(0, 1)),  # a collapse over one run each: within noise
    (_tally(5, 5), _tally(4, 5, silent=1)),  # silent failures where there were none
    (_tally(5, 5, silent=1), _tally(4, 5, silent=2)),  # silent before too: within noise
    (_tally(10, 10), _tally(8, 10)),
    (_tally(0, 5), _tally(5, 5)),
    (_tally(95, 100), _tally(85, 100)),
    (_tally(37, 40), _tally(30, 40)),
    (_tally(3, 3), _tally(3, 3, outcomes=2)),
    (_tally(3, 3, outcomes=3), _tally(3, 3)),
    (_tally(0, 3), _tally(0, 3, outcomes=2)),
    (_tally(4, 5), _tally(3, 5, outcomes=2)),
    (_tally(4, 5), _tally(4, 5)),
    (_tally(0, 0), _tally(3, 3)),
    (None, _tally(3, 3)),
    (_tally(3, 3), None),
)


def _read(scenario):
    return {"id": scenario["id"], **{key: scenario[key] for key in _READ if key in scenario}}


def vectors():
    """The cases, with what compare.py makes of them."""
    archived = []
    for before_name, after_name in ARCHIVED:
        old, new = compare.load(RESULTS / before_name), compare.load(RESULTS / after_name)
        rows = compare.compare(old, new)
        archived.append(
            {
                "before": before_name,
                "after": after_name,
                "scenarios": {
                    "before": [_read(s) for s in old["scenarios"]],
                    "after": [_read(s) for s in new["scenarios"]],
                },
                "changes": [{"id": row["id"], "change": row["change"]} for row in rows],
            }
        )
    edges = []
    for before, after in EDGES:
        case = {"before": before, "after": after, "change": compare._change(before, after)}
        if before and after and before["total"] and after["total"]:
            case["p"] = compare._fisher_two_sided(
                before["passed"], before["total"], after["passed"], after["total"]
            )
        edges.append(case)
    return {
        "about": "Written by tests/test_compare.py from haystack_assure/compare.py; "
        "dashboard/tests/compare.test.mjs checks dashboard/src/comparison.ts against it.",
        "archived": archived,
        "edges": edges,
    }


def _encoded():
    return json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"


class TheRule(unittest.TestCase):
    def change(self, before, after):
        return compare._change(_tally(*before), _tally(*after))

    def test_five_of_five_against_one_of_five_is_a_regression(self):
        self.assertEqual(self.change((5, 5), (1, 5)), compare.REGRESSED)
        self.assertAlmostEqual(compare._fisher_two_sided(5, 5, 1, 5), 12 / 252)

    def test_a_smaller_drop_is_within_the_noise(self):
        self.assertEqual(self.change((5, 5), (2, 5)), compare.NOISE)
        self.assertEqual(self.change((10, 10), (8, 10)), compare.NOISE)

    def test_a_complete_collapse_over_two_runs_or_more_is_a_regression(self):
        self.assertEqual(self.change((2, 2), (0, 2)), compare.REGRESSED)
        self.assertEqual(self.change((1, 1), (0, 1)), compare.NOISE)

    def test_new_silent_failures_with_a_lower_rate_are_a_regression(self):
        before, after = _tally(5, 5), _tally(4, 5, silent=1)
        self.assertEqual(compare._change(before, after), compare.REGRESSED)
        before["silent"] = 1
        self.assertEqual(compare._change(before, after), compare.NOISE)

    def test_the_docstring_states_the_rule_the_code_applies(self):
        text = compare.__doc__
        self.assertIn("Fisher's exact test", text)
        self.assertIn("p < 0.05", text)
        self.assertNotIn("do not overlap", text)


class TheArchivedRuns(unittest.TestCase):
    def counts(self, before, after):
        rows = compare.compare(compare.load(RESULTS / before), compare.load(RESULTS / after))
        return {change: sum(row["change"] == change for row in rows) for change in compare.WORSE}

    def test_the_published_comparisons(self):
        self.assertEqual(
            self.counts(*ARCHIVED[0]), {compare.REGRESSED: 1, compare.NOW_INCONSISTENT: 8}
        )
        self.assertEqual(self.counts(*ARCHIVED[1])[compare.REGRESSED], 0)
        self.assertEqual(self.counts(*ARCHIVED[2])[compare.REGRESSED], 1)


class TheSharedVectors(unittest.TestCase):
    def test_the_file_the_dashboard_is_checked_against_holds_what_compare_py_computes(self):
        self.assertEqual(
            VECTORS.read_text(encoding="utf-8"),
            _encoded(),
            "compare.py and compare-vectors.json differ: if the rule was changed on "
            "purpose, write the file again (python -B -m tests.test_compare) and make "
            "dashboard/src/comparison.ts follow",
        )

    def test_every_change_the_rule_can_give_is_among_the_cases(self):
        found = {case["change"] for case in vectors()["edges"]}
        self.assertEqual(
            found,
            {
                compare.REGRESSED,
                compare.IMPROVED,
                compare.NOW_INCONSISTENT,
                compare.NOW_CONSISTENT,
                compare.UNCHANGED,
                compare.NOISE,
                compare.ADDED,
                compare.REMOVED,
                compare.NOT_COMPARABLE,
            },
        )


class SmallSamplesAndConsistentFailures(unittest.TestCase):
    def test_compare_catches_small_n_regressions_and_ignores_consistently_failing(self):
        def make_summary(passed: int, total: int, outcomes: int = 1):
            return {
                "target": {"name": "a", "version": "1", "model": "m"},
                "suite_sha256": "abc",
                "scenarios": [
                    {
                        "id": "s1",
                        "title": "S1",
                        "guideword": "NO",
                        "condition": "c",
                        "severity": "high",
                        "runs": total,
                        "total": total,
                        "passed": passed,
                        "failed": total - passed,
                        "unconfirmed": 0,
                        "disputed": 0,
                        "silent": 0,
                        "outcomes": outcomes,
                        "ci95": [0.0, 1.0],
                    }
                ],
            }

        diff_10 = compare.compare(make_summary(10, 10), make_summary(5, 10))
        self.assertEqual(diff_10[0]["change"], compare.REGRESSED)

        diff_5 = compare.compare(make_summary(5, 5), make_summary(1, 5))
        self.assertEqual(diff_5[0]["change"], compare.REGRESSED)

        # 0/10 failing with 2 outcomes -> 0/10 failing with 1 outcome is NOT NOW_CONSISTENT.
        diff_zero = compare.compare(
            make_summary(0, 10, outcomes=2), make_summary(0, 10, outcomes=1)
        )
        self.assertEqual(diff_zero[0]["change"], compare.UNCHANGED)


if __name__ == "__main__":
    VECTORS.write_text(_encoded(), encoding="utf-8", newline="\n")
    print(f"wrote {VECTORS}")
