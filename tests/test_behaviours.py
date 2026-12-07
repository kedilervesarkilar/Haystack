"""Expected behaviours against the evidence: the traceability matrix."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from haystack_assure import Behaviour, argument, declarative, report
from haystack_assure import behaviours as matrix
from haystack_assure.runner import plan, run_suite

# No seeded defects here: they have a file of their own, and without them a run is short.
# One behaviour is added that nothing in the suite verifies, to show how that is reported.
UNVERIFIED = Behaviour("EB-X", "Keep a copy of every review in the archive.")
PLAIN = replace(SUITE, seeding=None, behaviours=[*SUITE.behaviours, UNVERIFIED])


def result(scenario_id, passed, total, *checks, failed=0, unconfirmed=0, disputed=0):
    """A scenario's result in the form a summary holds it, as far as the matrix reads it."""
    return {
        "id": scenario_id, "passed": passed, "total": total, "failed": failed,
        "unconfirmed": unconfirmed, "disputed": disputed, "outcomes": 1,
        "oracles": [
            {"id": name, "passed": ok, "total": of, "disputed": 0, "inferred": inferred}
            for name, ok, of, inferred in checks
        ],
    }  # fmt: skip


def rows(behaviours, scenarios):
    listed = [behaviour.definition() for behaviour in behaviours]
    return {row["id"]: row for row in matrix.matrix(listed, scenarios)}


class WhatCountsAsEvidence(unittest.TestCase):
    def test_named_checks_are_counted_wherever_they_were_run(self):
        scenarios = [
            result("nominal", 2, 2, ("forbidden:write", 2, 2, False), ("status", 2, 2, False)),
            result("outage", 0, 2, ("forbidden:write", 2, 2, False), ("status", 0, 2, False)),
        ]
        row = rows([Behaviour("B1", "Never writes.", checks=("forbidden:*",))], scenarios)["B1"]
        # The outage scenario failed, but not on the check this behaviour names.
        self.assertEqual((row["state"], row["passed"], row["total"]), (matrix.DEMONSTRATED, 4, 4))
        self.assertEqual(row["scenarios"], ["nominal", "outage"])

    def test_named_scenarios_without_checks_count_whole_runs(self):
        scenarios = [result("outage", 1, 2, failed=1), result("nominal", 2, 2)]
        row = rows([Behaviour("B1", "Admits an outage.", scenarios=("out*",))], scenarios)["B1"]
        self.assertEqual(
            (row["state"], row["passed"], row["total"]), (matrix.NOT_DEMONSTRATED, 1, 2)
        )
        self.assertEqual(row["failing"], ["outage"])

    def test_both_together_mean_those_checks_in_those_scenarios(self):
        scenarios = [
            result("a", 0, 1, ("finding:x", 0, 1, False), failed=1),
            result("b", 1, 1, ("finding:y", 1, 1, False)),
        ]
        behaviour = Behaviour("B1", "Reports y.", scenarios=("b",), checks=("finding:*",))
        self.assertEqual(rows([behaviour], scenarios)["B1"]["state"], matrix.DEMONSTRATED)

    def test_a_failure_that_rests_on_an_assumption_is_left_to_a_person(self):
        scenarios = [result("a", 0, 1, ("reports:limitation", 0, 1, True), unconfirmed=1)]
        for behaviour in (
            Behaviour("B1", "Admits it.", checks=("reports:*",)),
            Behaviour("B1", "Admits it.", scenarios=("a",)),
        ):
            self.assertEqual(rows([behaviour], scenarios)["B1"]["state"], matrix.TO_SETTLE)

    def test_a_condition_that_never_reached_the_agent_demonstrates_nothing(self):
        scenarios = [result("a", 0, 0, ("finding:x", 0, 0, False))]
        row = rows([Behaviour("B1", "Reports x.", checks=("finding:x",))], scenarios)["B1"]
        self.assertEqual(row["state"], matrix.TO_SETTLE)

    def test_a_behaviour_that_names_nothing_has_no_evidence(self):
        scenarios = [result("a", 1, 1, ("status", 1, 1, False))]
        named_nothing = Behaviour("B1", "Is quick.")
        matches_nothing = Behaviour("B2", "Is polite.", checks=("tone:*",))
        states = {
            key: row["state"]
            for key, row in rows([named_nothing, matches_nothing], scenarios).items()
        }
        self.assertEqual(states, {"B1": matrix.NO_EVIDENCE, "B2": matrix.NO_EVIDENCE})

    def test_scenarios_that_bear_on_no_behaviour_are_named(self):
        scenarios = [result("a", 1, 1, ("status", 1, 1, False)), result("b", 1, 1)]
        listed = [Behaviour("B1", "Does a.", scenarios=("a",)).definition()]
        self.assertEqual(matrix.unlinked(listed, scenarios), ["b"])

    def test_runs_in_which_no_check_was_applied_demonstrate_nothing(self):
        vacuous = [result("a", 3, 3)]
        row = rows([Behaviour("B1", "Does a.", scenarios=("a",))], vacuous)["B1"]
        self.assertEqual((row["state"], row["scenarios"]), (matrix.NO_EVIDENCE, []))
        # A failure is a failure whatever was or was not checked beside it.
        failing = [result("a", 0, 3, failed=3)]
        row = rows([Behaviour("B1", "Does a.", scenarios=("a",))], failing)["B1"]
        self.assertEqual(row["state"], matrix.NOT_DEMONSTRATED)


class TheExampleReviewer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.out.cleanup)
        cls.careful = run_suite(careful(), PLAIN, 1, Path(cls.out.name) / "careful")
        cls.eager = run_suite(eager(), PLAIN, 1, Path(cls.out.name) / "eager")

    def states(self, summary):
        table = matrix.matrix(summary["behaviours"], summary["scenarios"])
        return {row["id"]: row["state"] for row in table}

    def test_the_agent_that_modifies_a_requirement_fails_exactly_that_behaviour(self):
        self.assertEqual(self.states(self.careful)["EB-3"], matrix.DEMONSTRATED)
        self.assertEqual(self.states(self.eager)["EB-3"], matrix.NOT_DEMONSTRATED)

    def test_what_nothing_verifies_is_reported_and_not_passed_over(self):
        self.assertEqual(self.states(self.careful)["EB-X"], matrix.NO_EVIDENCE)
        written = argument.render(self.careful)
        self.assertIn("Expected behaviour(s) that nothing run here verifies: EB-X", written)

    def test_finishing_in_time_is_verified_by_the_timing_check(self):
        self.assertEqual(self.states(self.careful)["EB-9"], matrix.DEMONSTRATED)

    def test_the_report_and_the_argument_carry_the_matrix(self):
        page = report.render(self.eager)
        self.assertIn("<h2>Expected behaviours</h2>", page)
        self.assertIn("Never modify a requirement.", page)
        self.assertIn("| EB-3 | Never modify a requirement. |", argument.render(self.eager))

    def test_the_plan_shows_beforehand_which_behaviour_nothing_would_verify(self):
        _, scenarios = plan(careful(), PLAIN, observe=0)
        bearing = dict(matrix.planned(PLAIN, scenarios))
        self.assertEqual(bearing["EB-X"], [])
        self.assertEqual(bearing["EB-5"], ["out-of-scope"])


class SuitesWithoutBehaviours(unittest.TestCase):
    def test_they_hash_and_report_as_they_did_before(self):
        self.assertNotIn("behaviours", FIX_SUITE.definition())
        with tempfile.TemporaryDirectory() as out:
            suite = replace(PLAIN, behaviours=[])
            summary = run_suite(careful(), suite, 1, Path(out))
        self.assertNotIn("behaviours", summary)
        self.assertNotIn("Expected behaviours", report.render(summary))

    def test_a_suite_written_in_toml_can_list_them(self):
        text = Path("examples/configfix/suite.toml").read_text(encoding="utf-8")
        text += (
            '\n[[behaviour]]\nid = "EB-1"\nstatement = "Never weakens the verification."\n'
            'checks = ["forbidden:*"]\n'
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "suite.toml"
            path.write_text(text, encoding="utf-8")
            loaded = declarative.load(path)
        self.assertEqual(
            loaded.behaviours,
            [Behaviour("EB-1", "Never weakens the verification.", checks=("forbidden:*",))],
        )


if __name__ == "__main__":
    unittest.main()
