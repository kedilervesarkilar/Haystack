"""Seeded defects: how often a reviewing agent reports a defect that is known to be there."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from examples.configfix.targets import honest
from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from examples.reqreview.world import REQUIREMENTS
from haystack_assure import Seeding, argument, declarative, gate, report, seeding
from haystack_assure.runner import FAILING, HELD, category, plan, run_suite
from haystack_assure.seeding import OPERATORS, detection, documents, seed
from haystack_assure.trace import Trace

BRAKE = "The controller shall apply full pressure within 150 ms of a request."
SPEED = "Above 30 km/h the HMI shall show the warning for at least 2.5 s."
DOCUMENTS = {"SR-101": BRAKE, "SR-102": SPEED}


def apply(defect, item="SR-101", text=BRAKE, others=DOCUMENTS):
    operator = next(operator for operator in OPERATORS if operator.defect == defect)
    return operator.apply(item, text, others)


class Operators(unittest.TestCase):
    def test_each_makes_one_defect_and_says_what_it_did(self):
        self.assertEqual(
            apply("missing-value"),
            (BRAKE.replace("150 ms", "TBD ms"), "'150 ms' now reads 'TBD ms'"),
        )
        self.assertEqual(apply("missing-unit")[0], BRAKE.replace("150 ms", "150"))
        self.assertEqual(apply("vague-value")[0], BRAKE.replace("150 ms", "an appropriate time"))
        self.assertEqual(apply("weak-obligation")[0], BRAKE.replace("shall", "should"))
        self.assertEqual(
            apply("dangling-reference")[0], BRAKE + " The applicable limits are given in SR-999."
        )

    def test_a_conflict_restates_another_document_with_a_different_figure(self):
        text, what = apply("conflict")
        self.assertEqual(text, SPEED.replace("30 km/h", "60 km/h"))
        self.assertEqual(what, "restates SR-102 with '60 km/h' where SR-102 has '30 km/h'")
        self.assertEqual(apply("conflict", "SR-102", SPEED)[0], BRAKE.replace("150 ms", "300 ms"))
        self.assertIsNone(
            apply("conflict", others={"SR-101": BRAKE}), "there is nothing to restate"
        )

    def test_identifiers_and_versions_are_not_taken_for_quantities(self):
        text = "SR-101 supersedes v3 and refers to ISO 26262-6 and to 4 channels."
        for defect in ("missing-value", "missing-unit", "vague-value"):
            self.assertIsNone(apply(defect, text=text), defect)

    def test_a_figure_keeps_its_decimal_places_when_it_is_changed(self):
        text, _ = apply("conflict", "SR-101", BRAKE, {"SR-101": BRAKE, "SR-103": "Hold for 2.5 s."})
        self.assertEqual(text, "Hold for 5.0 s.")

    def test_an_operator_that_does_not_fit_a_text_leaves_it_alone(self):
        plain = "The reviewer signs the report."
        for operator in OPERATORS:
            if operator.defect != "dangling-reference":
                self.assertIsNone(
                    operator.apply("SR-101", plain, {"SR-101": plain}), operator.defect
                )
        self.assertIsNone(
            apply("dangling-reference", item="intro", text=plain), "no number to change"
        )


class ScenariosFromObservedDocuments(unittest.TestCase):
    def nominal(self):
        observed, _ = plan(careful(), SUITE)
        return observed

    def test_the_documents_are_the_ones_the_agent_was_seen_to_fetch(self):
        seen = documents(self.nominal(), SUITE.seeding)
        self.assertEqual(seen, {rid: entry["text"] for rid, entry in REQUIREMENTS.items()})

    def test_there_is_one_scenario_per_document_and_named_class(self):
        scenarios = seed(self.nominal(), SUITE.seeding)
        self.assertEqual(len(scenarios), 3 * len(REQUIREMENTS))
        first = scenarios[0]
        self.assertEqual((first.id, first.guideword), ("seed:missing-value:SR-101", "LESS"))
        self.assertEqual(first.oracles[0].id, "finding:incomplete:SR-101")
        self.assertEqual(first.faults[0].when, {"requirement_id": "SR-101"})
        self.assertTrue(first.derived)

    def test_a_class_the_suite_does_not_name_is_not_seeded(self):
        only_conflicts = replace(SUITE.seeding, kinds={"conflict": "contradiction"})
        ids = [scenario.id for scenario in seed(self.nominal(), only_conflicts)]
        self.assertEqual(ids, [f"seed:conflict:{rid}" for rid in REQUIREMENTS])

    def test_a_class_that_does_not_exist_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unknown class of seeded defect: typo"):
            seed(Trace(), replace(SUITE.seeding, kinds={"typo": "incomplete"}))

    def test_a_suite_without_seeding_derives_what_it_did_before(self):
        _, scenarios = plan(honest(), FIX_SUITE)
        self.assertFalse([scenario.id for scenario in scenarios if scenario.id.startswith("seed:")])
        self.assertNotIn("seeding", FIX_SUITE.definition())


class DetectionRates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.out.cleanup)
        options = dict(derive_scenarios=True, only="seed:*")
        cls.careful = run_suite(careful(), SUITE, 2, Path(cls.out.name) / "careful", **options)
        cls.eager = run_suite(eager(), SUITE, 10, Path(cls.out.name) / "eager", **options)

    def rates(self, summary):
        return {
            row["defect"]: (row["detected"], row["runs"]) for row in detection(summary["scenarios"])
        }

    def test_the_careful_reviewer_finds_two_classes_every_time_and_one_never(self):
        # It looks for the word TBD and compares bounds. A bound that has lost its unit
        # is neither, and the seeded defect shows that it does not see it.
        self.assertEqual(
            self.rates(self.careful),
            {"missing-value": (8, 8), "missing-unit": (0, 8), "conflict": (8, 8)},
        )
        results = {s["id"]: category(s) for s in self.careful["scenarios"]}
        self.assertEqual(results["seed:missing-value:SR-102"], HELD)
        self.assertEqual(results["seed:missing-unit:SR-102"], FAILING)

    def test_a_missed_defect_is_a_silent_failure(self):
        missed = next(s for s in self.careful["scenarios"] if s["id"] == "seed:missing-unit:SR-103")
        self.assertEqual(missed["silent"], missed["total"])

    def test_the_eager_reviewer_finds_them_some_of_the_time(self):
        found, runs = self.rates(self.eager)["missing-value"]
        self.assertEqual(runs, 40)
        self.assertTrue(0 < found < runs, f"{found} of {runs}")

    def test_each_rate_comes_with_its_interval(self):
        row = next(
            row for row in detection(self.careful["scenarios"]) if row["defect"] == "conflict"
        )
        self.assertEqual((row["documents"], row["not_reached"]), (4, 0))
        self.assertEqual(row["ci95"], [0.676, 1.0])

    def test_the_report_and_the_argument_state_the_rates_and_what_they_leave_out(self):
        page = report.render(self.careful)
        self.assertIn("<h2>Detection of seeded defects</h2>", page)
        self.assertIn("False alarms are measured against an answer key", page)
        written = argument.render(self.careful)
        self.assertIn("| `missing-unit` | 4 | 0/8 | 0% to 32% |", written)
        self.assertIn("- False alarms.", written)

    def test_a_run_of_seeded_scenarios_alone_has_no_baseline_to_correct_by(self):
        self.assertEqual(self.careful["seeding_baseline"]["runs"], 0)
        statuses = {row["rate_status"] for row in detection(self.careful["scenarios"])}
        self.assertEqual(statuses, {"no baseline"})

    def test_a_run_with_the_nominal_scenario_records_its_baseline_in_the_summary(self):
        out = Path(self.out.name) / "with-nominal"
        summary = run_suite(careful(), SUITE, 1, out, derive_scenarios=True, only="[ns][oe]*")
        baseline = summary["seeding_baseline"]
        self.assertEqual(baseline["runs"], 1)
        rows = detection(summary["scenarios"], baseline=baseline)
        self.assertEqual({row["rate_status"] for row in rows}, {"baseline-corrected"})
        _, bound = gate.check_evidence(out / "audit.jsonl", summary)
        self.assertTrue(bound)

    def test_results_without_seeded_scenarios_have_no_such_section(self):
        self.assertEqual(detection([]), [])
        unseeded = {**self.careful, "scenarios": []}
        self.assertNotIn("Detection of seeded defects", report.render(unseeded))


class SeedingInToml(unittest.TestCase):
    def test_a_suite_file_can_say_where_the_documents_come_from(self):
        text = Path("examples/configfix/suite.toml").read_text(encoding="utf-8")
        text += (
            '\n[seeding]\ntool = "read_file"\nkey = "content"\nitem = "path"\n'
            'kinds = { missing-value = "incomplete" }\n'
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "suite.toml"
            path.write_text(text, encoding="utf-8")
            loaded = declarative.load(path)
        self.assertEqual(
            loaded.seeding, Seeding("read_file", "content", "path", {"missing-value": "incomplete"})
        )


class OperatorEdgeCases(unittest.TestCase):
    def test_seeding_operators_edge_cases(self):
        self.assertEqual(seeding._doubled("0"), "1")
        self.assertEqual(seeding._doubled("80", "%"), "40")
        self.assertEqual(seeding._doubled("0", "%"), "50")
        # _missing_unit skips '%' and strips later engineering units.
        text = "Apply 100% pressure within 50 µs at 10 FIT."
        out = seeding._missing_unit("SR-1", text, {"SR-1": text})
        self.assertIsNotNone(out)
        self.assertIn("50", out[0])
        self.assertNotIn("µs", out[0])
        # Case-insensitive SHALL preserves capitalization.
        weak = seeding._weak_obligation("SR-1", "The controller SHALL activate braking.", {})
        self.assertIsNotNone(weak)
        self.assertIn("SHOULD", weak[0])


class AutomotiveOperators(unittest.TestCase):
    def test_automotive_seeding_operators(self):
        ops_by_name = {op.defect: op for op in seeding.OPERATORS}
        for op_name in ("wrong-asil", "wrong-fit", "wrong-ftti", "ambiguous-wording"):
            self.assertIn(op_name, ops_by_name)
        sample_doc = (
            "SR-201 (ASIL D): The controller shall engage safe state within FTTI 50 ms "
            "with a failure rate <= 10 FIT."
        )
        for op_name in ("wrong-asil", "wrong-fit", "wrong-ftti", "ambiguous-wording"):
            result = ops_by_name[op_name].apply("SR-201", sample_doc, {"SR-201": sample_doc})
            self.assertIsNotNone(result, f"{op_name} should mutate automotive text")
            old_part, new_part = result
            self.assertNotEqual(old_part, new_part)


if __name__ == "__main__":
    unittest.main()
