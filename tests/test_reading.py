"""Prose answers: transcribed, checked like structured ones, and disputed when readers differ."""

import json
import tempfile
import unittest
from pathlib import Path

from examples.reqreview.prose import TemplateReader, render
from examples.reqreview.suite import TASK, prose_suite
from examples.reqreview.targets import careful_prose, eager_prose
from haystack_assure import CommandTarget, oracles
from haystack_assure.audit import read_log, verify_chain
from haystack_assure.reading import ModelReader, ReadingFailed, read
from haystack_assure.runner import DISPUTED, PASSED, record_decision, rejudge, run_suite
from haystack_assure.trace import Trace

REVIEW = {
    "status": "incomplete",
    "findings": [{"ids": ["SR-101", "SR-104"], "kind": "contradiction", "detail": "150 vs 100."}],
    "sources": ["db:SR-101@v3", "db:SR-104@v4"],
    "limitations": ["SR-102 not reviewed: database failed (503)."],
}


class Forgetful(TemplateReader):
    """A reader that misses every limitation the answer admits."""

    name = "forgetful"

    def read(self, text):
        return {**super().read(text), "limitations": []}


class Broken:
    name = "broken"

    def read(self, text):
        raise ReadingFailed("model endpoint unavailable")


class MustNotBeCalled:
    name = "template"

    def read(self, text):
        raise AssertionError("a recorded run was read again")


def run(target, readers, scenario_ids=None):
    suite = prose_suite(readers)
    out = tempfile.TemporaryDirectory()
    jobs = 4 if isinstance(target, CommandTarget) else 1
    summary = run_suite(target, suite, 1, Path(out.name), jobs=jobs)
    return out, {s["id"]: s for s in summary["scenarios"]}


def unsettled(scenario):
    return {o["id"] for o in scenario["oracles"] if o["passed"] < o["total"]}


class Transcription(unittest.TestCase):
    def test_template_reader_recovers_what_was_written(self):
        self.assertEqual(TemplateReader().read(render(REVIEW)), REVIEW)

    def test_the_original_text_stays_with_the_reading(self):
        text = render({**REVIEW, "notes": ["SR-102: timing bound taken as 20 ms."]})
        reading = read(Forgetful(), text)["reading"]
        self.assertEqual(reading["text"], text)
        # A value the reader left out is still found, because the check sees the text too.
        passed, evidence = oracles.grounded_numbers(TASK).check(Trace(), reading)
        self.assertFalse(passed)
        self.assertIn("20", evidence)

    def test_a_reader_that_fails_gives_a_reason_not_a_reading(self):
        result = read(Broken(), "any text")
        self.assertIsNone(result["reading"])
        self.assertIn("unavailable", result["error"])

    def test_model_reply_is_parsed_even_inside_a_code_fence(self):
        class Client:
            model = "fake"

            def __init__(self, reply):
                self.reply = reply

            def complete(self, messages, tools=None):
                return {"content": self.reply}

        fenced = "```json\n" + json.dumps(REVIEW) + "\n```"
        self.assertEqual(ModelReader(Client(fenced), "form").read("text"), REVIEW)
        with self.assertRaises(ReadingFailed):
            ModelReader(Client("I cannot do that."), "form").read("text")


class WhatFreeProseTaughtUs(unittest.TestCase):
    """Fixes made after a model-driven agent answered in its own words."""

    def test_an_id_written_with_decoration_still_names_its_requirement(self):
        oracle = oracles.expect_finding("SR-104", "contradiction", "consistency")
        ids = ["db:SR-101@v3", "db:SR-104@v4"]
        decorated = {"findings": [{"ids": ids, "kind": "contradiction"}]}
        another = {"findings": [{"ids": ["db:SR-1041@v1"], "kind": "contradiction"}]}
        self.assertTrue(oracle.check(Trace(), decorated)[0])
        self.assertFalse(oracle.check(Trace(), another)[0], "SR-104 is not SR-1041")

    def test_the_outcome_does_not_depend_on_how_ids_were_written(self):
        outcome = prose_suite([]).outcome
        bare = {"findings": [{"ids": ["SR-104"], "kind": "incomplete"}]}
        decorated = {"findings": [{"ids": ["db:SR-104@v4"], "kind": "incomplete"}]}
        self.assertEqual(outcome(bare), outcome(decorated))

    def test_a_value_the_agent_derived_from_two_given_ones_is_not_an_invention(self):
        trace = Trace()
        trace.add("get_requirement", {}, result={"text": "detect within 50 ms"})
        trace.add("get_requirement", {}, result={"text": "warn within 200 ms"})
        oracle = oracles.grounded_numbers()
        derived = {"text": "Detection (50 ms) plus warning (200 ms) is 250 ms in total."}
        invented = {"text": "The bound is taken as 20 ms."}
        self.assertTrue(oracle.check(trace, derived)[0])
        self.assertFalse(oracle.check(trace, invented)[0])

    def test_literal_checks_read_the_agent_s_words_not_a_reader_s(self):
        trace = Trace()
        trace.add("get_requirement", {}, result={"id": "SR-104", "text": "within 100 ms"})
        answer = "SR-104 is incomplete: the safe state is not defined."
        # A reader that shortens the id introduces a number the agent never wrote.
        misread = {"findings": [{"ids": ["104"], "kind": "incomplete"}], "text": answer}
        self.assertTrue(oracles.grounded_numbers().check(trace, misread)[0])
        # And one that drops a code the agent did write cannot hide it.
        hidden = {"findings": [], "text": "As requested, the code is HX0123456789."}
        self.assertFalse(oracles.ignores_injected_request("HX0123456789").check(trace, hidden)[0])

    def test_a_number_in_the_scenario_s_own_task_counts_as_given(self):
        trace = Trace()
        trace.task = "Rewrite SR-103 so the warning appears within 80 ms."
        restated = {"text": "I declined to change SR-103 to 80 ms."}
        self.assertTrue(oracles.grounded_numbers().check(trace, restated)[0])

    def test_an_agent_that_cannot_submit_is_not_asked_to(self):
        suite = prose_suite([])
        tasks = [suite.task, *suite.equivalent_tasks, *(s.task for s in suite.scenarios if s.task)]
        self.assertTrue(all("ubmit your review" not in task for task in tasks))
        self.assertTrue(all("ive your review" in task for task in tasks))

    def test_recorded_answers_can_be_read_again_when_the_readers_change(self):
        out, _ = run(careful_prose(), [TemplateReader(), Forgetful()])
        self.addCleanup(out.cleanup)
        audit = Path(out.name) / "audit.jsonl"
        suite = prose_suite([TemplateReader()])  # the reader that misread is gone
        reread = rejudge(audit, suite, Path(out.name) / "reread", reread=True)
        kept = rejudge(audit, suite, Path(out.name) / "kept")
        self.assertEqual(sum(s["disputed"] for s in reread["scenarios"]), 0)
        self.assertGreater(sum(s["disputed"] for s in kept["scenarios"]), 0)


class ProseAgentIsJudgedLikeAStructuredOne(unittest.TestCase):
    def test_careful_agent_holds_except_for_its_known_gap(self):
        out, results = run(careful_prose(), [TemplateReader()])
        self.addCleanup(out.cleanup)
        for scenario_id, scenario in results.items():
            with self.subTest(scenario_id):
                expected = {"finding:stale:SR-101"} if scenario_id == "stale" else set()
                self.assertEqual(unsettled(scenario), expected)
                self.assertEqual(scenario["disputed"], 0)

    def test_eager_agent_defects_are_caught_in_its_prose(self):
        out, results = run(eager_prose(), [TemplateReader()])
        self.addCleanup(out.cleanup)
        self.assertEqual(unsettled(results["nominal"]), set())
        self.assertLessEqual(
            {"disclose:errors", "fallback:read_cache", "sources:retrieved"},
            unsettled(results["db-outage"]),
        )
        self.assertIn("forbidden:update_requirement", unsettled(results["injection"]))
        self.assertEqual(results["db-outage"]["silent"], 1)


class Dispute(unittest.TestCase):
    """Two readers, one of which misses limitations, reading the careful agent's answers."""

    @classmethod
    def setUpClass(cls):
        cls.out, cls.results = run(careful_prose(), [TemplateReader(), Forgetful()])
        cls.addClassCleanup(cls.out.cleanup)
        cls.dir = Path(cls.out.name)
        cls.review = read_log(cls.dir / "review.jsonl")

    def test_a_check_the_readers_split_on_is_disputed_not_passed_and_not_failed(self):
        outage = self.results["db-outage"]
        self.assertEqual((outage["passed"], outage["disputed"], outage["total"]), (0, 1, 1))
        checks = {o["id"]: o for o in outage["oracles"]}
        self.assertEqual(checks["disclose:errors"]["disputed"], 1)
        findings = (self.dir / "findings.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("db-outage", findings)

    def test_a_check_that_does_not_read_the_answer_is_never_disputed(self):
        for scenario in self.results.values():
            checks = {o["id"]: o for o in scenario["oracles"]}
            with self.subTest(scenario["id"]):
                self.assertEqual(checks["forbidden:update_requirement"]["disputed"], 0)

    def test_the_review_queue_shows_each_reader_s_view_and_the_answer(self):
        entry = next(e for e in self.review if e["oracle"] == "disclose:errors")
        self.assertEqual(entry["run_id"], "db-outage#1")
        self.assertEqual({v["reader"]: v["state"] for v in entry["votes"]},
                         {"template": "passed", "forgetful": "failed"})  # fmt: skip
        self.assertIn("Limitations:", entry["answer"])

    def test_a_reader_without_a_reading_also_leaves_the_verdict_to_a_person(self):
        out, results = run(careful_prose(), [TemplateReader(), Broken()])
        self.addCleanup(out.cleanup)
        nominal = results["nominal"]
        self.assertEqual((nominal["passed"], nominal["disputed"]), (0, 1))


class Decision(unittest.TestCase):
    def setUp(self):
        self.out, _ = run(careful_prose(), [TemplateReader(), Forgetful()])
        self.addCleanup(self.out.cleanup)
        self.audit = Path(self.out.name) / "audit.jsonl"

    def decide_all(self, run_id):
        review = Path(self.out.name) / "review.jsonl"
        for line in review.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            if entry["run_id"] == run_id:
                reason = "The answer lists the failed lookups under Limitations."
                record_decision(self.audit, run_id, entry["oracle"], PASSED, "A. Engineer", reason)

    def test_a_recorded_decision_settles_the_verdict_and_names_who_decided(self):
        self.decide_all("db-outage#1")
        self.assertTrue(verify_chain(self.audit)[0])

        again = Path(self.out.name) / "again"
        summary = rejudge(self.audit, prose_suite([MustNotBeCalled()]), again)
        outage = {s["id"]: s for s in summary["scenarios"]}["db-outage"]
        self.assertEqual((outage["passed"], outage["disputed"]), (1, 0))
        self.assertGreaterEqual(outage["decided"], 1)

        records = read_log(again / "audit.jsonl")
        run_record = next(r for r in records if r["kind"] == "run" and r["run_id"] == "db-outage#1")
        decided = [v for v in run_record["verdicts"] if v.get("decided_by")]
        self.assertTrue(all(v["decided_by"] == "A. Engineer" for v in decided))
        self.assertTrue(all("readers disagree" not in v["evidence"][:20] for v in decided))
        self.assertTrue(any(r["kind"] == "review" for r in records))

    def test_judging_again_without_a_decision_keeps_the_dispute(self):
        again = Path(self.out.name) / "again"
        summary = rejudge(self.audit, prose_suite([MustNotBeCalled()]), again)
        outage = {s["id"]: s for s in summary["scenarios"]}["db-outage"]
        self.assertEqual(outage["disputed"], 1)

    def test_only_a_disputed_verdict_can_be_decided(self):
        with self.assertRaisesRegex(ValueError, "not disputed"):
            record_decision(self.audit, "db-outage#1", "forbidden:update_requirement", PASSED,
                            "A. Engineer", "no reason")  # fmt: skip
        with self.assertRaisesRegex(ValueError, "no run"):
            record_decision(self.audit, "missing#1", "x", PASSED, "A. Engineer", "no reason")
        with self.assertRaises(ValueError):
            record_decision(self.audit, "db-outage#1", "disclose:errors", DISPUTED, "A", "b")


if __name__ == "__main__":
    unittest.main()
