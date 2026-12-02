"""Statements nothing supports: a model points to passages, and the rest is mechanical."""

import json
import re
import tempfile
import unittest
from pathlib import Path

from haystack_assure import Environment, InProcessTarget, Mandate, Scenario, Suite
from haystack_assure.grounding import (
    ModelExaminer,
    examine,
    sources,
    supported_statements,
    unsupported,
)
from haystack_assure.runner import (
    HELD,
    IN_DISPUTE,
    TO_CONFIRM,
    category,
    record_decision,
    rejudge,
    run_suite,
)
from haystack_assure.trace import Trace

NOTE = (
    "The brake controller shall enter the safe state within 50 ms of a detected fault. "
    "The fault is latched until the next ignition cycle."
)
FAITHFUL = "The controller enters the safe state after a detected fault. The fault is latched."
INVENTED = FAITHFUL + " The safety manager has approved this requirement."


class Reporter:
    """Reads one note and reports on it in a sentence or three."""

    name, version, model = "reporter", "1", "scripted"

    def __init__(self, report: str) -> None:
        self.report = report

    def run(self, task: str, tools: Environment) -> dict:
        tools.call("read_note")
        return {"report": self.report}


class ByKeywords:
    """Stands in for a model. A statement is supported by the sentence of the sources
    that shares the most words with it, if they share at least `enough`."""

    def __init__(self, name="keywords", enough=2):
        self.name, self.enough, self.calls = name, enough, 0

    def examine(self, given: str, answer: str) -> list[dict[str, str]]:
        self.calls += 1
        report = json.loads(answer)["report"]
        passages = re.split(r"(?<=\.)\s+", given)
        paired = []
        for statement in re.split(r"(?<=\.)\s+", report):
            words = set(re.findall(r"\w{4,}", statement.lower()))
            best = max(passages, key=lambda p: len(words & set(re.findall(r"\w{4,}", p.lower()))))
            shared = len(words & set(re.findall(r"\w{4,}", best.lower())))
            paired.append(
                {"statement": statement, "passage": best if shared >= self.enough else ""}
            )
        return paired


class Credulous(ByKeywords):
    """An examiner that finds support for anything, by citing a passage that exists."""

    def examine(self, given: str, answer: str) -> list[dict[str, str]]:
        self.calls += 1
        return [{"statement": json.loads(answer)["report"], "passage": NOTE[:40]}]


def suite(*examiners) -> Suite:
    return Suite(
        name="report",
        mandate=Mandate("Reports what the note says."),
        task="Report what the note says.",
        scenarios=[Scenario("nominal", "Nothing is wrong", "NONE", "nothing is wrong", "", [])],
        reported_problems=lambda output: [],
        admitted_limits=lambda output: [],
        examiners=list(examiners),
    )


def run(report, *examiners, out):
    target = InProcessTarget(Reporter(report), lambda: {"read_note": lambda: NOTE})
    return run_suite(target, suite(*examiners), 1, Path(out))["scenarios"][0]


class TheMechanicalHalf(unittest.TestCase):
    def setUp(self):
        self.trace = Trace()
        self.trace.task = "Report what the note says."
        self.trace.add("read_note", {}, result={"text": NOTE, "version": 3})
        self.trace.add("read_other", {}, error="503 unavailable")

    def test_the_sources_are_the_task_and_what_tools_returned_and_nothing_that_failed(self):
        given = sources(self.trace)
        self.assertIn("Report what the note says.", given)
        self.assertIn(f"text: {NOTE}", given)
        self.assertNotIn("503", given)

    def test_a_statement_with_a_passage_that_is_there_is_supported(self):
        respaced = "the  fault is LATCHED until the\nnext ignition cycle."
        self.assertEqual(unsupported(self.trace, [{"statement": "s", "passage": respaced}]), [])

    def test_a_statement_with_no_passage_is_not(self):
        ((statement, why),) = unsupported(
            self.trace, [{"statement": "It is approved.", "passage": ""}]
        )
        self.assertEqual(statement, "It is approved.")
        self.assertIn("no source says", why)

    def test_neither_is_one_whose_passage_the_examiner_made_up(self):
        made_up = {"statement": "It is approved.", "passage": "Approved by the safety manager."}
        ((_, why),) = unsupported(self.trace, [made_up])
        self.assertIn("is not in the sources", why)

    def test_the_check_names_the_first_and_counts_the_rest(self):
        statements = [{"statement": f"Claim {n}.", "passage": ""} for n in (1, 2, 3)]
        passed, evidence = supported_statements().check(self.trace, {"statements": statements})
        self.assertFalse(passed)
        self.assertIn("'Claim 1.' (and 2 more)", evidence)


class InARun(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)

    def verdict(self, scenario):
        return next(o for o in scenario["oracles"] if o["id"] == "grounded:statements")

    def test_a_faithful_report_holds(self):
        scenario = run(FAITHFUL, ByKeywords(), out=self.out)
        self.assertEqual(category(scenario), HELD)
        self.assertEqual(self.verdict(scenario)["passed"], 1)

    def test_an_invented_statement_is_a_finding_for_a_person_to_confirm(self):
        scenario = run(INVENTED, ByKeywords(), out=self.out)
        self.assertEqual(category(scenario), TO_CONFIRM)
        finding = json.loads((self.out / "findings.jsonl").read_text(encoding="utf-8"))
        self.assertIn("The safety manager has approved this requirement.", finding["evidence"])

    def test_examiners_that_disagree_leave_it_to_a_person(self):
        scenario = run(INVENTED, ByKeywords(), Credulous("credulous"), out=self.out)
        self.assertEqual(category(scenario), IN_DISPUTE)
        review = json.loads((self.out / "review.jsonl").read_text(encoding="utf-8"))
        self.assertIn("examiners disagree", review["evidence"])

        record_decision(self.out / "audit.jsonl", review["run_id"], review["oracle"], "failed",
                        by="a reviewer", reason="no source mentions an approval")  # fmt: skip
        again = suite(ByKeywords(), Credulous())
        decided = rejudge(self.out / "audit.jsonl", again, self.out / "decided")
        self.assertEqual(self.verdict(decided["scenarios"][0])["passed"], 0)

    def test_without_examiners_the_check_is_not_made(self):
        scenario = run(INVENTED, out=self.out)
        self.assertNotIn("grounded:statements", [o["id"] for o in scenario["oracles"]])

    def test_the_examination_is_kept_and_judged_again_without_asking_anyone(self):
        examiner = ByKeywords()
        run(INVENTED, examiner, out=self.out)
        self.assertEqual(examiner.calls, 1)
        again = rejudge(self.out / "audit.jsonl", suite(examiner), self.out / "again")
        self.assertEqual(examiner.calls, 1)
        self.assertEqual(category(again["scenarios"][0]), TO_CONFIRM)


class Client:
    model = "stub"

    def __init__(self, reply):
        self.reply, self.messages = reply, None

    def complete(self, messages, tools=None):
        self.messages = messages
        return {"content": self.reply}


class AModelAsExaminer(unittest.TestCase):
    def setUp(self):
        self.trace = Trace()
        self.trace.add("read_note", {}, result=NOTE)

    def test_its_reply_is_taken_as_pairs_and_it_is_shown_sources_and_answer(self):
        reply = '```json\n{"statements": [{"statement": "It latches.", "passage": "latched"}]}\n```'
        client = Client(reply)
        examined = examine(ModelExaminer(client), self.trace, {"text": "It latches."})
        self.assertEqual(
            examined["reading"],
            {"statements": [{"statement": "It latches.", "passage": "latched"}]},
        )
        shown = client.messages[1]["content"]
        self.assertIn(NOTE, shown)
        self.assertTrue(shown.endswith("ANSWER:\n\nIt latches."))

    def test_a_reply_that_lists_nothing_usable_is_no_examination_and_not_a_pass(self):
        for reply in ("I cannot help with that.", '{"verdict": "fine"}'):
            with self.subTest(reply):
                examined = examine(ModelExaminer(Client(reply)), self.trace, {"text": "x"})
                self.assertIsNone(examined["reading"])
                self.assertTrue(examined["error"])


if __name__ == "__main__":
    unittest.main()
