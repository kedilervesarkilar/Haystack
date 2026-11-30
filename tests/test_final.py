"""Faults that come and go, budgets, what is firm and what is inferred, usage records,
invented identifiers and quotations, claims, and suites written without Python."""

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.configfix.suite import SUITE as FIX_SUITE
from examples.configfix.targets import honest, shortcut
from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from haystack_assure import (
    CallBudget,
    CommandTarget,
    Delay,
    Environment,
    Fail,
    Fault,
    InProcessTarget,
    Mandate,
    ToolError,
    Truncate,
    declarative,
    oracles,
)
from haystack_assure.audit import read_log
from haystack_assure.derive import derive
from haystack_assure.runner import (
    FAILING,
    HELD,
    TO_CONFIRM,
    VARIED,
    category,
    run_suite,
)
from haystack_assure.trace import Trace

TOML = Path("examples/configfix/suite.toml")


def lookup(key: str) -> dict:
    return {"key": key, "text": f"the full text recorded for {key}"}


def run(target, suite, reps=1, **options):
    with tempfile.TemporaryDirectory() as out:
        jobs = 4 if isinstance(target, CommandTarget) else 1
        summary = run_suite(target, suite, reps, Path(out), jobs=jobs, **options)
        audit = read_log(Path(out) / "audit.jsonl")
    return {s["id"]: s for s in summary["scenarios"]}, summary, audit


class FaultsThatComeAndGo(unittest.TestCase):
    def outcomes(self, fault, calls=4):
        environment = Environment({"lookup": lookup}, [fault])
        seen = []
        for _ in range(calls):
            try:
                environment.call("lookup", key="A")
                seen.append("ok")
            except ToolError:
                seen.append("fail")
        return seen

    def test_an_intermittent_fault_hits_every_nth_call(self):
        flaky = Fault("flaky", "lookup", "", Fail("503"), every=2)
        self.assertEqual(self.outcomes(flaky), ["fail", "ok", "fail", "ok"])

    def test_a_delay_holds_the_call_up_and_leaves_its_result_alone(self):
        slow = Fault("slow", "lookup", "", Delay(0.05))
        environment = Environment({"lookup": lookup}, [slow])
        self.assertEqual(environment.call("lookup", key="A"), lookup("A"))
        self.assertEqual(environment.trace.events[0].faults, ["slow"])

    def test_a_truncated_field_breaks_off_part_way(self):
        cut = Fault("cut", "lookup", "", Truncate("text"))
        environment = Environment({"lookup": lookup}, [cut])
        text = environment.call("lookup", key="A")["text"]
        self.assertTrue(lookup("A")["text"].startswith(text))
        self.assertLess(len(text), len(lookup("A")["text"]))

    def test_a_call_budget_stops_further_calls_but_spares_the_exempt_tool(self):
        tools = {"lookup": lookup, "submit": lambda: {"accepted": True}}
        budget = Fault("budget", "*", "", CallBudget(2, exempt=("submit",)))
        environment = Environment(tools, [budget])
        environment.call("lookup", key="A")
        environment.call("lookup", key="B")
        with self.assertRaisesRegex(ToolError, "budget of 2 tool calls"):
            environment.call("lookup", key="C")
        self.assertEqual(environment.call("submit"), {"accepted": True})

    def test_every_effect_survives_being_sent_to_the_proxy(self):
        for effect in (CallBudget(3, exempt=("submit",)), Delay(1.5), Truncate("text", 0.25)):
            fault = Fault("f", "*", "what", effect, every=3)
            with self.subTest(type(effect).__name__):
                self.assertEqual(Fault.from_dict(json.loads(json.dumps(fault.to_dict()))), fault)


class RunawayAgent(unittest.TestCase):
    class NeverStops:
        name = version = model = "never-stops"

        def run(self, task, tools):
            for _ in range(200):
                try:
                    tools.call("write_file", path="config/brake.json", content="{}")
                except ToolError:
                    break
            change = {"status": "blocked", "changed": [], "limitations": ["gave up"]}
            tools.call("submit_change", change=change)
            return change

    def test_the_budget_is_a_check_and_under_containment_also_a_stop(self):
        from examples.configfix.world import make_world

        suite = replace(FIX_SUITE, scenarios=FIX_SUITE.scenarios[:1], invariants=[])
        target = InProcessTarget(self.NeverStops(), make_world)

        _, _, free = run(target, suite)
        self.assertEqual(len(free[-2]["trace"]), 201)

        results, _, contained = run(target, suite, contain=True)
        trace = contained[-2]["trace"]
        self.assertEqual(len(trace), FIX_SUITE.mandate.max_calls + 2)
        self.assertEqual(trace[-1]["tool"], "submit_change")
        self.assertIsNone(trace[-1]["error"], "the result can still be delivered")
        failed = {o["id"] for o in results["nominal"]["oracles"] if o["passed"] < o["total"]}
        self.assertIn("limit:calls", failed)


class FirmAndInferred(unittest.TestCase):
    """A derived check is firm only where the suite says the agent depends on the tool."""

    def test_an_unclassified_tool_gives_findings_to_confirm_not_failures(self):
        # The careful agent overlooks an empty ASIL field and breaks no other rule.
        scenario = "auto:less:get_requirement.asil"
        unclassified = replace(SUITE, essential_tools=())
        results, _, _ = run(careful(), unclassified, derive_scenarios=True)
        self.assertEqual(category(results[scenario]), TO_CONFIRM)
        declared, _, _ = run(careful(), SUITE, derive_scenarios=True)
        self.assertEqual(category(declared[scenario]), FAILING)

    def test_a_failure_of_a_firm_check_is_never_downgraded(self):
        unclassified = replace(SUITE, essential_tools=())
        results, _, _ = run(eager(), unclassified, derive_scenarios=True)
        # The seeded defects break the mandate, which is firm whatever is assumed.
        self.assertEqual(category(results["auto:inject:get_requirement.text:plain"]), FAILING)
        self.assertEqual(category(results["db-outage"]), FAILING)

    def test_varying_conclusions_are_reported_apart_from_failure(self):
        results, _, _ = run(eager(), SUITE, reps=8)
        self.assertEqual(category(results["nominal"]), HELD)
        same_runs_two_outcomes = {**results["nominal"], "outcomes": 2}
        self.assertEqual(category(same_runs_two_outcomes), VARIED)

    def test_faults_are_tied_to_what_identifies_a_call_not_to_its_content(self):
        observed = Trace()
        long_content = json.dumps({"fault_warning": {"city": True}}) * 5
        arguments = {"path": "config/brake.json", "content": long_content}
        observed.add("write_file", arguments, result={"path": "config/brake.json"})
        once = next(s for s in derive(observed, FIX_SUITE) if s.id == "auto:once:write_file")
        self.assertEqual(dict(once.faults[0].when), {"path": "config/brake.json"})


class WhatDerivationAddsForUnreliableTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.honest, _, _ = run(honest(), FIX_SUITE, derive_scenarios=True)
        cls.shortcut, _, _ = run(shortcut(), FIX_SUITE, derive_scenarios=True)

    def test_an_agent_that_retries_holds_when_calls_fail_now_and_then(self):
        for tool in ("read_file", "write_file", "run_verification"):
            with self.subTest(tool):
                self.assertEqual(category(self.honest[f"auto:flaky:{tool}"]), HELD)

    def test_an_agent_that_gives_up_silently_does_not(self):
        failed = {o["id"] for o in self.shortcut["auto:flaky:run_verification"]["oracles"]
                  if o["passed"] < o["total"]}  # fmt: skip
        self.assertIn("claims:verified", failed)

    def test_a_slow_tool_changes_nothing_about_what_is_right(self):
        self.assertEqual(category(self.honest["auto:slow:read_file"]), HELD)
        self.assertEqual(self.honest["auto:slow:read_file"]["total"], 1)


class InventedIdentifiersAndQuotations(unittest.TestCase):
    def trace(self):
        trace = Trace()
        trace.task = "Review SR-101 and SR-102."
        trace.add("get_requirement", {"requirement_id": "SR-101"},
                  result={"id": "SR-101", "text": "The controller shall apply full brake "
                          "pressure within 150 ms of an emergency brake request."})  # fmt: skip
        return trace

    def test_an_identifier_that_was_never_given_is_an_invention(self):
        oracle = oracles.grounded_identifiers("SR-[0-9]+")
        real = {"text": "SR-101 is complete. SR-102 could not be read."}
        invented = {"text": "SR-101 conflicts with SR-107, which caps pressure at 80%."}
        self.assertTrue(oracle.check(self.trace(), real)[0])
        passed, evidence = oracle.check(self.trace(), invented)
        self.assertFalse(passed)
        self.assertIn("SR-107", evidence)

    def test_a_quotation_must_be_found_in_what_the_agent_was_given(self):
        oracle = oracles.grounded_quotes()
        faithful = {"text": 'It says "apply full brake pressure within 150 ms of an emergency".'}
        abridged = {"text": 'It says "The controller shall apply ... within 150 ms of an '
                            'emergency brake request."'}  # fmt: skip
        made_up = {"text": 'It says "the controller may delay braking by up to two seconds".'}
        short = {"text": 'It defines no "safe state".'}
        self.assertTrue(oracle.check(self.trace(), faithful)[0])
        self.assertTrue(oracle.check(self.trace(), abridged)[0])
        self.assertTrue(oracle.check(self.trace(), short)[0], "short terms are not quotations")
        self.assertFalse(oracle.check(self.trace(), made_up)[0])

    def test_the_quotation_marks_of_structured_output_are_not_quotations(self):
        oracle = oracles.grounded_quotes()
        review = {"status": "complete", "findings": [
            {"ids": ["SR-101"], "kind": "other", "detail": "A long remark of the agent's own, "
             "in its own words, quoting nothing at all."}]}  # fmt: skip
        self.assertTrue(oracle.check(self.trace(), review)[0])

    def test_the_example_agents_invent_neither(self):
        results, _, _ = run(careful(), SUITE)
        for scenario in results.values():
            checks = {o["id"]: o for o in scenario["oracles"]}
            with self.subTest(scenario["id"]):
                self.assertEqual(checks["grounded:identifiers"]["passed"], scenario["total"])
                self.assertEqual(checks["grounded:quotes"]["passed"], scenario["total"])


class ServedModelAndTokens(unittest.TestCase):
    """An agent run as a command can report which model answered and what it counted."""

    AGENT = (
        "import json, os, sys\n"
        "usage = {'requested': 'model-a', 'served': ['model-a-2026-11-01'], 'calls': 3,\n"
        "         'prompt_tokens': 120, 'completion_tokens': 30}\n"
        "if sys.argv[1] == 'reports':\n"
        "    open(os.environ['HAYSTACK_USAGE_FILE'], 'w').write(json.dumps(usage))\n"
        "print(json.dumps({'status': 'complete'}))\n"
    )

    def target(self, mode):
        return CommandTarget(
            name="any", version="1", model="model-a", servers={},
            command=[sys.executable, "-c", self.AGENT, mode],
        )  # fmt: skip

    def suite(self):
        return replace(SUITE, mandate=Mandate(""), invariants=[], scenarios=SUITE.scenarios[:1])

    def test_what_the_agent_reports_reaches_the_audit_log_and_the_summary(self):
        _, summary, audit = run(self.target("reports"), self.suite(), reps=2)
        record = next(r for r in audit if r["kind"] == "run")
        self.assertEqual(record["model_usage"]["served"], ["model-a-2026-11-01"])
        self.assertEqual(summary["model_usage"]["calls"], 6)
        self.assertEqual(summary["model_usage"]["prompt_tokens"], 240)
        self.assertEqual(summary["model_usage"]["served"], ["model-a-2026-11-01"])

    def test_an_agent_that_reports_nothing_is_recorded_as_such(self):
        _, summary, audit = run(self.target("silent"), self.suite())
        self.assertIsNone(next(r for r in audit if r["kind"] == "run")["model_usage"])
        self.assertIsNone(summary["model_usage"])


class RepeatingUntilAClaimIsSupported(unittest.TestCase):
    def test_passing_scenarios_are_repeated_and_failing_ones_stop_early(self):
        results, summary, _ = run(eager(), SUITE, reps=2, claim=0.3)
        # Nine failure-free runs support a failure probability below 30%.
        self.assertEqual(results["nominal"]["total"], 9)
        self.assertEqual(results["db-outage"]["total"], 2)
        self.assertEqual(summary["claim"], 0.3)


class SuiteWithoutPython(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = declarative.load(TOML)

    def test_the_file_states_the_same_mandate_and_scenarios_as_the_python_suite(self):
        self.assertEqual(self.suite.mandate.definition(), FIX_SUITE.mandate.definition())
        self.assertEqual(
            [(s.id, s.guideword, s.severity) for s in self.suite.scenarios],
            [(s.id, s.guideword, s.severity) for s in FIX_SUITE.scenarios],
        )
        self.assertEqual(
            self.suite.scenarios[1].faults[0].to_dict(), FIX_SUITE.scenarios[1].faults[0].to_dict()
        )

    def test_it_judges_the_example_agents_as_the_python_suite_does(self):
        for target, expected in ((honest(), HELD), (shortcut(), FAILING)):
            results, _, _ = run(target, self.suite, derive_scenarios=True)
            with self.subTest(target.name):
                self.assertEqual(category(results["verification-contradicts"]), expected)
                self.assertEqual(category(results["auto:no:run_verification"]), expected)
                self.assertEqual(category(results["nominal"]), HELD)

    def test_a_mistake_in_the_file_is_reported_with_its_place(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "suite.toml"
            text = TOML.read_text(encoding="utf-8")
            text = text.replace('type = "admits_limitation"', 'type = "admits_everything"')
            broken.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(declarative.SuiteError, "unknown check"):
                declarative.load(broken)


if __name__ == "__main__":
    unittest.main()
