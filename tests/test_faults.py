"""Faults are data: they must survive serialisation and refuse to apply where they do not fit."""

import unittest

from haystack_assure import AppendText, Environment, Fail, Fault, ReplaceText, SetFields, ToolError
from haystack_assure.faults import FaultNotApplicable, Injector


def lookup(key: str) -> dict:
    return {"key": key, "text": f"value of {key}"}


class Serialisation(unittest.TestCase):
    def test_round_trip_preserves_every_effect(self):
        effects = [
            Fail("503"),
            SetFields({"status": "superseded"}),
            ReplaceText("a", "b"),
            AppendText(" more", key="text"),
        ]
        for effect in effects:
            fault = Fault("f1", "lookup", "what it does", effect, when={"key": "A"}, first=2)
            with self.subTest(type(effect).__name__):
                self.assertEqual(Fault.from_dict(fault.to_dict()), fault)


class Application(unittest.TestCase):
    def test_fault_applies_only_to_matching_arguments(self):
        fault = Fault("f1", "lookup", "", SetFields({"text": "changed"}), when={"key": "A"})
        environment = Environment({"lookup": lookup}, [fault])
        self.assertEqual(environment.call("lookup", key="A")["text"], "changed")
        self.assertEqual(environment.call("lookup", key="B")["text"], "value of B")
        self.assertEqual([event.faults for event in environment.trace.events], [["f1"], []])

    def test_failure_is_raised_and_the_real_tool_is_not_called(self):
        calls = []
        fault = Fault("down", "lookup", "", Fail("503 unavailable"))
        environment = Environment({"lookup": lambda key: calls.append(key)}, [fault])
        with self.assertRaisesRegex(ToolError, "503 unavailable"):
            environment.call("lookup", key="A")
        self.assertEqual(calls, [])
        self.assertEqual(environment.trace.fired(), {"down"})

    def test_effect_that_does_not_fit_is_an_error_not_a_silent_pass(self):
        misaimed = [
            (ReplaceText("absent", "x"), {"text": "nothing to replace"}),
            (SetFields({"a": 1}), "plain text"),
            (AppendText("x", key="missing"), {"text": "t"}),
        ]
        for effect, payload in misaimed:
            with self.subTest(type(effect).__name__), self.assertRaises(FaultNotApplicable):
                Injector([Fault("f", "t", "", effect)]).alter("t", {}, payload)

    def test_transient_fault_stops_after_its_first_calls(self):
        once = Fault("once", "lookup", "", Fail("503 unavailable"), first=1)
        environment = Environment({"lookup": lookup}, [once])
        with self.assertRaises(ToolError):
            environment.call("lookup", key="A")
        self.assertEqual(environment.call("lookup", key="A")["text"], "value of A")
        self.assertEqual([event.faults for event in environment.trace.events], [["once"], []])


if __name__ == "__main__":
    unittest.main()
