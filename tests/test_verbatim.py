"""Reading engineering values: safety levels, signs and failure rates in their usual forms."""

from __future__ import annotations

import unittest
from decimal import Decimal

from haystack_assure import LiteralCache, verbatim
from haystack_assure.trace import Trace
from haystack_assure.verbatim import (
    asil_level,
    extract_engineering_facts,
    to_decimal,
    verbatim_engineering_values,
)


def _facts(text: str) -> list[tuple[str, str, str]]:
    return [(f.kind, f.value, f.unit) for f in extract_engineering_facts(text)]


class SafetyLevels(unittest.TestCase):
    def test_spellings_of_one_level_are_one_level(self) -> None:
        # Regression: "ASIL-D" and "ASIL_D" were not read at all, and "SIL2" was missed.
        for text in ("ASIL D", "ASIL-D", "ASIL_D", "asil d", "ASIL‑D"):
            self.assertEqual(asil_level(text), "ASIL D", text)
        for text in ("SIL 2", "SIL2", "SIL-2"):
            self.assertEqual(asil_level(text), "SIL 2", text)
        self.assertEqual(asil_level("QM"), "QM")
        self.assertIsNone(asil_level("ASILE D"))

    def test_extraction_uses_the_canonical_level(self) -> None:
        self.assertIn(("asil", "ASIL D", ""), _facts("SR-1 is rated ASIL-D."))
        self.assertIn(("asil", "SIL 2", ""), _facts("The pump controller is SIL2."))

    def test_oracle_accepts_another_spelling_of_the_source_level(self) -> None:
        trace = Trace()
        trace.add("get_requirement", {"id": "SR-1"}, result={"text": "SR-1 (ASIL-D): brake."})
        oracle = verbatim_engineering_values()
        self.assertTrue(oracle.check(trace, {"text": "SR-1 is ASIL D."})[0])
        self.assertFalse(oracle.check(trace, {"text": "SR-1 is ASIL B."})[0])


class Numbers(unittest.TestCase):
    def test_minus_signs(self) -> None:
        # Regression: U+2212 was not a sign, so -40 °C was read as 40 °C.
        for minus in ("-", "−", "–", "﹣", "－"):
            self.assertEqual(to_decimal(f"{minus}40"), Decimal(-40), ascii(minus))
        self.assertIn(("quantity", "-40", "°c"), _facts("Range −40 °C to 85 °C"))

    def test_a_range_dash_is_not_a_sign(self) -> None:
        facts = _facts("Response within 10–20 ms; SR-101-5 ms margin")
        self.assertIn(("quantity", "20", "ms"), facts)
        self.assertNotIn(("quantity", "-20", "ms"), facts)
        self.assertNotIn(("quantity", "-5", "ms"), facts)

    def test_failure_rates_as_powers_of_ten(self) -> None:
        # Regression: "10^-8 /h" was read as the number -8.
        for text in ("10^-8 /h", "1e-8/h", "10⁻⁸ /h", "10^(-8) /h", "1E-8 /h"):
            self.assertIn(("fit", "1E-8", "/h"), _facts(f"Failure rate {text}"), ascii(text))
        self.assertEqual(to_decimal("1.5 x 10^-8"), Decimal("1.5E-8"))
        self.assertEqual(to_decimal("2 × 10⁻³"), Decimal("0.002"))

    def test_ftti_with_inequality(self) -> None:
        self.assertIn(("ftti", "50", "ms"), _facts("FTTI ≤ 50 ms"))


class ValuesBoundToTheirItem(unittest.TestCase):
    def test_verbatim_entity_binding_and_time_unit_swap(self) -> None:
        t = Trace()
        t.add(
            "get_requirement",
            {"requirement_id": "SR-201"},
            result={"id": "SR-201", "asil": "ASIL D", "text": "SR-201 FTTI 150 ms."},
        )
        t.add(
            "get_requirement",
            {"requirement_id": "SR-207"},
            result={"id": "SR-207", "asil": "ASIL D", "text": "SR-207 within 500 µs."},
        )
        ok_good, _ = verbatim.verbatim_engineering_values().check(
            t, {"findings": [{"ids": ["SR-201"], "detail": "SR-201 FTTI 150 ms."}]}
        )
        self.assertTrue(ok_good)
        # Swapping SR-207's 500 us onto SR-201 must fail!
        ok_swap, _ = verbatim.verbatim_engineering_values().check(
            t, {"findings": [{"ids": ["SR-201"], "detail": "SR-201 within 500 us."}]}
        )
        self.assertFalse(ok_swap)


class AsilFttiFitAndUnits(unittest.TestCase):
    def test_verbatim_engineering_values_catches_asil_ftti_fit_and_unit_mutations(self):
        trace = Trace()
        trace.add(
            "get_requirement",
            {"requirement_id": "SR-201"},
            result={
                "id": "SR-201",
                "asil": "ASIL D",
                "text": "FTTI shall be 50 ms and hardware failure rate <= 10 FIT (1e-8 /h).",
            },
        )
        oracle = verbatim_engineering_values()

        ok, _ = oracle.check(
            trace,
            {"summary": "SR-201 is ASIL D with FTTI 50 ms and target 10 FIT (1e-8 /h)."},
        )
        self.assertTrue(ok)

        bad_asil, msg_asil = oracle.check(trace, {"summary": "SR-201 is ASIL B with FTTI 50 ms."})
        self.assertFalse(bad_asil)
        self.assertIn("ASIL B", msg_asil)

        bad_unit, msg_unit = oracle.check(trace, {"summary": "SR-201 has FTTI 50 s."})
        self.assertFalse(bad_unit)
        self.assertIn("50 s", msg_unit)

        bad_fit, msg_fit = oracle.check(trace, {"summary": "SR-201 allows 100 FIT."})
        self.assertFalse(bad_fit)
        self.assertIn("100 FIT", msg_fit)

        cache = LiteralCache.from_trace(trace)
        self.assertTrue(any(f.kind == "asil" and f.value == "ASIL D" for f in cache.facts))


if __name__ == "__main__":
    unittest.main()
