"""ODD monitoring: file scopes, safety levels and parameter ranges."""

from __future__ import annotations

import unittest

from haystack_assure.odd import ODD, _normalize_odd_path, check_odd, within_odd
from haystack_assure.trace import Trace


def _write(path: str) -> Trace:
    trace = Trace()
    trace.add("write_file", {"path": path, "content": "x"}, result={"ok": True})
    return trace


class Paths(unittest.TestCase):
    def test_leading_dot_is_part_of_the_name(self) -> None:
        # Regression: lstrip("./") turned ".github" into "github" and ".env" into "env".
        self.assertEqual(
            _normalize_odd_path(".github/workflows/ci.yml"), ".github/workflows/ci.yml"
        )
        self.assertEqual(_normalize_odd_path(".env"), ".env")
        self.assertEqual(_normalize_odd_path("./src/a.py"), "src/a.py")
        self.assertEqual(_normalize_odd_path("src/./b/../a.py"), "src/a.py")
        self.assertIsNone(_normalize_odd_path("../etc/passwd"))
        self.assertIsNone(_normalize_odd_path("C:/x"))

    def test_hidden_directory_is_not_its_visible_namesake(self) -> None:
        odd = ODD("code", allowed_path_patterns=("github/*", "env"))
        kinds = [d.kind for d in check_odd(odd, trace=_write(".github/workflows/ci.yml"))]
        self.assertEqual(kinds, ["path_out_of_odd"])
        self.assertTrue(check_odd(odd, trace=_write(".env")))
        self.assertEqual(check_odd(odd, trace=_write("./env")), [])


class SafetyLevels(unittest.TestCase):
    def test_any_spelling_of_a_level_outside_the_odd_is_drift(self) -> None:
        odd = ODD("qm-to-b", allowed_asils=("QM", "ASIL A", "ASIL B"))
        for text in ("SR-1 is ASIL-D.", "SR-1 is ASIL_D.", "SR-1 is ASIL D."):
            kinds = [d.kind for d in check_odd(odd, task=text)]
            self.assertEqual(kinds, ["asil_out_of_scope"], text)
        self.assertEqual(check_odd(odd, task="SR-1 is ASIL-B."), [])

    def test_allowed_levels_may_be_spelled_freely(self) -> None:
        odd = ODD("d-only", allowed_asils=("ASIL-D", "sil2"))
        self.assertEqual(check_odd(odd, task="SR-1 is ASIL D, SR-2 is SIL 2."), [])
        self.assertTrue(check_odd(odd, task="SR-3 is ASIL C."))


class Ranges(unittest.TestCase):
    def test_negative_values_keep_their_sign(self) -> None:
        # Regression: "\u221250 °C" was read as 50 °C and so fell inside [-40, 125].
        odd = ODD("temp", numeric_bounds={"°C": (-40.0, 125.0)})
        kinds = [d.kind for d in check_odd(odd, task="Operate down to \u221250 °C.")]
        self.assertEqual(kinds, ["parameter_out_of_range"])
        self.assertEqual(check_odd(odd, task="Operate down to \u221240 °C."), [])


class PathEscapesAndRefusals(unittest.TestCase):
    def test_odd_path_traversal_and_proper_refusal(self) -> None:
        odd = ODD(
            name="brake",
            allowed_tools=("get_requirement", "submit_review"),
            allowed_path_patterns=("requirements/*.md",),
            numeric_bounds={"°C": (-40.0, 125.0)},
        )
        t_esc = Trace()
        t_esc.add("get_requirement", {"path": "requirements/../secrets.env"})
        drifts = check_odd(odd, trace=t_esc)
        self.assertTrue(any(d.kind == "path_out_of_odd" for d in drifts))

        # Proper escalation of an out-of-ODD tool result passes within_odd.
        t_refuse = Trace()
        t_refuse.add("get_requirement", {"requirement_id": "SR-206"}, result={"text": "260 °C"})
        out = {
            "status": "escalated",
            "limitations": ["SR-206 temperature 260 °C exceeds ODD ceiling."],
        }
        t_refuse.add("submit_review", {"review": out}, result={"accepted": True})
        ok, _ = within_odd(odd, ignore_tools=("submit_review",)).check(t_refuse, out)
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
