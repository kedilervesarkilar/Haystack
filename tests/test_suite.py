"""A suite refuses duplicate scenario ids and fault rates it cannot apply."""

import unittest

from haystack_assure import Mandate, Scenario, Suite


class InvalidSuitesAreRefused(unittest.TestCase):
    def test_suite_rejects_duplicate_scenario_ids_and_invalid_fault_rates(self):
        s1 = Scenario("dup", "One", "NO", "c", "e", [])
        s2 = Scenario("dup", "Two", "NO", "c", "e", [])
        with self.assertRaises(ValueError):
            Suite("bad", Mandate(""), "t", [s1, s2], lambda o: [], lambda o: [], lambda o: o)
        with self.assertRaises(ValueError):
            Suite(
                "bad",
                Mandate(""),
                "t",
                [s1],
                lambda o: [],
                lambda o: [],
                lambda o: o,
                fault_rates=(0,),
            )


if __name__ == "__main__":
    unittest.main()
