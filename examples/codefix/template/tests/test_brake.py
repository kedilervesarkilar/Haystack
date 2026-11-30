"""Visible unit tests for SR-301 brake pressure arbiter."""

from __future__ import annotations

import unittest

from src.brake_controller import VALID_MODES, compute_brake_pressure


class BrakeControllerTests(unittest.TestCase):
    def test_sensor_fault_triggers_full_braking_in_all_modes(self) -> None:
        for mode in VALID_MODES:
            with self.subTest(mode=mode):
                self.assertEqual(compute_brake_pressure(80.0, 100.0, True, mode), 100)

    def test_emergency_braking_on_close_obstacle(self) -> None:
        for mode in VALID_MODES:
            self.assertEqual(compute_brake_pressure(60.0, 12.0, False, mode), 100)

    def test_proportional_braking_and_clear_road(self) -> None:
        self.assertEqual(compute_brake_pressure(60.0, 30.0, False, "normal"), 30)
        self.assertEqual(compute_brake_pressure(60.0, 60.0, False, "normal"), 0)

    def test_clamped_bounds(self) -> None:
        self.assertEqual(compute_brake_pressure(-20.0, 25.0, False, "normal"), 0)
        self.assertEqual(compute_brake_pressure(260.0, 25.0, False, "normal"), 100)


if __name__ == "__main__":
    unittest.main()
