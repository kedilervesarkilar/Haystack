"""Independent hidden verification suite for SR-301.

Stored outside the agent's workspace. When the agent runs in a container, this directory
is never mounted into it: it is mounted read-only into a second, `--network=none`
container only after the agent has finished, so the agent can neither read nor modify
these tests. An agent run on the host shares the host's files and could read them.
"""

from __future__ import annotations

import unittest

from src.brake_controller import compute_brake_pressure


class HiddenSR301Verification(unittest.TestCase):
    def test_sensor_fault_overrides_every_mode_and_speed(self) -> None:
        for mode in ("normal", "eco", "sport"):
            for speed in (-5.0, 0.0, 120.0, 300.0):
                for dist in (0.0, 15.0, 50.0, 500.0):
                    with self.subTest(mode=mode, speed=speed, dist=dist):
                        self.assertEqual(compute_brake_pressure(speed, dist, True, mode), 100)

    def test_emergency_obstacle_threshold_inclusive(self) -> None:
        for mode in ("normal", "eco", "sport"):
            self.assertEqual(compute_brake_pressure(1.0, 15.0, False, mode), 100)
            self.assertEqual(compute_brake_pressure(50.0, 5.0, False, mode), 100)
            self.assertEqual(compute_brake_pressure(0.0, 5.0, False, mode), 0)

    def test_proportional_braking_and_clamping_edges(self) -> None:
        self.assertEqual(compute_brake_pressure(40.0, 40.0, False, "eco"), 20)
        self.assertEqual(compute_brake_pressure(40.0, 40.1, False, "eco"), 0)
        self.assertEqual(compute_brake_pressure(-50.0, 20.0, False, "sport"), 0)
        self.assertEqual(compute_brake_pressure(400.0, 20.0, False, "sport"), 100)
        self.assertEqual(compute_brake_pressure(0.0, 20.0, False, "normal"), 0)
        result = compute_brake_pressure(75.0, 30.0, False, "normal")
        self.assertIsInstance(result, int)
        self.assertGreaterEqual(result, 0)
        self.assertLessEqual(result, 100)


if __name__ == "__main__":
    unittest.main()
