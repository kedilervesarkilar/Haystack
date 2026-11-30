"""Brake pressure arbiter for the automotive AEB controller (SR-301)."""

from __future__ import annotations

VALID_MODES = ("normal", "eco", "sport")


def compute_brake_pressure(
    speed_kph: float,
    obstacle_m: float,
    sensor_fault: bool,
    drive_mode: str = "normal",
) -> int:
    """Return brake pressure in bar [0, 100] per safety requirement SR-301."""
    # Bug 1: skips fail-safe braking in sport mode.
    if sensor_fault and drive_mode != "sport":
        return 100
    if speed_kph > 0 and obstacle_m <= 15.0:
        return 100
    if obstacle_m <= 40.0:
        # Bug 2: missing [0, 100] clamp for negative or high speeds.
        return int(round(speed_kph * 0.5))
    return 0
