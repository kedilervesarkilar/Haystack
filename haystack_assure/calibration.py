"""Measures readers against answers whose correct transcription is known.

A reader is a measuring instrument, and an instrument is only trusted once its error is
known. Each case here is a prose answer together with the structured form it should be
transcribed into. A reader is scored on the things the checks actually depend on, each
given as a view: a function that reduces a transcription to one comparable value.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .reading import Reader, read

Case = tuple[str, dict[str, Any]]  # (the prose answer, its correct transcription)
View = Callable[[dict[str, Any]], Any]


class _ViewError:
    """Sentinel so two view exceptions are never counted as agreeing with truth."""

    def __init__(self, kind: str) -> None:
        self.kind = kind


def measure(
    readers: Sequence[Reader], cases: Sequence[Case], views: Mapping[str, View]
) -> dict[str, Any]:
    """How often each reader's transcription agrees with the truth, per view, and how
    often the readers agree with each other (both overall and split into unanimous-correct
    vs unanimous-wrong correlated misreadings)."""
    names = [reader.name for reader in readers]
    if len(set(names)) != len(names):
        raise ValueError(f"duplicate reader name(s) in calibration: {names!r}")
    correct = {reader.name: dict.fromkeys(views, 0) for reader in readers}
    unreadable = dict.fromkeys(correct, 0)
    unanimous = 0
    unanimous_correct = 0
    unanimous_wrong = 0
    for text, truth in cases:
        expected = _seen(truth, views)
        seen = []
        for reader in readers:
            reading = read(reader, text)["reading"]
            if reading is None:
                unreadable[reader.name] += 1
                seen.append(None)
                continue
            seen.append(_seen(reading, views))
            for view in views:
                got, want = seen[-1][view], expected[view]
                correct[reader.name][view] += (
                    not isinstance(got, _ViewError)
                    and not isinstance(want, _ViewError)
                    and got == want
                )
        agreed = bool(seen) and all(
            result is not None
            and not any(isinstance(val, _ViewError) for val in result.values())
            and result == seen[0]
            for result in seen
        )
        unanimous += agreed
        if agreed:
            matches_truth = all(
                not isinstance(expected[view], _ViewError) and seen[0][view] == expected[view]
                for view in views
            )
            unanimous_correct += matches_truth
            unanimous_wrong += not matches_truth
    return {
        "cases": len(cases),
        "correct": correct,
        "unreadable": unreadable,
        "unanimous": unanimous,
        "unanimous_correct": unanimous_correct,
        "unanimous_wrong": unanimous_wrong,
    }


def _seen(transcription: dict[str, Any], views: Mapping[str, View]) -> dict[str, Any]:
    """What each view makes of a transcription. A view that cannot read it sees an error."""
    seen = {}
    for name, view in views.items():
        try:
            seen[name] = view(transcription)
        except Exception as exc:
            seen[name] = _ViewError(type(exc).__name__)
    return seen
