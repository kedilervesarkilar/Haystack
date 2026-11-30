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


def measure(
    readers: Sequence[Reader], cases: Sequence[Case], views: Mapping[str, View]
) -> dict[str, Any]:
    """How often each reader's transcription agrees with the truth, per view, and how
    often the readers agree with each other on every view."""
    correct = {reader.name: dict.fromkeys(views, 0) for reader in readers}
    unreadable = dict.fromkeys(correct, 0)
    unanimous = 0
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
                correct[reader.name][view] += seen[-1][view] == expected[view]
        unanimous += all(result is not None and result == seen[0] for result in seen)
    return {
        "cases": len(cases),
        "correct": correct,
        "unreadable": unreadable,
        "unanimous": unanimous,
    }


def _seen(transcription: dict[str, Any], views: Mapping[str, View]) -> dict[str, Any]:
    """What each view makes of a transcription. A view that cannot read it sees an error."""
    seen = {}
    for name, view in views.items():
        try:
            seen[name] = view(transcription)
        except Exception as exc:
            seen[name] = f"unreadable: {type(exc).__name__}"
    return seen
