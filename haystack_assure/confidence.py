"""What a number of failure-free runs supports, and what it does not.

The reasoning is the one IEC 61508-7 Annex D gives for statistical testing of software:
if a system fails a demand with probability p, the chance of seeing n demands without a
failure is (1 - p)^n. Observing n failure-free runs therefore rules out, at a chosen
confidence, every p large enough to have made that unlikely.

It holds only under assumptions that are easy to violate with an agent, so they are
stated wherever the figure is: the runs are independent, they are drawn the way the agent
will be used, and the checks that call a run failure-free are themselves correct.
"""

from __future__ import annotations

import math

CONFIDENCE = 0.95

ASSUMPTIONS = (
    "The runs are independent: the agent carries nothing from one run into the next.",
    "The runs resemble real use. A bound for one task and one set of data is a bound for "
    "that task and that data.",
    "The checks are sound. Deterministic checks inspect recorded traces and workspace diffs "
    "directly; reader/examiner accuracy and agent defect-detection recall must be calibrated "
    "separately against labelled answer keys.",
)


def wilson(passed: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson interval for a pass rate. It stays honest for few repetitions:
    10 passes out of 10 gives a lower bound of 72%, not 100%."""
    if total < 0:
        raise ValueError(f"total must be >= 0, got {total!r}")
    if not 0 <= passed <= total:
        raise ValueError(f"passed must be between 0 and {total}, got {passed!r}")
    if z < 0:
        raise ValueError(f"z must be >= 0, got {z!r}")
    if total == 0:
        return 0.0, 1.0
    rate = passed / total
    denominator = 1 + z * z / total
    centre = (rate + z * z / (2 * total)) / denominator
    half = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def failure_bound(failure_free_runs: int, confidence: float = CONFIDENCE) -> float:
    """The largest failure probability still compatible, at `confidence`, with having
    seen this many runs and no failure. With no runs, nothing is ruled out."""
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence!r}")
    if failure_free_runs <= 0:
        return 1.0
    return -math.expm1(math.log1p(-confidence) / failure_free_runs)


def runs_needed(failure_probability: float, confidence: float = CONFIDENCE) -> int:
    """How many failure-free runs it takes to claim, at `confidence`, that the failure
    probability is below `failure_probability`."""
    if not 0 < failure_probability < 1:
        raise ValueError(
            f"failure probability must be between 0 and 1, got {failure_probability!r}"
        )
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence!r}")
    return math.ceil(math.log1p(-confidence) / math.log1p(-failure_probability))
