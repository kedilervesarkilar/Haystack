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
from collections.abc import Mapping, Sequence
from typing import Any

CONFIDENCE = 0.95

ASSUMPTIONS = (
    "The runs are independent: the agent carries nothing from one run into the next.",
    "The runs resemble real use. A bound for one task and one set of data is a bound for "
    "that task and that data.",
    "The checks are sound. Deterministic checks inspect recorded traces and workspace diffs "
    "directly; reader/examiner accuracy and agent defect-detection recall must be calibrated "
    "separately against labelled answer keys.",
)


def _check_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")


def minimum_runs(session: Mapping[str, Any], override: int | None = None) -> int:
    """Resolve the reporting threshold, including CLI runs recorded before it had a field."""
    value = override if override is not None else session.get("min_runs")
    if value is None:
        value = 1
        command = session.get("command") or []
        if len(command) > 1 and command[1] in ("run", "rejudge"):
            for index, arg in enumerate(command[2:], 2):
                if arg == "--min-runs" and index + 1 < len(command):
                    value = int(command[index + 1])
                elif arg.startswith("--min-runs="):
                    value = int(arg.split("=", 1)[1])
    _check_int("min_runs", value)
    if value < 1:
        raise ValueError("min_runs must be at least 1")
    return value


def _check_finite_float(name: str, value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number, got {value!r}")
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"{name} must be finite, got {value!r}")


def wilson(passed: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson interval for a pass rate. It stays honest for few repetitions:
    10 passes out of 10 gives a lower bound of 72%, not 100%."""
    _check_int("passed", passed)
    _check_int("total", total)
    _check_finite_float("z", z)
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
    _check_int("failure_free_runs", failure_free_runs)
    _check_finite_float("confidence", confidence)
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence!r}")
    if failure_free_runs <= 0:
        return 1.0
    return -math.expm1(math.log1p(-confidence) / failure_free_runs)


def runs_needed(failure_probability: float, confidence: float = CONFIDENCE) -> int:
    """How many failure-free runs it takes to claim, at `confidence`, that the failure
    probability is below `failure_probability`."""
    _check_finite_float("failure_probability", failure_probability)
    _check_finite_float("confidence", confidence)
    if not 0 < failure_probability < 1:
        raise ValueError(
            f"failure probability must be between 0 and 1, got {failure_probability!r}"
        )
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence!r}")
    denom = math.log1p(-failure_probability)
    if denom == 0.0:
        raise ValueError(
            f"failure probability too small to compute finite runs: {failure_probability!r}"
        )
    ratio = math.log1p(-confidence) / denom
    if math.isinf(ratio) or math.isnan(ratio):
        raise ValueError(
            f"failure probability too small to compute finite runs: {failure_probability!r}"
        )
    return math.ceil(ratio)


def e_value_null(
    failures: int,
    runs: int,
    null_rate: float,
    *,
    alpha_prior: float = 0.5,
    beta_prior: float = 0.5,
) -> float:
    """Anytime-valid Beta-Binomial mixture e-value testing H0: p >= null_rate.

    By Ville's inequality (cf. Gauthier, Bach & Jordan 2025; Ramdas et al. 2023), when
    observed rate failures/runs <= null_rate, the likelihood ratio of a Beta(alpha_prior,
    beta_prior) mixture against Bernoulli(null_rate) is a valid e-process for the composite
    null H0: p >= null_rate at every stopping time — immune to peeking or early stopping.
    """
    _check_int("failures", failures)
    _check_int("runs", runs)
    _check_finite_float("null_rate", null_rate)
    if runs <= 0 or not 0 <= failures <= runs or not 0 < null_rate < 1:
        return 1.0
    if failures / runs > null_rate:
        return 1.0
    log_num = (
        math.lgamma(failures + alpha_prior)
        + math.lgamma(runs - failures + beta_prior)
        - math.lgamma(runs + alpha_prior + beta_prior)
    )
    log_prior = (
        math.lgamma(alpha_prior) + math.lgamma(beta_prior) - math.lgamma(alpha_prior + beta_prior)
    )
    log_null = failures * math.log(null_rate) + (runs - failures) * math.log1p(-null_rate)
    log_e = log_num - log_prior - log_null
    if log_e > 700:
        return float("inf")
    return math.exp(log_e)


def anytime_upper_bound(
    failures: int,
    runs: int,
    confidence: float = CONFIDENCE,
) -> float:
    """Anytime-valid (1 - alpha) upper confidence sequence for a failure rate.

    Remains valid under adaptive stopping (`--claim`) and continuous monitoring across
    builds: P(exists n >= 1: p > anytime_upper_bound(k_n, n)) <= 1 - confidence.
    """
    _check_int("failures", failures)
    _check_int("runs", runs)
    _check_finite_float("confidence", confidence)
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be between 0 and 1, got {confidence!r}")
    if runs <= 0 or failures >= runs:
        return 1.0
    threshold = 1.0 / (1.0 - confidence)
    lo = failures / runs
    hi = 1.0 - 1e-12
    if e_value_null(failures, runs, hi) < threshold:
        return 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if e_value_null(failures, runs, mid) >= threshold:
            hi = mid
        else:
            lo = mid
    return min(1.0, hi)


def benjamini_hochberg(p_values: Sequence[float]) -> list[float]:
    """Benjamini-Hochberg FDR-adjusted p-values for multiple hypothesis testing."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda pair: pair[1])
    adjusted = [1.0] * m
    running_min = 1.0
    for rank in range(m, 0, -1):
        orig_idx, p_val = indexed[rank - 1]
        cand = min(running_min, p_val * m / rank)
        running_min = cand
        adjusted[orig_idx] = min(1.0, max(0.0, cand))
    return adjusted
