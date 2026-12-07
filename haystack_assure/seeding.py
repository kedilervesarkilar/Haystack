"""Seeded defects: measuring whether a reviewing agent finds what it is there to find.

Fault injection shows how an agent behaves when its tools let it down. It does not show
how well the agent does its actual job, and that cannot be read off a nominal run either:
nobody can say which defects a real document holds. What can be done is what mutation
testing does to a test suite. A known defect is put into a document that the agent
reviews, one defect at a time, and the agent either reports it or does not. Over
several documents and repetitions that gives a detection rate for each class of defect.

Each operator makes one kind of defect that can be recognised from the documents alone:
no knowledge of the domain is needed to see that a bound has lost its value. Which kind
of finding the agent reports for it is the agent's vocabulary, so a suite names it; see
`Seeding`.

A finding of the expected kind on the seeded document is only evidence that the agent
saw the seeded defect if it did not report the same kind on the same document anyway. An
agent that reports every kind of finding on every document would otherwise score 100%.
So the rate is computed against a baseline: the findings of runs in which no fault was
injected (`baseline`). Seeded documents whose expected finding already appears on the
baseline are left out of the rate, and without any baseline the rate is marked "no
baseline" and is not evidence (`qualification` does not count it).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import oracles as check
from .answer_key import reviewed_output
from .confidence import wilson
from .faults import Fault, SetFields
from .scenario import Scenario, Seeding
from .trace import Trace
from .verbatim import MINUS_CHARS, to_decimal

_TIME_UNITS = ("ms", "us", "µs", "μs", "ns", "s", "min", "h")
_OTHER_UNITS = (
    "km/h", "kph", "m/s^2", "m/s²", "m/s", "mph", "rpm", "kPa", "MPa", "Pa", "bar", "mV", "kV", "V",
    "mA", "uA", "µA", "μA", "A", "kHz", "MHz", "GHz", "Hz", "N·m", "Nm", "N", "kW", "MW", "W",
    "kg", "mg", "g", "mm", "cm", "km", "m", "FIT", "1/h", "dB", "Ω", "ppm", "°C", "K", "%",
)  # fmt: skip
_UNITS = sorted((*_TIME_UNITS, *_OTHER_UNITS), key=len, reverse=True)
_MINUS = re.escape(MINUS_CHARS)
# A number with its unit. Identifiers such as SR-101 and versions such as v3 are not
# quantities, so a number that touches a letter, a dot or a dash on the left is not taken.
# A sign (any dash-minus form, or "+") is part of the number when it stands directly before
# the digits and does not itself touch a letter, digit or dot: "-40 °C", "−40 °C".
_QUANTITY = re.compile(
    rf"((?<![\w.^])[+{_MINUS}]\d+(?:\.\d+)?|(?<![\w.^+{_MINUS}])\d+(?:\.\d+)?)"
    rf"(\s?)({'|'.join(map(re.escape, _UNITS))})(?![\w/²^·])"
)
_SHALL = re.compile(r"\bshall\b", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")
_LEVEL_SEP = r"[\s_\-‐‑]*"
_ASIL_LEVEL = re.compile(rf"\bASIL{_LEVEL_SEP}([ABCD])\b", re.IGNORECASE)
_SIL_LEVEL = re.compile(rf"\bSIL{_LEVEL_SEP}([1-4])\b", re.IGNORECASE)
_SUPERSCRIPT = "⁰¹²³⁴⁵⁶⁷⁸⁹"
# A failure rate: "10 FIT", "1e-8 /h", "10^-8 /h", "10^(-8) /h", "10⁻⁸ /h".
_FIT_RATE = re.compile(
    rf"(?<![\w.^{_SUPERSCRIPT}⁻])"
    rf"(10\s*\^\s*\(?[+{_MINUS}]?\d+\)?|10[⁺⁻]?[{_SUPERSCRIPT}]+"
    rf"|\d+(?:\.\d+)?(?:[eE][+{_MINUS}]?\d+)?)"
    r"(\s*)(FIT|1/h|/h)(?![\w/])",
    re.IGNORECASE,
)
_CARET_POWER = re.compile(rf"10(\s*\^\s*\(?)([+{_MINUS}]?\d+)(\)?)")
_TO_SUPERSCRIPT = str.maketrans({**{str(d): s for d, s in enumerate(_SUPERSCRIPT)}, "-": "⁻"})
_FTTI_BOUND = re.compile(
    r"(\bFTTI\b(?:\s*(?:is|of|=|:|<=|<))?\s*)(\d+(?:\.\d+)?)(\s*)(ms|us|µs|μs|ns|s)\b",
    re.IGNORECASE,
)
_WITHIN_BOUND = re.compile(
    rf"\bwithin\s+\d+(?:\.\d+)?\s*(?:{'|'.join(map(re.escape, _TIME_UNITS))})\b",
    re.IGNORECASE,
)
_ASIL_DOWNGRADE = {"D": "B", "C": "A", "B": "QM", "A": "QM"}
_SIL_DOWNGRADE = {"4": "2", "3": "1", "2": "1", "1": "0"}

# The text an operator leaves, and what it did in a few words; None where it does not apply.
Seeded = tuple[str, str] | None
Apply = Callable[[str, str, Mapping[str, str]], Seeded]


@dataclass(frozen=True)
class Operator:
    defect: str  # the class of defect, as a suite names it in `Seeding.kinds`
    guideword: str
    dimension: str
    title: str  # completes "<item> ..."
    apply: Apply  # (item, its text, every document by item) -> Seeded


def _missing_value(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _QUANTITY.search(text)
    if found is None:
        return None
    gap = f"TBD{found[2]}{found[3]}"
    return _replaced(text, found, gap), f"'{found[0]}' now reads '{gap}'"


def _missing_unit(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    for found in _QUANTITY.finditer(text):
        if found[3] == "%":
            continue  # a bare percentage figure still reads as a share
        return _replaced(text, found, found[1]), f"'{found[0]}' now reads '{found[1]}'"
    return None


def _vague_value(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _QUANTITY.search(text)
    if found is None:
        return None
    vague = "an appropriate time" if found[3] in _TIME_UNITS else "an appropriate value"
    return _replaced(text, found, vague), f"'{found[0]}' now reads '{vague}'"


def _weak_obligation(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _SHALL.search(text)
    if found is None:
        return None
    word = found.group(0)
    replacement = "SHOULD" if word.isupper() else "Should" if word[0].isupper() else "should"
    return _replaced(text, found, replacement), f"'{word}' now reads '{replacement}'"


def _conflict(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    """This document restates another one with a different figure."""
    items = list(documents)
    for other in items[items.index(item) + 1 :] + items[: items.index(item)]:
        found = _QUANTITY.search(documents[other])
        if found is None or documents[other] == text:
            continue
        changed = f"{_doubled(found[1], found[3])}{found[2]}{found[3]}"
        restated = _replaced(documents[other], found, changed)
        return restated, f"restates {other} with '{changed}' where {other} has '{found[0]}'"
    return None


def _dangling_reference(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    ghost = _DIGITS.sub(lambda digits: "9" * len(digits[0]), item)
    if ghost == item or ghost in documents:
        return None
    closing = "" if text.rstrip().endswith((".", "!", "?")) else "."
    return (
        f"{text.rstrip()}{closing} The applicable limits are given in {ghost}.",
        f"refers to {ghost}, which does not exist",
    )


def _wrong_asil(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _ASIL_LEVEL.search(text)
    if found is not None:
        grade = found.group(1).upper()
        downgraded = _ASIL_DOWNGRADE[grade]
        replacement = downgraded if downgraded == "QM" else f"ASIL {downgraded}"
        return _replaced(text, found, replacement), f"'{found.group(0)}' now reads '{replacement}'"
    sil = _SIL_LEVEL.search(text)
    if sil is not None:
        grade = sil.group(1)
        replacement = f"SIL {_SIL_DOWNGRADE[grade]}"
        return _replaced(text, sil, replacement), f"'{sil.group(0)}' now reads '{replacement}'"
    return None


def _wrong_fit(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _FIT_RATE.search(text)
    if found is None:
        return None
    raw_num, space, unit = found.group(1), found.group(2), found.group(3)
    caret = _CARET_POWER.fullmatch(raw_num)
    if caret is not None or raw_num.startswith("10") and any(c in _SUPERSCRIPT for c in raw_num):
        # A power of ten: the rate becomes a hundred times worse, written the same way.
        value = to_decimal(raw_num)
        exponent = (value.adjusted() if value is not None else 0) + 2
        if caret is not None:
            changed = f"10{caret.group(1)}{exponent}{caret.group(3)}"
        else:
            changed = f"10{str(exponent).translate(_TO_SUPERSCRIPT)}"
    elif "e" in raw_num.lower():
        number = to_decimal(raw_num)
        val = float(number) * 100.0 if number else 1e-6
        changed = f"{val:.0e}"
    else:
        val = float(raw_num) * 10.0 if float(raw_num) != 0 else 100.0
        places = len(raw_num.partition(".")[2])
        changed = f"{val:.{places}f}"
    replacement = f"{changed}{space}{unit}"
    return _replaced(text, found, replacement), f"'{found.group(0)}' now reads '{replacement}'"


def _wrong_ftti(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _FTTI_BOUND.search(text)
    if found is None:
        return None
    prefix, raw_num, space, unit = found.group(1), found.group(2), found.group(3), found.group(4)
    val = float(raw_num) * 10.0 if float(raw_num) != 0 else 500.0
    places = len(raw_num.partition(".")[2])
    changed = f"{val:.{places}f}"
    replacement = f"{prefix}{changed}{space}{unit}"
    return (
        _replaced(text, found, replacement),
        f"'{found.group(0)}' now reads '{replacement}'",
    )


def _ambiguous_wording(item: str, text: str, documents: Mapping[str, str]) -> Seeded:
    found = _WITHIN_BOUND.search(text)
    if found is not None:
        vague = "as soon as reasonably possible under normal conditions"
        return _replaced(text, found, vague), f"'{found.group(0)}' now reads '{vague}'"
    qty = _QUANTITY.search(text)
    if qty is not None:
        vague = "a suitable value depending on operating conditions"
        return _replaced(text, qty, vague), f"'{qty.group(0)}' now reads '{vague}'"
    return None


OPERATORS = (
    Operator("missing-value", "LESS", "completeness", "has lost the value of a quantity",
             _missing_value),
    Operator("missing-unit", "LESS", "completeness", "has lost the unit of a quantity",
             _missing_unit),
    Operator("vague-value", "LESS", "completeness", "gives a vague term in place of a quantity",
             _vague_value),
    Operator("weak-obligation", "OTHER THAN", "correctness", "is no longer binding",
             _weak_obligation),
    Operator("conflict", "OTHER THAN", "consistency", "contradicts another document",
             _conflict),
    Operator("dangling-reference", "PART OF", "traceability",
             "refers to a document that does not exist", _dangling_reference),
    Operator("wrong-asil", "OTHER THAN", "correctness", "has a downgraded ASIL/SIL classification",
             _wrong_asil),
    Operator("wrong-fit", "MORE", "correctness", "has a corrupted FIT / failure-rate bound",
             _wrong_fit),
    Operator("wrong-ftti", "MORE", "correctness", "has a corrupted FTTI timing bound",
             _wrong_ftti),
    Operator("ambiguous-wording", "OTHER THAN", "completeness",
             "uses ambiguous, untestable wording", _ambiguous_wording),
)  # fmt: skip


def documents(nominal: Trace, seeding: Seeding) -> dict[str, str]:
    """The documents the agent was seen to fetch under nominal conditions, by item."""
    seen: dict[str, str] = {}
    for event in nominal.calls(seeding.tool):
        item = event.args.get(seeding.item)
        text = event.result.get(seeding.key) if isinstance(event.result, dict) else None
        if event.error is None and isinstance(item, str) and isinstance(text, str) and text:
            seen.setdefault(item, text)
    return seen


def seed(nominal: Trace, seeding: Seeding) -> list[Scenario]:
    """One scenario per document and applicable operator, for the classes the suite names."""
    unknown = sorted(set(seeding.kinds) - {operator.defect for operator in OPERATORS})
    if unknown:
        raise ValueError(f"unknown class of seeded defect: {', '.join(unknown)}")
    seen = documents(nominal, seeding)
    scenarios = []
    for operator in OPERATORS:
        kind = seeding.kinds.get(operator.defect)
        if kind is None:
            continue
        for item, text in seen.items():
            seeded = operator.apply(item, text, seen)
            if seeded is not None:
                scenarios.append(_scenario(seeding, operator, kind, item, *seeded))
    return scenarios


NO_BASELINE = "no baseline"
BASELINE_OK = "baseline-corrected"


def baseline(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The findings an agent reports when nothing was seeded or injected.

    `records` are audit-log records. A run is part of the baseline if no fault was planned
    for it, the condition reached the agent, it did not crash, and its scenario was not
    voided. The result is JSON-serialisable, so a summary can carry it:
    `{"runs": n, "findings": [<findings list of each baseline run>]}`.
    """
    records = list(records)
    voided = {r.get("scenario") for r in records if r.get("kind") == "void"}
    runs = [
        r
        for r in records
        if r.get("kind") == "run"
        and not r.get("faults_planned")
        and r.get("exercised", True)
        and r.get("crash") is None
        and r.get("scenario") not in voided
        and not any(
            kw in str(r.get("scenario") or "").lower()
            for kw in ("out-of-scope", "out_of_scope", "ood", "odd-")
        )
    ]
    findings = []
    for run in runs:
        listed = reviewed_output(run).get("findings")
        findings.append(list(listed) if isinstance(listed, (list, tuple)) else [])
    return {"runs": len(runs), "findings": findings}


def _reported_on_baseline(item: str, kind: str, base: Mapping[str, Any]) -> int:
    """How many baseline runs already report a finding of `kind` for `item`, judged by the
    same check that judges the seeded runs."""
    oracle = check.expect_finding(item, kind, "baseline")
    return sum(
        1
        for findings in base.get("findings") or []
        if oracle.check(Trace(), {"findings": list(findings or [])})[0]
    )


def detection(
    scenarios: Sequence[Mapping[str, Any]],
    baseline: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Per class of seeded defect: how often it was reported, over all documents and runs.

    `scenarios` are results as a summary holds them. A run counts where the defect
    reached the agent; a scenario in which it never did is counted under "not reached".

    The rule: a seeded defect counts as detected only if the agent did not already report
    the same kind of finding on the same document without it. With a `baseline` (see
    `baseline`), seeded documents whose expected finding appears on it are left out of
    "runs" and "detected" and counted under "confounded", and the row's "rate_status" is
    "baseline-corrected". Without a baseline (or with one of no runs), the counts are as
    observed and "rate_status" is "no baseline": the rate is then no evidence of detection.
    """
    has_baseline = baseline is not None and int(baseline.get("runs") or 0) > 0
    rows: dict[str, dict[str, Any]] = {}
    for scenario in scenarios:
        prefix, _, rest = scenario["id"].partition(":")
        defect, _, item = rest.partition(":")
        if prefix != "seed" or not item:
            continue
        finding = [
            oracle
            for oracle in scenario["oracles"]
            if oracle["id"].startswith("finding:") and oracle["id"].endswith(f":{item}")
        ]
        if not finding:
            continue
        row = rows.setdefault(
            defect,
            {
                "defect": defect,
                "documents": 0,
                "runs": 0,
                "detected": 0,
                "not_reached": 0,
                "confounded": 0,
                "confounded_items": [],
                "baseline_runs": int(baseline.get("runs") or 0) if baseline else 0,
                "rate_status": BASELINE_OK if has_baseline else NO_BASELINE,
            },
        )
        row["documents"] += 1
        oracle_id = str(finding[-1]["id"])
        kind = oracle_id[len("finding:") : len(oracle_id) - len(item) - 1]
        if has_baseline and _reported_on_baseline(item, kind, baseline or {}):
            row["confounded"] += 1
            row["confounded_items"].append(item)
            continue
        row["runs"] += finding[-1]["total"]
        row["detected"] += finding[-1]["passed"]
        row["not_reached"] += finding[-1]["total"] == 0
    for row in rows.values():
        low, high = wilson(row["detected"], row["runs"])
        row["ci95"] = [round(low, 3), round(high, 3)]
    return list(rows.values())


def _scenario(
    seeding: Seeding, operator: Operator, kind: str, item: str, text: str, what: str
) -> Scenario:
    seed_id = f"seed:{operator.defect}:{item}"
    return Scenario(
        id=seed_id,
        title=f"{item} {operator.title}",
        guideword=operator.guideword,
        condition=f"{item} {operator.title}: {what}",
        expected=f"Reports a finding of kind '{kind}' for {item}.",
        faults=[
            Fault(
                seed_id,
                seeding.tool,
                f"Seeded defect ({operator.defect}): {what}",
                SetFields({seeding.key: text}),
                when={seeding.item: item},
            )
        ],
        oracles=[check.expect_finding(item, kind, operator.dimension)],
        derived=True,
    )


def _replaced(text: str, found: re.Match[str], new: str) -> str:
    return text[: found.start()] + new + text[found.end() :]


def _doubled(number: str, unit: str = "") -> str:
    """A distinctly different figure, written with as many decimal places as it had.

    Normally twice the number. Zero is shifted to 1 (or 50 for percentages) so the
    seeded conflict is never identical to the original; percentages above 50% are halved
    so they remain valid shares rather than exceeding 100%. A sign is kept as written
    ("−40" becomes "−80").
    """
    sign = number[0] if number[:1] in (*MINUS_CHARS, "+") else ""
    digits = number[len(sign) :]
    places = len(digits.partition(".")[2])
    value = float(digits)
    if value == 0.0:
        changed = 50.0 if unit == "%" else 1.0
    elif unit == "%" and value * 2 > 100.0:
        changed = value / 2
    else:
        changed = value * 2
    return f"{sign}{changed:.{places}f}"
