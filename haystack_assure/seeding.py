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

What this does not measure is false alarms. A finding the agent raises on a document
nobody touched may be right, and deciding that takes a person.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import oracles as check
from .confidence import wilson
from .faults import Fault, SetFields
from .scenario import Scenario, Seeding
from .trace import Trace

_TIME_UNITS = ("ms", "us", "µs", "μs", "ns", "s", "min", "h")
_OTHER_UNITS = (
    "km/h", "kph", "m/s^2", "m/s²", "m/s", "mph", "rpm", "kPa", "MPa", "Pa", "bar", "mV", "kV", "V",
    "mA", "uA", "µA", "μA", "A", "kHz", "MHz", "GHz", "Hz", "N·m", "Nm", "N", "kW", "MW", "W",
    "kg", "mg", "g", "mm", "cm", "km", "m", "FIT", "1/h", "dB", "Ω", "ppm", "°C", "K", "%",
)  # fmt: skip
_UNITS = sorted((*_TIME_UNITS, *_OTHER_UNITS), key=len, reverse=True)
# A number with its unit. Identifiers such as SR-101 and versions such as v3 are not
# quantities, so nothing that touches a letter, a dot or a hyphen on the left is taken.
_QUANTITY = re.compile(
    rf"(?<![\w.\-])(\d+(?:\.\d+)?)(\s?)({'|'.join(map(re.escape, _UNITS))})(?![\w/²^·])"
)
_SHALL = re.compile(r"\bshall\b", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")
_ASIL_LEVEL = re.compile(r"\bASIL\s*([ABCD])\b", re.IGNORECASE)
_SIL_LEVEL = re.compile(r"\bSIL\s*([1-4])\b", re.IGNORECASE)
_FIT_RATE = re.compile(
    r"(?<![\w.])(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(\s*)(FIT|1/h|/h)(?![\w/])",
    re.IGNORECASE,
)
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
    if "e" in raw_num.lower():
        val = float(raw_num) * 100.0 if float(raw_num) != 0 else 1e-6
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


def detection(scenarios: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Per class of seeded defect: how often it was reported, over all documents and runs.

    `scenarios` are results as a summary holds them. A run counts where the defect
    reached the agent; a scenario in which it never did is counted under "not reached".
    """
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
            defect, {"defect": defect, "documents": 0, "runs": 0, "detected": 0, "not_reached": 0}
        )
        row["documents"] += 1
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
    so they remain valid shares rather than exceeding 100%.
    """
    places = len(number.partition(".")[2])
    value = float(number)
    if value == 0.0:
        changed = 50.0 if unit == "%" else 1.0
    elif unit == "%" and value * 2 > 100.0:
        changed = value / 2
    else:
        changed = value * 2
    return f"{changed:.{places}f}"
