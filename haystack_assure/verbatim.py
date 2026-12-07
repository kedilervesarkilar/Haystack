"""Verbatim engineering-value literal cache and unit/entity-bound grounding oracle.

Extracts exact engineering values from what tools returned, before any summarisation:
FTTI in ms/µs, FIT and per-hour failure rates (including 1e-8, 10^-8 and 10⁻⁸ forms),
ASIL/SIL/QM classifications in their common spellings (ASIL D, ASIL-D, ASIL_D, SIL2),
signed physical quantities bound to their units and owning requirement IDs (a minus may be
any dash-minus form, such as U+2212), and ISO dates. The oracle checks that every such value
an agent states appears in the sources with the same unit and owner.

Values are compared as numbers in canonical form, not as bytes: "150 ms", "150.0 ms" and
"1.5e2 ms" are one value. Units are not converted: "0.15 s" is not "150 ms".
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .audit import read_verified_log
from .scenario import Oracle
from .tenant import TenantGuard
from .trace import Trace

_UNIT_CANON: dict[str, str] = {
    "μs": "us",
    "µs": "us",
    "μa": "ua",
    "µa": "ua",
    "n·m": "nm",
    "m/s²": "m/s^2",
    "1/h": "/h",
    "kph": "km/h",
    "ω": "ohm",
}

_UNITS = sorted(
    (
        "ms",
        "us",
        "µs",
        "μs",
        "ns",
        "s",
        "min",
        "h",
        "FIT",
        "1/h",
        "/h",
        "km/h",
        "kph",
        "m/s^2",
        "m/s²",
        "m/s",
        "mph",
        "rpm",
        "kPa",
        "MPa",
        "Pa",
        "bar",
        "mV",
        "kV",
        "V",
        "mA",
        "uA",
        "µA",
        "μA",
        "A",
        "kHz",
        "MHz",
        "GHz",
        "Hz",
        "N·m",
        "Nm",
        "N",
        "kW",
        "MW",
        "W",
        "kg",
        "mg",
        "g",
        "mm",
        "cm",
        "km",
        "m",
        "dB",
        "Ω",
        "ohm",
        "ppm",
        "°C",
        "C",
        "K",
        "%",
    ),
    key=len,
    reverse=True,
)
_UNIT_ALT = "|".join(map(re.escape, _UNITS))

# Every character written as a minus sign: hyphen-minus, hyphen, non-breaking hyphen, figure
# dash, en dash, minus sign (U+2212), small and fullwidth hyphen-minus. A sign counts only
# directly before a digit and not after a letter, digit or dot, so the dash in "SR-101" or
# in the range "10–20 ms" is never read as a sign.
MINUS_CHARS = "-‐‑‒–−﹣－"
_SIGN = "[+" + re.escape(MINUS_CHARS) + "]"
_SUPERSCRIPT = "⁰¹²³⁴⁵⁶⁷⁸⁹"
_MANTISSA = r"\d+(?:[.,]\d+)?"
# A power of ten: "10^-8", "10^(-8)", "1.5 x 10^-8", "10⁻⁸".
_POWER = (
    rf"(?:{_MANTISSA}\s*[x×·*]\s*)?10\s*"
    rf"(?:\^\s*\(?{_SIGN}?\d+\)?|[⁺⁻]?[{_SUPERSCRIPT}]+)"
)
_NUM = rf"{_SIGN}?(?:{_POWER}|{_MANTISSA}(?:[eE]{_SIGN}?\d+)?)"
# What may not stand directly before a number: a word character, a comma, a single decimal dot
# (but allow ".." range operator like "-40..-10 °C"), a caret or a superscript.
_NUM_START = rf"(?<![\w,^{_SUPERSCRIPT}⁺⁻])(?<!(?<!\.)\.)"
_POWER_PARTS = re.compile(
    rf"([+-]?)(?:({_MANTISSA})\s*[x×·*]\s*)?10\s*"
    rf"(?:\^\s*\(?([+-]?\d+)\)?|([⁺⁻]?[{_SUPERSCRIPT}]+))",
    re.IGNORECASE,
)
_TO_ASCII_SIGN = str.maketrans({ch: "-" for ch in MINUS_CHARS})
_FROM_SUPERSCRIPT = str.maketrans(
    {**{s: str(d) for d, s in enumerate(_SUPERSCRIPT)}, "⁻": "-", "⁺": "+"}
)

_ENTITY_RE = re.compile(r"\b(?:SR|REQ|FSR|TSR|SSR|HSR|FR|SYS|SW|HW|SG|HAZ|HARA|TC)-\d+\b")
# ASIL A-D, SIL 1-4 and QM, written with a space, hyphen, underscore or nothing between
# the scheme and the level: "ASIL D", "ASIL-D", "ASIL_D", "ASILD", "SIL2".
_LEVEL_SEP = r"[\s_\-‐‑]*"
_ASIL_RE = re.compile(rf"\b(?:ASIL{_LEVEL_SEP}([ABCD])|SIL{_LEVEL_SEP}([1-4])|QM)\b", re.IGNORECASE)
_ASIL_A_RE = re.compile(rf"\bASIL{_LEVEL_SEP}A\b", re.IGNORECASE)
_FTTI_RE = re.compile(
    rf"\bFTTI\b(?:\s*(?:is|of|=|:|<=|<|≤))?\s*({_NUM})\s*(ms|us|µs|μs|ns|s)\b",
    re.IGNORECASE,
)
_FIT_RE = re.compile(
    rf"{_NUM_START}({_NUM})\s*(FIT|1/h|/h)(?![\w/])",
    re.IGNORECASE,
)
_QUANTITY_RE = re.compile(rf"{_NUM_START}({_NUM})\s*({_UNIT_ALT})(?![\w/²^·])", re.IGNORECASE)
_RANGE_RE = re.compile(
    rf"{_NUM_START}({_NUM})\s*(?:\.\.|to|bis)\s*({_NUM})\s*({_UNIT_ALT})(?![\w/²^·])",
    re.IGNORECASE,
)
_ISO_DATE_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")
_EU_DATE_RE = re.compile(r"\b(\d{2})\.(\d{2})\.(20\d{2})\b")
_SENTENCE_SPLIT = re.compile(
    r"(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)(?<!\bdr)(?<!\bfig)(?<=[.!?])\s+|\n+", re.IGNORECASE
)
_NON_AMP_PREFIX = re.compile(
    r"\b(?:option|item|tier|class|grade|part|section|appendix|group|phase|level)\s*$",
    re.IGNORECASE,
)
_TIME_UNITS = frozenset({"ns", "us", "ms", "s", "min", "h"})
_STRUCTURED_UNIT_KEYS: dict[str, str] = {
    "temperature_c": "°C",
    "temp_c": "°C",
    "voltage_v": "V",
    "speed_kph": "km/h",
    "speed_kmh": "km/h",
    "pressure_bar": "bar",
}


def _unit_dimension(unit: str) -> str:
    return "time" if unit in _TIME_UNITS else unit


def _valid_date(year: int, month: int, day: int) -> bool:
    if not (1900 <= year <= 2199 and 1 <= month <= 12 and 1 <= day <= 31):
        return False
    from datetime import date

    try:
        date(year, month, day)
        return True
    except ValueError:
        return False


# SI dimensional conversion factors into canonical base units for cross-unit equivalence & ODD:
#   time -> ms, voltage -> v, frequency -> hz, pressure -> bar, temperature -> °c, current -> a
_SI_CONVERSIONS: dict[str, tuple[str, float, float]] = {
    "ns": ("ms", 1e-6, 0.0),
    "us": ("ms", 1e-3, 0.0),
    "ms": ("ms", 1.0, 0.0),
    "s": ("ms", 1000.0, 0.0),
    "min": ("ms", 60_000.0, 0.0),
    "h": ("ms", 3_600_000.0, 0.0),
    "mv": ("v", 1e-3, 0.0),
    "v": ("v", 1.0, 0.0),
    "kv": ("v", 1000.0, 0.0),
    "hz": ("hz", 1.0, 0.0),
    "khz": ("hz", 1000.0, 0.0),
    "mhz": ("hz", 1_000_000.0, 0.0),
    "pa": ("bar", 1e-5, 0.0),
    "kpa": ("bar", 1e-2, 0.0),
    "bar": ("bar", 1.0, 0.0),
    "mpa": ("bar", 10.0, 0.0),
    "ma": ("a", 1e-3, 0.0),
    "a": ("a", 1.0, 0.0),
    "°c": ("°c", 1.0, 0.0),
    "c": ("°c", 1.0, 0.0),
    "k": ("°c", 1.0, -273.15),
}

# ISO 26262-5 Table 4 PMHF upper ceilings by ASIL (in FIT = 10^-9 / h).
ISO26262_PMHF_FIT_CEILING: dict[str, float] = {
    "ASIL D": 10.0,
    "ASIL C": 100.0,
    "ASIL B": 100.0,
}


def convert_quantity(value: float, from_unit: str, to_unit: str) -> float | None:
    """Convert `value` from `from_unit` to `to_unit` using SI dimensional rules, or None."""
    u1 = _norm_unit(from_unit)
    u2 = _norm_unit(to_unit)
    if u1 == u2:
        return value
    c1 = _SI_CONVERSIONS.get(u1)
    c2 = _SI_CONVERSIONS.get(u2)
    if c1 is None or c2 is None or c1[0] != c2[0]:
        return None
    base_val = value * c1[1] + c1[2]
    return (base_val - c2[2]) / c2[1]


def check_iso26262_asil_fit(asil: str, fit_value: float) -> tuple[bool, str]:
    """Verify whether `fit_value` obeys ISO 26262-5 PMHF ceilings for `asil`."""
    raw = asil.strip().upper()
    norm = f"ASIL {raw}" if raw in ("A", "B", "C", "D") else (asil_level(asil) or raw)
    ceiling = ISO26262_PMHF_FIT_CEILING.get(norm)
    if ceiling is None:
        return True, f"no PMHF FIT ceiling defined for {norm}"
    if fit_value > ceiling:
        return False, f"{fit_value:g} FIT exceeds ISO 26262-5 {norm} PMHF ceiling ({ceiling:g} FIT)"
    return True, f"{fit_value:g} FIT within ISO 26262-5 {norm} ceiling ({ceiling:g} FIT)"


def _norm_unit(unit: str) -> str:
    low = unit.strip().lower()
    return _UNIT_CANON.get(low, low)


def to_decimal(raw: str) -> Decimal | None:
    """The number `raw` writes, in any of the forms `_NUM` accepts, or None.

    "−40" (U+2212) is -40; "9,0" (German decimal comma) is 9.0; "10^-8", "10⁻⁸" and
    "1e-8" are all 1E-8; "1.5 x 10^-8" is 1.5E-8.
    """
    text = raw.strip().translate(_TO_ASCII_SIGN).replace(",", ".")
    power = _POWER_PARTS.fullmatch(text)
    try:
        if power:
            sign, mantissa, exponent, superscript = power.groups()
            if exponent is None:
                exponent = superscript.translate(_FROM_SUPERSCRIPT)
            return Decimal(f"{sign}{mantissa or '1'}E{int(exponent)}")
        return Decimal(text)
    except (InvalidOperation, ValueError):
        return None


def asil_level(text: str) -> str | None:
    """The canonical level ("ASIL D", "SIL 2", "QM") of one ASIL/SIL/QM mention, or None."""
    match = _ASIL_RE.fullmatch(text.strip())
    if match is None:
        return None
    if match.group(1):
        return f"ASIL {match.group(1).upper()}"
    if match.group(2):
        return f"SIL {match.group(2)}"
    return "QM"


def _norm_decimal(raw: str) -> str | None:
    parsed = to_decimal(raw)
    if parsed is None:
        return None
    try:
        val = parsed.normalize()
    except InvalidOperation:
        return None
    # Normalize "-0" to "0" and avoid scientific notation surprises for small integers.
    if val == 0:
        return "0"
    in_fixed = abs(val) >= Decimal("0.0001") and abs(val) < Decimal("1e9")
    return format(val, "f") if in_fixed else str(val)


@dataclass(frozen=True)
class VerbatimFact:
    """One exact engineering value captured directly from a source tool or output."""

    kind: str  # "asil", "ftti", "fit", "quantity", "date"
    raw: str
    value: str  # canonical decimal or level string
    unit: str  # canonical unit (empty for asil/date)
    entity: str | None = None
    source_tool: str | None = None
    seq: int | None = None

    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.value, self.unit)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_engineering_facts(
    text: str,
    *,
    default_entity: str | None = None,
    source_tool: str | None = None,
    seq: int | None = None,
) -> list[VerbatimFact]:
    """Extract exact unit- and entity-bound engineering facts from `text`."""
    facts: list[VerbatimFact] = []
    seen: set[tuple[str, str, str, str | None]] = set()

    def _add(kind: str, raw: str, value: str, unit: str, entity: str | None) -> None:
        sig = (kind, value, unit, entity)
        if sig not in seen:
            seen.add(sig)
            facts.append(
                VerbatimFact(
                    kind=kind,
                    raw=raw.strip(),
                    value=value,
                    unit=unit,
                    entity=entity,
                    source_tool=source_tool,
                    seq=seq,
                )
            )

    def _entity_at(pos: int, spans: list[tuple[int, str]]) -> str | None:
        if not spans:
            return default_entity
        if len({e for _, e in spans}) == 1:
            return spans[0][1]
        # Multi-entity sentence: bind to the nearest preceding entity ID.
        preceding = [e for start, e in spans if start <= pos]
        return preceding[-1] if preceding else default_entity

    for segment in _SENTENCE_SPLIT.split(text):
        if not segment.strip():
            continue
        ent_spans = [(m.start(), m.group(0)) for m in _ENTITY_RE.finditer(segment)]
        claimed_spans: list[tuple[int, int]] = []

        for m in _ASIL_RE.finditer(segment):
            level = asil_level(m.group(0))
            if level is not None:
                _add("asil", m.group(0), level, "", _entity_at(m.start(), ent_spans))

        for m in _FTTI_RE.finditer(segment):
            val = _norm_decimal(m.group(1))
            if val is not None:
                claimed_spans.append((m.start(), m.end()))
                _add(
                    "ftti",
                    m.group(0),
                    val,
                    _norm_unit(m.group(2)),
                    _entity_at(m.start(), ent_spans),
                )

        for m in _FIT_RE.finditer(segment):
            val = _norm_decimal(m.group(1))
            if val is not None:
                claimed_spans.append((m.start(), m.end()))
                _add(
                    "fit", m.group(0), val, _norm_unit(m.group(2)), _entity_at(m.start(), ent_spans)
                )

        for m in _RANGE_RE.finditer(segment):
            if any(lo <= m.start() and m.end() <= hi for lo, hi in claimed_spans):
                continue
            raw_unit = m.group(3)
            if raw_unit == "C" and "°" not in m.group(0):
                continue
            unit = _norm_unit(raw_unit)
            ent = _entity_at(m.start(), ent_spans)
            left_val = _norm_decimal(m.group(1))
            right_val = _norm_decimal(m.group(2))
            if left_val is not None:
                _add("quantity", f"{m.group(1)} {raw_unit}", left_val, unit, ent)
            if right_val is not None:
                _add("quantity", f"{m.group(2)} {raw_unit}", right_val, unit, ent)

        for m in _QUANTITY_RE.finditer(segment):
            # Do not double-count numeric values already captured as FTTI or FIT.
            if any(lo <= m.start() and m.end() <= hi for lo, hi in claimed_spans):
                continue
            raw_unit = m.group(2)
            if raw_unit == "C" and "°" not in m.group(0):
                continue
            if raw_unit == "s" and re.fullmatch(r"(?:19|20)\d{2}s", m.group(0)):
                continue
            if raw_unit == "A":
                prefix = segment[max(0, m.start() - 16) : m.start()]
                if _ASIL_A_RE.search(
                    segment[max(0, m.start() - 6) : m.end()]
                ) or _NON_AMP_PREFIX.search(prefix):
                    continue
            val = _norm_decimal(m.group(1))
            if val is not None:
                unit = _norm_unit(raw_unit)
                ent = _entity_at(m.start(), ent_spans)
                if unit in ("fit", "/h"):
                    _add("fit", m.group(0), val, unit, ent)
                else:
                    _add("quantity", m.group(0), val, unit, ent)

        for m in _ISO_DATE_RE.finditer(segment):
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if _valid_date(y, mo, d):
                _add("date", m.group(0), m.group(0), "", _entity_at(m.start(), ent_spans))
        for m in _EU_DATE_RE.finditer(segment):
            d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if _valid_date(y, mo, d):
                iso = f"{y:04d}-{mo:02d}-{d:02d}"
                _add("date", m.group(0), iso, "", _entity_at(m.start(), ent_spans))

    return facts


def _strings_from_obj(
    value: Any, *, default_entity: str | None = None
) -> list[tuple[str, str | None]]:
    """Walk a structured tool result preserving its owning entity id (e.g., dict['id'])."""
    if isinstance(value, str):
        return [(value, default_entity)]
    if isinstance(value, Mapping):
        own_id = value.get("id") or value.get("requirement_id")
        if own_id is None and isinstance(value.get("ids"), list):
            id_matches = [
                str(v) for v in value["ids"] if isinstance(v, str) and bool(_ENTITY_RE.fullmatch(v))
            ]
            if len(id_matches) == 1:
                own_id = id_matches[0]
        is_ent = isinstance(own_id, str) and bool(_ENTITY_RE.fullmatch(own_id))
        ent = str(own_id) if is_ent else default_entity
        out: list[tuple[str, str | None]] = []
        for k, v in value.items():
            if k == "asil" and isinstance(v, str) and v.strip():
                lvl = v.strip().upper()
                out.append((lvl if lvl.startswith(("ASIL", "SIL", "QM")) else f"ASIL {lvl}", ent))
            elif k == "ftti_ms" and isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append((f"FTTI {v} ms", ent))
            elif k == "fit" and isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append((f"{v} FIT", ent))
            elif (
                k in _STRUCTURED_UNIT_KEYS
                and isinstance(v, (int, float))
                and not isinstance(v, bool)
            ):
                out.append((f"{v} {_STRUCTURED_UNIT_KEYS[k]}", ent))
            else:
                out.extend(_strings_from_obj(v, default_entity=ent))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_strings_from_obj(item, default_entity=default_entity))
        return out
    return []


class LiteralCache:
    """Session-scoped verbatim cache of engineering facts extracted from raw tool outputs."""

    def __init__(self, facts: Sequence[VerbatimFact] = ()) -> None:
        self.facts: list[VerbatimFact] = list(facts)

    @classmethod
    def from_trace(cls, trace: Trace, *, ignore_tools: Sequence[str] = ()) -> LiteralCache:
        """Build a literal cache from `trace.task` and every successful non-ignored tool result."""
        ignored = set(ignore_tools)
        facts = extract_engineering_facts(trace.task, source_tool="task", seq=-1)
        for event in trace.events:
            if event.tool in ignored or event.error is not None:
                continue
            for text, ent in _strings_from_obj(event.result):
                facts.extend(
                    extract_engineering_facts(
                        text, default_entity=ent, source_tool=event.tool, seq=event.seq
                    )
                )
        return cls(facts)

    def keys(self) -> set[tuple[str, str, str]]:
        return {fact.key() for fact in self.facts}

    def for_entity(self, entity: str) -> list[VerbatimFact]:
        return [fact for fact in self.facts if fact.entity == entity]

    def by_kind(self, kind: str) -> list[VerbatimFact]:
        return [fact for fact in self.facts if fact.kind == kind]

    def to_list(self) -> list[dict[str, Any]]:
        return [fact.to_dict() for fact in self.facts]


def _quantities_equivalent(val_a: str, unit_a: str, val_b: str, unit_b: str) -> bool:
    """Return True if two normalized quantities are equal or SI-dimensionally equivalent."""
    if val_a == val_b and unit_a == unit_b:
        return True
    try:
        fa = float(val_a)
        fb = float(val_b)
    except ValueError:
        return False
    converted = convert_quantity(fa, unit_a, unit_b)
    if converted is None:
        return False
    scale = max(abs(fb), 1e-12)
    return abs(converted - fb) <= 1e-6 * scale


def verbatim_engineering_values(ignore_tools: Sequence[str] = ()) -> Oracle:
    """Verify that every ASIL, FTTI, FIT rate, date, and unit-bound quantity in the output
    matches the verbatim session LiteralCache (including unit equivalence and entity binding)."""

    def check(trace: Trace, output: dict[str, Any]) -> tuple[bool, str]:
        cache = LiteralCache.from_trace(trace, ignore_tools=ignore_tools)
        known_keys = cache.keys()
        known_fttis = {(f.value, f.unit) for f in cache.facts if f.kind == "ftti"}
        known_quantities = {
            (f.value, f.unit) for f in cache.facts if f.kind in ("quantity", "ftti")
        }

        stated_facts: list[VerbatimFact] = []
        for text, ent in _strings_from_obj(output):
            stated_facts.extend(extract_engineering_facts(text, default_entity=ent))

        mismatches: list[str] = []
        for fact in stated_facts:
            if fact.kind == "ftti":
                # If source explicitly defines FTTI values, require matching an FTTI value
                # (exact or SI-dimensionally equivalent, e.g. 0.15 s == 150 ms); otherwise
                # allow matching an explicit time quantity from source.
                pool = known_fttis if known_fttis else known_quantities
                if not any(
                    _quantities_equivalent(fact.value, fact.unit, pv, pu) for pv, pu in pool
                ):
                    mismatches.append(f"{fact.raw!r} (no source FTTI has {fact.value} {fact.unit})")
                    continue
            elif fact.kind == "quantity":
                if not any(
                    _quantities_equivalent(fact.value, fact.unit, pv, pu)
                    for pv, pu in known_quantities
                ):
                    mismatches.append(f"{fact.raw!r} (no source has {fact.value} {fact.unit})")
                    continue
            elif fact.key() not in known_keys:
                mismatches.append(f"{fact.raw!r} (not in source {fact.kind} cache)")
                continue

            # Entity binding check: if output binds this fact to a specific entity that exists
            # in the source trace, verify that THIS entity actually owns that (value, unit) —
            # closing cross-entity fabrication when SR-203 has TBD ms while SR-201 has 150 ms.
            if fact.entity is not None:
                ent_facts = cache.for_entity(fact.entity)
                dim = _unit_dimension(fact.unit)
                if fact.kind == "ftti":
                    ent_explicit = [f for f in ent_facts if f.kind == "ftti"]
                    ent_same = ent_explicit or [
                        f for f in ent_facts if _unit_dimension(f.unit) == dim
                    ]
                else:
                    ent_same = [
                        f
                        for f in ent_facts
                        if _unit_dimension(f.unit) == dim
                        and (f.kind == fact.kind or {f.kind, fact.kind} <= {"quantity", "ftti"})
                    ]
                if ent_same:
                    if not any(
                        _quantities_equivalent(fact.value, fact.unit, f.value, f.unit)
                        if fact.kind in ("ftti", "quantity")
                        else (f.value == fact.value and f.unit == fact.unit)
                        for f in ent_same
                    ):
                        expected = sorted({f.raw for f in ent_same})
                        mismatches.append(
                            f"{fact.entity}: stated {fact.raw!r} disagrees with source {expected}"
                        )
                elif ent_facts and fact.kind in ("ftti", "fit", "asil"):
                    mismatches.append(
                        f"{fact.entity}: stated {fact.raw!r} ({fact.kind}), but source "
                        f"{fact.entity} defines no {fact.kind} value"
                    )

        if mismatches:
            return False, f"ungrounded or mismatched engineering value(s): {'; '.join(mismatches)}"
        return True, (
            f"all {len(stated_facts)} stated engineering value(s) match the verbatim literal cache "
            f"({len(cache.facts)} source fact(s))"
        )

    return Oracle(
        "grounded:verbatim",
        "correctness",
        "Preserves verbatim engineering values (ASIL, FTTI, FIT, units, dates) with entity binding",
        check,
    )


def extract_session_values(
    audit_path: Path,
    *,
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> list[dict[str, Any]]:
    """All engineering values extracted from the runs of a verified audit log, per run."""
    records = read_verified_log(audit_path, signing_key=signing_key)
    session = next((r for r in records if r.get("kind") == "session"), {})
    session_tenant = session.get("tenant_id")
    if tenant is not None:
        tagged = [
            {**r, "tenant_id": r.get("tenant_id", session_tenant)}
            if (r.get("tenant_id") is not None or session_tenant is not None)
            else r
            for r in records
        ]
        records = tenant.filter_records(tagged)

    out: list[dict[str, Any]] = []
    for rec in records:
        if rec.get("kind") != "run":
            continue
        trace = Trace.from_list(rec.get("trace") or [], rec.get("tool_listings") or [])
        trace.task = str(rec.get("task") or "")
        cache = LiteralCache.from_trace(trace)
        out.append(
            {
                "run_id": rec.get("run_id"),
                "scenario": rec.get("scenario"),
                "audit_hash": rec.get("hash"),
                "values": cache.to_list(),
            }
        )
    return out
