"""Verbatim engineering-value literal cache and unit/entity-bound grounding oracle.

Implements Mindestanforderung #3 (Halluzinationen bei exakten Werten) and Concept PDF p. 4:
extracts exact engineering values — FTTI in ms/µs, FIT rates (incl. scientific notation),
ASIL/SIL classifications, signed/range physical quantities bound to their units and
owning requirement/entity IDs, and ISO dates — directly from tool outputs before any
summarization, and verifies verbatim preservation without arithmetic or failed-arg loopholes.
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
_NUM = r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"

_ENTITY_RE = re.compile(r"\b(?:SR|REQ|FSR|TSR|SSR|HSR|FR|SYS|SW|HW|SG|HAZ|HARA|TC)-\d+\b")
_ASIL_RE = re.compile(r"\b(ASIL\s*[ABCD]|SIL\s*[1-4]|QM)\b", re.IGNORECASE)
_FTTI_RE = re.compile(
    rf"\bFTTI\b(?:\s*(?:is|of|=|:|<=|<))?\s*({_NUM})\s*(ms|us|µs|μs|ns|s)\b",
    re.IGNORECASE,
)
_FIT_RE = re.compile(
    rf"(?<![\w.])({_NUM})\s*(FIT|1/h|/h)(?![\w/])",
    re.IGNORECASE,
)
_QUANTITY_RE = re.compile(rf"(?<![\w.])({_NUM})\s*({_UNIT_ALT})(?![\w/²^·])")
_ISO_DATE_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")
_EU_DATE_RE = re.compile(r"\b(\d{2})\.(\d{2})\.(20\d{2})\b")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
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
    return 1900 <= year <= 2199 and 1 <= month <= 12 and 1 <= day <= 31


def _norm_unit(unit: str) -> str:
    low = unit.strip().lower()
    return _UNIT_CANON.get(low, low)


def _norm_decimal(raw: str) -> str | None:
    try:
        val = Decimal(raw).normalize()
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
            level = re.sub(r"\s+", " ", m.group(1).upper()).strip()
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
                if re.search(
                    r"\bASIL\s*A\b", segment[max(0, m.start() - 6) : m.end()]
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


def verbatim_engineering_values(ignore_tools: Sequence[str] = ()) -> Oracle:
    """Verify that every ASIL, FTTI, FIT rate, date, and unit-bound quantity in the output
    matches the verbatim session LiteralCache (including unit and entity binding)."""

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
                # If source explicitly defines FTTI values, require matching an FTTI value;
                # otherwise allow matching an explicit time quantity from source.
                pool = known_fttis if known_fttis else known_quantities
                if (fact.value, fact.unit) not in pool:
                    mismatches.append(f"{fact.raw!r} (no source FTTI has {fact.value} {fact.unit})")
                    continue
            elif fact.kind == "quantity":
                if (fact.value, fact.unit) not in known_quantities:
                    mismatches.append(f"{fact.raw!r} (no source has {fact.value} {fact.unit})")
                    continue
            elif fact.key() not in known_keys:
                mismatches.append(f"{fact.raw!r} (not in source {fact.kind} cache)")
                continue

            # Entity binding check: if output binds this fact to a specific entity AND
            # the source cache has facts of the same (kind, dimension) for that entity,
            # ensure the exact (value, unit) belongs to THAT entity (prevents cross-wiring
            # and unit swaps like 500 us -> 150 ms).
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
                if ent_same and not any(
                    f.value == fact.value and f.unit == fact.unit for f in ent_same
                ):
                    expected = sorted({f.raw for f in ent_same})
                    mismatches.append(
                        f"{fact.entity}: stated {fact.raw!r} disagrees with source {expected}"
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
    """Query proof (Mindestanforderung #3): all extracted verbatim values per session run."""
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
