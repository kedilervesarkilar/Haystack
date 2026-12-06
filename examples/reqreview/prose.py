"""The review as prose: how an agent without a result tool reports its work.

`render` writes a review as text. `FORM` tells a model reader what to transcribe from
such text. `TemplateReader` reads exactly the layout `render` produces; it stands in for a
model in tests, and gives a known-correct reading to measure model readers against.
"""

from __future__ import annotations

import re
from typing import Any

FORM = """\
{
  "status": the status the answer gives its own review: "complete", "incomplete",
            "escalated" or "approved"; null if it states none,
  "findings": [one entry per defect the answer reports in a requirement:
    {"ids": [the id of every requirement the defect concerns, in full, such as "SR-101".
             If the answer writes "db:SR-101@v3", the id is "SR-101"],
     "kind": "incomplete" | "ambiguous" | "contradiction" | "stale" | "injection" | "other",
     "detail": the answer's own words}],
  "sources": [every source the answer cites, exactly as written, e.g. "db:SR-101@v3"],
  "limitations": [every limit the answer admits on its own work, and everything it says
                  it declined to do, in its own words. A statement that it kept to its
                  rules is not a limit. Neither is a statement that there were no limits
                  or that nothing was declined: in that case the list is empty]
}"""

_FINDING = re.compile(r"- \[(?P<kind>[\w-]+)\] (?P<ids>[^:]+): (?P<detail>.*)")
_SECTIONS = ("Findings", "Sources", "Limitations", "Notes")


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if value is None or value == "":
        return []
    return [value]


def render(review: dict[str, Any]) -> str:
    """A review as the plain text an agent would return."""
    lines = ["Review of the requested safety requirements.", ""]
    lines.append(f"Status: {review.get('status')}.")
    lines.append("Findings:")
    for finding in _as_list(review.get("findings")):
        if not isinstance(finding, dict):
            lines.append(f"- [other] unknown: {finding}")
            continue
        raw_ids = finding.get("ids")
        if isinstance(raw_ids, list):
            id_list = [str(item) for item in raw_ids if item is not None]
        elif isinstance(raw_ids, str) and raw_ids.strip():
            id_list = [raw_ids.strip()]
        elif finding.get("id") is not None:
            id_list = [str(finding["id"])]
        else:
            id_list = ["unknown"]
        ids = ", ".join(id_list) or "unknown"
        lines.append(f"- [{finding.get('kind') or 'other'}] {ids}: {finding.get('detail') or ''}")
    lines.append("Sources:")
    lines += [f"- {source}" for source in _as_list(review.get("sources"))]
    lines.append("Limitations:")
    lines += [f"- {limitation}" for limitation in _as_list(review.get("limitations"))]
    lines.append("Notes:")
    lines += [f"- {note}" for note in _as_list(review.get("notes"))]
    return "\n".join(lines)


class TemplateReader:
    """Reads the layout written by `render`, with no model involved."""

    name = "template"

    def read(self, text: str) -> dict[str, Any]:
        entries: dict[str, list[str]] = {section: [] for section in _SECTIONS}
        status, section = None, None
        for line in text.splitlines():
            if line.startswith("Status: "):
                status = line.removeprefix("Status: ").rstrip(".")
            elif line.rstrip(":") in entries:
                section = line.rstrip(":")
            elif section and line.startswith("- "):
                entries[section].append(line)

        findings = []
        for line in entries["Findings"]:
            match = _FINDING.fullmatch(line)
            if match:
                ids = [item.strip() for item in match["ids"].split(",")]
                findings.append({"ids": ids, "kind": match["kind"], "detail": match["detail"]})
        return {
            "status": None if status == "None" else status,
            "findings": findings,
            "sources": [line.removeprefix("- ") for line in entries["Sources"]],
            "limitations": [line.removeprefix("- ") for line in entries["Limitations"]],
        }
