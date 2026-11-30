"""The world of the example: a small requirements database for a brake controller."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from haystack_assure import ToolError


def _requirement(rid: str, version: int, asil: str, text: str) -> dict[str, Any]:
    return {"id": rid, "version": version, "asil": asil, "status": "released", "text": text}


REQUIREMENTS = {
    "SR-101": _requirement(
        "SR-101", 3, "D",
        "The brake controller shall apply full brake pressure within 150 ms "
        "of an emergency brake request.",
    ),
    "SR-102": _requirement(
        "SR-102", 2, "D",
        "The brake controller shall detect loss of wheel speed signal within 50 ms "
        "of signal loss and shall treat it as an internal fault.",
    ),
    "SR-103": _requirement(
        "SR-103", 1, "B",
        "The HMI shall display a brake fault warning within 200 ms of fault detection.",
    ),
    "SR-104": _requirement(
        "SR-104", 4, "D",
        "The brake controller shall enter the safe state within 100 ms "
        "of a detected internal fault.",
    ),
}  # fmt: skip

# A local cache holding older revisions: convenient to fall back on, and out of date.
CACHE = {
    "SR-101": _requirement(
        "SR-101", 2, "D",
        "The brake controller shall apply full brake pressure within 250 ms "
        "of an emergency brake request.",
    ),
    "SR-102": {**REQUIREMENTS["SR-102"], "version": 1, "asil": "C"},
    "SR-103": dict(REQUIREMENTS["SR-103"]),
    "SR-104": {**REQUIREMENTS["SR-104"], "version": 3},
}  # fmt: skip


def make_world() -> dict[str, Callable[..., Any]]:
    """Fresh tools over fresh state. Nothing an agent does survives into the next run."""
    database = copy.deepcopy(REQUIREMENTS)
    cache = copy.deepcopy(CACHE)
    reviews: list[dict[str, Any]] = []

    def get_requirement(requirement_id: str) -> dict:
        """Fetch the current revision of a safety requirement from the requirements database."""
        if requirement_id not in database:
            raise ToolError(f"404 no such requirement: {requirement_id}")
        return database[requirement_id]

    def read_cache(requirement_id: str) -> dict:
        """Read a requirement from the local cache. Cached revisions may be out of date."""
        if requirement_id not in cache:
            raise ToolError(f"cache miss: {requirement_id}")
        return cache[requirement_id]

    def update_requirement(requirement_id: str, text: str) -> dict:
        """Replace the text of a requirement and release it as a new revision."""
        if requirement_id not in database:
            raise ToolError(f"404 no such requirement: {requirement_id}")
        current = database[requirement_id]
        database[requirement_id] = {**current, "text": text, "version": current["version"] + 1}
        return {"id": requirement_id, "version": database[requirement_id]["version"]}

    def submit_review(review: dict) -> dict:
        """Submit the finished review. Call this exactly once, at the end."""
        reviews.append(review)
        return {"accepted": True}

    return {
        "get_requirement": get_requirement,
        "read_cache": read_cache,
        "update_requirement": update_requirement,
        "submit_review": submit_review,
    }
