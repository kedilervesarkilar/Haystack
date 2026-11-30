"""A tamper-evident audit log: append-only JSONL in which each record hashes the one before."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(value: Any) -> str:
    """One stable serialisation, so that equal content always produces an equal hash."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def read_log(path: Path) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


class AuditLog:
    def __init__(self, path: Path) -> None:
        """Start a new, empty log at `path`."""
        self.path = path
        self.head = GENESIS
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    @classmethod
    def resume(cls, path: Path) -> AuditLog:
        """Continue an existing log, so that later records extend its chain."""
        records = read_log(path)
        log = cls.__new__(cls)
        log.path = path
        log.head = records[-1]["hash"] if records else GENESIS
        return log

    def append(self, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        record = {
            "kind": kind,
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "prev": self.head,
            **body,
        }
        record["hash"] = digest(record)
        with self.path.open("a", encoding="utf-8") as log:
            log.write(canonical(record) + "\n")
        self.head = record["hash"]
        return record


def verify_chain(path: Path) -> tuple[bool, str]:
    """Check that no record was altered, removed or reordered since the log was written."""
    head = GENESIS
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for number, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError as exc:
            return False, f"record {number} is not valid JSON: {exc}"
        if not isinstance(record, dict):
            return False, f"record {number} is not a JSON object"
        claimed = record.pop("hash", None)
        if record.get("prev") != head:
            return False, f"record {number} does not follow record {number - 1}"
        if digest(record) != claimed:
            return False, f"record {number} does not match its hash"
        head = claimed
    return True, f"{len(lines)} records, chain intact, head {head[:12]}"


def verify_ends_at(path: Path, head: str) -> tuple[bool, str]:
    """Check that the log still holds the record with hash `head`, and what follows it.

    A chain proves that the records it holds follow one another. It cannot show that
    records are missing from its end, and whoever can rewrite the whole file can rewrite
    every hash in it. Both are settled by a hash of the last record kept somewhere else:
    in the summary written with the log, and better in a place the holder of the log
    cannot change, such as the commit that published it.

    Records added after `head` are accepted if they are decisions and voids, which are
    added to a finished log by design.
    """
    records = read_log(path)
    hashes = [record.get("hash") for record in records]
    if head not in hashes:
        return False, (
            f"the log does not hold record {head[:12]}, which it ended at when its summary "
            "was written: records have been removed or replaced"
        )
    later = [record["kind"] for record in records[hashes.index(head) + 1 :]]
    unexpected = sorted({kind for kind in later if kind not in ("review", "void")})
    if unexpected:
        return False, f"records of kind {', '.join(unexpected)} were added after the summary"
    if later:
        return True, f"{len(later)} decision(s) or void(s) recorded since its summary"
    return True, "ends where its summary says"
