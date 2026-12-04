"""A tamper-evident audit log: append-only JSONL in which each record hashes the one before."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
_LOCK_WAIT = 30.0  # seconds a writer waits for another to finish
_LOCK_STALE = 120.0  # a lock older than this was left by a writer that died

Records = list[dict[str, Any]]
# What a record is to hold: the fields themselves, or a function that is given the
# records already in the log and returns them. The function is called while the log is
# held for this writer, so what it reads cannot change before its record is written.
Body = dict[str, Any] | Callable[[Records], dict[str, Any]]


class LogExists(ValueError):
    """A log is already there. A log is evidence and is never written over unasked."""


class LogBusy(RuntimeError):
    """Another writer held the log for longer than this one was prepared to wait."""


def _stringify_keys(value: Any) -> Any:
    """Convert non-string dict keys to strings so canonical JSON matches JSON round-trip."""
    if isinstance(value, dict):
        return {
            (key if isinstance(key, str) else str(key)): _stringify_keys(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_stringify_keys(item) for item in value]
    if isinstance(value, tuple):
        return [_stringify_keys(item) for item in value]
    return value


def canonical(value: Any) -> str:
    """One stable serialisation, so that equal content always produces an equal hash."""
    return json.dumps(
        _stringify_keys(value),
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        default=str,
    )


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def lines(text: str) -> list[str]:
    """The records of a JSONL text, one per line.

    Only a line feed ends a record. `str.splitlines` also breaks at characters such as
    U+2028 and U+0085, which JSON leaves as they are inside a string: an agent whose
    answer held one would otherwise leave a log that cannot be read back.
    """
    return [line for line in text.split("\n") if line.strip()]


def read_log(path: Path) -> Records:
    return [json.loads(line) for line in lines(path.read_text(encoding="utf-8"))]


class AuditLog:
    def __init__(
        self, path: Path, replace: bool = False, *, session: dict[str, Any] | None = None
    ) -> None:
        """Start a log, optionally claiming it with its first session record.

        Checking for existing evidence and writing the first record share the writer lock.
        """
        self.path = path
        self.head = GENESIS
        path.parent.mkdir(parents=True, exist_ok=True)
        self._stat: tuple[int, int] = (0, 0)
        with _held(path):
            if not replace and path.exists() and path.stat().st_size:
                raise LogExists(
                    f"{path} already holds a log; nothing is written over it. Choose another "
                    "directory, or say explicitly that it is to be replaced"
                )
            if session is None:
                path.write_text("", encoding="utf-8")
            else:
                self._write("session", session, mode="w")

    @classmethod
    def resume(cls, path: Path) -> AuditLog:
        """Continue the log at `path`, so that later records extend its chain. A log
        that does not exist yet is begun by the first record appended."""
        log = cls.__new__(cls)
        log.path = path
        log.head = GENESIS
        log._stat = (-1, -1)  # not read yet: the first append looks at what is there
        path.parent.mkdir(parents=True, exist_ok=True)
        return log

    def append(self, kind: str, body: Body) -> dict[str, Any]:
        """Add one record. The log is held for this writer from reading its last record
        to writing the new one, so two writers can never extend the same record."""
        with _held(self.path):
            if self.path.exists():
                st = self.path.stat()
                stat = (st.st_size, st.st_mtime_ns)
            else:
                stat = (0, 0)
            records: Records | None = None
            if stat != self._stat:  # somebody else has written since we last did
                records = read_verified_log(self.path) if stat[0] else []
                self.head = records[-1]["hash"] if records else GENESIS
            if callable(body):
                if records is None:
                    records = read_verified_log(self.path) if stat[0] else []
                body = body(records)
            return self._write(kind, body)

    def _write(self, kind: str, body: dict[str, Any], mode: str = "a") -> dict[str, Any]:
        clean = {
            key: value
            for key, value in body.items()
            if key not in ("kind", "at", "prev", "hash")
        }
        record = {
            **clean,
            "kind": kind,
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "prev": self.head,
        }
        record["hash"] = digest(record)
        with self.path.open(mode, encoding="utf-8", newline="\n") as log:
            log.write(canonical(record) + "\n")
            log.flush()
            os.fsync(log.fileno())
        self.head = record["hash"]
        st = self.path.stat()
        self._stat = (st.st_size, st.st_mtime_ns)
        return record


@contextmanager
def _held(path: Path) -> Iterator[None]:
    """Hold the log at `path` for one writer, in this process or any other.

    The lock is a file beside the log that only one writer can create. A writer that
    died holding it would block the log for good, so a lock that has been there far
    longer than any write takes is removed atomically via rename before unlink.
    """
    lock = path.with_name(path.name + ".lock")
    deadline = time.monotonic() + _LOCK_WAIT
    while True:
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except (FileExistsError, PermissionError):  # held, or just being released
            if time.monotonic() > deadline:
                raise LogBusy(f"{path} is held by another writer ({lock.name})") from None
            try:
                if time.time() - lock.stat().st_mtime > _LOCK_STALE:
                    stale = lock.with_name(f"{lock.name}.stale.{os.getpid()}.{time.monotonic_ns()}")
                    os.rename(lock, stale)
                    stale.unlink(missing_ok=True)
                    continue
            except OSError:
                pass  # released or claimed between the two looks
            time.sleep(0.01)
    try:
        try:
            os.write(handle, f"{os.getpid()}\n".encode("ascii"))
        except OSError:
            pass
        yield
    finally:
        os.close(handle)
        for _ in range(5):
            try:
                lock.unlink(missing_ok=True)
                break
            except OSError:
                time.sleep(0.01)


def verify_chain(path: Path) -> tuple[bool, str]:
    """Check that no record was altered, removed or reordered since the log was written."""
    try:
        records = read_verified_log(path)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        return False, str(exc)
    if not records:
        return False, "0 records: audit log is empty"
    head = records[-1]["hash"]
    return True, f"{len(records)} records, chain intact, head {head[:12]}"


def read_verified_log(path: Path) -> Records:
    """Read and verify a single snapshot of the log."""
    head = GENESIS
    records: Records = []
    for number, line in enumerate(lines(path.read_text(encoding="utf-8")), start=1):
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"record {number} is not valid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"record {number} is not a JSON object")
        claimed = record.get("hash")
        if not isinstance(claimed, str) or not claimed:
            raise ValueError(f"record {number} has no valid hash")
        if record.get("prev") != head:
            raise ValueError(f"record {number} does not follow record {number - 1}")
        if digest({key: value for key, value in record.items() if key != "hash"}) != claimed:
            raise ValueError(f"record {number} does not match its hash")
        head = claimed
        records.append(record)
    return records


def verify_ends_at(path: Path, head: str) -> tuple[bool, str]:
    """Check that the log's chain is intact, still holds `head`, and only expected records follow.

    A chain proves that the records it holds follow one another. It cannot show that
    records are missing from its end, and whoever can rewrite the whole file can rewrite
    every hash in it. Both are settled by a hash of the last record kept somewhere else:
    in the summary written with the log, and better in a place the holder of the log
    cannot change, such as the commit that published it.

    Records added after `head` are accepted if they are decisions and voids (for an audit
    log ending at a summary), or gate/release records (for a gate log).
    """
    try:
        records = read_verified_log(path)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        return False, str(exc)
    return verify_ending(records, head)


def verify_ending(records: Records, head: str) -> tuple[bool, str]:
    """Check that the recorded endpoint is present and only expected records follow it."""
    if not isinstance(head, str) or not head:
        return False, "invalid expected head hash"
    hashes = [record.get("hash") for record in records]
    if head not in hashes:
        return False, (
            f"the log does not hold record {head[:12]}, which it ended at when its summary "
            "was written: records have been removed or replaced"
        )
    idx = hashes.index(head)
    at_head = records[idx]
    allowed = (
        ("gate", "release")
        if at_head.get("kind") in ("gate", "release")
        else ("review", "void")
    )
    later = [str(record.get("kind") or "unknown") for record in records[idx + 1 :]]
    unexpected = sorted({kind for kind in later if kind not in allowed})
    if unexpected:
        return False, f"records of kind {', '.join(unexpected)} were added after the summary"
    if later:
        return True, f"{len(later)} decision(s) or void(s) recorded since its summary"
    return True, "ends where its summary says"
