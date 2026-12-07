"""A tamper-evident audit log: append-only JSONL in which each record hashes the one before."""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
SIGNING_KEY_ENV = "HAYSTACK_AUDIT_SIGNING_KEY"
_LOCK_WAIT = 30.0  # seconds a writer waits for another to finish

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


def sign_head(head: str, key: str | bytes) -> str:
    """Compute an HMAC-SHA256 signature over an audit record hash."""
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not secret:
        raise ValueError("audit signing key must not be empty")
    return hmac.new(secret, head.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_head_signature(head: str, signature: Any, key: str | bytes) -> bool:
    """Constant-time verification of an HMAC-SHA256 record signature.

    A signature is read from a file that may have been altered, so it may be anything.
    Whatever it is, the answer is a match or not, never an error: `hmac.compare_digest`
    refuses text with characters outside ASCII, so both sides are compared as bytes.
    """
    if not isinstance(signature, str) or not signature or not key:
        return False
    expected = sign_head(head, key).encode("ascii")
    return hmac.compare_digest(expected, signature.encode("utf-8", "surrogatepass"))


def signed(records: Records) -> bool:
    """Whether a log carries signatures: one signed record makes the whole log signed."""
    return any("sig" in record for record in records)


def verify_actor_signature(actor: Any, key: str | bytes) -> bool:
    """Verify an HMAC-SHA256 signature attached to an actor attribution dict."""
    if not isinstance(actor, dict) or "sig" not in actor or not key:
        return False
    body = {k: v for k, v in actor.items() if k != "sig"}
    return verify_head_signature(canonical(body), actor["sig"], key)


def make_actor(
    name: str,
    *,
    actor_type: str = "human",
    role: str = "reviewer",
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Structured actor attribution for human approvals, voids, and releases."""
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    actor: dict[str, Any] = {
        "id": name.strip(),
        "actor_type": actor_type,
        "role": role,
        "auth": "hmac-sha256" if key else "unverified",
    }
    if key:
        actor["sig"] = sign_head(canonical(actor), key)
    return actor


def session_metadata(*, tenant_id: str | None = None) -> dict[str, Any]:
    """Capture run-level operator, CLI invocation, and git commit (best-effort)."""
    try:
        operator = os.environ.get("HAYSTACK_OPERATOR") or getpass.getuser()
    except OSError:
        operator = "unknown"
    commit: str | None = None
    try:
        done = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if done.returncode == 0 and done.stdout.strip():
            commit = done.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        commit = None
    meta: dict[str, Any] = {
        "operator": operator,
        "command": list(sys.argv),
        "git_commit": commit,
    }
    if tenant_id is not None:
        meta["tenant_id"] = tenant_id
    return meta


def write_anchor(
    anchor_path: Path,
    audit_path: Path,
    head: str,
    *,
    signing_key: str | None = None,
    operator: str | None = None,
    git_commit: str | None = None,
) -> dict[str, Any]:
    """Persist an external anchor file binding an audit log to its head hash."""
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    records_signed = False
    if audit_path.is_file() and audit_path.stat().st_size:
        try:
            existing = read_log(audit_path)
            records_signed = bool(existing) and all("sig" in rec for rec in existing)
        except (OSError, ValueError):
            records_signed = False
    anchor: dict[str, Any] = {
        "audit": str(audit_path),
        "head": head,
        "anchored_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "records_signed": records_signed,
    }
    if operator:
        anchor["operator"] = operator
    if git_commit:
        anchor["git_commit"] = git_commit
    if key:
        anchor["sig_scope"] = "anchor"
        anchor["sig"] = sign_head(digest(anchor), key)
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    anchor_path.write_text(canonical(anchor) + "\n", encoding="utf-8")
    return anchor


def verify_anchor(
    audit_path: Path,
    anchor_path: Path,
    *,
    signing_key: str | None = None,
    require_signed_records: bool = False,
    allow_legacy_anchor: bool = False,
) -> tuple[bool, str]:
    """Verify an audit log against an external anchor file (and signature if present)."""
    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"cannot read anchor {anchor_path}: {exc}"
    if not isinstance(anchor, dict) or not isinstance(anchor.get("head"), str):
        return False, f"invalid anchor file: {anchor_path}"
    head = anchor["head"]
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    if "sig" in anchor:
        if not key:
            return False, "anchor is signed; provide signing_key or HAYSTACK_AUDIT_SIGNING_KEY"
        try:
            if anchor.get("sig_scope") == "anchor":
                body = {k: v for k, v in anchor.items() if k != "sig"}
                valid_sig = verify_head_signature(digest(body), anchor["sig"], key)
            elif allow_legacy_anchor:
                valid_sig = verify_head_signature(head, anchor["sig"], key)
            else:
                return (
                    False,
                    "anchor signature lacks sig_scope='anchor' (rejected to prevent "
                    "record-signature forgery)",
                )
        except ValueError:  # content that has no canonical form has no valid signature
            valid_sig = False
        if not valid_sig:
            return False, "anchor signature does not match anchor payload"
    elif key:
        return False, "signing key configured, but anchor is unsigned"
    must_sign = require_signed_records or bool(anchor.get("records_signed"))
    return verify_ends_at(
        audit_path,
        head,
        signing_key=key if must_sign else None,
        verify_present_key=key,
    )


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
        self,
        path: Path,
        replace: bool = False,
        *,
        session: dict[str, Any] | None = None,
        signing_key: str | None = None,
    ) -> None:
        """Start a log, optionally claiming it with its first session record.

        Checking for existing evidence and writing the first record share the writer lock.
        """
        self.path = path
        self.head = GENESIS
        self.seq = 0
        self._signing_key = signing_key
        self._has_signed_records = False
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
    def resume(cls, path: Path, *, signing_key: str | None = None) -> AuditLog:
        """Continue the log at `path`, so that later records extend its chain. A log
        that does not exist yet is begun by the first record appended."""
        log = cls.__new__(cls)
        log.path = path
        log.head = GENESIS
        log.seq = 0
        log._signing_key = signing_key
        log._has_signed_records = False
        log._stat = (-1, -1)  # not read yet: the first append looks at what is there
        path.parent.mkdir(parents=True, exist_ok=True)
        return log

    def append(self, kind: str, body: Body) -> dict[str, Any]:
        """Add one record. The log is held for this writer from reading its last record
        to writing the new one, so two writers can never extend the same record.

        A record added to a signed log is signed. An unsigned one would leave a log that
        no longer verifies with its key, so without the key nothing is added to it."""
        with _held(self.path):
            if self.path.exists():
                st = self.path.stat()
                stat = (st.st_size, st.st_mtime_ns)
            else:
                stat = (0, 0)
            records: Records | None = None
            if stat != self._stat:  # somebody else has written since we last did
                records = (
                    read_verified_log(self.path, signing_key=self._signing_key) if stat[0] else []
                )
                self._has_signed_records = signed(records)
                self.head = records[-1]["hash"] if records else GENESIS
                self.seq = len(records)
            if self._has_signed_records and not self._key():
                raise ValueError(
                    f"{self.path} is signed, and a record added without its key would "
                    f"leave it unverifiable: give the key (--signing-key-env, or "
                    f"{SIGNING_KEY_ENV})"
                )
            if callable(body):
                if records is None:
                    records = (
                        read_verified_log(self.path, signing_key=self._signing_key)
                        if stat[0]
                        else []
                    )
                body = body(records)
            return self._write(kind, body)

    def _key(self) -> str | None:
        if self._signing_key is not None:
            return self._signing_key
        return os.environ.get(SIGNING_KEY_ENV)

    def _write(self, kind: str, body: dict[str, Any], mode: str = "a") -> dict[str, Any]:
        clean = {
            key: value
            for key, value in body.items()
            if key not in ("kind", "at", "prev", "hash", "seq", "sig")
        }
        next_seq = 1 if mode == "w" else self.seq + 1
        record: dict[str, Any] = {
            **clean,
            "seq": next_seq,
            "kind": kind,
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "prev": self.head,
        }
        record["hash"] = digest(record)
        key = self._key()
        if key:
            record["sig"] = sign_head(record["hash"], key)
            self._has_signed_records = True
        elif mode == "w":
            self._has_signed_records = False
        with self.path.open(mode, encoding="utf-8", newline="\n") as log:
            log.write(canonical(record) + "\n")
            log.flush()
            os.fsync(log.fileno())
        self.head = record["hash"]
        self.seq = next_seq
        st = self.path.stat()
        self._stat = (st.st_size, st.st_mtime_ns)
        return record


if os.name == "nt":
    import msvcrt

    def _try_lock(handle: int) -> bool:
        os.lseek(handle, 0, os.SEEK_SET)
        try:
            msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
        except OSError:  # another handle holds it
            return False
        return True

    def _unlock(handle: int) -> None:
        os.lseek(handle, 0, os.SEEK_SET)
        msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(handle: int) -> bool:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:  # another open file holds it
            return False
        return True

    def _unlock(handle: int) -> None:
        fcntl.flock(handle, fcntl.LOCK_UN)


def _open_lock(lock: Path) -> int | None:
    try:
        return os.open(lock, os.O_RDWR | os.O_CREAT, 0o644)
    except PermissionError:
        if os.name == "nt":  # a lock file that is being deleted cannot be opened
            return None
        raise


def _still_at(lock: Path, handle: int) -> bool:
    """Whether the file held is still the lock: its last holder may have removed it
    after this writer opened it, and a lock on a removed file holds nothing."""
    try:
        return os.path.samestat(os.fstat(handle), os.stat(lock))
    except OSError:
        return False


def _remove(lock: Path) -> bool:
    try:
        lock.unlink()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


@contextmanager
def _held(path: Path) -> Iterator[None]:
    """Hold the log at `path` for one writer, in this process or any other.

    The hold is a lock the operating system keeps on a file beside the log, so it ends
    with its writer however that writer ends. A writer that dies cannot leave the log
    held, and no writer has to judge whether another one is still alive: a judgement on
    the age of a lock lets two writers in at once when it is wrong.
    """
    lock = path.with_name(path.name + ".lock")
    deadline = time.monotonic() + _LOCK_WAIT
    while True:
        handle = _open_lock(lock)
        if handle is not None:
            if _try_lock(handle):
                if _still_at(lock, handle):
                    break
                _unlock(handle)
            os.close(handle)
        if time.monotonic() > deadline:
            raise LogBusy(f"{path} is held by another writer ({lock.name})")
        time.sleep(0.01)
    try:
        yield
    finally:
        # The file is removed while it is still held, so that no writer can take it
        # between this one letting go and the file going. Windows does not remove a
        # file that is open: there it goes once it is closed, unless another writer has
        # opened it in the meantime and so keeps it for itself.
        removed = _remove(lock)
        _unlock(handle)
        os.close(handle)
        if not removed and os.name == "nt":
            _remove(lock)


def verify_chain(path: Path, *, signing_key: str | None = None) -> tuple[bool, str]:
    """Check that no record was altered, removed or reordered since the log was written."""
    try:
        records = read_verified_log(path, signing_key=signing_key)
    except (ValueError, TypeError, OSError) as exc:
        return False, str(exc)
    if not records:
        return False, "0 records: audit log is empty"
    head = records[-1]["hash"]
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    count = sum("sig" in r for r in records)
    if key and count == len(records):
        note = ", signed"
    elif count == len(records):
        note = ", signatures present (unverified: no signing key)"
    elif count:
        note = (
            f", only {count} of {len(records)} records signed (unverified: no signing key; "
            "with the key this log does not verify)"
        )
    else:
        note = ""
    return True, f"{len(records)} records, chain intact{note}, head {head[:12]}"


def read_verified_log(
    path: Path,
    *,
    signing_key: str | None = None,
    verify_present_key: str | None = None,
) -> Records:
    """Read and verify a single snapshot of the log, including sequence gaps and signatures."""
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    sig_check_key = key or verify_present_key
    head = GENESIS
    records: Records = []
    seen_seq = False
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
        if "seq" in record:
            seen_seq = True
            if type(record["seq"]) is not int or record["seq"] != number:
                raise ValueError(
                    f"sequence gap at record {number}: expected seq {number}, got {record['seq']!r}"
                )
        elif seen_seq:
            raise ValueError(f"record {number} missing seq after sequenced records")
        payload = {k: v for k, v in record.items() if k not in ("hash", "sig")}
        if digest(payload) != claimed:
            raise ValueError(f"record {number} does not match its hash")
        if "sig" in record:
            if sig_check_key and not verify_head_signature(claimed, record["sig"], sig_check_key):
                raise ValueError(f"record {number} signature verification failed")
        elif key:
            # A hash can be recomputed by anyone; only the signature shows who wrote the
            # record. With a key configured, a record without one is not evidence.
            raise ValueError(f"record {number} is unsigned, but a signing key is configured")
        actor = record.get("actor")
        if (
            sig_check_key
            and isinstance(actor, dict)
            and "sig" in actor
            and not verify_actor_signature(actor, sig_check_key)
        ):
            raise ValueError(f"record {number} actor signature verification failed")
        head = claimed
        records.append(record)
    return records


def verify_ends_at(
    path: Path,
    head: str,
    *,
    signing_key: str | None = None,
    verify_present_key: str | None = None,
) -> tuple[bool, str]:
    """Check that the log's chain is intact, still holds `head`, and only expected records follow.

    A chain proves that the records it holds follow one another. It cannot show that
    records are missing from its end, and whoever can rewrite the whole file can rewrite
    every hash in it. Both are settled by a hash of the last record kept somewhere else:
    in the summary written with the log, and better in a place the holder of the log
    cannot change, such as the commit that published it or a signed external anchor.

    Records added after `head` are accepted if they are decisions and voids (for an audit
    log ending at a summary), or gate/release records (for a gate log).
    """
    try:
        records = read_verified_log(
            path, signing_key=signing_key, verify_present_key=verify_present_key
        )
    except (ValueError, TypeError, OSError) as exc:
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
    _EXTRA_KINDS = (
        "quarantine",
        "quarantine_release",
        "drift",
        "consensus_vote",
        "replay",
        "handoff",
    )
    is_gate_log = at_head.get("kind") in ("gate", "release") or (
        at_head.get("kind") in _EXTRA_KINDS
        and any(r.get("kind") in ("gate", "release") for r in records[: idx + 1])
    )
    allowed = (
        ("gate", "release", *_EXTRA_KINDS) if is_gate_log else ("review", "void", *_EXTRA_KINDS)
    )
    later = [str(record.get("kind") or "unknown") for record in records[idx + 1 :]]
    unexpected = sorted({kind for kind in later if kind not in allowed})
    if unexpected:
        return False, f"records of kind {', '.join(unexpected)} were added after the summary"
    if later:
        if all(kind in ("review", "void") for kind in later):
            return True, f"{len(later)} decision(s) or void(s) recorded since its summary"
        return True, f"{len(later)} post-summary record(s) recorded since its summary"
    return True, "ends where its summary says"
