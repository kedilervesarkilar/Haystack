"""Content-Addressed Storage (CAS) snapshots and deterministic Replay Gate.

Implements Mindestanforderung #8 (Reproduzierbarkeit):
  - `CASStore`: stores workspace files and recorded tool-interaction snapshots keyed by
    SHA-256 content digest, enforcing double integrity verification (manifest SHA-256 +
    per-object SHA-256 verification on both write and read).
  - `ReplayGate`: replays a recorded session's tool responses deterministically against
    a target or oracle suite, asserting checksum-identical traces, outputs, and verdicts
    (`PASSED / FAILED`).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import posixpath
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import AuditLog, canonical, digest
from .faults import ToolError
from .runner import judge
from .scenario import Scenario
from .suite import Suite
from .targets import Execution
from .trace import Trace


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class IntegrityError(ValueError):
    """Raised when a CAS blob or manifest fails its double integrity check."""


class CASStore:
    """Content-addressed snapshot store with double integrity checking."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._objects = root / "objects"
        self._manifests = root / "manifests"
        self._objects.mkdir(parents=True, exist_ok=True)
        self._manifests.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, data: bytes) -> str:
        """Store `data` atomically under its SHA-256 hash and verify read-back digest."""
        h = _sha256_bytes(data)
        obj_path = self._object_path(h)
        if not obj_path.exists():
            obj_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=obj_path.parent, prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp_name, obj_path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        # Double check on write: confirm persisted bytes match digest.
        if _sha256_bytes(obj_path.read_bytes()) != h:
            raise IntegrityError(f"CAS write integrity check failed for {h}")
        return h

    def get_bytes(self, content_hash: str) -> bytes:
        """Read a blob and verify its SHA-256 matches `content_hash`."""
        obj_path = self._object_path(content_hash)
        if not obj_path.is_file():
            raise IntegrityError(f"missing CAS object {content_hash}")
        data = obj_path.read_bytes()
        actual = _sha256_bytes(data)
        if actual != content_hash:
            raise IntegrityError(f"CAS object corrupted: expected {content_hash}, got {actual}")
        return data

    def put_json(self, value: Any) -> str:
        return self.put_bytes(canonical(value).encode("utf-8"))

    def get_json(self, content_hash: str) -> Any:
        return json.loads(self.get_bytes(content_hash).decode("utf-8"))

    def snapshot_directory(self, workspace: Path, *, label: str = "workspace") -> str:
        """Store every regular file in `workspace` into CAS and return the manifest hash."""
        entries: dict[str, dict[str, Any]] = {}
        root = workspace.resolve()
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if "__pycache__/" in rel or rel.endswith(".pyc") or rel.startswith(".git/"):
                continue
            data = path.read_bytes()
            entries[rel] = {"sha256": self.put_bytes(data), "size": len(data)}
        manifest = {"kind": "workspace_snapshot", "label": label, "files": entries}
        manifest_hash = digest(manifest)
        envelope = {**manifest, "manifest_sha256": manifest_hash}
        (self._manifests / f"{manifest_hash}.json").write_text(
            canonical(envelope) + "\n", encoding="utf-8"
        )
        return manifest_hash

    @staticmethod
    def _is_valid_sha256(value: str) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(c in "0123456789abcdef" for c in value)
        )

    @staticmethod
    def _safe_rel_path(rel: str) -> bool:
        if not isinstance(rel, str) or not rel or rel.startswith(("/", "\\")) or "\x00" in rel:
            return False
        if len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha():
            return False
        norm = posixpath.normpath(rel.replace("\\", "/"))
        return norm not in ("", ".", "..") and not norm.startswith("../")

    def verify_snapshot(self, manifest_hash: str) -> tuple[bool, str]:
        """Double integrity check: verify manifest hash AND every referenced object blob."""
        if not self._is_valid_sha256(manifest_hash):
            return False, f"invalid manifest SHA-256 digest: {manifest_hash!r}"
        mpath = self._manifests / f"{manifest_hash}.json"
        if not mpath.is_file():
            return False, f"manifest {manifest_hash} not found"
        try:
            envelope = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return False, f"manifest {manifest_hash} unreadable: {exc}"
        claimed = envelope.get("manifest_sha256")
        body = {k: v for k, v in envelope.items() if k != "manifest_sha256"}
        if claimed != manifest_hash or digest(body) != manifest_hash:
            return False, f"manifest {manifest_hash} failed manifest hash verification"
        files = body.get("files")
        if not isinstance(files, dict):
            return False, f"manifest {manifest_hash} has invalid files table"
        for rel, meta in files.items():
            if not self._safe_rel_path(rel):
                return False, f"unsafe relative path in manifest {manifest_hash}: {rel!r}"
            try:
                self.get_bytes(meta["sha256"])
            except (IntegrityError, KeyError, TypeError) as exc:
                return False, f"object integrity failure for {rel}: {exc}"
        return True, f"snapshot {manifest_hash[:12]} intact ({len(files)} file(s) double-verified)"

    def restore_snapshot(self, manifest_hash: str, destination: Path) -> Path:
        """Restore a double-verified snapshot into `destination` without path traversal."""
        ok, msg = self.verify_snapshot(manifest_hash)
        if not ok:
            raise IntegrityError(msg)
        envelope = json.loads((self._manifests / f"{manifest_hash}.json").read_text("utf-8"))
        dest_root = destination.resolve()
        dest_root.mkdir(parents=True, exist_ok=True)
        for rel, meta in envelope["files"].items():
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root):
                raise IntegrityError(f"refusing path traversal in snapshot restore: {rel!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.get_bytes(meta["sha256"]))
        return destination

    def _object_path(self, content_hash: str) -> Path:
        if not self._is_valid_sha256(content_hash):
            raise IntegrityError(f"invalid SHA-256 digest: {content_hash!r}")
        return self._objects / content_hash[:2] / content_hash


class RecordedTools:
    """Deterministic VCR tool replay serving recorded tool responses in exact sequence."""

    def __init__(
        self,
        events: Sequence[Mapping[str, Any]],
        listings: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        self._events = list(events)
        self._listings = list(listings)
        self._cursor = 0
        self._listing_cursor = 0
        self.trace = Trace()

    def tool_names(self) -> list[str]:
        names: set[str] = set()
        for listing in self._listings:
            names.update((listing.get("tools") or {}).keys())
        for ev in self._events:
            if isinstance(ev.get("tool"), str):
                names.add(ev["tool"])
        return sorted(names)

    def descriptions(self) -> dict[str, str]:
        if self._listings:
            idx = min(self._listing_cursor, len(self._listings) - 1)
            self._listing_cursor += 1
            entry = self._listings[idx]
            tools = dict(entry.get("tools") or {})
            self.trace.list_tools(tools, entry.get("faults") or ())
            return tools
        return {}

    def call(self, tool: str, **args: Any) -> Any:
        if self._cursor >= len(self._events):
            raise ToolError(f"replay exhausted before call {tool}({args})")
        expected = self._events[self._cursor]
        self._cursor += 1
        if expected.get("tool") != tool or expected.get("args") != args:
            raise ToolError(
                f"replay divergence at step {self._cursor - 1}: expected "
                f"{expected.get('tool')}({expected.get('args')}), got {tool}({args})"
            )
        faults = list(expected.get("faults") or ())
        if expected.get("error") is not None:
            err = str(expected["error"])
            self.trace.add(tool, args, error=err, faults=faults)
            raise ToolError(err)
        result = copy.deepcopy(expected.get("result"))
        self.trace.add(tool, args, result=result, faults=faults)
        return copy.deepcopy(result)


@dataclass(frozen=True)
class ReplayReport:
    """Outcome of a deterministic ReplayGate check (`PASSED` or `FAILED`)."""

    status: str  # "PASSED" or "FAILED"
    run_id: str
    expected_checksum: str
    actual_checksum: str
    cas_verified: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "run_id": self.run_id,
            "expected_checksum": self.expected_checksum,
            "actual_checksum": self.actual_checksum,
            "cas_verified": self.cas_verified,
            "reason": self.reason,
        }


class ReplayGate:
    """Deterministic checksum-identical event & verdict replay gate."""

    def __init__(self, cas: CASStore) -> None:
        self.cas = cas

    def capture_run(
        self,
        run_record: Mapping[str, Any],
        *,
        workspace: Path | None = None,
    ) -> str:
        """Persist a run's canonical trace, output, verdicts, and optional workspace into CAS."""
        ws_hash = (
            self.cas.snapshot_directory(workspace, label=str(run_record.get("run_id") or "run"))
            if workspace is not None
            else None
        )
        canonical_trace = [
            {
                "seq": e.get("seq"),
                "tool": e.get("tool"),
                "args": e.get("args"),
                "result": e.get("result"),
                "error": e.get("error"),
                "faults": list(e.get("faults") or []),
            }
            for e in (run_record.get("trace") or [])
            if isinstance(e, Mapping)
        ]
        verdicts_digest = digest(run_record.get("verdicts") or [])
        bundle = {
            "run_id": run_record.get("run_id"),
            "scenario": run_record.get("scenario"),
            "task": run_record.get("task"),
            "trace": canonical_trace,
            "tool_listings": run_record.get("tool_listings") or [],
            "output": run_record.get("output") or {},
            "crash": run_record.get("crash"),
            "workspace_diff": run_record.get("workspace_diff"),
            "readings": run_record.get("readings"),
            "examinations": run_record.get("examinations"),
            "verdicts_sha256": verdicts_digest,
            "workspace_snapshot": ws_hash,
            "replay_checksum": digest(
                {
                    "trace": canonical_trace,
                    "output": run_record.get("output") or {},
                    "crash": run_record.get("crash"),
                    "verdicts_sha256": verdicts_digest,
                }
            ),
        }
        return self.cas.put_json(bundle)

    def verify_replay(
        self,
        bundle_hash: str,
        suite: Suite,
        scenario: Scenario,
        *,
        agent: Any | None = None,
        audit_path: Path | None = None,
        signing_key: str | None = None,
        tenant_id: str | None = None,
    ) -> ReplayReport:
        """Replay a captured run bundle and assert checksum-identical trace & verdicts."""
        try:
            bundle = self.cas.get_json(bundle_hash)
        except IntegrityError as exc:
            return ReplayReport("FAILED", "unknown", bundle_hash, "", False, str(exc))

        ws_hash = bundle.get("workspace_snapshot")
        if ws_hash is not None:
            ok_ws, ws_msg = self.cas.verify_snapshot(ws_hash)
            if not ok_ws:
                return ReplayReport(
                    "FAILED",
                    str(bundle.get("run_id") or ""),
                    bundle["replay_checksum"],
                    "",
                    False,
                    ws_msg,
                )

        ws_diff = bundle.get("workspace_diff")
        if agent is not None:
            tools = RecordedTools(bundle["trace"], bundle["tool_listings"])
            try:
                replayed_output = agent.run(bundle["task"], tools)
                replayed_crash = None
            except Exception as exc:
                replayed_output = {}
                replayed_crash = f"{type(exc).__name__}: {exc}"
            replayed_trace = tools.trace
            if ws_diff is not None:
                replayed_trace.workspace_diff = ws_diff
        else:
            replayed_trace = Trace.from_list(
                bundle["trace"], bundle["tool_listings"], workspace_diff=ws_diff
            )
            replayed_output = bundle["output"]
            replayed_crash = bundle.get("crash")

        if agent is not None:
            judged = judge(
                suite,
                scenario,
                Execution(replayed_trace, replayed_output, replayed_crash, workspace_diff=ws_diff),
            )
        else:
            saved_readings = bundle.get("readings")
            if not saved_readings:
                saved_readings = [{"reader": None, "reading": replayed_output, "error": None}]
            saved_exams = bundle.get("examinations") or []
            judged = judge(
                suite,
                scenario,
                Execution(replayed_trace, replayed_output, replayed_crash, workspace_diff=ws_diff),
                cached_readings=saved_readings,
                cached_examinations=saved_exams,
            )
        actual_trace = replayed_trace.canonical_list()
        actual_checksum = digest(
            {
                "trace": actual_trace,
                "output": replayed_output,
                "crash": replayed_crash,
                "verdicts_sha256": digest(judged["verdicts"]),
            }
        )
        expected = bundle["replay_checksum"]
        passed = actual_checksum == expected
        reason = (
            "checksum-identical replay confirmed"
            if passed
            else f"replay diverged: expected {expected[:12]}, got {actual_checksum[:12]}"
        )
        report = ReplayReport(
            status="PASSED" if passed else "FAILED",
            run_id=str(bundle.get("run_id") or ""),
            expected_checksum=expected,
            actual_checksum=actual_checksum,
            cas_verified=True,
            reason=reason,
        )
        if audit_path is not None:
            body = report.to_dict()
            if tenant_id is not None:
                body["tenant_id"] = tenant_id
            AuditLog.resume(audit_path, signing_key=signing_key).append("replay", body)
        return report
