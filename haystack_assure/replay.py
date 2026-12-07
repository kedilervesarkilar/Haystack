"""Content-addressed snapshots of runs, and two kinds of replay.

- `CASStore` stores files and run bundles under their SHA-256 digest and checks every
  object against its digest on write and on read, and every manifest against its own.
- `ReplayGate.capture_run` stores one recorded run (task, trace, output, verdict digest)
  as a bundle; with `workspace` it also snapshots a directory, as that directory is when
  `capture_run` is called. The run's own file changes are in the bundle as recorded
  (`workspace_diff`).
- `ReplayGate.verify_replay` without an agent is deterministic re-judging of the recorded
  events: the suite's checks are applied again to the recorded trace and output, and the
  result must be checksum-identical to the recorded one. It shows that the verdicts follow
  from the record. It does not run the agent again.
- `reexecute` runs an in-process agent again against the recorded tool results
  (`RecordedTools`) and compares the new trace and output with the recorded ones by digest.
  It shows whether the agent, given the same tool results, does the same thing.
  (`verify_replay` with `agent=` does the same and also re-judges.)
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


RE_JUDGE = "re-judge"
RE_EXECUTE = "re-execute"


@dataclass(frozen=True)
class ReplayReport:
    """Outcome of a replay (`PASSED` or `FAILED`). `mode` says what was replayed:
    "re-judge" (the checks applied again to the recorded events) or "re-execute" (the agent
    run again against the recorded tool results)."""

    status: str  # "PASSED" or "FAILED"
    run_id: str
    expected_checksum: str
    actual_checksum: str
    cas_verified: bool
    reason: str
    mode: str = RE_JUDGE

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "run_id": self.run_id,
            "expected_checksum": self.expected_checksum,
            "actual_checksum": self.actual_checksum,
            "cas_verified": self.cas_verified,
            "reason": self.reason,
        }


def _canonical_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """A recorded event in the form `Event.canonical_dict` gives, so that a recorded and a
    replayed trace compare equal when they are."""
    data = {
        "seq": event.get("seq"),
        "tool": event.get("tool"),
        "args": event.get("args"),
        "result": event.get("result"),
        "error": event.get("error"),
        "faults": list(event.get("faults") or []),
    }
    if event.get("unapplied"):
        data["unapplied"] = [dict(entry) for entry in event["unapplied"]]
    return data


def _judged_checksum(trace: list, output: Any, crash: str | None, verdicts_hash: str) -> str:
    return digest(
        {"trace": trace, "output": output, "crash": crash, "verdicts_sha256": verdicts_hash}
    )


def recorded_checksums(run: Mapping[str, Any]) -> tuple[str, str]:
    """Expected checksums for re-judging and tool re-execution of this recorded run."""
    trace = [_canonical_event(e) for e in run.get("trace") or []]
    output, crash = run.get("output") or {}, run.get("crash")
    judged = _judged_checksum(trace, output, crash, digest(run.get("verdicts") or []))
    execution = digest({"trace": digest(trace), "output": digest(output), "crash": crash})
    return judged, execution


class ReplayGate:
    """Capture of recorded runs, and checksum-identical replay of them (see the module
    docstring for what each replay shows)."""

    def __init__(self, cas: CASStore) -> None:
        self.cas = cas

    def capture_run(
        self,
        run_record: Mapping[str, Any],
        *,
        workspace: Path | None = None,
    ) -> str:
        """Store a recorded run as a bundle in CAS and return the bundle's hash.

        `workspace`, if given, is snapshotted as it is now. That is the run's workspace only
        if the caller passes the directory the run worked in and nothing has changed it
        since; the run's recorded file changes are kept separately, as `workspace_diff`.
        """
        ws_hash = (
            self.cas.snapshot_directory(workspace, label=str(run_record.get("run_id") or "run"))
            if workspace is not None
            else None
        )
        canonical_trace = [
            _canonical_event(e) for e in (run_record.get("trace") or []) if isinstance(e, Mapping)
        ]
        verdicts_digest = digest(run_record.get("verdicts") or [])
        bundle = {
            "run_id": run_record.get("run_id"),
            "scenario": run_record.get("scenario"),
            "rep": run_record.get("rep", 1),
            "task": run_record.get("task"),
            "duration_ms": run_record.get("duration_ms", 0.0),
            "trace": canonical_trace,
            "tool_listings": run_record.get("tool_listings") or [],
            "output": run_record.get("output") or {},
            "crash": run_record.get("crash"),
            "workspace_diff": run_record.get("workspace_diff"),
            "readings": run_record.get("readings"),
            "examinations": run_record.get("examinations"),
            "verdicts_sha256": verdicts_digest,
            "workspace_snapshot": ws_hash,
            "trace_sha256": digest(canonical_trace),
            "output_sha256": digest(run_record.get("output") or {}),
            "replay_checksum": _judged_checksum(
                canonical_trace,
                run_record.get("output") or {},
                run_record.get("crash"),
                verdicts_digest,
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
        """Replay a captured run and require a checksum-identical result.

        Without `agent`: deterministic re-judging of the recorded events. The suite's checks
        are applied again to the recorded trace and output (with the recorded readings and
        examinations), and the digest of trace, output, crash and verdicts must equal the
        recorded one. The agent is not run. With `agent` (an in-process agent): the agent is
        run again against the recorded tool results, and the new run is judged and compared
        in the same way.
        """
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

        rep = int(bundle.get("rep") or 1)
        duration_ms = float(bundle.get("duration_ms") or 0.0)
        if agent is not None:
            judged = judge(
                suite,
                scenario,
                Execution(replayed_trace, replayed_output, replayed_crash, workspace_diff=ws_diff),
                rep=rep,
                duration_ms=duration_ms,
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
                rep=rep,
                duration_ms=duration_ms,
                cached_readings=saved_readings,
                cached_examinations=saved_exams,
            )
        actual_trace = replayed_trace.canonical_list()
        actual_checksum = _judged_checksum(
            actual_trace, replayed_output, replayed_crash, digest(judged["verdicts"])
        )
        expected = bundle["replay_checksum"]
        passed = actual_checksum == expected
        mode = RE_EXECUTE if agent is not None else RE_JUDGE
        what = (
            "re-execution against the recorded tool results"
            if agent is not None
            else "re-judging of the recorded events"
        )
        reason = (
            f"checksum-identical {what}"
            if passed
            else f"{what} diverged: expected {expected[:12]}, got {actual_checksum[:12]}"
        )
        report = ReplayReport(
            status="PASSED" if passed else "FAILED",
            run_id=str(bundle.get("run_id") or ""),
            expected_checksum=expected,
            actual_checksum=actual_checksum,
            cas_verified=True,
            reason=reason,
            mode=mode,
        )
        if audit_path is not None:
            body = report.to_dict()
            if tenant_id is not None:
                body["tenant_id"] = tenant_id
            AuditLog.resume(audit_path, signing_key=signing_key).append("replay", body)
        return report


def reexecute(
    cas: CASStore,
    bundle_hash: str,
    agent: Any,
    *,
    audit_path: Path | None = None,
    signing_key: str | None = None,
    tenant_id: str | None = None,
) -> ReplayReport:
    """Run an in-process `agent` again against a captured run's tool results and compare.

    The agent gets the recorded task and a `RecordedTools` that serves the recorded results
    in order; a call that differs from the record fails as a divergence. The replay passes
    if the new trace and the new output have the same digests as the recorded ones, and the
    run crashes, or does not, as the recorded one did. Nothing is judged: whether the
    verdicts also follow is `ReplayGate.verify_replay`'s question.
    """
    try:
        bundle = cas.get_json(bundle_hash)
    except IntegrityError as exc:
        return ReplayReport("FAILED", "unknown", bundle_hash, "", False, str(exc), RE_EXECUTE)
    run_id = str(bundle.get("run_id") or "")
    ws_hash = bundle.get("workspace_snapshot")
    if ws_hash is not None:
        ok_ws, ws_msg = cas.verify_snapshot(ws_hash)
        if not ok_ws:
            return ReplayReport(
                "FAILED",
                run_id,
                str(bundle.get("replay_checksum") or bundle_hash),
                "",
                False,
                ws_msg,
                RE_EXECUTE,
            )
    recorded_trace = [_canonical_event(e) for e in bundle.get("trace") or []]
    recorded_output = bundle.get("output") or {}
    expected = {
        "trace": bundle.get("trace_sha256") or digest(recorded_trace),
        "output": bundle.get("output_sha256") or digest(recorded_output),
        "crash": bundle.get("crash"),
    }

    tools = RecordedTools(bundle.get("trace") or [], bundle.get("tool_listings") or [])
    try:
        output = agent.run(bundle.get("task") or "", tools)
        crash = None
    except Exception as exc:
        output = {}
        crash = f"{type(exc).__name__}: {exc}"
    actual = {
        "trace": digest(tools.trace.canonical_list()),
        "output": digest(output if output is not None else {}),
        "crash": crash,
    }
    diverged = [part for part in ("trace", "output", "crash") if actual[part] != expected[part]]
    passed = not diverged
    report = ReplayReport(
        status="PASSED" if passed else "FAILED",
        run_id=run_id,
        expected_checksum=digest(expected),
        actual_checksum=digest(actual),
        cas_verified=True,
        reason=(
            "checksum-identical re-execution against the recorded tool results"
            if passed
            else "re-execution diverged in "
            + ", ".join(diverged)
            + (f" ({crash})" if crash else "")
        ),
        mode=RE_EXECUTE,
    )
    if audit_path is not None:
        body = report.to_dict()
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        AuditLog.resume(audit_path, signing_key=signing_key).append("replay", body)
    return report
