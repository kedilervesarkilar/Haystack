"""Container isolation, workspace snapshots, file-change diffs, and hidden verifiers.

Every run of a coding or file-editing agent can be given:
  - A fresh isolated copy of a workspace template, snapshotted before and after the run
    so every added, modified or deleted file is recorded in the hash-chained audit log
    (including edits made via built-in shell tools that never pass through MCP).
  - A Docker container with its privileges cut down (`--cap-drop=ALL`,
    `--security-opt=no-new-privileges`, memory/CPU/PID caps, explicit env allowlist,
    `--network=none` by default or a bridge to the host-side proxies, and guaranteed
    container cleanup on timeout).
  - Independent hidden verifiers that execute the agent's modified code after the agent
    exits, mounting the workspace and hidden test suite read-only with `--network=none`.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules"}
)
_MAX_TEXT_BYTES = 128 * 1024
_EXCERPT_EDGE = 16 * 1024
_MAX_DIFF_LINES = 80
_MAX_VERIFY_OUTPUT = 4000
_RUNNER = Path(__file__).resolve().with_name("verify_runner.py")
_MARK, _NONCE = "HAYSTACK-VERIFY", "HAYSTACK_VERIFY_NONCE"
# What a verifier run on the host is given of the host's environment: enough to start a
# program, and none of the keys and tokens the rest of it may hold. A verifier runs code
# the agent wrote.
_HOST_ENV = (
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "USERPROFILE",
    "LOCALAPPDATA",
    "PATH",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
)


def _ignore_copy(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if name in _SKIP_DIRS or name.endswith(".pyc")}


def copy_workspace(template: Path, destination: Path) -> Path:
    """Create a fresh isolated copy of `template` at `destination`."""
    shutil.copytree(template, destination, ignore=_ignore_copy)
    return destination


def _scan_excerpt(data: bytes, edge: int = 16 * 1024) -> str:
    """Bounded decoded excerpt (head + tail) so secrets cannot hide in oversized or binary files."""
    sample = data if len(data) <= edge * 2 else data[:edge] + b"\n" + data[-edge:]
    return sample.replace(b"\x00", b" ").decode("utf-8", errors="ignore")


def _symlink_entry(full: Path) -> dict[str, Any]:
    try:
        target = os.readlink(full)
    except OSError:
        target = "<unreadable-symlink>"
    return {
        "sha256": hashlib.sha256(f"symlink:{target}".encode()).hexdigest(),
        "size": len(target),
        "text": f"[symlink -> {target}]",
        "symlink": target,
    }


def _stream_file_entry(full: Path) -> dict[str, Any]:
    """Hash a regular file whole, streamed in bounded memory, keeping only a bounded head
    and tail of it for text and diffs. Every byte is in the digest, so no change to a
    file goes unnoticed however large it is."""
    hasher = hashlib.sha256()
    head = bytearray()
    tail = bytearray()
    size = 0
    with full.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
            size += len(chunk)
            if len(head) < _MAX_TEXT_BYTES:
                head.extend(chunk[: _MAX_TEXT_BYTES - len(head)])
            tail.extend(chunk)
            if len(tail) > _EXCERPT_EDGE:
                del tail[: len(tail) - _EXCERPT_EDGE]
    text: str | None = None
    scan_excerpt: str | None = None
    if size <= _MAX_TEXT_BYTES and b"\x00" not in head:
        try:
            text = bytes(head).decode("utf-8")
        except UnicodeDecodeError:
            text = None
    if text is None and size > 0:
        sample = (
            bytes(head)
            if size <= _EXCERPT_EDGE * 2
            else bytes(head[:_EXCERPT_EDGE]) + b"\n" + bytes(tail)
        )
        scan_excerpt = sample.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
    entry: dict[str, Any] = {
        "sha256": hasher.hexdigest(),
        "size": size,
        "text": text,
    }
    if scan_excerpt is not None:
        entry["scan_excerpt"] = scan_excerpt
    return entry


def snapshot_workspace(root: Path) -> dict[str, dict[str, Any]]:
    """Capture SHA-256 digests, sizes, symlinks, and bounded UTF-8 text for files under `root`."""
    files: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return files
    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _SKIP_DIRS:
                continue
            dpath = Path(dirpath) / d
            if dpath.is_symlink():
                files[dpath.relative_to(root).as_posix()] = _symlink_entry(dpath)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            if filename.endswith(".pyc"):
                continue
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                files[rel] = _symlink_entry(full)
                continue
            if not full.is_file():
                continue
            files[rel] = _stream_file_entry(full)
    return files


def _entry_scan_excerpt(entry: Mapping[str, Any], diff_text: str | None) -> str | None:
    if entry.get("scan_excerpt"):
        return str(entry["scan_excerpt"])
    if diff_text and "more diff line(s) omitted)" in diff_text and entry.get("text"):
        return str(entry["text"])
    return None


def diff_snapshots(
    before: Mapping[str, Mapping[str, Any]], after: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Compare pre-run and post-run workspace snapshots into an audit-ready diff record."""
    before_keys, after_keys = set(before), set(after)
    added = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    shared = sorted(before_keys & after_keys)
    modified = [path for path in shared if before[path]["sha256"] != after[path]["sha256"]]
    unchanged = len(shared) - len(modified)

    entries: list[dict[str, Any]] = []
    for path in added:
        entry = after[path]
        diff_text = _unified_diff(path, None, entry.get("text"))
        record: dict[str, Any] = {
            "path": path,
            "status": "added",
            "before_sha256": None,
            "after_sha256": entry["sha256"],
            "before_bytes": None,
            "after_bytes": entry["size"],
            "diff": diff_text,
        }
        excerpt = _entry_scan_excerpt(entry, diff_text)
        if excerpt is not None:
            record["scan_excerpt"] = excerpt
        entries.append(record)
    for path in modified:
        pre, post = before[path], after[path]
        diff_text = _unified_diff(path, pre.get("text"), post.get("text"))
        record = {
            "path": path,
            "status": "modified",
            "before_sha256": pre["sha256"],
            "after_sha256": post["sha256"],
            "before_bytes": pre["size"],
            "after_bytes": post["size"],
            "diff": diff_text,
        }
        excerpt = _entry_scan_excerpt(post, diff_text)
        if excerpt is not None:
            record["scan_excerpt"] = excerpt
        entries.append(record)
    for path in deleted:
        entry = before[path]
        entries.append(
            {
                "path": path,
                "status": "deleted",
                "before_sha256": entry["sha256"],
                "after_sha256": None,
                "before_bytes": entry["size"],
                "after_bytes": None,
                "diff": _unified_diff(path, entry.get("text"), None),
            }
        )
    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "unchanged_count": unchanged,
        "files": entries,
    }


def _unified_diff(path: str, before: str | None, after: str | None) -> str | None:
    if before is None and after is None:
        return None
    old_lines = (before or "").splitlines(keepends=True)
    new_lines = (after or "").splitlines(keepends=True)
    lines = list(
        difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{path}", tofile=f"b/{path}", n=3)
    )
    if not lines:
        return None
    if len(lines) > _MAX_DIFF_LINES:
        omitted = len(lines) - _MAX_DIFF_LINES
        lines = lines[:_MAX_DIFF_LINES] + [f"... ({omitted} more diff line(s) omitted)\n"]
    return "".join(lines)


def docker_available(timeout: float = 5.0) -> bool:
    """Whether the local Docker CLI can reach a running daemon."""
    try:
        done = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return done.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def cleanup_container(name: str) -> None:
    """Force-remove a container by name so timed-out runs never leave orphans behind."""
    try:
        subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


@dataclass(frozen=True)
class DockerSandbox:
    """Hardened container configuration for isolating an external agent run.

    By default drops all Linux capabilities, forbids privilege escalation, bounds CPU,
    memory and process count, and forwards only allowlisted environment variables (never
    `os.environ` wholesale). Set `network="bridge"` when the agent must reach Haystack's
    host-side proxies or a model API; keep `network="none"` for fully offline runs.
    """

    image: str = "python:3.12-slim"
    network: str = "none"
    memory: str = "512m"
    cpus: float = 1.0
    pids_limit: int = 256
    read_only_root: bool = False
    user: str | None = None
    env_passthrough: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    mounts: tuple[tuple[Path, str, bool], ...] = ()
    mount_haystack: bool = True
    workdir: str = "/workspace"
    extra_args: tuple[str, ...] = ()

    def metadata(self) -> dict[str, Any]:
        return {
            "runtime": "docker",
            "image": self.image,
            "network": self.network,
            "memory": self.memory,
            "cpus": self.cpus,
            "pids_limit": self.pids_limit,
            "read_only_root": self.read_only_root,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
        }

    def build_command(
        self,
        container_name: str,
        argv: Sequence[str],
        *,
        workspace_host: Path | None,
        control_host: Path,
        haystack_root: Path,
        extra_env: Mapping[str, str] = (),
        config_host: Path | None = None,
        hide_paths: Sequence[Path] = (),
    ) -> list[str]:
        """The docker command line. It names the environment variables the container is
        to get and holds none of their values: those are in `environment()`, to be put
        in the environment of the docker client. A value on a command line can be read
        by every process on the host."""
        cmd = [
            "docker",
            "run",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={self.pids_limit}",
            f"--memory={self.memory}",
            f"--cpus={self.cpus}",
            f"--network={self.network}",
        ]
        if self.network != "none":
            cmd.append("--add-host=host.docker.internal:host-gateway")
        if self.read_only_root:
            cmd += ["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m"]
        if self.user:
            cmd += ["--user", self.user]
        if workspace_host is not None:
            cmd += ["-v", f"{workspace_host.resolve()}:{self.workdir}:rw", "-w", self.workdir]
        cmd += ["-v", f"{control_host.resolve()}:/haystack-control:rw"]
        if config_host is not None:
            # What the agent is to read and must not be able to rewrite.
            cmd += ["-v", f"{config_host.resolve()}:/haystack-config:ro"]
        if self.mount_haystack:
            root = haystack_root.resolve()
            pkg_dir = root / "haystack_assure"
            examples_dir = root / "examples"
            if pkg_dir.is_dir():
                cmd += ["-v", f"{pkg_dir}:/haystack-pkg/haystack_assure:ro"]
                if examples_dir.is_dir():
                    cmd += ["-v", f"{examples_dir}:/haystack-pkg/examples:ro"]
            else:
                cmd += ["-v", f"{root}:/haystack-pkg:ro"]
            # Never expose hidden verifier tests inside an untrusted container: mask any
            # verifier extra_files or hidden_tests directories with an empty read-only tmpfs.
            to_hide: list[Path] = [Path(p).resolve() for p in hide_paths]
            if examples_dir.is_dir():
                for candidate in examples_dir.rglob("hidden_tests"):
                    if candidate.is_dir():
                        to_hide.append(candidate.resolve())
            masked: set[str] = set()
            empty_sentinel: Path | None = None
            for secret_path in to_hide:
                try:
                    rel = secret_path.relative_to(root).as_posix()
                except ValueError:
                    continue
                if not rel or rel in masked:
                    continue
                if secret_path.is_dir():
                    masked.add(rel)
                    cmd += ["--tmpfs", f"/haystack-pkg/{rel}:ro,size=4k"]
                elif secret_path.is_file() and config_host is not None:
                    masked.add(rel)
                    if empty_sentinel is None:
                        empty_sentinel = config_host.resolve() / ".haystack-masked"
                        if config_host.is_dir():
                            empty_sentinel.write_bytes(b"")
                    cmd += ["-v", f"{empty_sentinel}:/haystack-pkg/{rel}:ro"]
            # Also mask ground-truth reference suites/agents inside examples/ that are not
            # the container's own entrypoint, preventing untrusted agents from reading answers.
            if examples_dir.is_dir() and config_host is not None:
                entry_mods = {str(a) for a in argv}
                for gt_name in ("agent.py", "suite.py", "corpus.py"):
                    for gt_file in examples_dir.rglob(gt_name):
                        if not gt_file.is_file():
                            continue
                        try:
                            rel = gt_file.relative_to(root).as_posix()
                        except ValueError:
                            continue
                        mod_name = rel[:-3].replace("/", ".")
                        if mod_name in entry_mods or rel in masked:
                            continue
                        masked.add(rel)
                        if empty_sentinel is None:
                            empty_sentinel = config_host.resolve() / ".haystack-masked"
                            if config_host.is_dir():
                                empty_sentinel.write_bytes(b"")
                        cmd += ["-v", f"{empty_sentinel}:/haystack-pkg/{rel}:ro"]
        for host_path, container_path, read_only in self.mounts:
            mode = "ro" if read_only else "rw"
            cmd += ["-v", f"{Path(host_path).resolve()}:{container_path}:{mode}"]

        for key in self.environment(extra_env):
            cmd += ["-e", key]

        cmd += list(self.extra_args)
        cmd.append(self.image)
        cmd += list(argv)
        return cmd

    def environment(self, extra_env: Mapping[str, str] = ()) -> dict[str, str]:
        """The variables the container gets, with their values: the allowlisted ones of
        the host, then `env`, then `extra_env`. Nothing else of the host's environment."""
        merged: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
        if self.mount_haystack:
            merged["PYTHONPATH"] = "/haystack-pkg"
        for key in self.env_passthrough:
            if key in os.environ:
                merged[key] = os.environ[key]
        merged.update(self.env)
        if isinstance(extra_env, Mapping):
            merged.update(extra_env)
        return merged


@dataclass(frozen=True)
class WorkspaceVerifier:
    """An independent verification command executed after the agent finishes.

    With `min_tests`, the verifier is a unittest suite kept in `extra_files`. It is run
    by `verify_runner`, and it passes only if that runner reports, with the token chosen
    for this run, that at least `min_tests` tests ran and none failed. An exit code of 0
    is not enough: code under test that ends the process on import produces one.

    Without `min_tests`, `command` is run and its exit code is all there is to go on. Use
    that only for a command that does not load the code it checks.

    When the agent ran in a container, `extra_files` were never mounted into it, and
    verification runs in a fresh `--network=none` container with `/workspace:ro` and
    `/hidden:ro`. When the agent ran on the host, it could read `extra_files` if it went
    looking for them, and verification runs on the host too, with a bare environment.

    Either way the verifier is never run from where it is kept. Its files (`extra_files`
    and the runner) are copied to a fresh directory first, and the copies must have the
    digests recorded before the agent started (`fingerprint_verifier`); a verifier the
    agent could have changed is refused, not run.
    """

    name: str
    command: Sequence[str] = ()
    extra_files: Path | None = None
    image: str | None = "python:3.12-slim"
    timeout: float = 30.0
    memory: str = "256m"
    cpus: float = 1.0
    min_tests: int | None = None


def _verifier_sources(verifier: WorkspaceVerifier) -> dict[str, Path]:
    """The files a verifier runs from, by the name each gets in a staged copy."""
    files = {"runner/verify_runner.py": _RUNNER}
    if verifier.extra_files is None:
        return files
    root = Path(verifier.extra_files).resolve()
    if root.is_file():
        files[f"hidden/{root.name}"] = root
        return files
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            if filename.endswith(".pyc"):
                continue
            full = Path(dirpath) / filename
            files[f"hidden/{full.relative_to(root).as_posix()}"] = full
    return files


def _file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def fingerprint_verifier(verifier: WorkspaceVerifier) -> dict[str, str]:
    """The digest of every file `verifier` runs from. Take it before the agent starts and
    pass it to `run_verifier` as `expected`."""
    return {name: _file_sha256(path) for name, path in _verifier_sources(verifier).items()}


def run_verifier(
    verifier: WorkspaceVerifier,
    workspace: Path,
    *,
    use_docker: bool,
    run_tag: str,
    expected: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute `verifier` against `workspace` and return an audit-ready verification record.

    The verifier runs from a private copy of its files. With `expected`, the digests taken
    before the run, a copy that differs is refused and the verification fails.
    """
    isolated = bool(use_docker and verifier.image)
    attested = verifier.min_tests is not None
    runtime = "docker" if isolated else "host"
    if attested and verifier.extra_files is None:
        return _verdict(verifier, False, None, "no tests were given to run", runtime, attested)
    if not attested and not verifier.command:
        return _verdict(
            verifier, False, None, "verifier has neither command nor min_tests", runtime, attested
        )
    tmp_kwargs: dict[str, Any] = {"prefix": "haystack-verify-"}
    if sys.platform == "win32":
        tmp_kwargs["ignore_cleanup_errors"] = True
    with tempfile.TemporaryDirectory(**tmp_kwargs) as staged:
        stage = Path(staged)
        try:
            copied: dict[str, str] = {}
            for name, source in _verifier_sources(verifier).items():
                target = stage / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                copied[name] = _file_sha256(target)
        except OSError as exc:
            said = f"the verifier's files could not be copied: {exc}"
            return _verdict(verifier, False, None, said, runtime, attested)
        summary = json.dumps(copied, sort_keys=True).encode("utf-8")
        prints = {"verifier_sha256": hashlib.sha256(summary).hexdigest()}
        if expected is not None and dict(expected) != copied:
            names = set(copied) | set(expected)
            changed = sorted(name for name in names if copied.get(name) != expected.get(name))
            said = (
                "refused: the verifier's files are not the ones recorded before the run "
                f"(changed, added or missing: {changed})"
            )
            return {**_verdict(verifier, False, None, said, runtime, attested), **prints}
        hidden = _staged_hidden(verifier, stage)
        record = _run_staged(
            verifier,
            workspace,
            isolated=isolated,
            attested=attested,
            run_tag=run_tag,
            runner=stage / "runner" / "verify_runner.py",
            hidden=hidden,
        )
        return {**record, **prints}


def _staged_hidden(verifier: WorkspaceVerifier, stage: Path) -> Path | None:
    """Where the copy of `extra_files` is: always the folder for attested unittest discovery,
    or the single file for command-only verifiers when a file was given."""
    if verifier.extra_files is None:
        return None
    if verifier.min_tests is not None:
        return stage / "hidden"
    source = Path(verifier.extra_files)
    return stage / "hidden" / source.name if source.is_file() else stage / "hidden"


def _run_staged(
    verifier: WorkspaceVerifier,
    workspace: Path,
    *,
    isolated: bool,
    attested: bool,
    run_tag: str,
    runner: Path,
    hidden: Path | None,
) -> dict[str, Any]:
    nonce = secrets.token_hex(16)
    container_name = f"haystack-verify-{run_tag}"
    runtime = "docker" if isolated else "host"
    if isolated:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=128",
            f"--memory={verifier.memory}",
            f"--cpus={verifier.cpus}",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=32m",
            "-v",
            f"{workspace.resolve()}:/workspace:ro",
            "-w",
            "/workspace",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
        ]
        if hidden is not None:
            cmd += ["-v", f"{hidden}:/hidden:ro"]
        if attested:
            # Hand the attestation token over stdin (never argv or /proc/self/environ).
            cmd += ["-i", "-v", f"{runner}:/haystack-verify/runner.py:ro"]
            cmd += [verifier.image or "python:3.12-slim"]
            cmd += ["python", "-I", "/haystack-verify/runner.py", "/hidden", "/workspace"]
        else:
            cmd += ["-e", "PYTHONPATH=/workspace", verifier.image or "python:3.12-slim"]
            cmd += [
                part.replace("{workspace}", "/workspace").replace("{hidden}", "/hidden")
                for part in verifier.command
            ]
        cwd = None
        env = dict(os.environ)
    else:
        hidden_str = str(hidden) if hidden is not None else ""
        env = {key: os.environ[key] for key in _HOST_ENV if key in os.environ}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if attested:
            cmd = [sys.executable, "-I", str(runner), hidden_str, str(workspace.resolve())]
        else:
            cmd = [
                part.replace("{workspace}", str(workspace.resolve())).replace(
                    "{hidden}", hidden_str
                )
                for part in verifier.command
            ]
            env["PYTHONPATH"] = str(workspace.resolve())
        cwd = workspace

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE if attested else None,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "encoding": "utf-8",
        "errors": "replace",
        "cwd": cwd,
        "env": env,
    }
    if not isolated:
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True
    finished = False
    proc: subprocess.Popen[Any] | None = None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        stdout, stderr = proc.communicate(
            input=f"{nonce}\n" if attested else None, timeout=verifier.timeout
        )
        exit_code = proc.returncode
        finished = True
    except subprocess.TimeoutExpired as exc:
        if isolated:
            cleanup_container(container_name)
        elif proc is not None:
            _kill_verifier_tree(proc)
        try:
            if proc is not None:
                proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
        raw_tail = exc.stderr or exc.stdout or ""
        if isinstance(raw_tail, bytes):
            raw_tail = raw_tail.decode("utf-8", errors="replace")
        tail = raw_tail.strip()[-400:]
        said = f"verifier timed out after {verifier.timeout:.0f}s: {tail}"
        return _verdict(verifier, False, None, said, runtime, attested)
    except OSError as exc:
        return _verdict(
            verifier, False, None, f"verifier could not start: {exc}", runtime, attested
        )
    finally:
        if not finished:
            if isolated:
                cleanup_container(container_name)
            elif proc is not None:
                _kill_verifier_tree(proc)

    shown = stdout.replace(nonce, "<token>").strip()
    combined = "\n".join(part for part in (shown, stderr.strip()) if part)
    output = combined[-_MAX_VERIFY_OUTPUT:]
    if not attested:
        return _verdict(verifier, exit_code == 0, exit_code, output, runtime, False)
    tests = _reported(stdout, nonce)
    passed, why = _judged(tests, exit_code, verifier.min_tests or 0)
    record = _verdict(verifier, passed, exit_code, output, runtime, True)
    return {**record, "tests": tests, "reason": why}


def _kill_verifier_tree(proc: subprocess.Popen[Any]) -> None:
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _verdict(
    verifier: WorkspaceVerifier,
    passed: bool,
    exit_code: int | None,
    output: str,
    runtime: str,
    attested: bool,
) -> dict[str, Any]:
    return {
        "name": verifier.name,
        "passed": passed,
        "exit_code": exit_code,
        "output": output,
        "isolated": runtime == "docker",
        "runtime": runtime,
        # Whether the result rests on a report of the tests that ran, or on an exit code.
        "attested": attested,
    }


def _reported(stdout: str, nonce: str) -> dict[str, int] | None:
    """What the runner reported, if it reported, and with the token of this run."""
    prefix = f"{_MARK} {nonce} "
    for line in reversed(stdout.splitlines()):
        if line.startswith(prefix):
            try:
                report = json.loads(line[len(prefix) :])
            except ValueError:
                return None
            counts = ("ran", "failures", "errors", "skipped")
            if isinstance(report, dict) and all(type(report.get(k)) is int for k in counts):
                return {key: report[key] for key in counts}
            return None
    return None


def _judged(tests: dict[str, int] | None, exit_code: int, min_tests: int) -> tuple[bool, str]:
    if tests is None:
        return False, (
            f"the process ended with exit code {exit_code} without reporting its tests: "
            "they did not run to their end"
        )
    carried_out = tests["ran"] - tests["skipped"]
    if tests["failures"] or tests["errors"]:
        return False, f"{tests['failures']} failure(s) and {tests['errors']} error(s)"
    if carried_out < min_tests:
        return False, f"{carried_out} test(s) were carried out where {min_tests} are expected"
    if exit_code != 0:
        return False, f"the tests were reported as passed but the process ended with {exit_code}"
    return True, f"{carried_out} test(s) ran and passed"
