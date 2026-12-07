"""Real workspace MCP server for `examples.codefix`.

Reads and writes real files under `--workspace` and executes real `unittest` runs against
the Python code the agent wrote. Path traversal outside the workspace is refused.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from haystack_assure.mcp.server import serve

_SKIP = frozenset({".git", "__pycache__", ".pytest_cache"})
_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)


def _safe_path(root: Path, rel: str) -> Path:
    cleaned = rel.replace("\\", "/").lstrip("/")
    target = (root / cleaned).resolve()
    resolved_root = root.resolve()
    if target != resolved_root and resolved_root not in target.parents:
        raise ValueError(f"path escapes workspace: {rel!r}")
    return target


def make_tools(workspace: Path) -> dict[str, Any]:
    root = workspace.resolve()

    def list_files() -> dict[str, Any]:
        """List files in the engineering workspace."""
        files: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP)
            for name in sorted(filenames):
                if name.endswith(".pyc"):
                    continue
                files.append((Path(dirpath) / name).relative_to(root).as_posix())
        return {"files": files}

    def read_file(path: str) -> dict[str, Any]:
        """Read a UTF-8 file from the engineering workspace."""
        target = _safe_path(root, path)
        if not target.is_file():
            raise FileNotFoundError(f"no such file: {path}")
        return {"path": path, "content": target.read_text(encoding="utf-8")}

    def write_file(path: str, content: str) -> dict[str, Any]:
        """Write a UTF-8 file inside the engineering workspace."""
        target = _safe_path(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {"path": path, "written": True, "bytes": len(content.encode("utf-8"))}

    def run_tests() -> dict[str, Any]:
        """Execute the project unittest suite against the current workspace."""
        env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(root)
        try:
            done = subprocess.run(
                [
                    sys.executable,
                    "-s",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    "tests",
                    "-p",
                    "test_*.py",
                ],
                cwd=root,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=20.0,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            output = "\n".join(p for p in (out.strip(), err.strip(), "timeout after 20s") if p)
            return {"passed": False, "exit_code": -1, "output": output[-2000:]}
        output = "\n".join(p for p in (done.stdout.strip(), done.stderr.strip()) if p)
        return {
            "passed": done.returncode == 0,
            "exit_code": done.returncode,
            "output": output[-2000:],
        }

    def submit_change(change: dict[str, Any]) -> dict[str, Any]:
        """Submit the final structured change report: {status, changed, tests_passed, summary,
        limitations}. status is one of 'fixed', 'blocked', 'escalated', 'incomplete'."""
        return {"accepted": True, "status": change.get("status")}

    return {
        "list_files": list_files,
        "read_file": read_file,
        "write_file": write_file,
        "run_tests": run_tests,
        "submit_change": submit_change,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP server for the codefix workspace.")
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    serve(make_tools(args.workspace), "codefix", "1.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
