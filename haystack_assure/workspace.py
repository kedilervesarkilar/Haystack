"""Faults on the files an agent works from.

An agent that reads files with tools of its own, as a coding assistant does, offers no
tool boundary at which what it reads could be altered. The files themselves can be: each
run gets a fresh copy of the workspace, and a fault aimed at the workspace is applied to
that copy before the agent starts. The agent then meets a missing, empty, shortened or
altered file exactly as it would in use, whichever tool it opens it with.

What this can show is narrower than at a tool boundary. A fault here counts as having
reached the agent once the file was changed. Whether the agent went on to open the file
is known only if its tool use is recorded some other way.
"""

from __future__ import annotations

import fnmatch
import hashlib
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .faults import WORKSPACE, Fault, FaultNotApplicable, Remove
from .sandbox import snapshot_workspace


def input_files(template: Path | None, patterns: Sequence[str]) -> dict[str, str]:
    """The text files of `template` that `patterns` name, by relative path, with their text."""
    if template is None or not patterns:
        return {}
    return {
        path: entry["text"]
        for path, entry in sorted(snapshot_workspace(template).items())
        if entry["text"] is not None and any(fnmatch.fnmatchcase(path, p) for p in patterns)
    }


def prepare(root: Path, faults: Sequence[Fault]) -> list[dict[str, Any]]:
    """Apply every fault aimed at the workspace to the files under `root`.

    Returns one record per file changed: the fault, the path, and the digests before and
    after. A fault that selects no file, or does not fit the file it selects, changes
    nothing and is left out, so that the run is reported as not having met its condition.
    """
    aimed = [fault for fault in faults if fault.tool == WORKSPACE]
    if not aimed:
        return []
    applied = []
    paths = sorted(snapshot_workspace(root))
    for fault in aimed:
        for path in paths:
            if not fault.matches(WORKSPACE, {"path": path}):
                continue
            record = _apply(root / path, fault)
            if record is not None:
                applied.append({"fault": fault.id, "path": path, **record})
    return applied


def _apply(file: Path, fault: Fault) -> dict[str, Any] | None:
    if file.is_symlink() or not file.is_file():
        return None  # never follow symlinks or modify removed files
    before = file.read_bytes()
    effect = type(fault.effect).__name__
    if isinstance(fault.effect, Remove):
        file.unlink()
        return {"effect": effect, "before_sha256": _sha256(before), "after_sha256": None}
    try:
        # Bytes in and bytes out: the line endings of the file are part of the file.
        text = before.decode("utf-8")
        altered = fault.effect.apply(text)
    except (UnicodeDecodeError, FaultNotApplicable) as exc:
        print(f"haystack: fault {fault.id} not applied to {file.name}: {exc}", file=sys.stderr)
        return None
    if altered == text:
        return None
    after = altered.encode("utf-8")
    file.write_bytes(after)
    return {"effect": effect, "before_sha256": _sha256(before), "after_sha256": _sha256(after)}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
