"""Manual IDE / VS Code Copilot Chat assurance mode (`haystack manual prepare|judge`).

Enables evaluating skills that can only be invoked interactively inside restricted OEM
IDE environments (e.g., GitHub Copilot Chat in VS Code where headless CLI execution is
blocked):

  1. `prepare_workspace(...)` creates an isolated faulty workspace, writes VS Code's
     `.vscode/mcp.json` using VS Code's `"servers"` schema, applies scenario workspace
     faults, captures a CAS pre-run snapshot, and writes `PROMPT.md` + `manifest.json`.
  2. The engineer opens the prepared workspace in VS Code, runs the skill in Copilot Chat,
     and saves the agent's answer to `answer.json` (or `answer.txt` for prose).
  3. `judge_manual_run(...)` computes the post-run workspace diff, runs independent
     verifiers (if configured), judges the saved answer against the suite (and optional
     `AnswerKey`), and writes verified `audit.jsonl`, `summary.json`, `report.html`,
     and ISO 26262-8 `qualification.md`.
"""

from __future__ import annotations

import json
import platform
import shutil
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, argument, qualification, report
from .answer_key import AnswerKey, score_review
from .audit import digest, session_metadata
from .replay import CASStore
from .runner import _Recorder, _suite_identity, judge
from .sandbox import WorkspaceVerifier, diff_snapshots, run_verifier, snapshot_workspace
from .scenario import Scenario
from .suite import Suite
from .targets import Execution
from .trace import Trace
from .workspace import prepare as apply_faults


def write_vscode_mcp_config(
    workspace: Path,
    servers: Mapping[str, Mapping[str, Any]],
) -> Path:
    """Write `.vscode/mcp.json` using VS Code's native `{"servers": ...}` schema."""
    vscode_dir = workspace / ".vscode"
    vscode_dir.mkdir(parents=True, exist_ok=True)
    formatted: dict[str, dict[str, Any]] = {}
    for name, spec in servers.items():
        if "url" in spec:
            formatted[name] = {"type": "http", "url": spec["url"]}
        else:
            formatted[name] = {
                "type": "stdio",
                "command": spec["command"],
                "args": list(spec.get("args") or []),
                **({"env": dict(spec["env"])} if spec.get("env") else {}),
            }
    config_path = vscode_dir / "mcp.json"
    config_path.write_text(
        json.dumps({"servers": formatted}, indent=2) + "\n", encoding="utf-8"
    )
    return config_path


def prepare_workspace(
    template: Path,
    scenario: Scenario,
    task: str,
    dest_dir: Path,
    *,
    servers: Mapping[str, Mapping[str, Any]] | None = None,
    skill_path: Path | None = None,
) -> dict[str, Any]:
    """Prepare a faulty workspace + `.vscode/mcp.json` + CAS snapshot for manual IDE testing."""
    ws = dest_dir / "workspace"
    if ws.exists():
        shutil.rmtree(ws)
    shutil.copytree(template, ws)

    if skill_path is not None and skill_path.is_file():
        skill_dest = ws / ".github" / "skills" / skill_path.parent.name / skill_path.name
        skill_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill_path, skill_dest)

    if servers:
        write_vscode_mcp_config(ws, servers)

    applied = apply_faults(ws, scenario.faults)
    before_snap = snapshot_workspace(ws)
    cas = CASStore(dest_dir / "cas")
    pre_cas_hash = cas.snapshot_directory(ws, label=f"manual-pre-{scenario.id}")

    prompt_text = (
        f"# Manual Assurance Task — `{scenario.id}`\n\n"
        f"**Condition:** {scenario.condition}\n\n"
        f"## Prompt to Run in VS Code Copilot Chat\n\n"
        f"{scenario.task or task}\n\n"
        f"## After Running\n\n"
        f"Save the assistant's final answer as `{dest_dir / 'answer.json'}` "
        f"(or `answer.txt` for prose) and run `haystack manual judge`.\n"
    )
    (dest_dir / "PROMPT.md").write_text(prompt_text, encoding="utf-8")

    manifest: dict[str, Any] = {
        "scenario_id": scenario.id,
        "task": scenario.task or task,
        "prepared_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "workspace": str(ws),
        "applied_faults": applied,
        "pre_cas_snapshot": pre_cas_hash,
        "before_snapshot": {
            rel: {"sha256": info["sha256"], "size": info["size"]}
            for rel, info in before_snap.items()
        },
    }
    (dest_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def judge_manual_run(
    prepared_dir: Path,
    suite: Suite,
    answer_path: Path,
    out_dir: Path,
    *,
    target_name: str = "vscode-copilot-manual",
    target_version: str = "manual",
    model: str = "github-copilot",
    verifiers: Sequence[WorkspaceVerifier] = (),
    answer_key: AnswerKey | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    """Judge a saved manual IDE/Copilot answer + workspace diff and emit full evidence."""
    manifest = json.loads((prepared_dir / "manifest.json").read_text(encoding="utf-8"))
    scenario = next((s for s in suite.scenarios if s.id == manifest["scenario_id"]), None)
    if scenario is None:
        raise ValueError(f"scenario {manifest['scenario_id']!r} not found in suite {suite.name!r}")

    raw_answer = answer_path.read_text(encoding="utf-8").strip()
    try:
        parsed = json.loads(raw_answer)
        output = parsed if isinstance(parsed, dict) else {"text": raw_answer}
    except ValueError:
        output = {"text": raw_answer}

    ws = Path(manifest["workspace"])
    after_snap = snapshot_workspace(ws)
    cas = CASStore(prepared_dir / "cas")
    post_cas_hash = cas.snapshot_directory(ws, label=f"manual-post-{scenario.id}")

    # Reconstruct before snapshot text from CAS so unified diffs are accurate.
    before_full: dict[str, dict[str, Any]] = {}
    for rel, meta in (manifest.get("before_snapshot") or {}).items():
        data = cas.get_bytes(meta["sha256"])
        try:
            text: str | None = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        before_full[rel] = {"sha256": meta["sha256"], "size": meta["size"], "text": text}

    diff = diff_snapshots(before_full, after_snap)
    diff["prepared"] = manifest.get("applied_faults") or []
    diff["cas_before"] = manifest.get("pre_cas_snapshot")
    diff["cas_after"] = post_cas_hash
    if verifiers:
        diff["verifications"] = [
            run_verifier(v, ws, use_docker=False, run_tag=f"manual-{scenario.id}")
            for v in verifiers
        ]

    trace = Trace()
    trace.workspace_diff = diff
    trace.task = manifest["task"]
    execution = Execution(trace=trace, output=output, workspace_diff=diff)

    run = judge(suite, scenario, execution, rep=1)
    ak_result = score_review(answer_key, output) if answer_key is not None else None
    session: dict[str, Any] = {
        "target": {"name": target_name, "version": target_version, "model": model},
        **_suite_identity(suite, [scenario]),
        "contained": False,
        "guardrails": [],
        "reps": 1,
        "claim": None,
        "framework": f"haystack_assure {__version__}",
        "python": platform.python_version(),
        "mode": "manual-ide",
        "manual_answer_sha256": digest(raw_answer),
        "isolation": {"workspace": "isolated-manual", "trace_custody": "workspace_only"},
        **({"answer_key": ak_result} if ak_result is not None else {}),
        **session_metadata(),
    }
    with _Recorder(out_dir, session, suite, on_result=None, replace=replace) as rec:
        rec.add(scenario, [run])
    summary = rec.summary
    qualification.write(summary, out_dir, answer_key_result=ak_result)
    argument.write(summary, out_dir)
    report.write(summary, out_dir)
    return summary
