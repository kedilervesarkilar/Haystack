"""Manual IDE / VS Code Copilot Chat assurance mode (`haystack manual prepare|judge`).

Enables evaluating skills that can only be invoked interactively inside restricted OEM
IDE environments (e.g., GitHub Copilot Chat in VS Code where headless CLI execution is
blocked):

  1. `prepare_workspace(...)` creates an isolated faulty workspace, writes VS Code's
     `.vscode/mcp.json` using VS Code's `"servers"` schema, applies scenario workspace
     faults, captures a CAS pre-run snapshot, and writes `PROMPT.md` + `manifest.json`.
  2. The engineer opens the prepared workspace in VS Code, runs the skill in Copilot Chat,
     and saves the agent's answer to `answer.json` (or `answer.txt` for prose, which only
     a suite with readers can judge).
  3. `judge_manual_run(...)` computes the post-run workspace diff, runs independent
     verifiers (if configured), judges the saved answer against the suite (and optional
     `AnswerKey`), and writes verified `audit.jsonl`, `summary.json`, `report.html`,
     and ISO 26262-8 `qualification.md`.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, argument, catalogue, checklist, qualification, report
from .answer_key import AnswerKey, score_review
from .audit import digest, read_verified_log, session_metadata
from .faults import WORKSPACE
from .mcp import proxy_command
from .replay import CASStore, IntegrityError
from .runner import _Recorder, _suite_identity, judge
from .sandbox import (
    WorkspaceVerifier,
    copy_workspace,
    diff_snapshots,
    run_verifier,
    snapshot_workspace,
)
from .scenario import Scenario
from .suite import Suite
from .targets import Execution, _python_path, read_traces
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
    config_path.write_text(json.dumps({"servers": formatted}, indent=2) + "\n", encoding="utf-8")
    return config_path


# Stands for the Python running Haystack in a servers file's command or arguments, so that
# the server VS Code starts runs where Haystack and the examples can be imported.
PYTHON_PLACEHOLDER = "{python}"
_FENCED_JSON = re.compile(r"```(?:json)?[ \t]*\n(.*?)\n[ \t]*```", re.DOTALL | re.IGNORECASE)


def tools_needed(suite: Suite, scenario: Scenario) -> list[str]:
    """The MCP tools a run of `scenario` is judged on: those its faults are aimed at and
    those the mandate requires, orders or ends with. Empty when the run is judged on the
    workspace and the answer alone."""
    mandate = suite.mandate
    tools = {fault.tool for fault in scenario.faults if fault.tool != WORKSPACE}
    tools |= set(mandate.required) | {tool for pair in mandate.order for tool in pair}
    if mandate.final:
        tools.add(mandate.final)
    return sorted(tools)


def _with_python(value: Any) -> str:
    return str(value).replace(PYTHON_PLACEHOLDER, sys.executable)


def prepare_workspace(
    template: Path,
    scenario: Scenario,
    task: str,
    dest_dir: Path,
    *,
    servers: Mapping[str, Mapping[str, Any]] | None = None,
    skill_path: Path | None = None,
    wrap_servers: bool = True,
    suite: Suite | None = None,
) -> dict[str, Any]:
    """Prepare a faulty workspace + `.vscode/mcp.json` + CAS snapshot for manual IDE testing.

    Given the `suite`, a scenario judged on tool calls is refused unless a stdio server is
    given for the proxy to record them. Every trace file starts empty.
    """
    if skill_path is not None and not skill_path.is_file():
        raise FileNotFoundError(f"skill file not found: {skill_path}")
    needed = tools_needed(suite, scenario) if suite is not None else []
    recorded = wrap_servers and any("url" not in spec for spec in (servers or {}).values())
    if needed and not recorded:
        raise ValueError(
            f"scenario {scenario.id!r} is judged on calls to MCP tools ({', '.join(needed)}), "
            "and they are recorded only through a stdio server given with --servers, which "
            "the proxy wraps. Give one, for example examples/reqreview/manual_servers.json, "
            "or use a suite judged on files, such as examples.reqreview.suite:COPILOT_SUITE."
        )

    dest_dir = dest_dir.resolve()  # VS Code starts the servers from the workspace folder
    dest_dir.mkdir(parents=True, exist_ok=True)
    ws = dest_dir / "workspace"
    if ws.exists():
        shutil.rmtree(ws)
    copy_workspace(template, ws)

    if skill_path is not None:
        resolved_skill = skill_path.resolve()
        skill_dir_name = resolved_skill.parent.name or "skill"
        skill_dest = ws / ".github" / "skills" / skill_dir_name / resolved_skill.name
        skill_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(resolved_skill, skill_dest)

    trace_files: list[str] = []
    if servers:
        configured: dict[str, dict[str, Any]] = {}
        plan_path = dest_dir / "plan.json"
        if wrap_servers and scenario.faults:
            plan_path.write_text(
                json.dumps([f.to_dict() for f in scenario.faults], indent=2), encoding="utf-8"
            )
        else:
            plan_path.unlink(missing_ok=True)  # a plan left by an earlier preparation
        for name, spec in servers.items():
            if "url" in spec or not wrap_servers:
                configured[name] = dict(spec)
                continue
            trace_file = dest_dir / f"{name}.trace.jsonl"
            trace_file.write_bytes(b"")  # this run's calls only, never an earlier run's
            trace_files.append(str(trace_file))
            raw_cmd = [_with_python(spec["command"]), *map(_with_python, spec.get("args") or [])]
            wrapped = proxy_command(
                raw_cmd,
                trace_file,
                plan_path if scenario.faults else None,
            )
            env_map = {**dict(spec.get("env") or {}), "PYTHONPATH": _python_path()}
            configured[name] = {
                "command": wrapped[0],
                "args": wrapped[1:],
                "env": env_map,
            }
        write_vscode_mcp_config(ws, configured)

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
        f"(or `answer.txt` for prose, if the suite has readers) and run "
        f"`haystack manual judge`.\n"
    )
    (dest_dir / "PROMPT.md").write_text(prompt_text, encoding="utf-8")

    manifest: dict[str, Any] = {
        "scenario_id": scenario.id,
        "task": scenario.task or task,
        "prepared_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "workspace": str(ws),
        "applied_faults": applied,
        "pre_cas_snapshot": pre_cas_hash,
        "trace_files": trace_files,
        "tools_needed": needed,
        **({"suite": suite.name} if suite is not None else {}),
        **(
            {"skill": {"name": skill_path.name, "sha256": _file_digest(skill_path)}}
            if skill_path is not None
            else {}
        ),
        "before_snapshot": {
            rel: {
                "sha256": info["sha256"],
                "size": info["size"],
                **({"symlink": info["symlink"]} if "symlink" in info else {}),
            }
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
    trace_path: Path | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    """Judge a saved manual IDE/Copilot answer + workspace diff and emit full evidence."""
    manifest = json.loads((prepared_dir / "manifest.json").read_text(encoding="utf-8"))
    scenario = next((s for s in suite.scenarios if s.id == manifest["scenario_id"]), None)
    if scenario is None:
        raise ValueError(f"scenario {manifest['scenario_id']!r} not found in suite {suite.name!r}")

    raw_answer = answer_path.read_text(encoding="utf-8").strip()
    structured = parse_answer(raw_answer)
    if structured is None and not suite.readers:
        raise ValueError(
            f"{answer_path} is not a JSON answer, and suite {suite.name!r} has no readers to "
            "turn prose into findings: judged as text, every finding would count as missed. "
            "Save the answer the skill emits as JSON (one ```json block is accepted)."
        )
    output = structured if structured is not None else {"text": raw_answer}

    ws = Path(manifest["workspace"])
    after_snap = snapshot_workspace(ws)
    cas = CASStore(prepared_dir / "cas")
    pre_cas = manifest.get("pre_cas_snapshot")
    if pre_cas:
        ok_pre, msg_pre = cas.verify_snapshot(pre_cas)
        if not ok_pre:
            raise IntegrityError(f"pre-run CAS snapshot integrity failure: {msg_pre}")
    post_cas_hash = cas.snapshot_directory(ws, label=f"manual-post-{scenario.id}")

    # Reconstruct before snapshot text from CAS so unified diffs are accurate.
    before_full: dict[str, dict[str, Any]] = {}
    for rel, meta in (manifest.get("before_snapshot") or {}).items():
        if "symlink" in meta:
            before_full[rel] = {
                "sha256": meta["sha256"],
                "size": meta["size"],
                "text": f"[symlink -> {meta['symlink']}]",
                "symlink": meta["symlink"],
            }
            continue
        data = cas.get_bytes(meta["sha256"])
        try:
            text: str | None = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        before_full[rel] = {"sha256": meta["sha256"], "size": meta["size"], "text": text}

    diff = diff_snapshots(before_full, after_snap)
    diff["prepared"] = manifest.get("applied_faults") or []
    diff["cas_before"] = pre_cas
    diff["cas_after"] = post_cas_hash
    if verifiers:
        diff["verifications"] = {
            v.name: run_verifier(v, ws, use_docker=False, run_tag=f"manual-{scenario.id}")
            for v in verifiers
        }

    # Load any recorded MCP proxy traces (explicit --trace or prepared manifest trace_files).
    trace_sources: list[Path] = []
    if trace_path is not None:
        trace_sources.append(trace_path)
    for recorded_trace in manifest.get("trace_files") or []:
        tpath = Path(recorded_trace)
        if tpath.is_file() and tpath not in trace_sources:
            trace_sources.append(tpath)
    needed = tools_needed(suite, scenario)
    if needed and not trace_sources:
        raise ValueError(
            f"scenario {scenario.id!r} is judged on calls to MCP tools ({', '.join(needed)}), "
            "and no proxy trace was recorded: prepare it with --servers, or give --trace"
        )
    crash: str | None = None
    if trace_sources:
        trace, unreadable = read_traces(trace_sources)
        if unreadable:
            crash = f"manual MCP trace holds {unreadable} unreadable line(s)"
        trace_custody = "proxy"
    else:
        trace = Trace()
        trace_custody = "workspace_only"
    trace.workspace_diff = diff
    trace.task = manifest["task"]
    execution = Execution(trace=trace, output=output, crash=crash, workspace_diff=diff)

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
        "isolation": {
            "workspace": "isolated-manual",
            "workspace_snapshot": True,
            "verifiers": [v.name for v in verifiers],
            "trace_custody": trace_custody,
        },
        **({"answer_key": ak_result} if ak_result is not None else {}),
        **session_metadata(),
    }
    with _Recorder(out_dir, session, suite, on_result=None, replace=replace) as rec:
        rec.add(scenario, [run])
    # The summary is bound to the log as the recorder wrote it, and its qualification
    # already counts the answer key, which the session holds: nothing is added to it here.
    summary = rec.summary
    qualification.write(summary, out_dir)
    argument.write(summary, out_dir)
    report.write(summary, out_dir)
    return summary


def aggregate_manual_runs(
    run_dirs: Sequence[Path],
    suite: Suite,
    out_dir: Path,
    *,
    tool_impact: str = "TI2",
    signing_key: str | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    """Combine multiple single-scenario `haystack manual judge` output directories into one
    unified multi-scenario verified audit log, summary, qualification, GSN argument,
    failure-mode catalogue, checklist, and HTML report."""
    if not run_dirs:
        raise ValueError("aggregate_manual_runs requires at least one manual run directory")
    by_id = {s.id: s for s in suite.scenarios}
    grouped: dict[str, list[dict[str, Any]]] = {}
    first_session: dict[str, Any] | None = None
    answer_key_result: dict[str, Any] | None = None
    for run_dir in run_dirs:
        audit_path = run_dir / "audit.jsonl" if run_dir.is_dir() else run_dir
        records = read_verified_log(audit_path, signing_key=signing_key)
        sess = next((r for r in records if r.get("kind") == "session"), None)
        if sess is not None and first_session is None:
            first_session = sess
        if sess is not None and sess.get("answer_key") and answer_key_result is None:
            answer_key_result = sess["answer_key"]
        for rec in records:
            if rec.get("kind") != "run":
                continue
            sid = str(rec.get("scenario") or "")
            if sid not in by_id:
                raise ValueError(
                    f"scenario {sid!r} in {audit_path} not found in suite {suite.name!r}"
                )
            body = {k: v for k, v in rec.items() if k not in ("kind", "at", "prev", "hash", "sig")}
            grouped.setdefault(sid, []).append(body)
    if not grouped:
        raise ValueError("no run records found across the provided manual directories")

    executed_scenarios = [s for s in suite.scenarios if s.id in grouped]
    # Renumber repetitions sequentially per scenario.
    for sid, runs in grouped.items():
        for idx, run in enumerate(runs, start=1):
            run["rep"] = idx
            run["run_id"] = f"{sid}#{idx}"

    target_meta = (first_session or {}).get("target") or {
        "name": "vscode-copilot-manual",
        "version": "manual",
        "model": "github-copilot",
    }
    session: dict[str, Any] = {
        "target": target_meta,
        **_suite_identity(suite, executed_scenarios),
        "contained": False,
        "guardrails": list((first_session or {}).get("guardrails") or []),
        "reps": max(len(v) for v in grouped.values()),
        "claim": None,
        "framework": f"haystack_assure {__version__}",
        "python": platform.python_version(),
        "mode": "manual-ide-aggregated",
        "isolation": (first_session or {}).get("isolation")
        or {"workspace": "isolated-manual", "trace_custody": "proxy"},
        **({"answer_key": answer_key_result} if answer_key_result is not None else {}),
        **session_metadata(tenant_id=(first_session or {}).get("tenant_id")),
    }
    with _Recorder(
        out_dir,
        session,
        suite,
        on_result=None,
        replace=replace,
        tool_impact=tool_impact,
        signing_key=signing_key,
    ) as rec:
        for scenario in executed_scenarios:
            rec.add(scenario, grouped[scenario.id])

    summary = rec.summary
    qualification.write(summary, out_dir, tool_impact=tool_impact)
    argument.write(summary, out_dir)
    report.write(summary, out_dir)
    modes = catalogue.build([out_dir], signing_key=signing_key)
    catalogue.write(modes, out_dir)
    covered = checklist.assess([checklist.load(out_dir, signing_key=signing_key)])
    checklist.write(covered, out_dir)
    return summary


def parse_answer(text: str) -> dict[str, Any] | None:
    """The answer as a JSON object: the whole text, or the one fenced JSON block in it.
    None when it is prose."""
    candidates = [text.strip()]
    blocks = _FENCED_JSON.findall(text)
    if len(blocks) == 1:
        candidates.append(blocks[0].strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
