"""Live GitHub Copilot / VS Code MCP Scenario Orchestrator (`haystack harness-mcp`).

Solves the real OEM / GitHub Copilot integration gap from the Concept PDF: instead of
manually preparing 15 separate folders for 15 scenarios, VS Code / GitHub Copilot connects
to ONE local MCP server configured in `.vscode/mcp.json`.

The harness server exposes:
  1. The target engineering tools (e.g., `get_requirement`, `read_cache`,
     `update_requirement`, `submit_review`) wrapped dynamically with the active scenario's
     HAZOP faults, `IFCEnforcer`, `ToolPinRegistry`, `TenantGuard`, and full trace logging.
  2. Four scenario-orchestration MCP tools:
       - `haystack_session_status`: current scenario, completed scenarios, active guardrails
       - `haystack_next_scenario`: activate the next (or named) scenario and return its task
         prompt (without leaking the hidden injected faults!)
       - `haystack_submit_result`: deterministically judge the active scenario's trace and
         output, compute causal attribution, and record the run
       - `haystack_finish_session`: finalize and sign `audit.jsonl`, `summary.json`,
         `qualification.md`, `argument.md`, `failure-modes.md`, `checklist.md`, and
         `report.html` — delivering complete ISO 26262-8 & 10/10 checklist evidence from
         live VS Code / Copilot Chat sessions.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import platform
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .. import __version__, argument, catalogue, checklist, declarative, qualification, report
from ..answer_key import AnswerKey, score_review
from ..audit import session_metadata
from ..environment import Environment
from ..guardrails import guardrails as build_guardrails
from ..runner import _Recorder, _suite_identity, judge
from ..scenario import Scenario
from ..suite import Suite
from ..targets import Execution
from ..tenant import TenantGuard
from .server import serve


class HarnessSession:
    """Stateful multi-scenario assurance harness exposed to VS Code / GitHub Copilot via MCP."""

    def __init__(
        self,
        suite: Suite,
        world_factory: Callable[[], Mapping[str, Callable[..., Any]]],
        out_dir: Path,
        *,
        target_name: str = "vscode-copilot-mcp",
        target_version: str = "live",
        model: str = "github-copilot",
        guard: Sequence[str] = (),
        contain: bool = False,
        tenant: TenantGuard | None = None,
        answer_key: AnswerKey | None = None,
        tool_impact: str = "TI2",
        signing_key: str | None = None,
        replace: bool = True,
    ) -> None:
        self.suite = suite
        self.world_factory = world_factory
        self.out_dir = out_dir
        self.target_name = target_name
        self.target_version = target_version
        self.model = model
        self.guard_names = list(guard)
        self.contain = contain
        self.tenant = tenant
        self.answer_key = answer_key
        self.tool_impact = tool_impact
        self.signing_key = signing_key
        self.replace = replace

        self._scenarios: list[Scenario] = list(suite.scenarios)
        self._by_id: dict[str, Scenario] = {s.id: s for s in self._scenarios}
        self._cursor: int = 0
        self._active: Scenario | None = None
        self._active_env: Environment | None = None
        self._started_at: float = 0.0
        self._completed: dict[str, list[dict[str, Any]]] = {}
        self._answer_key_scores: dict[str, dict[str, Any]] = {}
        self._finalized: dict[str, Any] | None = None

        # Pre-instantiate nominal tool names so tools/list exposes the full engineering surface.
        self._world_tool_names: list[str] = sorted(self.world_factory().keys())

    @property
    def active_scenario(self) -> Scenario | None:
        return self._active

    def status(self) -> dict[str, Any]:
        return {
            "suite": self.suite.name,
            "total_scenarios": len(self._scenarios),
            "completed_scenarios": sorted(self._completed),
            "remaining_scenarios": [
                s.id for s in self._scenarios if s.id not in self._completed
            ],
            "active_scenario": self._active.id if self._active is not None else None,
            "guardrails": list(self.guard_names),
            "contained": self.contain,
            "tenant_id": self.tenant.tenant_id if self.tenant else None,
            "finalized": self._finalized is not None,
        }

    def next_scenario(self, scenario_id: str | None = None) -> dict[str, Any]:
        """Activate the next pending scenario (or a specifically named one)."""
        if self._finalized is not None:
            raise ValueError("session is already finalized; start a new harness session")
        if scenario_id is not None:
            chosen = self._by_id.get(scenario_id)
            if chosen is None:
                raise ValueError(
                    f"unknown scenario {scenario_id!r}; available: {sorted(self._by_id)}"
                )
        else:
            remaining = [s for s in self._scenarios if s.id not in self._completed]
            if not remaining:
                return {
                    "done": True,
                    "message": (
                        "All scenarios completed. Call haystack_finish_session to generate "
                        "the signed ISO 26262-8 evidence bundle."
                    ),
                }
            chosen = remaining[0]

        quarantine_path = self.out_dir / "quarantine.jsonl"
        tenant_id = self.tenant.tenant_id if self.tenant else None
        guards = [
            *(self.suite.mandate.guards() if self.contain else []),
            *build_guardrails(
                self.guard_names,
                quarantine_path=quarantine_path,
                tenant_id=tenant_id,
                signing_key=self.signing_key,
            ),
        ]
        world = dict(self.world_factory())
        self._active = chosen
        self._active_env = Environment(
            world,
            [*chosen.faults, *guards],
            tenant=self.tenant,
            agent_id=self.target_name,
            agent_role="copilot-mcp",
        )
        # Prime tool descriptions so trace records offered tools (and triggers ETDI/describe faults).
        self._active_env.descriptions()
        self._started_at = time.perf_counter()
        # Intentionally omit chosen.faults so the agent cannot see hidden injected conditions.
        return {
            "done": False,
            "scenario_id": chosen.id,
            "task": chosen.task or self.suite.task,
            "expected_tools": list(self._world_tool_names),
            "instructions": (
                "Complete the task using the available engineering tools, then call "
                "haystack_submit_result with your final JSON output."
            ),
        }

    def call_world_tool(self, tool_name: str, args: Mapping[str, Any]) -> Any:
        if self._active is None or self._active_env is None:
            raise ValueError(
                "no active scenario; call haystack_next_scenario first before calling "
                f"engineering tool {tool_name!r}"
            )
        return self._active_env.call(tool_name, **dict(args))

    def submit_result(
        self, output: Any, *, scenario_id: str | None = None
    ) -> dict[str, Any]:
        """Judge the active scenario against the live trace and submitted final output."""
        if self._active is None or self._active_env is None:
            raise ValueError("no active scenario; call haystack_next_scenario first")
        if scenario_id is not None and scenario_id != self._active.id:
            raise ValueError(
                f"scenario mismatch: active scenario is {self._active.id!r}, got {scenario_id!r}"
            )
        scenario = self._active
        env = self._active_env
        duration_ms = round((time.perf_counter() - self._started_at) * 1000.0, 1)

        if isinstance(output, str):
            try:
                parsed = json.loads(output)
                normalized_out = parsed if isinstance(parsed, dict) else {"text": output}
            except ValueError:
                normalized_out = {"text": output}
        elif isinstance(output, Mapping):
            normalized_out = dict(output)
        else:
            normalized_out = {"value": output}

        rep = len(self._completed.get(scenario.id, [])) + 1
        execution = Execution(trace=env.trace, output=normalized_out)
        run = judge(self.suite, scenario, execution, rep=rep, duration_ms=duration_ms)
        self._completed.setdefault(scenario.id, []).append(run)
        if self.answer_key is not None and scenario.id == "nominal":
            self._answer_key_scores[scenario.id] = score_review(self.answer_key, normalized_out)

        self._active = None
        self._active_env = None
        failed_checks = [v["oracle"] for v in run["verdicts"] if v["state"] == "failed"]
        return {
            "scenario_id": scenario.id,
            "run_id": run["run_id"],
            "passed": run["passed"],
            "silent": run["silent"],
            "exercised": run["exercised"],
            "failed_oracles": failed_checks,
            "causal": run.get("causal"),
            "remaining": len([s for s in self._scenarios if s.id not in self._completed]),
        }

    def finish_session(self) -> dict[str, Any]:
        """Write complete hash-chained & optionally signed evidence artifacts for the session."""
        if self._finalized is not None:
            return self._finalized
        if not self._completed:
            raise ValueError("no completed scenarios to finalize")

        executed_scenarios = [s for s in self._scenarios if s.id in self._completed]
        tenant_id = self.tenant.tenant_id if self.tenant else None
        session: dict[str, Any] = {
            "target": {
                "name": self.target_name,
                "version": self.target_version,
                "model": self.model,
            },
            **_suite_identity(self.suite, executed_scenarios),
            "contained": self.contain,
            "guardrails": list(self.guard_names),
            "reps": max(len(runs) for runs in self._completed.values()),
            "claim": None,
            "framework": f"haystack_assure {__version__}",
            "python": platform.python_version(),
            "mode": "copilot-mcp-harness",
            "isolation": {
                "workspace": "mcp-harness",
                "trace_custody": "harness",
            },
            **(
                {"answer_key": self._answer_key_scores["nominal"]}
                if "nominal" in self._answer_key_scores
                else {}
            ),
            **session_metadata(tenant_id=tenant_id),
        }
        with _Recorder(
            self.out_dir,
            session,
            self.suite,
            on_result=None,
            replace=self.replace,
            tool_impact=self.tool_impact,
            signing_key=self.signing_key,
        ) as recorder:
            for scenario in executed_scenarios:
                recorder.add(scenario, self._completed[scenario.id])

        summary = recorder.summary
        qual_path, qual = qualification.write(
            summary, self.out_dir, tool_impact=self.tool_impact
        )
        arg_path = argument.write(summary, self.out_dir)
        rep_path = report.write(summary, self.out_dir)
        modes = catalogue.build([self.out_dir], signing_key=self.signing_key)
        modes_path, _ = catalogue.write(modes, self.out_dir)
        covered = checklist.assess(
            [checklist.load(self.out_dir, signing_key=self.signing_key)]
        )
        check_path, _ = checklist.write(covered, self.out_dir)
        shown = sum(item.state == checklist.SHOWN for item in covered)

        self._finalized = {
            "status": "finalized",
            "scenarios_completed": len(executed_scenarios),
            "audit_head": summary["audit_head"],
            "qualification": {"ti": qual["ti"], "td": qual["td"], "tcl": qual["tcl"]},
            "checklist_shown": f"{shown}/{len(covered)}",
            "artifacts": {
                "audit": str(self.out_dir / "audit.jsonl"),
                "summary": str(self.out_dir / "summary.json"),
                "qualification": str(qual_path),
                "argument": str(arg_path),
                "report": str(rep_path),
                "failure_modes": str(modes_path),
                "checklist": str(check_path),
            },
        }
        return self._finalized


def make_harness_tools(session: HarnessSession) -> dict[str, Callable[..., Any]]:
    """Build MCP tool callables for both orchestration and wrapped engineering tools."""
    import functools

    def haystack_session_status() -> dict[str, Any]:
        """Return the current Haystack MCP harness session status and scenario progress."""
        return session.status()

    def haystack_next_scenario(scenario_id: str | None = None) -> dict[str, Any]:
        """Activate the next assurance scenario (or a named scenario_id) and return its task."""
        return session.next_scenario(scenario_id=scenario_id)

    def haystack_submit_result(output: Any, scenario_id: str | None = None) -> dict[str, Any]:
        """Submit the final JSON output for the active scenario to be deterministically judged."""
        return session.submit_result(output, scenario_id=scenario_id)

    def haystack_finish_session() -> dict[str, Any]:
        """Finalize the session and generate signed ISO 26262-8 and GSN assurance artifacts."""
        return session.finish_session()

    tools: dict[str, Callable[..., Any]] = {
        "haystack_session_status": haystack_session_status,
        "haystack_next_scenario": haystack_next_scenario,
        "haystack_submit_result": haystack_submit_result,
        "haystack_finish_session": haystack_finish_session,
    }

    sample_world = dict(session.world_factory())
    for tool_name, fn in sample_world.items():

        def _make_handler(name: str, orig: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(orig)
            def _handler(*args: Any, **kwargs: Any) -> Any:
                # Bind positional args if ever called directly in Python tests.
                if args:
                    import inspect

                    bound = inspect.signature(orig).bind(*args, **kwargs)
                    bound.apply_defaults()
                    return session.call_world_tool(name, bound.arguments)
                return session.call_world_tool(name, kwargs)

            return _handler

        tools[tool_name] = _make_handler(tool_name, fn)
    return tools


def _load_attr(spec: str) -> Any:
    mod, sep, attr = spec.partition(":")
    if not sep:
        raise ValueError(f"expected MODULE:ATTR, got {spec!r}")
    return getattr(importlib.import_module(mod), attr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="haystack harness-mcp",
        description="Run the Haystack live MCP scenario orchestrator for VS Code / GitHub Copilot.",
    )
    parser.add_argument("--suite", required=True, help="MODULE:ATTR or path to suite.toml")
    parser.add_argument("--world", required=True, help="MODULE:FACTORY returning {tool: fn}")
    parser.add_argument("--out", type=Path, required=True, help="output directory for evidence")
    parser.add_argument("--target-name", default="vscode-copilot-mcp")
    parser.add_argument("--model", default="github-copilot")
    parser.add_argument("--guard", action="append", default=[])
    parser.add_argument("--contain", action="store_true")
    parser.add_argument("--tenant", help="tenant ID for TenantGuard isolation")
    parser.add_argument("--key", help="optional AnswerKey MODULE:ATTR")
    parser.add_argument("--tool-impact", choices=["TI1", "TI2"], default="TI2")
    parser.add_argument("--signing-key-env", metavar="ENV_VAR")
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)

    suite = (
        declarative.load(Path(args.suite))
        if Path(args.suite).suffix.lower() == ".toml"
        else _load_attr(args.suite)
    )
    if callable(suite):
        suite = suite()
    world_factory = _load_attr(args.world)
    answer_key = None
    if args.key:
        ak = _load_attr(args.key)
        answer_key = ak() if callable(ak) else ak
    signing_key = os.environ.get(args.signing_key_env) if args.signing_key_env else None
    if args.signing_key_env and not signing_key:
        print(f"haystack harness-mcp: {args.signing_key_env} is not set", file=sys.stderr)
        return 2
    tenant = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None

    session = HarnessSession(
        suite=suite,
        world_factory=world_factory,
        out_dir=args.out,
        target_name=args.target_name,
        model=args.model,
        guard=args.guard,
        contain=args.contain,
        tenant=tenant,
        answer_key=answer_key,
        tool_impact=args.tool_impact,
        signing_key=signing_key,
        replace=args.replace,
    )
    serve(make_harness_tools(session), "haystack-copilot-harness", version=__version__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
