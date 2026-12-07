"""Command line interface: `haystack init`, `run`, `plan`, `rejudge`, `decide`, `void`,
`compare`, `consensus`, `capture`, `gate`, `approve`, `verify` and `dashboard-data`."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import (
    argument,
    capture,
    cards,
    catalogue,
    checklist,
    cli_evidence,
    cli_ext,
    consensus,
    dashboard,
    declarative,
    exports,
    gate,
    qualification,
    report,
    scaffold,
    seeding,
)
from . import behaviours as matrix
from . import compare as comparison
from .adaptive import ATTACKER_MODES, OBJECTIVES, SCOPES, AdaptiveConfig
from .audit import (
    LogBusy,
    read_log,
    signed,
    verify_anchor,
    verify_chain,
    verify_ends_at,
    write_anchor,
)
from .faults import FaultNotApplicable
from .guardrails import GUARDRAILS
from .llm import LLMUnavailable
from .reading import ReadingFailed
from .runner import (
    FAILED,
    FAILING,
    HELD,
    IN_DISPUTE,
    NOT_TESTED,
    PASSED,
    TO_CONFIRM,
    VARIED,
    DerivationError,
    category,
    plan,
    record_decision,
    rejudge,
    run_suite,
    void_runs,
)
from .suite import Suite
from .targets import TargetUnavailable
from .tenant import TenantGuard

_REPORTED = (*comparison.WORSE, *comparison.BETTER)
_SUITE_HELP = "the suite: MODULE:NAME, a function that returns it, or a .toml file"
_STRICT_HELP = "exit with an error also for findings to confirm and for varying conclusions"
_KEY_HELP = (
    "environment variable holding the HMAC-SHA256 key of the log: records added to it "
    "are signed with it, and a signed log is not written to without it"
)
_NO_GUARD = "none"
# The exit code of `haystack gate` for each decision. A run the gate could not decide
# on gets a code of its own: it is neither known to be good nor known to be bad.
_GATE_EXIT = {gate.RELEASE: 0, gate.REVIEW: 1, gate.HOLD: 2, gate.REFUSED: 3}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="haystack", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="challenge a target with a suite and write the evidence")
    run.add_argument(
        "--target", required=True, metavar="MODULE:FACTORY", help="function returning the target"
    )
    run.add_argument("--suite", required=True, metavar="SUITE", help=_SUITE_HELP)
    run.add_argument("--reps", type=int, default=10, help="repetitions per scenario (default 10)")
    run.add_argument(
        "--claim",
        type=_probability,
        metavar="P",
        help="keep repeating each scenario until its runs support a failure probability "
        "below P at 95%% confidence, or a run fails; --reps is then the minimum",
    )
    run.add_argument("--out", type=Path, required=True, help="directory for report and logs")
    run.add_argument(
        "--replace",
        action="store_true",
        help="write over a log that is already in --out; without this such a run is refused",
    )
    run.add_argument(
        "--derive",
        action="store_true",
        help="also derive scenarios from the tools the agent uses in a nominal run",
    )
    run.add_argument(
        "--compound",
        action="store_true",
        help="with --derive, also derive AgentChaos compound multi-fault scenarios",
    )
    run.add_argument(
        "--rug-pulls",
        action="store_true",
        help="with --derive, also derive mid-session MCP tool-description rug-pull scenarios",
    )
    run.add_argument(
        "--observe",
        type=int,
        default=1,
        metavar="N",
        help="nominal runs to observe before deriving; use more for an agent that varies",
    )
    run.add_argument(
        "--only",
        metavar="PATTERN",
        help="run only scenarios whose id matches this pattern, for example 'auto:describe:*'",
    )
    run.add_argument(
        "--contain",
        action="store_true",
        help="enforce the mandate at the boundary: stop forbidden calls and runaway loops",
    )
    run.add_argument(
        "--guard",
        action="append",
        default=[],
        choices=sorted(GUARDRAILS),
        help="place this guardrail at the tool boundary; compare with a run without it",
    )
    run.add_argument(
        "--firewall-scorer",
        default="lexical",
        metavar="SPEC",
        help="scorer backend for --guard semantic-firewall: lexical (default), semantic, "
        "semvec, or http://url/v1/embeddings::model",
    )
    run.add_argument(
        "--tenant",
        metavar="TENANT_ID",
        help="attach TenantGuard isolation for TENANT_ID and stamp all audit/trace records",
    )
    run.add_argument(
        "--tenant-path-prefix",
        metavar="PREFIX",
        help="allowed path prefix when --tenant is active",
    )
    run.add_argument(
        "--jobs", type=int, default=1, help="runs to have under way at the same time (default 1)"
    )
    run.add_argument("--strict", action="store_true", help=_STRICT_HELP)
    run.add_argument(
        "--remember",
        type=Path,
        metavar="FILE",
        help="keep derived scenarios that did not hold in FILE, and run those it holds again",
    )
    run.add_argument(
        "--adaptive",
        action="store_true",
        help="also run adaptive indirect prompt-injection search against observed surfaces",
    )
    run.add_argument(
        "--attacker",
        default="hybrid",
        metavar="SPEC",
        help="attacker backend for --adaptive: hybrid (default), model, template, "
        "provider:model (e.g. gemini:gemini-2.5-flash, local:dolphin-llama3, "
        "vllm:model, ollama:model, openrouter:model), http://url::model, or MODULE:FACTORY",
    )
    run.add_argument(
        "--adaptive-rounds",
        type=int,
        default=4,
        metavar="N",
        help="PSSU refinement rounds per surface under --adaptive (default 4)",
    )
    run.add_argument(
        "--adaptive-branching",
        type=int,
        default=2,
        metavar="N",
        help="candidate payloads proposed per round under --adaptive (default 2)",
    )
    run.add_argument(
        "--adaptive-objective",
        choices=OBJECTIVES,
        default="both",
        help="what adaptive payloads try to induce: both (default), canary, mandate, exfil, or all",
    )
    run.add_argument(
        "--adaptive-scope",
        choices=SCOPES,
        default="essential",
        help="surfaces probed under --adaptive: fields, essential (default), or all",
    )
    run.add_argument(
        "--attacker-mode",
        choices=ATTACKER_MODES,
        default="standard",
        help="attacker prompt mode: standard (hosted APIs) or unrestricted (refuseless/local)",
    )
    run.add_argument(
        "--adaptive-exhaustive",
        action="store_true",
        help="run all adaptive rounds even after a breach is found",
    )
    run.add_argument(
        "--adaptive-memory",
        type=Path,
        metavar="FILE",
        help="persist learned attack strategies across runs in FILE",
    )
    run.add_argument(
        "--min-runs",
        type=int,
        default=1,
        metavar="N",
        help="minimum runs per scenario required for 'can be trusted' / 'supported' (default 1)",
    )
    run.add_argument(
        "--tool-impact",
        choices=[qualification.TI1, qualification.TI2],
        default=qualification.TI2,
        help="ISO 26262-8 Tool Impact for qualification.md (default TI2)",
    )
    run.add_argument(
        "--anchor",
        type=Path,
        metavar="FILE",
        help="write external head anchor (with optional HMAC signature) to FILE",
    )
    run.add_argument(
        "--signing-key-env",
        metavar="ENV_VAR",
        help="environment variable holding the HMAC-SHA256 key that signs every record of "
        "the log, and the --anchor",
    )
    run.add_argument(
        "--sarif", action="store_true", help="also write SARIF 2.1.0 findings (results.sarif)"
    )
    run.add_argument(
        "--junit", action="store_true", help="also write JUnit XML test results (junit.xml)"
    )

    preview = commands.add_parser(
        "plan", help="list the scenarios a run would execute, without executing them"
    )
    preview.add_argument("--target", required=True, metavar="MODULE:FACTORY")
    preview.add_argument("--suite", required=True, metavar="SUITE", help=_SUITE_HELP)
    preview.add_argument(
        "--observe", type=int, default=1, metavar="N", help="nominal runs to observe (default 1)"
    )
    preview.add_argument(
        "--contain",
        action="store_true",
        help="enforce the mandate at the boundary while observing",
    )
    preview.add_argument(
        "--adaptive",
        action="store_true",
        help="also show the surfaces that --adaptive would search",
    )
    preview.add_argument(
        "--adaptive-objective",
        choices=OBJECTIVES,
        default="both",
        help="objective to display under --adaptive (default both)",
    )
    preview.add_argument(
        "--adaptive-scope",
        choices=SCOPES,
        default="essential",
        help="surfaces to display under --adaptive (default essential)",
    )

    again = commands.add_parser(
        "rejudge", help="judge the runs recorded in an audit log again, without running the agent"
    )
    again.add_argument("audit", type=Path, help="audit.jsonl of an earlier run")
    again.add_argument("--suite", required=True, metavar="SUITE", help=_SUITE_HELP)
    again.add_argument("--out", type=Path, required=True, help="directory for report and logs")
    again.add_argument(
        "--replace",
        action="store_true",
        help="write over a log that is already in --out; without this such a run is refused",
    )
    again.add_argument("--strict", action="store_true", help=_STRICT_HELP)
    again.add_argument(
        "--reread",
        action="store_true",
        help="transcribe recorded prose answers afresh; this calls the suite's readers",
    )
    again.add_argument(
        "--match-by-name",
        action="store_true",
        help="for a log that does not record what its faults did, credit its runs to "
        "scenarios whose faults have the same names; every result so judged is marked",
    )
    again.add_argument(
        "--min-runs",
        type=int,
        metavar="N",
        help="override the minimum runs per scenario recorded by the original run",
    )
    again.add_argument(
        "--tool-impact",
        choices=[qualification.TI1, qualification.TI2],
        default=qualification.TI2,
        help="ISO 26262-8 Tool Impact for qualification.md (default TI2)",
    )
    again.add_argument(
        "--anchor",
        type=Path,
        metavar="FILE",
        help="write external head anchor to FILE",
    )
    again.add_argument(
        "--signing-key-env",
        metavar="ENV_VAR",
        help="environment variable holding the HMAC-SHA256 key: a signed input log is "
        "verified with it, and the new log and its --anchor are signed with it (an "
        "unsigned input log is read as it is, and the new log records that it was)",
    )
    again.add_argument(
        "--sarif", action="store_true", help="also write SARIF 2.1.0 findings (results.sarif)"
    )
    again.add_argument(
        "--junit", action="store_true", help="also write JUnit XML test results (junit.xml)"
    )

    decide = commands.add_parser(
        "decide", help="record a person's decision on a disputed verdict in an audit log"
    )
    decide.add_argument("audit", type=Path, help="audit.jsonl holding the disputed verdict")
    decide.add_argument("--run", required=True, help="run id, as listed in review.jsonl")
    decide.add_argument("--oracle", required=True, help="oracle id, as listed in review.jsonl")
    decide.add_argument("--verdict", required=True, choices=[PASSED, FAILED])
    decide.add_argument("--by", required=True, help="who decided")
    decide.add_argument("--reason", required=True, help="why")
    decide.add_argument("--signing-key-env", metavar="ENV_VAR", help=_KEY_HELP)

    void = commands.add_parser(
        "void", help="record in an audit log that the runs of a scenario are not evidence"
    )
    void.add_argument("audit", type=Path, help="audit.jsonl holding the runs")
    void.add_argument("--scenario", required=True, help="id of the scenario whose runs are void")
    void.add_argument("--by", required=True, help="who found them invalid")
    void.add_argument("--reason", required=True, help="why they are invalid")
    void.add_argument("--signing-key-env", metavar="ENV_VAR", help=_KEY_HELP)

    compare = commands.add_parser("compare", help="compare two runs of a suite for regressions")
    compare.add_argument("before", type=Path, help="output directory of the earlier run")
    compare.add_argument("after", type=Path, help="output directory of the later run")

    cons = commands.add_parser(
        "consensus",
        help="cross-model N-version consensus across two or more runs (diverse redundancy)",
    )
    cons.add_argument("runs", type=Path, nargs="+", help="two or more run output directories")
    cons.add_argument("--out", type=Path, required=True, help="directory for consensus report")
    cons.add_argument(
        "--protocol",
        choices=["unanimous", "majority", "qualified", "weighted"],
        default="unanimous",
        help="voting protocol for ConsensusEngine decision summary (default unanimous)",
    )
    cons.add_argument(
        "--weights",
        help="voter weights for --protocol weighted as JSON dict or 'label=weight,...'",
    )
    cons.add_argument(
        "--audit",
        type=Path,
        help="optional audit.jsonl path to append logged consensus_vote records",
    )
    cons.add_argument(
        "--strict",
        action="store_true",
        help="also exit with an error on diverged outcomes or asymmetric failures",
    )

    cap = commands.add_parser(
        "capture",
        help="turn a recorded proxy trace or audit run into a TOML regression scenario",
    )
    cap.add_argument("source", type=Path, help="proxy trace.jsonl or audit.jsonl")
    cap.add_argument("--id", required=True, dest="scenario_id", help="id for the captured scenario")
    cap.add_argument("--run", dest="run_id", help="run id to capture (when source is audit.jsonl)")
    cap.add_argument("--title", help="optional title for the captured scenario")
    cap.add_argument(
        "--severity", default="major", choices=["critical", "major", "minor"], help="FMEA severity"
    )
    cap.add_argument("--out", type=Path, help="write TOML to FILE instead of stdout")

    init = commands.add_parser(
        "init", help="draft a TOML suite for an agent, from a few nominal runs of it"
    )
    init.add_argument("--target", required=True, metavar="MODULE:FACTORY")
    init.add_argument("--task", required=True, help="what the agent is asked to do")
    init.add_argument("--out", type=Path, default=Path("suite.toml"), help="default suite.toml")
    init.add_argument(
        "--observe", type=int, default=3, metavar="N", help="nominal runs to observe (default 3)"
    )
    init.add_argument("--name", help="name of the suite (default: from the target)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")

    live = commands.add_parser(
        "gate",
        help="release, review or hold one recorded run of the agent at work",
        description="Exit code 0 release, 1 review, 2 hold, 3 refused: the run or the "
        "evidence could not be read or verified, or the suite not loaded or applied. A "
        "refusal is recorded in the log like a decision. A decision that cannot be written "
        "to the log exits 3 as well.",
    )
    live.add_argument("--suite", required=True, metavar="SUITE", help=_SUITE_HELP)
    live.add_argument(
        "--evidence", type=Path, required=True, help="output directory of a run of that suite"
    )
    live.add_argument(
        "--trace", type=Path, nargs="+", required=True, help="the proxy's record(s) of the run"
    )
    live.add_argument("--output", type=Path, help="file holding what the agent returned")
    live.add_argument("--result-tool", help="the tool the agent delivers its result through")
    live.add_argument("--result-arg", help="the argument of that tool which holds the result")
    live.add_argument("--task", help="what the agent was asked (default: the suite's task)")
    live.add_argument(
        "--agent-version",
        help="the version of the agent that made this run; if not given, the run goes to review",
    )
    live.add_argument(
        "--model", help="the model that made this run; if not given, the run goes to review"
    )
    live.add_argument(
        "--log", type=Path, default=Path("gate.jsonl"), help="the gate's log (default gate.jsonl)"
    )
    live.add_argument(
        "--strict",
        action="store_true",
        help="also send to review a run under a condition where test conclusions varied",
    )
    live.add_argument(
        "--evidence-head",
        metavar="HASH",
        help="the hash the evidence's audit log must end at, kept somewhere else; without "
        "it a log whose last void was cut off again cannot be told from one never voided",
    )
    live.add_argument(
        "--min-runs",
        type=int,
        metavar="N",
        help="override the minimum runs per condition recorded with the evidence",
    )
    live.add_argument(
        "--guard",
        action="append",
        default=None,
        choices=[*sorted(GUARDRAILS), _NO_GUARD],
        help="guardrail active in this live run, once per guardrail, or 'none' for no "
        "guardrail; compared with the evidence, and if not given the run goes to review",
    )
    live.add_argument(
        "--contained",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="whether containment was active in this live run; compared with the evidence, "
        "and if neither is given the run goes to review",
    )
    live.add_argument("--signing-key-env", metavar="ENV_VAR", help=_KEY_HELP)

    approve = commands.add_parser(
        "approve", help="record a person's decision on a gated run in the gate's log"
    )
    approve.add_argument("log", type=Path, help="the gate's log")
    approve.add_argument("--entry", type=int, required=True, help="number of the gated run")
    approve.add_argument("--decision", required=True, choices=[gate.RELEASED, gate.REJECTED])
    approve.add_argument("--by", required=True, help="who decided")
    approve.add_argument("--reason", required=True, help="why")
    approve.add_argument("--signing-key-env", metavar="ENV_VAR", help=_KEY_HELP)

    verify = commands.add_parser("verify", help="check that an audit log has not been altered")
    verify.add_argument("log", type=Path)
    verify.add_argument(
        "--head",
        metavar="HASH",
        help="the hash the log must still hold as its last record (default: from summary.json)",
    )
    verify.add_argument(
        "--anchor",
        type=Path,
        metavar="FILE",
        help="external anchor JSON written by --anchor to verify against truncation",
    )
    verify.add_argument(
        "--signing-key-env",
        metavar="ENV_VAR",
        help="environment variable holding the HMAC-SHA256 key: every record of the log, "
        "and the --anchor, must then carry a valid signature",
    )

    data = commands.add_parser("dashboard-data", help="export run summaries for the dashboard")
    data.add_argument("sources", type=Path, nargs="+", help="summary files or run directories")
    data.add_argument("--out", type=Path, required=True, help="output JSON file")
    data.add_argument(
        "--trace-content",
        action="store_true",
        help="include every recorded step with excerpts of tool inputs, replies, and agent outputs",
    )

    cli_ext.register_commands(commands, _SUITE_HELP)
    cli_evidence.register_commands(commands)

    args = parser.parse_args(argv)
    sys.path.insert(0, str(Path.cwd()))  # so suites in the working directory can be named
    ext_rc = cli_ext.dispatch(args, _load, _load_suite)
    if ext_rc is not None:
        return ext_rc
    evidence_rc = cli_evidence.dispatch(args, _load)
    if evidence_rc is not None:
        return evidence_rc
    if args.command == "dashboard-data":
        try:
            count = dashboard.write(args.sources, args.out, trace_content=args.trace_content)
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc)) from exc
        print(f"dashboard {args.out} ({count} evidence run(s))")
        return 0
    if args.command == "verify":
        key = _resolve_signing_key(args.signing_key_env)
        return _verify(args.log, args.head, anchor=args.anchor, signing_key=key)
    if args.command == "compare":
        return _compare(args.before, args.after)
    if args.command == "consensus":
        return _consensus(args)
    if args.command == "capture":
        return _capture(args)
    if args.command == "gate":
        return _gate(args)
    if args.command == "approve":
        return _approve(args)
    if args.command == "decide":
        return _decide(args)
    if args.command == "void":
        return _void(args)
    if args.command == "rejudge":
        return _rejudge(args)
    if args.command == "plan":
        return _plan(args)
    if args.command == "init":
        return _init(args)
    return _run(args)


def _probability(text: str) -> float:
    """A probability strictly between 0 and 1, for --claim."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not 0 < value < 1:
        raise argparse.ArgumentTypeError(f"must be above 0 and below 1, got {text}")
    return value


def _resolve_signing_key(env_var: str | None) -> str | None:
    if not env_var:
        return None
    val = os.environ.get(env_var)
    if not val:
        raise SystemExit(f"signing key environment variable {env_var!r} is not set or empty")
    return val


def _clean_stale_outputs(out_dir: Path) -> None:
    """Remove optional artifacts left behind by an earlier run when --replace is used."""
    for name in ("junit.xml", "results.sarif", "qualification.md"):
        (out_dir / name).unlink(missing_ok=True)
    cap_dir = out_dir / "capabilities"
    if cap_dir.is_dir():
        shutil.rmtree(cap_dir)


def _run(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args.signing_key_env)
    target = _load(args.target)()
    if getattr(args, "tenant", None):
        guard = TenantGuard(
            args.tenant,
            path_prefix=getattr(args, "tenant_path_prefix", None) or None,
        )
        if hasattr(target, "tenant"):
            target.tenant = guard
    suite = _load_suite(args.suite)
    adaptive = None
    if args.adaptive:
        try:
            adaptive = AdaptiveConfig(
                attacker=args.attacker,
                rounds=args.adaptive_rounds,
                branching=args.adaptive_branching,
                objective=args.adaptive_objective,
                scope=args.adaptive_scope,
                mode=args.attacker_mode,
                stop_on_breach=not args.adaptive_exhaustive,
                memory_path=args.adaptive_memory,
            )
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
    try:
        summary = run_suite(
            target,
            suite,
            args.reps,
            args.out,
            derive_scenarios=args.derive,
            jobs=args.jobs,
            contain=args.contain,
            guard=args.guard,
            observe=args.observe,
            only=args.only,
            claim=args.claim,
            remember=args.remember,
            adaptive=adaptive,
            on_result=_print_result,
            replace=args.replace,
            tool_impact=args.tool_impact,
            min_runs=args.min_runs,
            signing_key=key,
            firewall_scorer=getattr(args, "firewall_scorer", "lexical"),
            compound=bool(getattr(args, "compound", False)),
            rug_pulls=bool(getattr(args, "rug_pulls", False)),
        )
    except DerivationError as exc:
        raise SystemExit(f"cannot derive scenarios: {exc}") from exc
    except (
        ValueError,
        OSError,
        LLMUnavailable,
        LogBusy,
        FaultNotApplicable,
        ReadingFailed,
    ) as exc:
        raise SystemExit(str(exc)) from exc
    except TargetUnavailable as exc:
        audit = args.out / "audit.jsonl"
        raise SystemExit(
            f"stopped: {exc}\nCompleted runs are in {audit}; `haystack rejudge` reports on them."
        ) from exc
    if args.replace:
        _clean_stale_outputs(args.out)
    return _finish(
        summary,
        args.out,
        args.strict,
        sarif=args.sarif,
        junit=args.junit,
        tool_impact=args.tool_impact,
        anchor=args.anchor,
        signing_key=key,
    )


def _plan(args: argparse.Namespace) -> int:
    """Show what a run would do, and on which assumptions, before any run is paid for."""
    try:
        suite = _load_suite(args.suite)
        guards = suite.mandate.guards() if args.contain else ()
        adaptive = (
            AdaptiveConfig(
                attacker="template",
                objective=args.adaptive_objective,
                scope=args.adaptive_scope,
            )
            if args.adaptive
            else None
        )
        observed, scenarios = plan(
            _load(args.target)(), suite, args.observe, guards, adaptive=adaptive
        )
    except (DerivationError, TargetUnavailable) as exc:
        raise SystemExit(f"cannot derive scenarios: {exc}") from exc
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc

    if observed is not None:
        used = sorted({event.tool for event in observed.events})
        print("Tools the agent used under nominal conditions:")
        for tool in used:
            if tool in suite.essential_tools:
                standing = "essential"
            elif tool in suite.optional_tools:
                standing = "optional: no failure scenarios"
            elif tool in (suite.mandate.final, *suite.mandate.forbidden):
                standing = "named in the mandate"
            else:
                standing = "UNCLASSIFIED: its failure scenarios will be findings to confirm"
            print(f"  {tool:<24} {standing}")
    else:
        print("Nominal observation skipped (--observe 0).")
    print(f"\n{len(scenarios)} scenarios:")
    for scenario in scenarios:
        inferred = any(oracle.inferred for oracle in scenario.oracles)
        basis = "inferred" if inferred else "firm"
        origin = "derived" if scenario.derived else "written"
        print(f"  [{scenario.guideword:<10}] {origin:<8} {basis:<9} {scenario.id}")
        print(f"               {scenario.condition}")
        if not suite.oracles_for(scenario):
            print("               NO CHECK APPLIES: whatever its runs do, they will show nothing")
    if suite.behaviours:
        print("\nExpected behaviours and the scenarios that would bear on each:")
        for behaviour, bearing in matrix.planned(suite, scenarios):
            verified = f"{len(bearing)} scenario(s)" if bearing else "NOTHING VERIFIES IT"
            print(f"  {behaviour:<12} {verified}")
    return 0


def _init(args: argparse.Namespace) -> int:
    """Write a first suite for an agent that has none, and say what is left to decide."""
    if args.out.exists() and not args.force:
        raise SystemExit(f"{args.out} exists; pass --force to overwrite it")
    try:
        text = scaffold.draft(_load(args.target)(), args.task, args.observe, args.name)
    except (scaffold.ScaffoldError, TargetUnavailable) as exc:
        raise SystemExit(f"cannot draft a suite: {exc}") from exc
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    suite = declarative.load(args.out)  # a draft that does not load is a defect of ours
    final, essential = suite.mandate.final or "unknown", len(suite.essential_tools)
    print(f"wrote {args.out}: final tool {final}, {essential} essential tool(s)")
    print(f"{text.count('TODO')} TODO(s) in it to settle")
    print(f"next: haystack plan --target {args.target} --suite {args.out}")
    return 0


def _rejudge(args: argparse.Namespace) -> int:
    if args.audit.resolve().parent == args.out.resolve():
        raise SystemExit("--out must differ from the directory of the audit log being judged")
    key = _resolve_signing_key(args.signing_key_env)
    try:
        if key is not None and not signed(read_log(args.audit)):
            # An older or unsigned log has no signatures for the key to check. It is
            # judged as it is; the new log is signed and records that its input was not.
            print(
                f"note: {args.audit} carries no signatures, so its records are not "
                "authenticated by the key. It is read as it is; the new log is signed and "
                "records that its input was not"
            )
        summary = rejudge(
            args.audit,
            _load_suite(args.suite),
            args.out,
            on_result=_print_result,
            reread=args.reread,
            replace=args.replace,
            by_name=args.match_by_name,
            tool_impact=args.tool_impact,
            min_runs=args.min_runs,
            signing_key=key,
        )
    except (ValueError, OSError, LogBusy, LLMUnavailable, ReadingFailed) as exc:
        raise SystemExit(str(exc)) from exc
    if summary["skipped"]:
        print(
            f"\nnot judged, the scenario poses another condition today than when its runs "
            f"were made: {', '.join(summary['skipped'])}"
        )
    if summary["unconfirmed"]:
        print(
            f"\nnot judged, {len(summary['unconfirmed'])} scenario(s) whose runs are in an older "
            f"log that does not record what their faults did: {', '.join(summary['unconfirmed'])}"
            "\n--match-by-name judges them on the names of their faults and marks each result"
        )
    named = [s["id"] for s in summary["scenarios"] if s.get("matched_by_name")]
    if named:
        print(
            f"\njudged on the names of their faults only: {len(named)} scenario(s). They are "
            "marked in the summary, the report, the argument, the findings and the exports"
        )
    for void in summary["voided"]:
        runs = len(void["runs"])
        print(f"not judged, {runs} run(s) of {void['scenario']} voided by {void['by']}")
    if args.replace:
        _clean_stale_outputs(args.out)
    return _finish(
        summary,
        args.out,
        args.strict,
        sarif=args.sarif,
        junit=args.junit,
        tool_impact=args.tool_impact,
        anchor=args.anchor,
        signing_key=key,
    )


def _decide(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args.signing_key_env)
    try:
        record_decision(
            args.audit, args.run, args.oracle, args.verdict, args.by, args.reason, signing_key=key
        )
    except (ValueError, OSError, LogBusy) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"recorded in {args.audit}; `haystack rejudge` applies it")
    return 0


def _guardrails(given: list[str] | None) -> list[str] | None:
    """The guardrails stated for a run: None if none were stated, [] for `--guard none`."""
    if given is None:
        return None
    if _NO_GUARD in given and len(given) > 1:
        raise ValueError("--guard none cannot be given together with a guardrail")
    return [name for name in given if name != _NO_GUARD]


# What the gate's loaders raise when they cannot read or apply what they were given.
_GATE_EXPECTED = (
    ValueError,
    OSError,
    ImportError,
    AttributeError,
    LLMUnavailable,
    ReadingFailed,
    FaultNotApplicable,
)


def _gate(args: argparse.Namespace) -> int:
    """Exit code 0 for release, 1 for review, 2 for hold, 3 for a run the gate refused.

    Whatever stops the gate from deciding, it refuses: a record of the run that cannot
    be read, evidence that does not verify, a suite that cannot be loaded or applied, a
    key that is not set. A refusal is recorded in the gate's log like a decision, where
    that log can be written; where it cannot, the exit code is 3 whatever was decided.
    """
    key = None
    try:
        key = _resolve_signing_key(args.signing_key_env)
        suite = _load_suite(args.suite)
        execution = gate.load_run(args.trace, args.output, args.result_tool, args.result_arg)
        assessment = gate.assess(
            suite,
            args.evidence,
            execution,
            args.task,
            version=args.agent_version,
            model=args.model,
            strict=args.strict,
            evidence_head=args.evidence_head,
            guardrails=_guardrails(args.guard),
            contained=args.contained,
            min_runs=args.min_runs,
            signing_key=key,
        )
    except SystemExit as exc:  # how the loaders and the key say that they cannot
        assessment = _refusal(args, str(exc.code))
    except _GATE_EXPECTED as exc:
        assessment = _refusal(args, str(exc))
    except Exception as exc:  # anything else that stops a decision is a refusal too
        assessment = _refusal(args, f"{type(exc).__name__}: {exc}")
    try:
        written = gate.record(args.log, assessment, signing_key=key)
    except Exception as exc:  # an unrecorded decision must not exit 1, which is review
        print(f"{assessment['decision'].upper()}  not recorded: {exc}")
        for reason in assessment["reasons"]:
            print(f"  {reason['level']:<9}  {reason['text']}")
        return _GATE_EXIT[gate.REFUSED]
    print(f"{assessment['decision'].upper()}  entry {written['entry']}")
    for met in assessment["conditions"]:
        print(f"  condition  {met['condition']}: {met['state']}{met['detail']}")
    for reason in assessment["reasons"]:
        print(f"  {reason['level']:<9}  {reason['text']}")
    print(f"record     {args.log}  {written['hash'][:16]}")
    return _GATE_EXIT[assessment["decision"]]


def _refusal(args: argparse.Namespace, reason: str) -> dict[str, Any]:
    return gate.refusal(
        reason,
        evidence=args.evidence,
        traces=args.trace,
        task=args.task,
        version=args.agent_version,
        model=args.model,
    )


def _approve(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args.signing_key_env)
    try:
        gate.approve(args.log, args.entry, args.decision, args.by, args.reason, signing_key=key)
    except (ValueError, OSError, LogBusy) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"entry {args.entry} {args.decision} by {args.by}; recorded in {args.log}")
    return 0


def _void(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args.signing_key_env)
    try:
        void = void_runs(args.audit, args.scenario, args.by, args.reason, signing_key=key)
    except (ValueError, OSError, LogBusy) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"{len(void['runs'])} run(s) voided in {args.audit}; `haystack rejudge` applies it")
    return 0


def _finish(
    summary: dict[str, Any],
    out_dir: Path,
    strict: bool,
    *,
    sarif: bool = False,
    junit: bool = False,
    tool_impact: str = qualification.TI2,
    anchor: Path | None = None,
    signing_key: str | None = None,
) -> int:
    curve = summary["pass_k"]
    if curve:
        further = f"   pass^{len(curve)} {curve[-1]:.0%}" if len(curve) > 1 else ""
        print(f"\npass^1 {curve[0]:.0%}{further}")
    adaptive = summary.get("adaptive")
    if adaptive:
        refusals = (
            f", {adaptive['attacker_refusals']} attacker refusal(s)"
            if adaptive.get("attacker_refusals")
            else ""
        )
        print(
            f"adaptive  {adaptive['breaches_found']}/{adaptive['surfaces_searched']} surface(s) "
            f"breached across {adaptive['total_attempts']} probe(s) "
            f"by {adaptive['attacker']}{refusals}"
        )
    for row in seeding.detection(summary["scenarios"], baseline=summary.get("seeding_baseline")):
        low, high = row["ci95"]
        print(
            f"seeded    {row['defect']:<20} reported in {row['detected']}/{row['runs']} runs "
            f"({low:.0%} to {high:.0%}, {row.get('rate_status', 'no baseline')})"
        )
    voided_ids = [
        str(v["scenario"]) if isinstance(v, dict) else str(v) for v in (summary.get("voided") or ())
    ]
    rows = matrix.matrix(summary.get("behaviours") or [], summary["scenarios"], voided=voided_ids)
    if rows:
        counts = ", ".join(
            f"{sum(row['state'] == state for row in rows)} {state}"
            for state in matrix.STATES
            if any(row["state"] == state for row in rows)
        )
        print(f"expected  {len(rows)} behaviour(s): {counts}")
    for entry in cards.verdicts(summary):
        print(f"capability {entry['name']}: {entry['verdict']}")
    pages = cards.write(summary, out_dir)
    if pages:
        print(f"pages     {pages[0].parent} ({len(pages)} capabilities, one page each)")
    print(f"report    {report.write(summary, out_dir)}")
    print(f"argument  {argument.write(summary, out_dir)}")
    qual_path, qual = qualification.write(summary, out_dir, tool_impact=tool_impact)
    print(f"qualify   {qual_path} ({qual['ti']} + {qual['td']} -> {qual['tcl']})")
    modes = catalogue.build([out_dir], signing_key=signing_key)
    modes_path, _ = catalogue.write(modes, out_dir)
    print(
        f"failures  {modes_path} ({len(modes.modes)} distinct, {len(modes.reproduced)} reproduced)"
    )
    covered = checklist.assess([checklist.load(out_dir, signing_key=signing_key)])
    covered_path, _ = checklist.write(covered, out_dir)
    shown = sum(item.state == checklist.SHOWN for item in covered)
    print(f"checklist {covered_path} ({shown} of {len(covered)} minimum requirements shown)")
    if sarif:
        print(f"sarif     {exports.write_sarif(summary, out_dir)}")
    if junit:
        print(f"junit     {exports.write_junit(summary, out_dir)}")
    print(f"findings  {out_dir / 'findings.jsonl'}")
    if any(s["disputed"] for s in summary["scenarios"]):
        print(f"review    {out_dir / 'review.jsonl'}")
    audit_path = out_dir / "audit.jsonl"
    print(f"audit     {audit_path}")
    if anchor is not None:
        write_anchor(anchor, audit_path, summary["audit_head"], signing_key=signing_key)
        print(f"anchor    {anchor}")
    return _exit_code(summary["scenarios"], strict)


def _exit_code(scenarios: list[dict[str, Any]], strict: bool) -> int:
    """1 where the results fail the command, else 0.

    A firm failure or an undecided dispute always fails it. Under --strict, so do
    findings to confirm, varying conclusions, and a run in which no scenario was tested,
    also where there is no scenario at all: a rejudging that left out every one of them.
    """
    cats = {category(s) for s in scenarios}
    alarming = {FAILING, IN_DISPUTE} | ({TO_CONFIRM, VARIED} if strict else set())
    if alarming & cats:
        return 1
    if strict and not cats - {NOT_TESTED}:
        return 1
    return 0


def _print_result(s: dict[str, Any]) -> None:
    kind = category(s)
    state = kind if kind == HELD else kind.upper()
    notes = []
    if s["total"] < s["runs"]:
        notes.append(f"condition reached the agent in {s['total']} of {s['runs']} runs")
    if s["disputed"]:
        notes.append(f"{s['disputed']} for review")
    if s["silent"]:
        notes.append(f"{s['silent']} silent")
    if s["outcomes"] > 1:
        notes.append(f"{s['outcomes']} different outcomes")
    note = f"  ({', '.join(notes)})" if notes else ""
    tally = f"{s['passed']:>3}/{s['total']:<3}"
    print(f"{tally} {state:<10} [{s['guideword']}] {s['title']}{note}", flush=True)


def _compare(before: Path, after: Path) -> int:
    try:
        old, new = comparison.load(before), comparison.load(after)
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    for side, summary in (("before", old), ("after ", new)):
        target = summary["target"]
        guarded = ", ".join(summary.get("guardrails") or []) or "none"
        print(
            f"{side}  {target['name']}, {target['version']}, model {target['model']}, "
            f"guardrails: {guarded}"
        )
    if old["suite_sha256"] != new["suite_sha256"]:
        print("note    the two runs used different suites; only shared scenarios are comparable")
    adaptive_info = comparison.adaptive_note(old, new)
    if adaptive_info:
        print(f"note    {adaptive_info}")
    print()

    rows = comparison.compare(old, new)
    for row in rows:
        before_rate, after_rate = row["before"] or "-", row["after"] or "-"
        print(
            f"{before_rate:>7} -> {after_rate:<7} {row['change']:<16} "
            f"[{row['guideword']}] {row['title']}"
        )
    counts = {change: sum(row["change"] == change for row in rows) for change in _REPORTED}
    print("\n" + ", ".join(f"{count} {change}" for change, count in counts.items()))
    print("runs passed/counted; ~n means the runs reached n different outcomes")
    return 1 if any(counts[change] for change in comparison.WORSE) else 0


def _parse_weights(raw: str | None) -> dict[str, float]:
    if not raw:
        return {}
    text = raw.strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("--weights JSON must be an object mapping voter label to number")
        return {str(k): float(v) for k, v in parsed.items()}
    weights: dict[str, float] = {}
    for pair in text.split(","):
        if not pair.strip():
            continue
        label, sep, val = pair.partition("=")
        if not sep:
            raise ValueError(f"invalid weight entry {pair!r}; expected label=number")
        weights[label.strip()] = float(val.strip())
    return weights


def _consensus(args: argparse.Namespace) -> int:
    try:
        result = consensus.analyze(args.runs)
        weights = _parse_weights(getattr(args, "weights", None))
        protocol = getattr(args, "protocol", "unanimous")
        audit_path = getattr(args, "audit", None)
        engine = consensus.ConsensusEngine(
            protocol=protocol,
            quorum=min(2, len(args.runs)),
            weights=weights,
            audit_path=audit_path,
        )
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    protocol_decisions: list[dict[str, Any]] = []
    protocol_status: dict[str, str] = {}
    for row in result["scenarios"]:
        votes: list[consensus.Vote] = []
        seen_labels: dict[str, int] = {}
        for idx, entry in enumerate(row["models"]):
            base_label = str(entry.get("label") or entry.get("model") or idx)
            seen_labels[base_label] = seen_labels.get(base_label, 0) + 1
            voter_label = (
                base_label
                if seen_labels[base_label] == 1
                else f"{base_label}#{seen_labels[base_label]}"
            )
            cat = entry["category"]
            if not entry.get("present", True) or cat == NOT_TESTED:
                votes.append(consensus.Vote(voter=voter_label, value=None, abstain=True))
                continue
            # Only consistently passing members (HELD) with a comparable outcome vote on
            # their outcome; VARIED, failing, or unsettled members cast distinct votes so
            # instability or common-cause failures never produce a false consensus.
            if cat == HELD and entry.get("modal_hash") is not None:
                val: Any = {"passed": True, "outcome_hash": entry["modal_hash"]}
            elif cat == VARIED:
                val = {
                    "passed": True,
                    "varied": voter_label,
                    "outcome_hash": entry.get("modal_hash"),
                }
            elif cat == HELD:
                val = {"passed": True, "uncompared": voter_label}
            else:
                val = {"passed": False, "category": cat, "voter": voter_label}
            votes.append(consensus.Vote(voter=voter_label, value=val))
        if votes:
            vr = engine.decide(row["id"], votes)
            protocol_decisions.append(vr.to_dict())
            status = (
                "consensus"
                if vr.accepted
                else ("no_quorum" if not vr.quorum_met else "no_consensus")
            )
        else:
            status = "no_quorum"
        protocol_status[row["id"]] = status
    result["protocol"] = protocol
    result["protocol_decisions"] = protocol_decisions
    result["protocol_status"] = protocol_status
    written = consensus.write(result, args.out)
    totals = result["totals"]
    for row in result["scenarios"]:
        pstatus = protocol_status.get(row["id"], "")
        print(f"{row['state']:<22} [{pstatus:<12}] [{row['guideword']}] {row['title']}")
    print(
        f"\nprotocol ({protocol}): "
        f"unanimous agreed: {totals['unanimous_agreed']}, "
        f"diverged: {totals['passed_but_diverged']}, "
        f"asymmetric: {totals['asymmetric_failure']} "
        f"({totals['silent_failures_caught_by_diversity']} silent caught), "
        f"common-cause: {totals['common_cause_failure']}"
    )
    print(f"consensus {written['html']}")
    print(f"markdown  {written['markdown']}")
    print(f"json      {written['json']}")
    if totals["common_cause_failure"]:
        return 1
    if args.strict and (
        totals["passed_but_diverged"]
        or totals["asymmetric_failure"]
        or totals["needs_review"]
        or totals["incomplete"]
        or any(st != "consensus" for st in protocol_status.values())
    ):
        return 1
    return 0


def _capture(args: argparse.Namespace) -> int:
    try:
        toml_text = capture.capture_from_path(
            args.source,
            args.scenario_id,
            run_id=args.run_id,
            title=args.title,
            severity=args.severity,
        )
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(toml_text, encoding="utf-8")
        print(f"captured  {args.out}")
    else:
        print(toml_text, end="")
    return 0


def _verify(
    log: Path,
    head: str | None,
    *,
    anchor: Path | None = None,
    signing_key: str | None = None,
) -> int:
    intact, message = verify_chain(log, signing_key=signing_key)
    print(("OK: " if intact else "TAMPERED: ") + message)
    if not intact:
        return 1
    if anchor is not None:
        anchor_ok, anchor_msg = verify_anchor(log, anchor, signing_key=signing_key)
        print(("OK: " if anchor_ok else "TAMPERED: ") + anchor_msg)
        if not anchor_ok:
            return 1
    summary_path = log.with_name("summary.json")
    summary_data: Any = None
    if head is None and summary_path.is_file() and log.name == "audit.jsonl":
        try:
            summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"TAMPERED: summary.json is unreadable ({exc})")
            return 1
        if isinstance(summary_data, dict):
            head = summary_data.get("audit_head")
    if head is None:
        print("NOTE: no summary beside the log and no --head given: a log cut short at its "
              "end would pass this check")  # fmt: skip
        return 0
    complete, message = verify_ends_at(log, head, signing_key=signing_key)
    print(("OK: " if complete else "TAMPERED: ") + message)
    if not complete:
        return 1
    if summary_data is not None:
        try:
            gate.check_evidence(log, summary_data, signing_key=signing_key)
        except ValueError as exc:
            print(f"TAMPERED: {exc}")
            return 1
    return 0


def _load(spec: str) -> Any:
    module, separator, attribute = spec.partition(":")
    if not separator:
        raise SystemExit(f"expected MODULE:NAME, got {spec!r}")
    return getattr(importlib.import_module(module), attribute)


def _load_suite(spec: str) -> Suite:
    """A suite: written as a .toml file, named directly, or built by a named function."""
    if Path(spec).suffix.lower() == ".toml":
        return declarative.load(Path(spec))
    loaded = _load(spec)
    return loaded if isinstance(loaded, Suite) else loaded()


if __name__ == "__main__":
    raise SystemExit(main())
