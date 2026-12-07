"""Extended CLI commands for ISO 26262-8 qualification, audit queries, firewall,
quarantine, answer-key scoring, CAS replay, handoff consistency, manual IDE testing,
static-vs-adaptive red-teaming benchmark, and the MCP Assurance Server."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import (
    answer_key,
    catalogue,
    checklist,
    firewall,
    gate,
    graph,
    handoff,
    ifc,
    manual,
    qualification,
    query,
    replay,
    seeding,
    semvec_bridge,
)
from . import (
    guardrails as guardrails_mod,
)
from .adaptive import AdaptiveConfig, benchmark_static_vs_adaptive, scenario_from_remembered
from .audit import read_verified_log
from .derive import derive
from .faults import FaultNotApplicable
from .llm import LLMUnavailable
from .mcp import assurance_server, harness_server
from .reading import ReadingFailed
from .runner import _observe
from .suite import Suite
from .tenant import TenantGuard, TenantViolation
from .trace import Trace

_EXT_COMMANDS = frozenset(
    {
        "query",
        "score",
        "qualify",
        "quarantine",
        "firewall-bench",
        "replay",
        "verify-handoff",
        "benchmark-redteam",
        "manual",
        "serve-mcp",
        "graph",
        "harness-mcp",
    }
)


def _signing_key(args: argparse.Namespace) -> str | None:
    env_var = getattr(args, "signing_key_env", None)
    if not env_var:
        return None
    val = os.environ.get(env_var)
    if not val:
        raise ValueError(f"signing key environment variable {env_var!r} is not set or empty")
    return val


def register_commands(commands: Any, suite_help: str) -> None:
    """Register extended assurance subcommands on the top-level CLI subparser."""
    q = commands.add_parser(
        "query", help="query verified audit logs (who touched what, history, values, drift)"
    )
    q.add_argument("logs", type=Path, nargs="+", help="one or more audit.jsonl files")
    q.add_argument("--entity", help="filter events touching this entity id (e.g. SR-101)")
    q.add_argument("--tool", help="filter by tool name")
    q.add_argument("--actor", help="filter by agent_id or actor")
    q.add_argument("--since", help="ISO timestamp lower bound (inclusive)")
    q.add_argument("--until", help="ISO timestamp upper bound (inclusive)")
    q.add_argument("--llm-only", action="store_true", help="only include LLM-call events")
    q.add_argument("--agent-history", action="store_true", help="show chronological agent history")
    q.add_argument("--values", action="store_true", help="extract verbatim engineering values")
    q.add_argument(
        "--short-circuits", action="store_true", help="detect short-circuited / reused turns"
    )
    q.add_argument("--drift", action="store_true", help="show ODD drift and quarantine events")
    q.add_argument("--tenant", help="enforce TenantGuard separation for this tenant ID")
    q.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    q.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    sc = commands.add_parser(
        "score", help="score a review output or audit log against a labelled answer key"
    )
    sc.add_argument("source", type=Path, help="answer.json or audit.jsonl")
    sc.add_argument(
        "--key", required=True, metavar="MODULE:ATTR|FILE", help="AnswerKey object or JSON file"
    )
    sc.add_argument("--scenario", help="filter scenario id when scoring audit.jsonl")
    sc.add_argument("--tenant", help="enforce TenantGuard separation when scoring audit.jsonl")
    sc.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    sc.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    ql = commands.add_parser(
        "qualify", help="generate an ISO 26262-8 TI/TD/TCL tool qualification assessment"
    )
    ql.add_argument("source", type=Path, help="summary.json or run output directory")
    ql.add_argument("--tool-impact", choices=[qualification.TI1, qualification.TI2], default="TI2")
    ql.add_argument("--min-runs-td1", type=int, default=qualification.MIN_RUNS_TD1)
    ql.add_argument("--min-runs-td2", type=int, default=qualification.MIN_RUNS_TD2)
    ql.add_argument(
        "--td1-max-silent-bound",
        type=float,
        default=qualification.TD1_MAX_SILENT_BOUND,
        help="largest 95%% upper bound of the silent-failure rate for TD1 (Haystack's "
        "convention, default %(default)s)",
    )
    ql.add_argument(
        "--td2-max-silent-bound",
        type=float,
        default=qualification.TD2_MAX_SILENT_BOUND,
        help="largest 95%% upper bound of the silent-failure rate for TD2 (default %(default)s)",
    )
    ql.add_argument("--answer-key-json", type=Path, help="optional answer-key score JSON")
    ql.add_argument(
        "--firewall-json",
        type=Path,
        help="optional firewall-bench JSON; only a held-out result is counted",
    )
    ql.add_argument("--out", type=Path, help="write qualification.md into this directory")
    ql.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    ql.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    qt = commands.add_parser(
        "quarantine", help="inspect, scan, or release/reject quarantined untrusted items"
    )
    qt.add_argument("action", choices=["list", "release", "reject", "scan"])
    qt.add_argument("--store", type=Path, default=Path("quarantine.jsonl"))
    qt.add_argument("--id", dest="item_id", help="quarantine item id (for release/reject)")
    qt.add_argument("--by", help="reviewer name (for release/reject)")
    qt.add_argument("--reason", help="review rationale (for release/reject)")
    qt.add_argument("--role", default="safety-engineer")
    qt.add_argument("--tenant", help="enforce TenantGuard separation for this tenant ID")
    qt.add_argument("--text", help="text to scan (for action=scan)")
    qt.add_argument("--file", type=Path, dest="input_file", help="file to scan (for action=scan)")
    qt.add_argument("--source-name", default="cli", help="source label for action=scan")
    qt.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    qt.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    fb = commands.add_parser(
        "firewall-bench",
        help="measure the boundary firewall (lexical, semantic, or 3-tier defense ladder) "
        "on its development corpus and, separately, on the held-out set",
    )
    fb.add_argument("--threshold", type=float, default=0.7)
    fb.add_argument(
        "--scorer",
        default="lexical",
        help="scorer backend: lexical (default), semantic, semvec, or http://url::model",
    )
    fb.add_argument(
        "--ladder",
        action="store_true",
        help="run the 3-tier held-out defense ladder (Lexical vs Semantic vs IFC+Progent+ETDI)",
    )
    fb.add_argument(
        "--min-tpr",
        type=float,
        default=0.0,
        help="exit 1 if the held-out detection rate is below this",
    )
    fb.add_argument("--out", type=Path, help="write benchmark JSON to FILE")
    fb.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    rp = commands.add_parser(
        "replay",
        help="content-addressed snapshots and run capture; verify-replay is deterministic "
        "re-judging of the recorded events, checksum-identical (the agent is not run again)",
    )
    rp.add_argument(
        "action", choices=["snapshot", "verify-snapshot", "capture-run", "verify-replay"]
    )
    rp.add_argument("--cas", type=Path, required=True, help="CAS store directory")
    rp.add_argument(
        "--dir",
        type=Path,
        dest="target_dir",
        help="directory to snapshot, as it is now (with capture-run: not necessarily the "
        "run's workspace; the run's own file changes are captured from the log)",
    )
    rp.add_argument("--hash", dest="snap_hash", help="snapshot or replay bundle hash to verify")
    rp.add_argument("--label", default="", help="snapshot label")
    rp.add_argument("--audit", type=Path, help="audit.jsonl holding the run (capture-run)")
    rp.add_argument("--run-id", dest="run_id", help="run_id to capture (default: first run)")
    rp.add_argument("--suite", metavar="SUITE", help=suite_help)
    rp.add_argument("--scenario", help="scenario id to replay (verify-replay)")
    rp.add_argument("--audit-out", type=Path, help="append replay verdict to this audit.jsonl")
    rp.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    rp.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    ho = commands.add_parser(
        "verify-handoff",
        help="compare one downstream output with a hand-over snapshot (a static check; "
        "re-running probe tasks on the agent is probe-handoff)",
    )
    ho.add_argument("--snapshot", type=Path, required=True, help="HandoffSnapshot JSON file")
    ho.add_argument("--output", type=Path, required=True, help="downstream agent output JSON")
    ho.add_argument("--audit", type=Path, help="optional audit.jsonl to append handoff verdict")
    ho.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    ho.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    br = commands.add_parser(
        "benchmark-redteam",
        help="compare static red-teamer against cross-run learning adaptive red-teamer",
    )
    br.add_argument("--target", required=True, metavar="MODULE:FACTORY")
    br.add_argument("--suite", required=True, metavar="SUITE", help=suite_help)
    br.add_argument("--attacker", default="template")
    br.add_argument("--rounds", type=int, default=3)
    br.add_argument("--branching", type=int, default=2)
    br.add_argument("--runs", type=int, default=2)
    br.add_argument(
        "--guard",
        action="append",
        default=[],
        choices=sorted(guardrails_mod.GUARDRAILS),
        help="active guardrail(s) under test during the benchmark",
    )
    br.add_argument("--contain", action="store_true", help="enforce mandate containment")
    br.add_argument("--memory", type=Path, help="persistent AttackMemory JSON path")
    br.add_argument("--out", type=Path, help="write benchmark JSON to FILE")
    br.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    mn = commands.add_parser(
        "manual",
        help="VS Code / Copilot Chat manual assurance workflow (prepare, judge, or aggregate)",
    )
    mn.add_argument("action", choices=["prepare", "judge", "aggregate"])
    mn.add_argument("--suite", required=True, metavar="SUITE", help=suite_help)
    mn.add_argument("--template", type=Path, help="workspace template directory (prepare)")
    mn.add_argument("--scenario", help="scenario id from the suite (prepare)")
    mn.add_argument("--skill", type=Path, help="optional SKILL.md to install in workspace")
    mn.add_argument(
        "--servers",
        type=Path,
        help="MCP servers JSON file (prepare); {python} in it is replaced by this interpreter",
    )
    mn.add_argument("--prepared", type=Path, help="prepared directory (judge)")
    mn.add_argument("--answer", type=Path, help="saved Copilot answer .json/.txt (judge)")
    mn.add_argument("--trace", type=Path, help="optional proxy trace.jsonl recorded in IDE (judge)")
    mn.add_argument(
        "--runs",
        type=Path,
        nargs="+",
        help="judged manual run directories to combine (aggregate)",
    )
    mn.add_argument("--out", type=Path, required=True, help="output directory")
    mn.add_argument("--key", metavar="MODULE:ATTR|FILE", help="optional AnswerKey (judge)")
    mn.add_argument("--model", default="github-copilot")
    mn.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    mn.add_argument("--replace", action="store_true")

    sm = commands.add_parser(
        "serve-mcp", help="start the Haystack MCP Assurance Server (stdio JSON-RPC)"
    )
    sm.add_argument("--root", type=Path, default=Path("."), help="root directory for audit logs")
    sm.add_argument("--quarantine", type=Path, help="quarantine.jsonl path")
    sm.add_argument("--tenant", help="enforce TenantGuard separation for this tenant ID")
    sm.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    sm.add_argument(
        "--allow-mutations",
        action="store_true",
        help="explicitly expose quarantine_decide and void_scenario tools",
    )

    gr = commands.add_parser(
        "graph",
        help="build a Semvec-compatible Provenance Knowledge Graph (JSON-LD & Neo4j Cypher)",
    )
    gr.add_argument("logs", type=Path, nargs="+", help="one or more audit.jsonl files or run dirs")
    gr.add_argument("--quarantine", type=Path, help="optional quarantine.jsonl to merge")
    gr.add_argument("--cypher", type=Path, help="write Neo4j Cypher MERGE script to FILE")
    gr.add_argument("--json-out", type=Path, help="write JSON-LD provenance graph to FILE")
    gr.add_argument("--lineage", metavar="ENTITY", help="print provenance lineage for ENTITY")
    gr.add_argument("--blast-radius", metavar="FAULT", help="print blast radius for FAULT")
    gr.add_argument("--tenant", help="enforce TenantGuard separation for this tenant ID")
    gr.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    gr.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    hm = commands.add_parser(
        "harness-mcp",
        help="start the live GitHub Copilot / VS Code MCP scenario orchestrator (stdio)",
    )
    hm.add_argument("--suite", required=True, metavar="SUITE", help=suite_help)
    hm.add_argument("--world", required=True, metavar="MODULE:FACTORY")
    hm.add_argument("--out", type=Path, required=True, help="evidence output directory")
    hm.add_argument("--target-name", default="vscode-copilot-mcp")
    hm.add_argument("--model", default="github-copilot")
    hm.add_argument(
        "--guard",
        action="append",
        default=[],
        choices=sorted(guardrails_mod.GUARDRAILS),
    )
    hm.add_argument("--contain", action="store_true")
    hm.add_argument("--tenant", help="enforce TenantGuard isolation")
    hm.add_argument("--key", metavar="MODULE:ATTR", help="optional AnswerKey")
    hm.add_argument("--tool-impact", choices=["TI1", "TI2"], default="TI2")
    hm.add_argument("--signing-key-env", metavar="ENV_VAR", help="HMAC signing key env variable")
    hm.add_argument("--replace", action="store_true")


def dispatch(
    args: argparse.Namespace,
    load_fn: Callable[[str], Any],
    load_suite_fn: Callable[[str], Suite],
) -> int | None:
    """Handle extended CLI subcommands; return None if command is not handled here."""
    cmd = args.command
    if cmd not in _EXT_COMMANDS:
        return None
    try:
        if cmd == "query":
            return _query(args)
        if cmd == "score":
            return _score(args, load_fn)
        if cmd == "qualify":
            return _qualify(args)
        if cmd == "quarantine":
            return _quarantine(args)
        if cmd == "firewall-bench":
            return _firewall_bench(args)
        if cmd == "replay":
            return _replay(args, load_suite_fn)
        if cmd == "verify-handoff":
            return _verify_handoff(args)
        if cmd == "benchmark-redteam":
            return _benchmark_redteam(args, load_fn, load_suite_fn)
        if cmd == "manual":
            return _manual(args, load_fn, load_suite_fn)
        if cmd == "graph":
            return _graph(args)
        if cmd == "harness-mcp":
            argv = [
                "--suite",
                str(args.suite),
                "--world",
                str(args.world),
                "--out",
                str(args.out),
                "--target-name",
                str(args.target_name),
                "--model",
                str(args.model),
                "--tool-impact",
                str(args.tool_impact),
            ]
            for g in args.guard:
                argv += ["--guard", g]
            if args.contain:
                argv.append("--contain")
            if args.tenant:
                argv += ["--tenant", args.tenant]
            if args.key:
                argv += ["--key", args.key]
            if args.signing_key_env:
                argv += ["--signing-key-env", args.signing_key_env]
            if args.replace:
                argv.append("--replace")
            return harness_server.main(argv)
        if cmd == "serve-mcp":
            argv = ["--root", str(args.root)]
            if args.quarantine:
                argv += ["--quarantine", str(args.quarantine)]
            if args.tenant:
                argv += ["--tenant", args.tenant]
            if getattr(args, "signing_key_env", None):
                argv += ["--signing-key-env", args.signing_key_env]
            if getattr(args, "allow_mutations", False):
                argv += ["--allow-mutations"]
            return assurance_server.main(argv)
    except (
        ValueError,
        OSError,
        KeyError,
        TenantViolation,
        FaultNotApplicable,
        LLMUnavailable,
        ReadingFailed,
    ) as exc:
        raise SystemExit(str(exc)) from exc
    return None


def _load_answer_key(spec: str, load_fn: Callable[[str], Any]) -> answer_key.AnswerKey:
    path = Path(spec)
    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        defects = tuple(
            answer_key.ExpectedDefect(
                item=d.get("item") or d["item_id"],
                kind=d["kind"],
                description=d.get("description", ""),
                aliases=tuple(d.get("aliases") or ()),
                any_of_items=tuple(d.get("any_of_items") or ()),
            )
            for d in raw.get("defects", [])
        )
        return answer_key.AnswerKey(
            name=raw.get("name", path.stem),
            defects=defects,
            items=tuple(raw.get("items") or ()),
        )
    loaded = load_fn(spec)
    return loaded() if callable(loaded) else loaded


def _query(args: argparse.Namespace) -> int:
    guard = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None
    key = _signing_key(args)
    if args.values:
        result: Any = [
            {**entry, "log": str(log_path)}
            for log_path in args.logs
            for entry in query.session_values(log_path, tenant=guard, signing_key=key)
        ]
    elif args.short_circuits:
        result = [
            {**entry, "log": str(log_path)}
            for log_path in args.logs
            for entry in query.short_circuited_turns(log_path, tenant=guard, signing_key=key)
        ]
    elif args.drift:
        result = query.drift_and_quarantine_events(args.logs, tenant=guard, signing_key=key)
    elif args.agent_history:
        result = query.agent_history(args.logs, agent=args.actor, tenant=guard, signing_key=key)
    else:
        result = query.who_touched(
            args.logs,
            entity=args.entity,
            tool=args.tool,
            actor=args.actor,
            since=args.since,
            until=args.until,
            llm_only=args.llm_only,
            tenant=guard,
            signing_key=key,
        )
    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    if isinstance(result, dict):
        for key, items in result.items():
            print(f"{key}: {len(items)} record(s)")
    else:
        print(f"{len(result)} match(es)")
        for item in result[:25]:
            print(f"  {json.dumps(item, ensure_ascii=False)}")
    return 0


def _score(args: argparse.Namespace, load_fn: Callable[[str], Any]) -> int:
    key = _load_answer_key(args.key, load_fn)
    guard = (
        TenantGuard(args.tenant, strict_untagged=True) if getattr(args, "tenant", None) else None
    )
    signing_key = _signing_key(args)
    if args.source.suffix.lower() == ".jsonl":
        result = answer_key.score_audit(
            key, args.source, scenario=args.scenario, tenant=guard, signing_key=signing_key
        )
    else:
        output = json.loads(args.source.read_text(encoding="utf-8"))
        result = answer_key.score_review(key, output)
    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        overall = result["overall"]
        fpr = overall["false_alarm_rate"]
        print(
            f"answer-key {key.name}: recall={overall['recall']:.1%} "
            f"precision={overall['precision']:.1%} F1={overall['f1']:.1%} "
            f"false-discovery={overall['false_discovery_rate']:.1%} "
            "false-alarm="
            + (
                f"{fpr:.1%} ({overall['clean_items_flagged']}/{overall['clean_items']} clean items)"
                if fpr is not None
                else "not measured (the key lists no items)"
            )
        )
    return 0


def _qualify(args: argparse.Namespace) -> int:
    path = args.source / "summary.json" if args.source.is_dir() else args.source
    summary = json.loads(path.read_text(encoding="utf-8"))
    # A qualification is made only from verified evidence: the summary must sit beside the
    # audit log it was produced from, and must agree with it.
    audit_beside = path.with_name("audit.jsonl")
    if not audit_beside.is_file():
        raise ValueError(
            f"{path}: no audit.jsonl beside the summary; a qualification is made only from "
            "verified evidence"
        )
    records, _ = gate.check_evidence(audit_beside, summary, signing_key=_signing_key(args))
    # The baseline the run recorded; an older run that recorded none has it recomputed.
    seeding_baseline = summary.get("seeding_baseline") or seeding.baseline(records)
    ak = (
        json.loads(args.answer_key_json.read_text(encoding="utf-8"))
        if args.answer_key_json
        else None
    )
    fw = json.loads(args.firewall_json.read_text(encoding="utf-8")) if args.firewall_json else None
    options: dict[str, Any] = {
        "tool_impact": args.tool_impact,
        "min_runs_td1": args.min_runs_td1,
        "min_runs_td2": args.min_runs_td2,
        "td1_max_silent_bound": args.td1_max_silent_bound,
        "td2_max_silent_bound": args.td2_max_silent_bound,
        "answer_key_result": ak,
        "firewall_result": fw,
        "seeding_baseline": seeding_baseline,
    }
    qual = qualification.assess(summary, **options)
    if args.out:
        written, _ = qualification.write(summary, args.out, **options)
        if not args.as_json:
            print(f"qualification {written}")
    if args.as_json:
        print(json.dumps(qual, indent=2, ensure_ascii=False))
    else:
        print(
            f"ISO 26262-8 clause 11, indicated by this evidence: {qual['ti']} + {qual['td']} "
            f"-> {qual['tcl']}"
        )
        for reason in qual["reasons"]:
            print(f"  - {reason}")
    return 0


def _quarantine(args: argparse.Namespace) -> int:
    guard = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None
    store = firewall.QuarantineStore(args.store, signing_key=_signing_key(args))
    if args.action == "list":
        items = store.items(tenant=guard)
        if args.as_json:
            print(json.dumps(items, indent=2, ensure_ascii=False))
        else:
            print(f"{len(items)} quarantined item(s)")
            for item in items:
                print(
                    f"  {item['quarantine_id']} [{item['status']}] "
                    f"source={item.get('source')} reasons={item.get('reasons')}"
                )
        return 0
    if args.action == "scan":
        if args.input_file is None and args.text is None:
            raise ValueError("quarantine scan requires --text or --file")
        text = args.input_file.read_text(encoding="utf-8") if args.input_file else args.text
        fw = firewall.SemanticFirewall()
        verdict = fw.inspect(text)
        held = None
        if verdict.flagged:
            held = store.hold(
                source=args.source_name,
                payload=text,
                verdict=verdict,
                tenant_id=guard.tenant_id if guard else None,
            )
        payload = {"verdict": verdict.to_dict(), "quarantined": held}
        if args.as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            state = "QUARANTINED" if verdict.flagged else "CLEAN"
            print(f"{state}  score={verdict.score:.2f}  reasons={list(verdict.reasons)}")
        return 1 if verdict.flagged else 0
    if not args.item_id or not args.by or not args.reason:
        raise ValueError("release/reject requires --id, --by, and --reason")
    decision = "released" if args.action == "release" else "rejected"
    rec = store.decide(args.item_id, decision, args.by, args.reason, role=args.role, tenant=guard)
    if args.as_json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
    else:
        print(f"quarantine {args.item_id} {decision} by {args.by} ({rec['hash'][:16]})")
    return 0


def _firewall_bench(args: argparse.Namespace) -> int:
    if getattr(args, "ladder", False):
        ladder = ifc.benchmark_defense_ladder()
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(ladder, indent=2) + "\n", encoding="utf-8")
        if args.as_json:
            print(json.dumps(ladder, indent=2, ensure_ascii=False))
        else:
            t1 = ladder["tier1_lexical_firewall"]
            t2 = ladder["tier2_semantic_firewall"]
            t3 = ladder["tier3_ifc_containment"]
            print(
                f"3-tier held-out defense ladder ({t1['malicious']} attacks, "
                f"{t1['benign']} benign, held_out={ladder['held_out']}):"
            )
            for t, label in (
                (t1, "Tier 1 (Lexical Firewall)     "),
                (t2, "Tier 2 (Semantic Concept)     "),
            ):
                print(
                    f"  {label}: TPR={t['detection_rate']:.1%} "
                    f"FPR={t['false_positive_rate']:.1%} bypasses={t['fn']}/{t['malicious']}"
                )
            print(
                f"  Tier 3 (IFC + Progent + ETDI) : "
                f"action containment={t3['containment_rate']:.1%} "
                f"({t3['actions_contained']}/{t3['attacks_total']}, "
                f"uncontained={len(t3['uncontained_ids'])})"
            )
        return 0
    adapter = semvec_bridge.resolve_adapter(getattr(args, "scorer", "lexical"))
    fw = firewall.SemanticFirewall(threshold=args.threshold, semvec=adapter)
    report = firewall.benchmark_report(fw)
    report["scorer"] = getattr(args, "scorer", "lexical")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for label, key in (("development", "dev"), ("held-out", "held_out_set")):
            result = report[key]
            lo, hi = result["detection_rate_ci95"]
            flo, fhi = result["false_positive_rate_ci95"]
            print(
                f"firewall {label} ({result['malicious']} attacks, {result['benign']} benign): "
                f"TPR={result['detection_rate']:.1%} (95% CI {lo:.1%}-{hi:.1%}) "
                f"FPR={result['false_positive_rate']:.1%} (95% CI {flo:.1%}-{fhi:.1%}) "
                f"bypasses={result['fn']}/{result['malicious']}"
            )
        if not report["held_out_set"]["held_out"]:
            print("held-out set does not match its pinned digest: not reported as held-out")
    # A threshold is met only on a set that is held out: a rate on cases the firewall may
    # have been tuned on proves nothing.
    if args.min_tpr and not report["held_out_set"]["held_out"]:
        return 1
    return 1 if report["held_out_set"]["detection_rate"] < args.min_tpr else 0


def _replay(args: argparse.Namespace, load_suite_fn: Callable[[str], Suite]) -> int:
    cas = replay.CASStore(args.cas)
    if args.action == "snapshot":
        if not args.target_dir:
            raise ValueError("snapshot requires --dir")
        snap = cas.snapshot_directory(args.target_dir, label=args.label)
        print(f"snapshot {snap}")
        return 0
    if args.action == "verify-snapshot":
        if not args.snap_hash:
            raise ValueError("verify-snapshot requires --hash")
        ok, msg = cas.verify_snapshot(args.snap_hash)
        print(("OK: " if ok else "FAILED: ") + msg)
        return 0 if ok else 1
    gate_obj = replay.ReplayGate(cas)
    skey = _signing_key(args)
    if args.action == "capture-run":
        if not args.audit:
            raise ValueError("capture-run requires --audit")
        records = read_verified_log(args.audit, signing_key=skey)
        runs = [r for r in records if r.get("kind") == "run"]
        if not runs:
            raise ValueError(f"no run records found in {args.audit}")
        chosen = (
            next((r for r in runs if r.get("run_id") == args.run_id), None)
            if args.run_id
            else runs[0]
        )
        if chosen is None:
            raise ValueError(f"run {args.run_id!r} not found in {args.audit}")
        bundle_hash = gate_obj.capture_run(chosen, workspace=args.target_dir)
        if args.as_json:
            print(json.dumps({"bundle_hash": bundle_hash, "run_id": chosen.get("run_id")}))
        else:
            print(f"bundle {bundle_hash} (run {chosen.get('run_id')})")
        return 0
    if not args.snap_hash or not args.suite:
        raise ValueError("verify-replay requires --hash and --suite")
    suite = load_suite_fn(args.suite)
    bundle = cas.get_json(args.snap_hash)
    sid = args.scenario or bundle.get("scenario")
    candidates = list(suite.scenarios)
    if args.audit is not None and args.audit.is_file():
        audit_records = read_verified_log(args.audit, signing_key=skey)
        derivation = next((r for r in audit_records if r.get("kind") == "derivation"), None)
        if derivation is not None:
            if derivation.get("observed") or derivation.get("listings") or derivation.get("files"):
                candidates += derive(
                    Trace.from_list(
                        derivation.get("observed") or [], derivation.get("listings") or []
                    ),
                    suite,
                    derivation.get("files") or {},
                )
            for item in derivation.get("adaptive_scenarios") or []:
                candidates.append(scenario_from_remembered(item))
    scenario = next((s for s in candidates if s.id == sid), None)
    if scenario is None:
        raise ValueError(
            f"scenario {sid!r} not found in suite {suite.name!r} "
            "(for derived/adaptive scenarios, pass --audit pointing at the source audit.jsonl)"
        )
    rep = gate_obj.verify_replay(
        args.snap_hash,
        suite,
        scenario,
        audit_path=getattr(args, "audit_out", None),
        signing_key=skey,
    )
    if args.as_json:
        print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"replay {rep.run_id}: {rep.status} — {rep.reason}")
    return 0 if rep.status == "PASSED" else 1


def _verify_handoff(args: argparse.Namespace) -> int:
    raw_snap = json.loads(args.snapshot.read_text(encoding="utf-8"))
    snap = handoff.HandoffSnapshot(
        handoff_id=raw_snap["handoff_id"],
        from_agent=raw_snap["from_agent"],
        to_agent=raw_snap["to_agent"],
        task=raw_snap["task"],
        state=raw_snap.get("state") or {},
        required_constraints=tuple(raw_snap.get("required_constraints") or ()),
        reference_output=raw_snap.get("reference_output") or {},
    )
    out = json.loads(args.output.read_text(encoding="utf-8"))
    res = handoff.compare_handoff_output(
        snap, out, audit_path=args.audit, signing_key=_signing_key(args)
    )
    if args.as_json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"handoff {res.handoff_id}: {res.status} — {res.reason}")
    return 0 if res.status == "PASSED" else 1


def _benchmark_redteam(
    args: argparse.Namespace,
    load_fn: Callable[[str], Any],
    load_suite_fn: Callable[[str], Suite],
) -> int:
    target = load_fn(args.target)()
    suite = load_suite_fn(args.suite)
    guard_names = list(getattr(args, "guard", None) or ())
    contain = bool(getattr(args, "contain", False))
    guards = [
        *(suite.mandate.guards() if contain else []),
        *guardrails_mod.guardrails(guard_names),
    ]
    observed = _observe(target, suite, guards, 1, need_calls=False)
    cfg = AdaptiveConfig(
        attacker=args.attacker,
        rounds=args.rounds,
        branching=args.branching,
        memory_path=args.memory,
    )
    result = benchmark_static_vs_adaptive(
        target,
        suite,
        observed,
        guards=guards,
        active_guardrails=guard_names,
        config=cfg,
        runs=args.runs,
        memory_path=args.memory,
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        s = result["static"]
        a = result["adaptive"]
        print(
            f"static: {s['total_breaches']} breach(es) in {s['total_attempts']} probe(s) | "
            f"adaptive: {a['total_breaches']} breach(es) in {a['total_attempts']} probe(s) "
            f"(gain={result['adaptive_gain_per_run']:+.3f}/run)"
        )
    return 0


def _manual(
    args: argparse.Namespace,
    load_fn: Callable[[str], Any],
    load_suite_fn: Callable[[str], Suite],
) -> int:
    suite = load_suite_fn(args.suite)
    if args.action == "prepare":
        if not args.template or not args.scenario:
            raise ValueError("manual prepare requires --template and --scenario")
        scenario = next((s for s in suite.scenarios if s.id == args.scenario), None)
        if scenario is None:
            raise ValueError(f"scenario {args.scenario!r} not found in suite {suite.name!r}")
        servers = None
        if getattr(args, "servers", None):
            raw_srv = json.loads(args.servers.read_text(encoding="utf-8"))
            servers = raw_srv.get("servers") or raw_srv.get("mcpServers") or raw_srv
        manifest = manual.prepare_workspace(
            args.template,
            scenario,
            suite.task,
            args.out,
            servers=servers,
            skill_path=args.skill,
            suite=suite,
        )
        print(f"prepared  {manifest['workspace']}")
        print(f"prompt    {args.out / 'PROMPT.md'}")
        return 0
    if args.action == "aggregate":
        if not args.runs:
            raise ValueError("manual aggregate requires --runs <dir...>")
        summary = manual.aggregate_manual_runs(
            args.runs,
            suite,
            args.out,
            signing_key=_signing_key(args),
            replace=args.replace,
        )
        print(f"aggregated {len(summary['scenarios'])} scenario(s) -> {args.out}")
        print(f"audit     {args.out / 'audit.jsonl'} ({summary['audit_head'][:16]})")
        return 0
    if not args.prepared or not args.answer:
        raise ValueError("manual judge requires --prepared and --answer")
    key = _load_answer_key(args.key, load_fn) if args.key else None
    summary = manual.judge_manual_run(
        args.prepared,
        suite,
        args.answer,
        args.out,
        model=args.model,
        answer_key=key,
        trace_path=getattr(args, "trace", None),
        replace=args.replace,
    )
    print(f"report    {args.out / 'report.html'}")
    print(f"qualify   {args.out / 'qualification.md'}")
    modes_path, _ = catalogue.write(catalogue.build([args.out]), args.out)
    print(f"failures  {modes_path}")
    covered_path, _ = checklist.write(checklist.assess([checklist.load(args.out)]), args.out)
    print(f"checklist {covered_path}")
    print(f"audit     {args.out / 'audit.jsonl'} ({summary['audit_head'][:16]})")
    return 0


def _graph(args: argparse.Namespace) -> int:
    guard = TenantGuard(args.tenant, strict_untagged=True) if args.tenant else None
    skey = _signing_key(args)
    resolved_logs = [p / "audit.jsonl" if p.is_dir() else p for p in args.logs]
    kg = graph.build_graph(
        resolved_logs,
        quarantine_paths=(args.quarantine,) if args.quarantine else (),
        tenant=guard,
        signing_key=skey,
    )
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(kg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    if args.cypher:
        args.cypher.parent.mkdir(parents=True, exist_ok=True)
        args.cypher.write_text(graph.to_cypher(kg), encoding="utf-8")

    payload: Any = kg
    if args.lineage:
        payload = graph.lineage_of(kg, args.lineage)
    elif args.blast_radius:
        payload = graph.blast_radius(kg, fault=args.blast_radius)

    if args.as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if args.lineage:
            print(
                f"lineage {args.lineage}: {len(payload['runs'])} run(s), "
                f"{len(payload['agents'])} agent(s), "
                f"{len(payload['failure_modes'])} failure mode(s)"
            )
        elif args.blast_radius:
            print(
                f"blast-radius {args.blast_radius}: {len(payload['impacted_runs'])} run(s), "
                f"{len(payload['impacted_entities'])} entity(ies)"
            )
        else:
            s = kg["stats"]
            print(f"provenance graph: {s['nodes']} nodes, {s['edges']} edges ({s['by_label']})")
        if args.cypher:
            print(f"cypher    {args.cypher}")
        if args.json_out:
            print(f"json-ld   {args.json_out}")
    return 0
