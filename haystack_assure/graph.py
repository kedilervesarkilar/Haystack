"""Provenance knowledge graph compiler: JSON-LD and Neo4j Cypher export from verified logs.

Maps Haystack's tamper-evident `audit.jsonl`, `quarantine.jsonl`, and `gate.jsonl` onto the
Semvec Neo4j provenance graph schema:

  Nodes: (:Agent), (:Run), (:Entity), (:Tool), (:DriftEvent), (:QuarantineItem),
         (:HumanDecision), (:FailureMode)
  Edges:
    (:Agent)-[:EXECUTED]->(:Run)
    (:Run)-[:INVESTIGATED {step, timestamp, duration_ms, llm_call, role, faults, error}]->(:Entity)
    (:Run)-[:CALLED {step, duration_ms, error}]->(:Tool)
    (:Run)-[:SHORT_CIRCUITED {origin_run_id, similarity}]->(:Run)
    (:Run)-[:EXHIBITED {oracle, dimension, silent}]->(:FailureMode)
    (:Run)-[:DRIFTED {kind, severity}]->(:DriftEvent)
    (:QuarantineItem)-[:DECIDED_BY]->(:HumanDecision)
    (:Run)-[:REVIEWED_BY]->(:HumanDecision)

Includes zero-dependency multi-hop graph queries (`lineage_of`, `blast_radius`) alongside
Neo4j Cypher and JSON-LD exporters.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .audit import read_verified_log
from .query import _extract_entities
from .short_circuit import detect_short_circuits
from .tenant import TenantGuard


def _cypher_str(value: Any) -> str:
    return json.dumps("" if value is None else str(value), ensure_ascii=False)


def _cypher_props(props: Mapping[str, Any]) -> str:
    items = []
    for k, v in props.items():
        if v is None:
            continue
        if isinstance(v, bool):
            lit = "true" if v else "false"
        elif isinstance(v, (int, float)):
            lit = repr(v)
        elif isinstance(v, list):
            lit = "[" + ", ".join(_cypher_str(x) for x in v) + "]"
        else:
            lit = _cypher_str(v)
        items.append(f"{k}: {lit}")
    return "{" + ", ".join(items) + "}"


def build_graph(
    audit_paths: Sequence[Path],
    *,
    quarantine_paths: Sequence[Path] = (),
    tenant: TenantGuard | None = None,
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Compile verified audit and quarantine logs into a deterministic provenance graph."""
    nodes: dict[tuple[str, str], dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(label: str, node_id: str, **props: Any) -> str:
        key = (label, node_id)
        if key not in nodes:
            nodes[key] = {
                "label": label,
                "id": node_id,
                **{k: v for k, v in props.items() if v is not None},
            }
        else:
            for k, v in props.items():
                if v is not None and k not in nodes[key]:
                    nodes[key][k] = v
        return node_id

    def add_edge(
        src_label: str,
        src_id: str,
        rel: str,
        dst_label: str,
        dst_id: str,
        **props: Any,
    ) -> None:
        edges.append(
            {
                "from_label": src_label,
                "from_id": src_id,
                "type": rel,
                "to_label": dst_label,
                "to_id": dst_id,
                "props": {k: v for k, v in props.items() if v is not None},
            }
        )

    for path in audit_paths:
        records = read_verified_log(path, signing_key=signing_key)
        session = next((r for r in records if r.get("kind") == "session"), {})
        session_tenant = session.get("tenant_id")
        if tenant is not None:
            tagged = [
                {
                    **r,
                    "tenant_id": (
                        r.get("tenant_id") if r.get("tenant_id") is not None else session_tenant
                    ),
                }
                if (r.get("tenant_id") is not None or session_tenant is not None)
                else r
                for r in records
            ]
            records = tenant.filter_records(tagged)

        target = session.get("target") or {}
        agent_name = str(target.get("name") or "agent")
        agent_id = f"{agent_name}@{target.get('version') or '?'}:{target.get('model') or '?'}"
        add_node(
            "Agent",
            agent_id,
            name=agent_name,
            version=target.get("version"),
            model=target.get("model"),
            tenant_id=session_tenant,
        )

        short_circuits = {
            sc["run_id"]: sc for sc in detect_short_circuits(records) if sc.get("run_id")
        }

        for rec in records:
            kind = rec.get("kind")
            rec_hash = str(rec.get("hash") or "")
            if kind == "run":
                run_id = f"{path.parent.name}:{rec.get('run_id')}"
                add_node(
                    "Run",
                    run_id,
                    run_id=rec.get("run_id"),
                    scenario=rec.get("scenario"),
                    state=rec.get("state"),
                    passed=bool(rec.get("passed")),
                    silent=bool(rec.get("silent")),
                    crash=rec.get("crash"),
                    audit_hash=rec_hash,
                    at=rec.get("at"),
                    log=str(path),
                    tenant_id=rec.get("tenant_id") or session_tenant,
                )
                add_edge("Agent", agent_id, "EXECUTED", "Run", run_id, at=rec.get("at"))

                for ev in rec.get("trace") or ():
                    if not isinstance(ev, Mapping):
                        continue
                    tool_name = str(ev.get("tool") or "")
                    add_node("Tool", tool_name)
                    add_edge(
                        "Run",
                        run_id,
                        "CALLED",
                        "Tool",
                        tool_name,
                        step=ev.get("seq"),
                        timestamp=ev.get("timestamp"),
                        duration_ms=ev.get("duration_ms"),
                        llm_call=bool(ev.get("llm_call", False)),
                        role=ev.get("agent_role") or "agent",
                        error=ev.get("error"),
                        faults=list(ev.get("faults") or []),
                    )
                    for entity in _extract_entities(
                        tool_name, ev.get("args") or {}, ev.get("result")
                    ):
                        add_node("Entity", entity)
                        add_edge(
                            "Run",
                            run_id,
                            "INVESTIGATED",
                            "Entity",
                            entity,
                            tool=tool_name,
                            step=ev.get("seq"),
                            timestamp=ev.get("timestamp"),
                            duration_ms=ev.get("duration_ms"),
                            llm_call=bool(ev.get("llm_call", False)),
                            role=ev.get("agent_role") or "agent",
                            error=ev.get("error"),
                            faults=list(ev.get("faults") or []),
                        )

                for v in rec.get("verdicts") or ():
                    if isinstance(v, Mapping) and v.get("state") == "failed":
                        fm_id = str(v.get("oracle") or "unknown")
                        add_node("FailureMode", fm_id, dimension=v.get("dimension"))
                        add_edge(
                            "Run",
                            run_id,
                            "EXHIBITED",
                            "FailureMode",
                            fm_id,
                            silent=bool(rec.get("silent")),
                            evidence=str(v.get("evidence") or "")[:200],
                        )

                sc = short_circuits.get(str(rec.get("run_id") or ""))
                if sc and sc.get("origin_run_id"):
                    origin_id = f"{path.parent.name}:{sc['origin_run_id']}"
                    add_node("Run", origin_id, run_id=sc["origin_run_id"])
                    add_edge(
                        "Run",
                        run_id,
                        "SHORT_CIRCUITED",
                        "Run",
                        origin_id,
                        reason=sc.get("reason"),
                        similarity=sc.get("task_similarity"),
                    )

            elif kind == "drift":
                drift_id = f"drift:{rec_hash[:12]}"
                add_node(
                    "DriftEvent",
                    drift_id,
                    drift_kind=rec.get("drift_kind") or rec.get("kind"),
                    severity=rec.get("severity"),
                    detail=rec.get("detail") or rec.get("reason"),
                    at=rec.get("at"),
                    audit_hash=rec_hash,
                )
                entity = rec.get("entity")
                if entity:
                    add_node("Entity", str(entity))
                    add_edge("DriftEvent", drift_id, "ON_ENTITY", "Entity", str(entity))
                if rec.get("run_id"):
                    run_id = f"{path.parent.name}:{rec['run_id']}"
                    add_node("Run", run_id, run_id=rec["run_id"])
                    add_edge("Run", run_id, "DRIFTED", "DriftEvent", drift_id)

            elif kind in ("review", "void", "release"):
                dec_id = f"{kind}:{rec_hash[:12]}"
                add_node(
                    "HumanDecision",
                    dec_id,
                    kind=kind,
                    by=rec.get("by"),
                    decision=rec.get("verdict") or rec.get("decision") or kind,
                    reason=rec.get("reason"),
                    at=rec.get("at"),
                    audit_hash=rec_hash,
                )
                if rec.get("run_id"):
                    run_id = f"{path.parent.name}:{rec['run_id']}"
                    add_node("Run", run_id, run_id=rec["run_id"])
                    add_edge("Run", run_id, "DECIDED_BY", "HumanDecision", dec_id)

    for qpath in quarantine_paths:
        if not qpath.is_file():
            continue
        qrecs = read_verified_log(qpath, signing_key=signing_key)
        if tenant is not None:
            qrecs = tenant.filter_records(qrecs)
        for rec in qrecs:
            kind = rec.get("kind")
            qid = str(rec.get("quarantine_id") or "")
            if kind == "quarantine" and qid:
                verdict = rec.get("verdict") or {}
                add_node(
                    "QuarantineItem",
                    qid,
                    source=rec.get("source"),
                    entity=rec.get("entity"),
                    score=verdict.get("score"),
                    payload_sha256=rec.get("payload_sha256"),
                    at=rec.get("at"),
                )
                if rec.get("entity"):
                    add_node("Entity", str(rec["entity"]))
                    add_edge("QuarantineItem", qid, "FROM_ENTITY", "Entity", str(rec["entity"]))
            elif kind == "quarantine_release" and qid:
                dec_id = f"qdec:{str(rec.get('hash') or '')[:12]}"
                add_node(
                    "HumanDecision",
                    dec_id,
                    kind=kind,
                    by=rec.get("by"),
                    decision=rec.get("decision"),
                    reason=rec.get("reason"),
                    at=rec.get("at"),
                )
                add_node("QuarantineItem", qid)
                add_edge("QuarantineItem", qid, "DECIDED_BY", "HumanDecision", dec_id)

    node_list = sorted(nodes.values(), key=lambda n: (n["label"], n["id"]))
    counts_by_label: dict[str, int] = {}
    for n in node_list:
        counts_by_label[n["label"]] = counts_by_label.get(n["label"], 0) + 1
    counts_by_edge: dict[str, int] = {}
    for e in edges:
        counts_by_edge[e["type"]] = counts_by_edge.get(e["type"], 0) + 1

    return {
        "@context": {
            "haystack": "https://haystack-assure.dev/schema/v1#",
            "semvec": "https://semvec.io/schema/provenance#",
        },
        "nodes": node_list,
        "edges": edges,
        "stats": {
            "nodes": len(node_list),
            "edges": len(edges),
            "by_label": counts_by_label,
            "by_edge": counts_by_edge,
        },
    }


def to_cypher(graph: Mapping[str, Any]) -> str:
    """Render a compiled provenance graph as idempotent Neo4j Cypher MERGE statements."""
    lines = [
        "// Haystack Provenance Graph (Semvec / Neo4j compatible)",
        f"// Nodes: {graph['stats']['nodes']}, Edges: {graph['stats']['edges']}",
        "",
    ]
    for node in graph["nodes"]:
        label = node["label"]
        node_id = node["id"]
        extra = {k: v for k, v in node.items() if k not in ("label", "id")}
        stmt = f"MERGE (n:{label} {{id: {_cypher_str(node_id)}}})"
        if extra:
            stmt += f" SET n += {_cypher_props(extra)}"
        lines.append(stmt + ";")
    lines.append("")
    for edge in graph["edges"]:
        props = _cypher_props(edge["props"]) if edge.get("props") else ""
        rel_clause = f"[:{edge['type']} {props}]" if props else f"[:{edge['type']}]"
        lines.append(
            f"MATCH (a:{edge['from_label']} {{id: {_cypher_str(edge['from_id'])}}}), "
            f"(b:{edge['to_label']} {{id: {_cypher_str(edge['to_id'])}}}) "
            f"MERGE (a)-{rel_clause}->(b);"
        )
    return "\n".join(lines) + "\n"


def lineage_of(graph: Mapping[str, Any], entity_id: str) -> dict[str, Any]:
    """Multi-hop provenance query: every run, agent, failure, drift, and human decision
    connected to `entity_id`."""
    needle = entity_id.strip().lower()
    matching_entities = {
        n["id"]
        for n in graph["nodes"]
        if n["label"] == "Entity" and (n["id"].lower() == needle or needle in n["id"].lower())
    }
    runs: set[str] = set()
    touchpoints: list[dict[str, Any]] = []
    quarantines: set[str] = set()
    drifts: set[str] = set()
    for e in graph["edges"]:
        if e["type"] == "INVESTIGATED" and e["to_id"] in matching_entities:
            runs.add(e["from_id"])
            touchpoints.append({"run": e["from_id"], "entity": e["to_id"], **e["props"]})
        elif e["type"] == "FROM_ENTITY" and e["to_id"] in matching_entities:
            quarantines.add(e["from_id"])
        elif e["type"] == "ON_ENTITY" and e["to_id"] in matching_entities:
            drifts.add(e["from_id"])

    agents: set[str] = set()
    failures: list[dict[str, Any]] = []
    decisions: set[str] = set()
    for e in graph["edges"]:
        if e["type"] == "EXECUTED" and e["to_id"] in runs:
            agents.add(e["from_id"])
        elif e["type"] == "EXHIBITED" and e["from_id"] in runs:
            failures.append({"run": e["from_id"], "failure_mode": e["to_id"], **e["props"]})
        elif e["type"] == "DRIFTED" and e["from_id"] in runs:
            drifts.add(e["to_id"])
        elif e["type"] == "DECIDED_BY" and (e["from_id"] in runs or e["from_id"] in quarantines):
            decisions.add(e["to_id"])

    return {
        "query": entity_id,
        "entities": sorted(matching_entities),
        "agents": sorted(agents),
        "runs": sorted(runs),
        "touchpoints": touchpoints,
        "failure_modes": failures,
        "drift_events": sorted(drifts),
        "quarantine_items": sorted(quarantines),
        "human_decisions": sorted(decisions),
    }


def blast_radius(
    graph: Mapping[str, Any], *, fault: str | None = None, agent: str | None = None
) -> dict[str, Any]:
    """Identify every entity and run impacted by a specific `fault` or `agent`."""
    impacted_runs: set[str] = set()
    impacted_entities: set[str] = set()
    silent_runs: set[str] = set()
    run_nodes = {n["id"]: n for n in graph["nodes"] if n["label"] == "Run"}

    if agent:
        low = agent.lower()
        for e in graph["edges"]:
            if e["type"] == "EXECUTED" and low in e["from_id"].lower():
                impacted_runs.add(e["to_id"])

    for e in graph["edges"]:
        if e["type"] == "INVESTIGATED":
            faults = [str(f) for f in (e["props"].get("faults") or ())]
            if fault and any(fault.lower() in f.lower() for f in faults):
                impacted_runs.add(e["from_id"])
                impacted_entities.add(e["to_id"])
            elif e["from_id"] in impacted_runs:
                impacted_entities.add(e["to_id"])

    for r in impacted_runs:
        if run_nodes.get(r, {}).get("silent"):
            silent_runs.add(r)

    return {
        "fault": fault,
        "agent": agent,
        "impacted_runs": sorted(impacted_runs),
        "silent_runs": sorted(silent_runs),
        "impacted_entities": sorted(impacted_entities),
    }
