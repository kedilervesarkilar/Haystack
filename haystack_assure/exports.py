"""Enterprise CI/CD exports: SARIF 2.1.0 and JUnit XML from a Haystack summary."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import __version__
from .runner import FAILING, HELD, IN_DISPUTE, NOT_TESTED, TO_CONFIRM, VARIED, category

_SARIF_LEVEL = {
    "critical": "error",
    "major": "error",
    "minor": "warning",
}


def write_sarif(summary: dict[str, Any], out_dir: Path) -> Path:
    """Write a SARIF 2.1.0 report (`results.sarif`) for GitHub Code Scanning & CI gates."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    target_name = str(summary["target"]["name"])
    suite_name = str(summary["suite"])

    for scenario in summary["scenarios"]:
        kind = category(scenario)
        if kind in (HELD, NOT_TESTED):
            continue
        level = _SARIF_LEVEL.get(scenario["severity"], "warning")
        if kind in (TO_CONFIRM, IN_DISPUTE, VARIED):
            level = "warning"
        for oracle in scenario["oracles"]:
            if oracle["passed"] >= oracle["total"] and kind != VARIED:
                continue
            rule_id = oracle["id"]
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {"text": oracle["description"]},
                    "properties": {
                        "dimension": oracle["dimension"],
                        "inferred": bool(oracle.get("inferred")),
                    },
                }
            example = oracle.get("example") or {}
            evidence = example.get("evidence") or f"scenario state: {kind}"
            silent = f" (silent in {scenario['silent']} run(s))" if scenario.get("silent") else ""
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {
                        "text": (
                            f"[{scenario['guideword']}] {scenario['title']}: "
                            f"{oracle['passed']}/{oracle['total']} passed{silent}. {evidence}"
                        )
                    },
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": scenario["id"],
                                    "fullyQualifiedName": (
                                        f"{target_name}/{suite_name}/{scenario['id']}"
                                    ),
                                    "kind": "scenario",
                                }
                            ]
                        }
                    ],
                    "properties": {
                        "scenario": scenario["id"],
                        "category": kind,
                        "severity": scenario["severity"],
                        "silent": scenario.get("silent", 0),
                        "risks": scenario.get("risks", []),
                        "auditHead": summary.get("audit_head", ""),
                    },
                }
            )
            if kind == VARIED:
                break

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "haystack-assure",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    path = out_dir / "results.sarif"
    path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_junit(summary: dict[str, Any], out_dir: Path) -> Path:
    """Write a JUnit XML report (`junit.xml`) for Jenkins, GitLab CI, and Azure DevOps."""
    scenarios = summary["scenarios"]
    failures = sum(category(s) in (FAILING, IN_DISPUTE) for s in scenarios)
    skipped = sum(category(s) == NOT_TESTED for s in scenarios)
    suite_el = ET.Element(
        "testsuite",
        {
            "name": f"{summary['target']['name']}:{summary['suite']}",
            "tests": str(len(scenarios)),
            "failures": str(failures),
            "skipped": str(skipped),
        },
    )
    for scenario in scenarios:
        kind = category(scenario)
        case = ET.SubElement(
            suite_el,
            "testcase",
            {"classname": scenario["guideword"], "name": scenario["id"]},
        )
        if kind == NOT_TESTED:
            ET.SubElement(case, "skipped", {"message": "fault never reached the agent"})
        elif kind in (FAILING, IN_DISPUTE):
            broken = [
                f"{o['id']}: {(o.get('example') or {}).get('evidence', '')}"
                for o in scenario["oracles"]
                if o["passed"] < o["total"]
            ]
            msg = f"{kind} ({scenario['passed']}/{scenario['total']}, silent={scenario['silent']})"
            failure = ET.SubElement(case, "failure", {"message": msg})
            failure.text = "\n".join(broken) or msg
    tree = ET.ElementTree(suite_el)
    path = out_dir / "junit.xml"
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)
    return path
