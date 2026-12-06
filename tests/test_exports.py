"""JUnit and SARIF exports: a result that is not settled never shows as a pass."""

import contextlib
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from examples.reqreview.suite import SUITE
from haystack_assure import cli, exports, report
from haystack_assure.runner import run_suite


class JunitOrderAndUnsettledResults(unittest.TestCase):
    def test_exports_junit_xsd_order_to_confirm_skipped_and_sarif_varied(self):
        summary = {
            "suite": "s",
            "suite_sha256": "abc",
            "audit_head": "def",
            "generated_at": "2026-12-04T00:00:00Z",
            "target": {"name": "a", "version": "1", "model": "m"},
            "scenarios": [
                {
                    "id": "s-confirm",
                    "title": "Confirm\x07",
                    "guideword": "LESS",
                    "condition": "c1",
                    "expected": "e1",
                    "severity": "medium",
                    "matched_by_name": True,
                    "runs": 1,
                    "total": 1,
                    "passed": 0,
                    "failed": 0,
                    "unconfirmed": 1,
                    "disputed": 0,
                    "silent": 1,
                    "outcomes": 1,
                    "agreeing": 1,
                    "ci95": [0.0, 0.8],
                    "oracles": [
                        {
                            "id": "o1",
                            "dimension": "d",
                            "description": "desc",
                            "inferred": True,
                            "passed": 0,
                            "disputed": 0,
                            "total": 1,
                            "example": {"run_id": "s-confirm#1", "evidence": "bad\x00ev"},
                        }
                    ],
                },
                {
                    "id": "s-varied",
                    "title": "Varied",
                    "guideword": "NONE",
                    "condition": "c2",
                    "expected": "e2",
                    "severity": "medium",
                    "runs": 2,
                    "total": 2,
                    "passed": 2,
                    "failed": 0,
                    "unconfirmed": 0,
                    "disputed": 0,
                    "silent": 0,
                    "outcomes": 2,
                    "agreeing": 1,
                    "ci95": [0.3, 1.0],
                    "oracles": [
                        {
                            "id": "o2",
                            "dimension": "d",
                            "description": "desc2",
                            "inferred": False,
                            "passed": 2,
                            "disputed": 0,
                            "total": 2,
                            "example": None,
                        }
                    ],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "sub"
            junit_path = exports.write_junit(summary, out_dir)
            root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
            cases = {tc.attrib["name"]: tc for tc in root.findall(".//testcase")}
            # Both TO_CONFIRM and VARIED must be marked <skipped>, never silently green.
            self.assertIsNotNone(cases["s-confirm"].find("skipped"))
            self.assertIsNotNone(cases["s-varied"].find("skipped"))
            # <system-out> must come AFTER <skipped> per JUnit XSD.
            tags = [child.tag for child in list(cases["s-confirm"])]
            self.assertLess(tags.index("skipped"), tags.index("system-out"))

            sarif_path = exports.write_sarif(summary, out_dir)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
            self.assertIn("consistency:varied", rule_ids)
            for res in sarif["runs"][0]["results"]:
                self.assertIn("physicalLocation", res["locations"][0])


class SarifJunitAndProvenance(unittest.TestCase):
    def test_sarif_junit_exports_and_provenance_block(self):
        from examples.reqreview.targets import eager

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            summary = run_suite(eager(), SUITE, 1, out)
            self.assertGreater(summary["provenance"]["deterministic_verdicts"], 0)
            self.assertEqual(summary["provenance"]["human_decided_verdicts"], 0)

            html = report.render(summary)
            self.assertIn("Provenance &amp; human oversight", html)

            sarif_path = exports.write_sarif(summary, out)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

            junit_path = exports.write_junit(summary, out)
            tree = ET.parse(junit_path)
            root = tree.getroot()
            self.assertEqual(root.tag, "testsuite")
            self.assertGreater(int(root.attrib["failures"]), 0)

            # Also verify `compare` notes adaptive runs on the CLI.
            a_summary = {**summary, "adaptive": {"attacker": "a"}}
            b_summary = {**summary, "adaptive": {"attacker": "b"}}
            dir_a, dir_b = out / "ca", out / "cb"
            dir_a.mkdir()
            dir_b.mkdir()
            (dir_a / "summary.json").write_text(json.dumps(a_summary), encoding="utf-8")
            (dir_b / "summary.json").write_text(json.dumps(b_summary), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli.main(["compare", str(dir_a), str(dir_b)])
            self.assertIn("both runs used --adaptive", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
