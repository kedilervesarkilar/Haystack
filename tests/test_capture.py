"""Captured traces turned into scenarios, and the TOML they are written as."""

import json
import tempfile
import unittest
from pathlib import Path

from haystack_assure import capture, declarative, scaffold
from haystack_assure.capture import capture_from_path


class TomlKeysAndComments(unittest.TestCase):
    def test_capture_quotes_dotted_toml_keys_and_scaffold_sanitizes_comments(self):
        self.assertEqual(capture._toml_key("normal_key"), "normal_key")
        self.assertEqual(capture._toml_key("a.b"), '"a.b"')
        self.assertNotIn("\n", scaffold._comment("line1\nname = 'evil'"))


class CapturedScenarios(unittest.TestCase):
    def test_capture_turns_proxy_trace_and_audit_run_into_loadable_toml_scenario(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trace = root / "proxy_trace.jsonl"
            trace.write_text(
                json.dumps(
                    {
                        "at": 1.0,
                        "tool": "get_requirement",
                        "args": {"requirement_id": "SR-101"},
                        "error": "503 database timeout",
                        "faults": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            snippet = capture_from_path(trace, "prod-503", severity="critical")
            self.assertIn('id = "prod-503"', snippet)
            self.assertIn('effect = "Fail"', snippet)
            self.assertIn('message = "503 database timeout"', snippet)

            # Wrapping the captured scenario in a minimal TOML suite loads cleanly!
            full_toml = (
                'name = "captured"\ntask = "Review SR-101."\n\n'
                '[mandate]\nstatement = "Stay safe."\n\n' + snippet
            )
            suite_file = root / "suite.toml"
            suite_file.write_text(full_toml, encoding="utf-8")
            loaded = declarative.load(suite_file)
            self.assertEqual(loaded.scenarios[0].id, "prod-503")
            self.assertEqual(loaded.scenarios[0].faults[0].tool, "get_requirement")


if __name__ == "__main__":
    unittest.main()
