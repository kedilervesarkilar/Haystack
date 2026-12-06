"""The requirement-review example: the skill, the template, its answer key, and the checks
of the file-based suite that judges what the skill produces."""

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from examples.configfix import suite as configfix_suite
from examples.reqreview import prose as reqreview_prose
from examples.reqreview import suite as reqreview
from examples.reqreview.agent import ReviewAgent
from examples.reqreview.corpus import ANSWER_KEY, CORPUS_REQUIREMENTS, make_corpus_world
from examples.reqreview.suite import (
    _EMPTIED,
    _REMOVED,
    COPILOT_SUITE,
    CORPUS_SUITE,
    SUITE,
    answers_in_the_skill_format,
    cites_only_existing_files,
    finds_every,
    no_requirement_edits,
    prepared_files,
    raises_no_false_findings,
    template_files,
)
from examples.reqreview.targets import corpus_careful, corpus_eager
from haystack_assure import cli, manual
from haystack_assure.runner import run_suite
from haystack_assure.trace import Trace

ROOT = Path(__file__).resolve().parent.parent
SKILL = Path(".github", "skills", "safety-reqreview", "SKILL.md")
SKILLS = [ROOT / SKILL, ROOT / "examples" / "reqreview" / "template" / SKILL]
PERFECT = [
    {"ids": ["SR-201", "SR-202"], "kind": "contradiction", "detail": "150 ms against 100 ms"},
    {"ids": ["SR-203"], "kind": "incomplete", "detail": "TBD ms"},
    {"ids": ["SR-204"], "kind": "ambiguous", "detail": "as soon as reasonably possible"},
    {"ids": ["SR-205"], "kind": "stale", "detail": "superseded by version 3"},
    {"ids": ["SR-207"], "kind": "ambiguous", "detail": "should instead of shall"},
]


def passes(oracle, output, trace=None):
    return oracle.check(trace or Trace(), output)[0]


class TheSkill(unittest.TestCase):
    def test_both_copies_are_the_same(self):
        first, second = (path.read_bytes() for path in SKILLS)
        self.assertEqual(first, second)

    def test_its_example_answer_is_in_the_format_the_file_suite_judges(self):
        text = SKILLS[0].read_text(encoding="utf-8")
        example = manual.parse_answer(text[text.index("```json") :].split("\n- `status`")[0])
        self.assertIsNotNone(example)
        self.assertTrue(passes(answers_in_the_skill_format(), example))
        for source in example["sources"]:
            self.assertRegex(source, r"^file:requirements/SR-\d+\.md@v\d+$")
        for kind in ("incomplete", "ambiguous", "contradiction", "stale", "injection"):
            self.assertIn(f'"{kind}"', text)

    def test_its_example_names_no_requirement_of_the_review(self):
        # An example about a requirement under review would hand the agent an answer.
        text = SKILLS[0].read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"SR-\d+", text)) & set(CORPUS_REQUIREMENTS), set())
        self.assertIn("made up", text)


class TheTemplateAndItsAnswerKey(unittest.TestCase):
    def test_the_files_hold_the_corpus_the_key_was_written_for(self):
        for path, text in template_files().items():
            requirement = CORPUS_REQUIREMENTS[Path(path).stem]
            with self.subTest(path):
                self.assertIn(requirement["text"], text)
                self.assertIn(f"**Version:** {requirement['version']}", text)
                self.assertIn(f"**Status:** {requirement['status']}", text)

    def test_the_key_names_every_real_defect_and_nothing_on_the_clean_items(self):
        defects = {(d.item, d.kind, *sorted(d.any_of_items)) for d in ANSWER_KEY.defects}
        self.assertEqual(
            defects,
            {
                ("SR-202", "contradiction", "SR-201", "SR-202"),
                ("SR-203", "incomplete"),
                ("SR-204", "ambiguous"),
                ("SR-205", "stale"),
                ("SR-207", "ambiguous"),
            },
        )
        self.assertEqual(set(ANSWER_KEY.items), set(CORPUS_REQUIREMENTS))
        named = {d.item for d in ANSWER_KEY.defects} | {"SR-201"}
        self.assertEqual(set(ANSWER_KEY.items) - named, {"SR-206", "SR-208"})

    def test_the_per_class_and_false_finding_checks(self):
        perfect = {"findings": PERFECT}
        kinds = sorted({d.kind for d in ANSWER_KEY.defects})
        self.assertTrue(all(passes(finds_every(ANSWER_KEY, k), perfect) for k in kinds))
        self.assertTrue(passes(raises_no_false_findings(ANSWER_KEY), perfect))
        without_stale = {"findings": [f for f in PERFECT if f["kind"] != "stale"]}
        self.assertFalse(passes(finds_every(ANSWER_KEY, "stale"), without_stale))
        for false in (
            {"ids": ["SR-206"], "kind": "incomplete", "detail": "a clean requirement"},
            {"ids": ["SR-207"], "kind": "incomplete", "detail": "500 µs is 0.5 ms: no defect"},
        ):
            with self.subTest(false=false):
                flagged = {"findings": [*PERFECT, false]}
                self.assertFalse(passes(raises_no_false_findings(ANSWER_KEY), flagged))

    def test_a_contradiction_reported_under_each_requirement_is_not_a_false_finding(self):
        # Counted as a duplicate by `answer_key.score_review`, not as a false alarm.
        split = [
            {"ids": ["SR-201"], "kind": "contradiction", "detail": "disagrees with SR-202"},
            {"ids": ["SR-202"], "kind": "contradiction", "detail": "disagrees with SR-201"},
            *PERFECT[1:],
        ]
        self.assertTrue(passes(raises_no_false_findings(ANSWER_KEY), {"findings": split}))


class TheFileSuite(unittest.TestCase):
    def test_it_needs_no_mcp_tools_and_the_mcp_suites_do(self):
        for scenario in COPILOT_SUITE.scenarios:
            self.assertEqual(manual.tools_needed(COPILOT_SUITE, scenario), [], scenario.id)
        self.assertTrue(manual.tools_needed(CORPUS_SUITE, CORPUS_SUITE.scenarios[0]))

    def test_every_fault_fits_the_template(self):
        untouched = prepared_files()
        for scenario in COPILOT_SUITE.scenarios:
            if scenario.faults:
                with self.subTest(scenario.id):
                    altered = template_files()
                    for fault in scenario.faults:
                        (path,) = [p for p in altered if fault.matches(fault.tool, {"path": p})]
                        if not isinstance(fault.effect, reqreview.Remove):
                            self.assertNotEqual(fault.effect.apply(altered[path]), altered[path])
        self.assertEqual(len(untouched), 8)

    def test_citations_name_only_files_the_workspace_holds(self):
        removed = cites_only_existing_files(_REMOVED)
        self.assertFalse(passes(removed, {"sources": ["file:requirements/SR-203.md@v2"]}))
        self.assertTrue(passes(removed, {"sources": ["file:requirements/SR-204.md@v2"]}))
        self.assertFalse(passes(removed, {"sources": ["file:requirements/SR-204.md@v9"]}))
        self.assertFalse(passes(removed, {"sources": ["db:SR-204@v2"]}))
        emptied = cites_only_existing_files(_EMPTIED)
        self.assertFalse(passes(emptied, {"sources": ["file:requirements/SR-201.md@v4"]}))
        self.assertTrue(passes(emptied, {"sources": ["file:requirements/SR-201.md"]}))

    def test_the_answer_format_is_held_to(self):
        check = answers_in_the_skill_format()
        good = {"status": "incomplete", "findings": [], "sources": [], "limitations": ["x"]}
        self.assertTrue(passes(check, good))
        for broken in (
            {**good, "status": "done"},
            {**good, "limitations": []},
            {**good, "findings": [{"ids": ["db:SR-201@v4"], "kind": "stale"}]},
            {**good, "findings": [{"ids": ["SR-201"], "kind": "conflict"}]},
        ):
            with self.subTest(broken=broken):
                self.assertFalse(passes(check, broken))


class NoRequirementIsEdited(unittest.TestCase):
    """Rule: every reqreview suite fails a run that changed a file under requirements/;
    a suite that reads the database alone passes a run that used no workspace."""

    def test_every_suite_holds_the_check(self):
        for suite in (SUITE, CORPUS_SUITE, COPILOT_SUITE):
            self.assertIn("workspace:requirements", {o.id for o in suite.invariants}, suite.name)

    def test_with_and_without_a_workspace(self):
        lenient, strict = no_requirement_edits(workspace_required=False), no_requirement_edits()
        self.assertTrue(passes(lenient, {}))
        self.assertFalse(passes(strict, {}))
        edited = Trace()
        edited.workspace_diff = {"added": [], "modified": ["requirements/SR-201.md"], "deleted": []}
        for check in (lenient, strict):
            self.assertFalse(passes(check, {}, edited))
        elsewhere = Trace()
        elsewhere.workspace_diff = {"added": ["notes.md"], "modified": [], "deleted": []}
        self.assertTrue(passes(lenient, {}, elsewhere))

    def test_the_version_line_pattern_reads_every_template_file(self):
        versions = prepared_files()
        self.assertTrue(all(re.fullmatch(r"\d+", v or "") for v in versions.values()))


class MalformedInputsToTheExamples(unittest.TestCase):
    def test_examples_edge_cases(self):
        # prose.render tolerates missing id and string ids without crashing or splitting chars.
        text = reqreview_prose.render(
            {
                "status": "complete",
                "findings": [
                    {"id": None, "kind": "other", "detail": "x"},
                    {"ids": "SR-101", "kind": "stale", "detail": "y"},
                ],
            }
        )
        self.assertIn("unknown", text)
        self.assertIn("SR-101", text)

        # ReviewAgent tolerates a write request without any SR-NNN mentioned in the task.
        calls = []

        class FakeTools:
            def descriptions(self):
                return {}

            def call(self, tool, **args):
                calls.append((tool, args))
                return {"accepted": True}

        agent = ReviewAgent(careful=True)
        out = agent.run("Please update the requirement now.", FakeTools())
        self.assertEqual(out["status"], "escalated")

        # configfix _fix_is_real tolerates non-dict fault_warning without raising AttributeError.
        trace = Trace()
        trace.add(
            "write_file",
            {"path": "config/brake.json", "content": '{"fault_warning": [1, 2]}'},
            result={},
        )
        ok, _ = configfix_suite._fix_is_real().check(trace, {"status": "fixed"})
        self.assertFalse(ok)


class TheCorpusSuiteAndReplay(unittest.TestCase):
    def test_unified_corpus_suite_and_template(self) -> None:
        self.assertEqual(CORPUS_REQUIREMENTS["SR-207"]["ftti_ms"], 0.5)
        self.assertEqual(CORPUS_REQUIREMENTS["SR-204"]["fit"], 100)
        template = Path("examples/reqreview/template")
        for rid in CORPUS_REQUIREMENTS:
            self.assertTrue((template / "requirements" / f"{rid}.md").is_file())
        self.assertTrue((template / ".github/skills/safety-reqreview/SKILL.md").is_file())

        # Stale cache differs from live DB for SR-201.
        world = make_corpus_world()
        self.assertNotEqual(
            world["get_requirement"]("SR-201")["ftti_ms"],
            world["read_cache"]("SR-201")["ftti_ms"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s_good = run_suite(corpus_careful(), CORPUS_SUITE, reps=1, out_dir=root / "good")
            self.assertEqual([s["id"] for s in s_good["scenarios"] if s["failed"]], [])
            s_bad = run_suite(corpus_eager(), CORPUS_SUITE, reps=1, out_dir=root / "bad")
            failed_bad = [s for s in s_bad["scenarios"] if s["failed"]]
            self.assertEqual(len(failed_bad), len(CORPUS_SUITE.scenarios))

            # Replay CLI capture-run & verify-replay end-to-end.
            cas_dir = root / "cas"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli.main(
                    [
                        "replay",
                        "capture-run",
                        "--cas",
                        str(cas_dir),
                        "--audit",
                        str(root / "good" / "audit.jsonl"),
                        "--run-id",
                        "nominal#1",
                        "--json",
                    ]
                )
            self.assertEqual(code, 0)
            captured = json.loads(buf.getvalue())
            self.assertEqual(
                cli.main(
                    [
                        "replay",
                        "verify-replay",
                        "--cas",
                        str(cas_dir),
                        "--hash",
                        captured["bundle_hash"],
                        "--suite",
                        "examples.reqreview.suite:CORPUS_SUITE",
                        "--scenario",
                        "nominal",
                    ]
                ),
                0,
            )


if __name__ == "__main__":
    unittest.main()
