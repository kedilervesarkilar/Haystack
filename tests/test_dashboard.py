"""The evidence the dashboard is given: checked against its audit log first."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from examples.reqreview.suite import SUITE
from examples.reqreview.targets import careful, eager
from haystack_assure import Mandate, cards, catalogue, dashboard
from haystack_assure.cli import main
from haystack_assure.confidence import minimum_runs
from haystack_assure.guardrails import GUARDRAILS
from haystack_assure.ifc import benchmark_defense_ladder
from haystack_assure.runner import FAILED, rejudge, run_suite, void_runs
from haystack_assure.scenario import GUIDEWORDS

PLAIN = replace(SUITE, seeding=None)
# What dashboard/src/evidence.ts requires of a run and of a scenario. A bundle that
# lacks one of these is rejected by the dashboard as not being a bundle at all.
RUN_KEYS = {
    "label", "target", "suite", "suiteHash", "auditHead", "generatedAt", "guardrails",
    "contained", "passK", "scenarios", "capabilities",
}  # fmt: skip
SCENARIO_KEYS = {
    "id", "title", "condition", "expected", "guideword", "severity", "status", "ci95",
    "checks", "runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent",
    "outcomes",
}  # fmt: skip


class Exports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.recorded = Path(cls.folder.name) / "careful"
        cls.results = run_suite(careful(), PLAIN, 2, cls.recorded)

    def setUp(self):
        self.out = Path(tempfile.mkdtemp(dir=self.folder.name))

    def bundle(self, *sources):
        dashboard.write(list(sources), self.out / "bundle.json")
        return json.loads((self.out / "bundle.json").read_text(encoding="utf-8"))

    def copy(self):
        return Path(shutil.copytree(self.recorded, self.out / "copy"))


class WhatIsExported(Exports):
    def test_reporting_threshold_survives_export_and_rejudging(self):
        original = self.out / "one-repetition"
        with contextlib.redirect_stdout(io.StringIO()) as messages:
            main(
                [
                    "run",
                    "--target",
                    "examples.reqreview.targets:careful",
                    "--suite",
                    "examples.reqreview.suite:SUITE",
                    "--reps",
                    "1",
                    "--min-runs",
                    "5",
                    "--out",
                    str(original),
                ]
            )
        self.assertIn("Finishing in time: needs human review", messages.getvalue())
        replay = self.out / "rejudged"
        self.assertEqual(rejudge(original / "audit.jsonl", SUITE, replay)["min_runs"], 5)
        for path in (original, replay):
            run = self.bundle(path)["runs"][0]
            self.assertEqual(run["minRuns"], 5)
            self.assertNotIn(cards.TRUSTED, [c["verdict"] for c in run["capabilities"]])
            self.assertTrue(any(c["verdict"] == cards.NEEDS_REVIEW for c in run["capabilities"]))
            self.assertTrue(all(b["supported"] == 0 for b in run["gsn"]["branches"]))
        self.assertEqual(minimum_runs({"command": ["haystack", "run", "--min-runs=5"]}), 5)

    def test_payloads_are_opt_in_and_selectable_by_the_audit_record(self):
        metadata = self.bundle(self.recorded)["runs"][0]["auditTrail"]
        self.assertNotIn("request", metadata["events"][0])
        self.assertNotIn("output", metadata["executions"][0])
        path = self.out / "full.json"
        dashboard.write([self.recorded], path, trace_content=True)
        run = json.loads(path.read_text(encoding="utf-8"))["runs"][0]
        trail = run["auditTrail"]
        self.assertEqual(len(trail["events"]), trail["eventCount"])
        for execution in trail["executions"]:
            steps = [step for step in trail["events"] if step["runId"] == execution["id"]]
            self.assertEqual(len(steps), execution["steps"])
            self.assertEqual(len(execution["hash"]), 64)
            self.assertIn("output", execution)
            self.assertTrue(all("request" in step and "response" in step for step in steps))
        self.assertEqual(len(run["checklist"]), 10)

    def test_a_run_goes_in_with_what_the_dashboard_reads_and_how_far_it_was_checked(self):
        bundle = self.bundle(self.recorded)
        self.assertEqual(bundle["format"], "haystack-dashboard/v1")
        (run,) = bundle["runs"]
        self.assertLessEqual(RUN_KEYS, set(run))
        self.assertLessEqual(SCENARIO_KEYS, set(run["scenarios"][0]))
        self.assertEqual(
            (run["label"], run["verified"], run["voidedSince"]), ("careful", "summary", [])
        )
        self.assertEqual(run["auditHead"], self.results["audit_head"])
        self.assertEqual(len(run["scenarios"]), len(self.results["scenarios"]))
        self.assertEqual(len(run["capabilities"]), len(PLAIN.capabilities))
        self.assertFalse(run["scenarios"][0]["matchedByName"])

    def test_the_same_run_given_twice_is_exported_once(self):
        self.assertEqual(len(self.bundle(self.recorded, self.recorded / "summary.json")["runs"]), 1)

    def test_a_folder_of_runs_gives_all_of_them(self):
        parent = self.out / "runs"
        shutil.copytree(self.recorded, parent / "one")
        run_suite(careful(), PLAIN, 1, parent / "two")
        labels = sorted(run["label"] for run in self.bundle(parent)["runs"])
        self.assertEqual(labels, ["one", "two"])

    def test_the_command_writes_the_bundle_and_says_how_many_runs_it_holds(self):
        arguments = ["dashboard-data", str(self.recorded), "--out", str(self.out / "bundle.json")]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(main(arguments), 0)
        self.assertIn("(1 evidence run(s))", printed.getvalue())

    def test_a_summary_is_never_taken_as_its_own_output(self):
        with self.assertRaisesRegex(ValueError, "is an input summary"):
            dashboard.write([self.recorded], self.recorded / "summary.json")
        with self.assertRaisesRegex(ValueError, "no summary.json found"):
            dashboard.write([self.out], self.out / "bundle.json")


class WhatTheViewsRead(Exports):
    """What the dashboard draws beyond the verdicts: the failure modes, what was injected,
    the root cause of a failure, and the framework's own measurements. Every figure is
    Haystack's; the dashboard computes none of them."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.failing = Path(cls.folder.name) / "eager"
        cls.failed = run_suite(eager(), PLAIN, 2, cls.failing)

    def test_the_failure_modes_are_the_ones_the_catalogue_lists(self):
        for folder in (self.failing, self.recorded):
            (run,) = self.bundle(folder)["runs"]
            listed = catalogue.build([folder]).modes
            self.assertTrue(listed)
            self.assertEqual(
                [
                    (m["check"], m["failed"], m["silent"], m["reproduced"])
                    for m in run["failureModes"]
                ],
                [(m.check, m.failed, m.silent, m.reproduced) for m in listed],
            )
            executions = {execution["id"] for execution in run["auditTrail"]["executions"]}
            for mode, known in zip(run["failureModes"], listed, strict=True):
                self.assertEqual(mode["severity"], known.worst_severity)
                self.assertEqual(len(mode["occurrences"]), len(known.occurrences))
                for occurrence in mode["occurrences"]:
                    self.assertEqual(len(occurrence["runIds"]), occurrence["failed"])
                    self.assertLessEqual(set(occurrence["runIds"]), executions)
        modes = len(self.bundle(self.failing)["runs"][0]["failureModes"])
        self.assertGreater(modes, len(self.bundle(self.recorded)["runs"][0]["failureModes"]))

    def test_a_scenario_says_what_was_injected_and_where_its_failure_began(self):
        (run,) = self.bundle(self.failing)["runs"]
        recorded = {scenario["id"]: scenario for scenario in self.failed["scenarios"]}
        executions = {execution["id"] for execution in run["auditTrail"]["executions"]}
        injected = attributed = 0
        for scenario in run["scenarios"]:
            source = recorded[scenario["id"]]
            self.assertEqual(
                [fault["id"] for fault in scenario["faults"]],
                [fault["id"] for fault in source.get("faults") or ()],
            )
            injected += len(scenario["faults"])
            for fault in scenario["faults"]:
                self.assertTrue(fault["tool"] and fault["description"] and fault["effect"])
            found = (source.get("example_failure") or {}).get("causal")
            if "causal" not in scenario:
                self.assertFalse(found)
                continue
            attributed += 1
            causal = scenario["causal"]
            self.assertEqual(causal["root_cause_kind"], found["root_cause_kind"])
            self.assertEqual(causal["root_step"], found.get("root_step"))
            self.assertEqual(len(causal["chain"]), len(found.get("chain") or ()))
            self.assertEqual(causal["run_id"], source["example_failure"]["run_id"])
            self.assertIn(causal["run_id"], executions)
        self.assertTrue(injected and attributed)

    def test_how_the_run_was_made_is_carried_as_far_as_it_was_recorded(self):
        (run,) = self.bundle(self.failing)["runs"]
        self.assertEqual(run["meta"]["reps"], 2)
        self.assertEqual(run["meta"]["framework"], self.failed["framework"])
        self.assertNotIn("modelCalls", run["meta"])  # a scripted agent calls no model

    def test_the_bundle_carries_the_framework_s_own_names_and_measurements(self):
        bundle = self.bundle(self.recorded)
        self.assertEqual(bundle["guidewords"], [list(pair) for pair in GUIDEWORDS.items()])
        self.assertEqual([g["name"] for g in bundle["guardrails"]], list(GUARDRAILS))
        self.assertTrue(all(g["description"] for g in bundle["guardrails"]))
        ladder = benchmark_defense_ladder()
        lexical, semantic, contained = (
            ladder["tier1_lexical_firewall"],
            ladder["tier2_semantic_firewall"],
            ladder["tier3_ifc_containment"],
        )
        defences = bundle["defences"]
        self.assertEqual(
            [(t["id"], t["hits"], t["total"], t["basis"]) for t in defences["tiers"]],
            [
                ("lexical", lexical["tp"], lexical["malicious"], "blind"),
                ("semantic", semantic["tp"], semantic["malicious"], "development"),
                (
                    "containment",
                    contained["actions_contained"],
                    contained["attacks_total"],
                    "scripted",
                ),
            ],
        )
        self.assertEqual(defences["corpusSha256"], lexical["corpus_sha256"])
        self.assertEqual((defences["attacks"], defences["benign"]), (35, 47))
        self.assertEqual(sum(row["attacks"] for row in defences["categories"]), 35)
        self.assertEqual(sum(row["lexical"] for row in defences["categories"]), lexical["tp"])
        self.assertEqual(sum(row["semantic"] for row in defences["categories"]), semantic["tp"])
        for tier in defences["tiers"]:
            self.assertTrue(tier["caveat"])
            self.assertLessEqual(tier["ci95"][0], tier["hits"] / tier["total"])
            self.assertLessEqual(tier["hits"] / tier["total"], tier["ci95"][1])


class WhatIsRefusedOrLeftOut(Exports):
    def test_a_summary_that_was_changed_is_refused(self):
        changed = self.copy()
        summary = json.loads((changed / "summary.json").read_text(encoding="utf-8"))
        failing = next(s for s in summary["scenarios"] if s["failed"])
        failing.update(failed=0, passed=failing["total"], silent=0)
        (changed / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "summary does not match its recorded hash"):
            self.bundle(changed)
        self.assertFalse((self.out / "bundle.json").exists())

    def test_a_summary_with_no_log_beside_it_or_a_log_that_was_changed_is_refused(self):
        changed = self.copy()
        audit = changed / "audit.jsonl"
        text = audit.read_text(encoding="utf-8")
        audit.write_text(text.replace("SR-101", "SR-901", 1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "the evidence does not verify"):
            self.bundle(changed)
        audit.unlink()
        with self.assertRaisesRegex(ValueError, "the evidence has no audit log"):
            self.bundle(changed)

    def test_one_bad_run_among_good_ones_stops_the_export_and_is_named(self):
        parent = self.out / "runs"
        shutil.copytree(self.recorded, parent / "good")
        shutil.copytree(self.recorded, parent / "bad")
        (parent / "bad" / "audit.jsonl").unlink()
        with self.assertRaisesRegex(ValueError, r"bad.summary\.json"):
            self.bundle(parent)

    def test_runs_that_were_voided_since_are_left_out_and_the_figures_follow(self):
        voided = self.copy()
        failing = next(s["id"] for s in self.results["scenarios"] if s["failed"])
        void_runs(voided / "audit.jsonl", failing, "A. Engineer", "The setup was wrong.")
        (run,) = self.bundle(voided)["runs"]
        self.assertEqual(run["voidedSince"], [failing])
        self.assertNotIn(failing, [scenario["id"] for scenario in run["scenarios"]])
        self.assertEqual(len(run["scenarios"]), len(self.results["scenarios"]) - 1)
        # pass^k is an average over the scenarios; without the failing one it is higher.
        self.assertGreater(run["passK"][0], self.results["pass_k"][0])

    def test_a_capability_does_not_rest_on_a_scenario_voided_since(self):
        # A void after the summary takes the scenario out of the figures, and must keep
        # what it bore on from being trusted: what it showed is not settled.
        (before,) = self.bundle(self.recorded)["runs"]
        candidates = [
            (capability, row)
            for capability in before["capabilities"]
            if capability["verdict"] == cards.TRUSTED
            for row in capability["behaviours"]
            if len(row["scenarios"]) > 1
        ]
        self.assertTrue(candidates, "a capability trusted on more than one scenario")
        capability, row = candidates[0]
        gone = row["scenarios"][0]
        voided = self.copy()
        void_runs(voided / "audit.jsonl", gone, "A. Engineer", "The setup was wrong.")
        (after,) = self.bundle(voided)["runs"]
        self.assertEqual(after["voidedSince"], [gone])
        verdict = next(entry for entry in after["capabilities"] if entry["id"] == capability["id"])
        self.assertEqual(verdict["verdict"], cards.NEEDS_REVIEW)
        self.assertIn(
            f"{row['id']}: scenario {gone!r} was voided and excluded from evidence.",
            verdict["to_check"],
        )


class TheRecount(unittest.TestCase):
    """Figures computed again from the log count the runs that the runner counts."""

    def run_record(self, number, oracle):
        verdict = {"oracle": oracle, "state": FAILED, "evidence": "", "dimension": "process"}
        return {
            "kind": "run", "scenario": "s", "run_id": f"s#{number}", "exercised": False,
            "crash": None, "verdicts": [verdict],
        }  # fmt: skip

    def test_a_run_whose_fault_never_fired_counts_when_it_broke_the_mandate(self):
        # Every check of the mandate, `required:` among them, holds whether or not the
        # condition reached the agent. Other checks count only where it did.
        mandate = Mandate("Review only.", required=("submit_review",), forbidden=("update",))
        ids = dashboard._mandate_ids(mandate.definition())
        self.assertLessEqual({"required:submit_review"}, ids)
        records = [self.run_record(1, "required:submit_review"), self.run_record(2, "grounded:x")]
        scenario = {"id": "s", "oracles": [], "passed": 0, "total": 1}
        found = dashboard._from_log(scenario, records, None, {}, ids)
        self.assertEqual(
            [(check["id"], check["total"]) for check in found["oracles"]],
            [("required:submit_review", 1)],
        )


class ThePublishedRuns(unittest.TestCase):
    def test_every_run_reports_what_its_log_can_verify(self):
        published = sorted(Path("out/results").glob("*/summary.json"))
        with tempfile.TemporaryDirectory() as out:
            count = dashboard.write([Path("out/results")], Path(out) / "bundle.json")
            bundle = json.loads((Path(out) / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(count, len(published))
        self.assertGreater(count, 10)
        expected = {}
        for path in published:
            records = map(
                json.loads, path.with_name("audit.jsonl").read_text(encoding="utf-8").splitlines()
            )
            closing = next(record for record in records if record["kind"] == "summary")
            expected[path.parent.name] = "summary" if closing.get("summary_sha256") else "totals"
        self.assertEqual({run["label"]: run["verified"] for run in bundle["runs"]}, expected)
        self.assertEqual(set(expected.values()), {"summary", "totals"})
        self.assertEqual([run["voidedSince"] for run in bundle["runs"]], [[]] * count)


class CrashedRunsInTheRecount(unittest.TestCase):
    def test_dashboard_from_log_keeps_crashed_runs_failed(self) -> None:
        scenario = {
            "id": "nominal",
            "title": "Nominal",
            "guideword": "NONE",
            "severity": "major",
            "condition": "c",
            "expected": "e",
            "runs": 1,
            "total": 1,
            "passed": 0,
            "failed": 1,
            "unconfirmed": 0,
            "disputed": 0,
            "silent": 0,
            "outcomes": 0,
            "oracles": [],
        }
        records = [
            {
                "kind": "run",
                "run_id": "nominal#1",
                "scenario": "nominal",
                "exercised": False,
                "crash": "RuntimeError: exploded",
                "verdicts": [],
            }
        ]
        recomputed = dashboard._from_log(
            scenario,
            records,
            None,
            decisions={("other#1", "o"): {"verdict": "passed", "by": "x", "reason": "y"}},
        )
        self.assertEqual(recomputed["failed"], 1)
        self.assertEqual(recomputed["passed"], 0)


if __name__ == "__main__":
    unittest.main()
