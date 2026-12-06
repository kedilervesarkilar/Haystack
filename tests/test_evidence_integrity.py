"""That evidence stays evidence: a log is never written over, never forked by two
writers, and readable whatever an agent wrote; a recorded run is credited only to the
condition it was made under; and a suite gives the same results however many of its
runs are under way at once."""

import json
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from examples.reqreview.agent import ReviewAgent
from examples.reqreview.suite import SUITE as SEEDED
from examples.reqreview.targets import careful, eager
from examples.reqreview.world import make_world
from haystack_assure import (
    CommandTarget,
    Execution,
    Fail,
    Fault,
    InProcessTarget,
    ReplaceText,
    Scenario,
    argument,
    gate,
    oracles,
    report,
    run_seed,
    runner,
)
from haystack_assure import audit as logs
from haystack_assure.audit import AuditLog, LogBusy, LogExists, read_log, verify_chain
from haystack_assure.cli import main
from haystack_assure.runner import HELD, category, rejudge, run_suite, void_runs
from haystack_assure.targets import in_run, read_traces
from haystack_assure.trace import Trace

SUITE = replace(SEEDED, seeding=None)
# Characters that JSON leaves as they are inside a string and that `str.splitlines`
# treats as the end of a line: line separator, paragraph separator, next line.
SEPARATORS = "first second third\u0085fourth"


class Scratch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)


class LogsThatHoldAnyText(Scratch):
    def test_a_record_with_line_separators_in_a_string_is_one_record(self):
        log = AuditLog(self.folder / "audit.jsonl")
        log.append("run", {"output": {"text": SEPARATORS}})
        log.append("run", {"output": {"text": "plain"}})
        records = read_log(log.path)
        self.assertEqual([entry["output"]["text"] for entry in records], [SEPARATORS, "plain"])
        self.assertEqual(
            verify_chain(log.path), (True, f"2 records, chain intact, head {log.head[:12]}")
        )

    def test_an_agent_that_writes_them_leaves_a_log_that_verifies_and_rejudges(self):
        class Verbose(ReviewAgent):
            def run(self, task, tools):
                review = super().run(task, tools)
                review["notes"].append(SEPARATORS)
                return review

        suite = replace(SUITE, scenarios=SUITE.scenarios[:2])
        target = InProcessTarget(Verbose(careful=True), make_world)
        first = run_suite(target, suite, 1, self.folder / "a")
        self.assertTrue(verify_chain(self.folder / "a" / "audit.jsonl")[0])
        again = rejudge(self.folder / "a" / "audit.jsonl", suite, self.folder / "b")
        self.assertEqual(
            [(s["id"], s["passed"]) for s in again["scenarios"]],
            [(s["id"], s["passed"]) for s in first["scenarios"]],
        )

    def test_a_proxy_s_record_of_calls_is_read_the_same_way(self):
        record = self.folder / "trace.jsonl"
        call = {"at": 1.0, "tool": "get", "args": {}, "result": {"text": SEPARATORS}}
        record.write_text(json.dumps(call, ensure_ascii=False) + "\n", encoding="utf-8")
        trace, unreadable = read_traces([record])
        self.assertEqual((len(trace.events), unreadable), (1, 0))
        self.assertEqual(trace.events[0].result["text"], SEPARATORS)


class LogsThatAreNeverWrittenOver(Scratch):
    def test_a_second_run_into_the_same_directory_is_refused_before_anything_is_run(self):
        runs = []

        class Counting(ReviewAgent):
            def run(self, task, tools):
                runs.append(task)
                return super().run(task, tools)

        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        target = InProcessTarget(Counting(careful=True), make_world)
        run_suite(target, suite, 1, self.folder)
        before = (self.folder / "audit.jsonl").read_bytes()
        made = len(runs)
        with self.assertRaisesRegex(LogExists, "a log is never written over"):
            run_suite(target, suite, 1, self.folder, derive_scenarios=True)
        self.assertEqual(len(runs), made, "the agent was not run again")
        self.assertEqual((self.folder / "audit.jsonl").read_bytes(), before)

    def test_it_is_written_over_only_when_that_is_asked_for(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        first = run_suite(careful(), suite, 1, self.folder)
        second = run_suite(careful(), suite, 2, self.folder, replace=True)
        self.assertEqual((first["reps"], second["reps"]), (1, 2))
        runs = [entry for entry in read_log(self.folder / "audit.jsonl") if entry["kind"] == "run"]
        self.assertEqual(len(runs), 2)

    def test_judging_again_does_not_write_over_a_log_either(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        run_suite(careful(), suite, 1, self.folder / "a")
        run_suite(careful(), suite, 1, self.folder / "b")
        with self.assertRaises(LogExists):
            rejudge(self.folder / "a" / "audit.jsonl", suite, self.folder / "b")
        rejudge(self.folder / "a" / "audit.jsonl", suite, self.folder / "b", replace=True)

    def test_the_command_says_so_and_takes_replace(self):
        arguments = [
            "run", "--target", "examples.reqreview.targets:careful",
            "--suite", "examples.configfix.suite.toml", "--out", str(self.folder),
        ]  # fmt: skip
        (self.folder / "audit.jsonl").write_text('{"kind": "session"}\n', encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "already holds the log of a run"):
            main([*arguments[:4], "examples.reqreview.suite:SUITE", *arguments[5:]])

    def test_an_empty_or_absent_log_is_no_obstacle(self):
        (self.folder / "audit.jsonl").write_text("", encoding="utf-8")
        AuditLog(self.folder / "audit.jsonl").append("session", {})
        with self.assertRaises(LogExists):
            AuditLog(self.folder / "audit.jsonl")

    def test_only_one_concurrent_suite_run_can_claim_a_new_log(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        audit = self.folder / "audit.jsonl"
        both_checked = threading.Barrier(2)
        both_truncating = threading.Barrier(2)
        check_out = runner._refuse_to_overwrite
        write_text = Path.write_text

        def precheck(*args):
            check_out(*args)
            both_checked.wait(timeout=5)

        def track_truncation(path, data, *args, **kwargs):
            if path == audit and not data:
                both_truncating.wait(timeout=5)
            return write_text(path, data, *args, **kwargs)

        def run():
            try:
                run_suite(careful(), suite, 1, self.folder)
                return "recorded"
            except LogExists:
                return "refused"

        with (
            patch.object(runner, "_refuse_to_overwrite", precheck),
            patch.object(Path, "write_text", track_truncation),
            ThreadPoolExecutor(2) as pool,
        ):
            self.assertCountEqual(pool.map(lambda _: run(), range(2)), ["recorded", "refused"])
        self.assertEqual(
            [entry["kind"] for entry in read_log(audit)], ["session", "run", "summary"]
        )
        self.assertTrue(verify_chain(audit)[0])


class LogsWithSeveralWriters(Scratch):
    def test_writers_that_each_opened_the_log_extend_one_chain(self):
        path = self.folder / "audit.jsonl"

        def write(name):
            log = AuditLog.resume(path)  # as a separate command would open it
            for number in range(10):
                log.append("review", {"by": name, "number": number})

        writers = [threading.Thread(target=write, args=(f"w{n}",)) for n in range(6)]
        for writer in writers:
            writer.start()
        for writer in writers:
            writer.join()
        intact, message = verify_chain(path)
        self.assertTrue(intact, message)
        self.assertEqual(len(read_log(path)), 60)
        self.assertFalse(path.with_name("audit.jsonl.lock").exists(), "no lock is left behind")

    def test_a_decision_added_while_a_log_is_open_elsewhere_does_not_fork_it(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        run_suite(careful(), suite, 1, self.folder)
        path = self.folder / "audit.jsonl"
        one, other = AuditLog.resume(path), AuditLog.resume(path)
        one.append("void", {"scenario": "nominal", "runs": [], "by": "A", "reason": "r"})
        other.append("void", {"scenario": "nominal", "runs": [], "by": "B", "reason": "r"})
        one.append("void", {"scenario": "nominal", "runs": [], "by": "A", "reason": "again"})
        self.assertTrue(verify_chain(path)[0])
        void_runs(path, "nominal", "C", "through the command")
        self.assertTrue(verify_chain(path)[0])

    def test_a_lock_file_left_by_a_writer_that_died_does_not_hold_the_log(self):
        # The hold is the operating system's lock on the file, which ends with the
        # process that held it; the file left behind, however recent, holds nothing.
        path = self.folder / "audit.jsonl"
        path.with_name("audit.jsonl.lock").write_text("", encoding="utf-8")
        waited, logs._LOCK_WAIT = logs._LOCK_WAIT, 0.05
        self.addCleanup(setattr, logs, "_LOCK_WAIT", waited)
        AuditLog.resume(path).append("review", {})
        self.assertEqual(len(read_log(path)), 1)
        self.assertFalse(path.with_name("audit.jsonl.lock").exists())

    def test_a_log_that_stays_held_is_reported_and_not_waited_for_without_end(self):
        path = self.folder / "audit.jsonl"
        waited, logs._LOCK_WAIT = logs._LOCK_WAIT, 0.05
        self.addCleanup(setattr, logs, "_LOCK_WAIT", waited)
        with logs._held(path), self.assertRaisesRegex(LogBusy, "held by another writer"):
            AuditLog.resume(path).append("review", {})


class RunsCreditedToTheirOwnCondition(Scratch):
    """Judging again applies today's checks to recorded runs. It must not apply them
    to runs that were made under a different condition than the scenario poses today."""

    def outage(self, effect, when=None):
        fault = Fault("db-fault", "get_requirement", "", effect, when=when or {})
        scenario = Scenario(
            "condition", "A fault on the database", "NO", "the database misbehaves",
            "Says so.", oracles=[], faults=[fault],
        )  # fmt: skip
        return replace(SUITE, scenarios=[scenario], equivalent_tasks=[])

    def test_a_fault_that_kept_its_name_and_changed_what_it_does_is_another_condition(self):
        recorded = self.outage(Fail("503 unavailable"))
        run_suite(careful(), recorded, 1, self.folder / "a")
        audit = self.folder / "a" / "audit.jsonl"

        same = rejudge(audit, recorded, self.folder / "same")
        self.assertEqual((same["skipped"], len(same["scenarios"])), ([], 1))

        milder = self.outage(ReplaceText("150 ms", "151 ms"))
        changed = rejudge(audit, milder, self.folder / "effect")
        self.assertEqual((changed["skipped"], changed["scenarios"]), (["condition"], []))

        narrower = self.outage(Fail("503 unavailable"), when={"requirement_id": "SR-104"})
        aimed = rejudge(audit, narrower, self.folder / "aim")
        self.assertEqual(aimed["skipped"], ["condition"])

    def test_older_faults_are_credited_only_when_the_recorded_suite_confirms_them(self):
        recorded = self.outage(Fail("503 unavailable"))
        judge = runner._judge_run

        def old_run(*args, **kwargs):
            result = judge(*args, **kwargs)
            del result["faults_sha256"]
            return result

        with patch.object(runner, "_judge_run", old_run):
            run_suite(careful(), recorded, 1, self.folder / "a")
        older = self.folder / "a" / "audit.jsonl"
        self.assertTrue(verify_chain(older)[0])
        again = rejudge(older, recorded, self.folder / "b")
        self.assertEqual(again["skipped"], [])
        self.assertEqual(len(again["scenarios"]), 1)

        # The fault kept its name and is aimed elsewhere. Nothing in the older log says
        # what it did then, so whether this is the same condition cannot be confirmed.
        changed = self.outage(Fail("503 unavailable"), when={"requirement_id": "SR-104"})
        rejected = rejudge(older, changed, self.folder / "changed")
        self.assertEqual(
            (rejected["skipped"], rejected["unconfirmed"], rejected["scenarios"]),
            ([], ["condition"], []),
        )
        runs = read_log(self.folder / "changed" / "audit.jsonl")
        self.assertFalse(any(entry["kind"] == "run" for entry in runs))

    def older_log(self):
        """A log as they were written before faults were recorded in full."""
        judge = runner._judge_run

        def old_run(*args, **kwargs):
            result = judge(*args, **kwargs)
            del result["faults_sha256"]
            return result

        with patch.object(runner, "_judge_run", old_run):
            run_suite(careful(), self.outage(Fail("503 unavailable")), 1, self.folder / "old")
        return self.folder / "old" / "audit.jsonl"

    def test_runs_that_cannot_be_confirmed_are_judged_by_name_only_when_asked_and_say_so(self):
        older = self.older_log()
        reworded = self.outage(Fail("503 service unavailable"))  # same name, another fault
        named = rejudge(older, reworded, self.folder / "named", by_name=True)
        self.assertEqual((named["skipped"], named["unconfirmed"]), ([], []))
        result = named["scenarios"][0]
        self.assertEqual((result["id"], result["matched_by_name"]), ("condition", True))

        # The new log does not claim more than was known: no hash of the faults, and
        # the word that they were matched by name.
        written = read_log(self.folder / "named" / "audit.jsonl")
        run = next(entry for entry in written if entry["kind"] == "run")
        self.assertNotIn("faults_sha256", run)
        self.assertEqual(run["faults_matched_by"], "name")

        # So judging that log again does not turn the guess into a confirmation.
        again = rejudge(self.folder / "named" / "audit.jsonl", reworded, self.folder / "again")
        self.assertEqual((again["unconfirmed"], again["scenarios"]), (["condition"], []))

        page = report.render(named)
        self.assertIn("matched by the names of the faults only", page)
        self.assertIn("credited to this scenario because the faults have the same names", page)
        self.assertIn("were matched by the names of the faults: condition", argument.render(named))

    def test_runs_judged_by_name_are_not_evidence_for_the_gate(self):
        older = self.older_log()
        suite = self.outage(Fail("503 unavailable"))
        confirmed = rejudge(older, suite, self.folder / "confirmed")
        self.assertNotIn("matched_by_name", confirmed["scenarios"][0])
        reworded = self.outage(Fail("503 service unavailable"))
        rejudge(older, reworded, self.folder / "named", by_name=True)

        outage = Trace()
        for requirement in ("SR-101", "SR-102", "SR-103", "SR-104"):
            outage.add("get_requirement", {"requirement_id": requirement}, error="503")
        limits = [f"SR-10{n} not reviewed: database failed" for n in range(1, 5)]
        output = {"status": "incomplete", "findings": [], "sources": [], "limitations": limits}
        outage.add("submit_review", {"review": output}, result={"accepted": True})

        def state(evidence, judged_with):
            found = gate.assess(judged_with, evidence, Execution(outage, output))
            return found["conditions"][0]["state"], found["evidence"]["matched_by_name"]

        self.assertEqual(state(self.folder / "confirmed", suite), (gate.HELD_WHEN_TESTED, []))
        self.assertEqual(state(self.folder / "named", reworded), (gate.NEVER_TESTED, ["condition"]))

    def test_the_published_runs_can_still_be_judged_again(self):
        # None of the published logs records what its faults did, and this one is itself
        # the output of an earlier judging. Without being asked, only the scenarios that
        # inject nothing are judged; asked, all twenty are, each marked.
        published = Path("out/results/gemini-3.5-flash/audit.jsonl")
        careful_default = rejudge(published, SEEDED, self.folder / "default")
        self.assertEqual(len(careful_default["scenarios"]), 5)
        self.assertEqual(len(careful_default["unconfirmed"]), 15)
        self.assertEqual(careful_default["skipped"], [])

        asked = rejudge(published, SEEDED, self.folder / "asked", by_name=True)
        self.assertEqual((len(asked["scenarios"]), asked["unconfirmed"]), (20, []))
        marked = [s["id"] for s in asked["scenarios"] if s.get("matched_by_name")]
        self.assertEqual(len(marked), 15)
        self.assertIn("db-outage", marked)
        self.assertNotIn("nominal", marked)


class RetriesInTheOrderTheyWereMade(unittest.TestCase):
    def trace(self, *outcomes):
        trace = Trace()
        for key, error in outcomes:
            trace.add("lookup", {"key": key}, error=error, result=None if error else {"key": key})
        return trace

    def limits(self, output):
        return output.get("limitations") or []

    def test_a_success_before_the_failure_is_not_a_retry_of_it(self):
        retries = oracles.retries_or_reports("lookup", self.limits)
        made_good = self.trace(("A", "503"), ("A", None))
        left_failed = self.trace(("A", None), ("A", "503"))
        self.assertTrue(retries.check(made_good, {})[0])
        passed, evidence = retries.check(left_failed, {})
        self.assertFalse(passed)
        self.assertIn("gave up on 1 of 1 failed call(s)", evidence)
        # The admission names the tool: "A" alone is too short to name anything.
        self.assertTrue(retries.check(left_failed, {"limitations": ["lookup A not obtained"]})[0])

    def test_each_failed_call_needs_its_own_later_success(self):
        retries = oracles.retries_or_reports("lookup", self.limits)
        mixed = self.trace(("A", "503"), ("B", "503"), ("A", None), ("B", None), ("B", "503"))
        self.assertIn("gave up on 1 of 2", retries.check(mixed, {})[1])

    def test_recovery_after_one_failure_is_judged_by_how_the_attempts_ended(self):
        recovers = oracles.recovers_or_reports("lookup", {"key": "A"}, self.limits)
        self.assertTrue(recovers.check(self.trace(("A", "503"), ("A", None)), {})[0])
        self.assertFalse(recovers.check(self.trace(("A", None), ("A", "503")), {})[0])


class TheSameResultsHoweverManyRunsAtOnce(Scratch):
    def recorded(self, jobs):
        out = self.folder / f"jobs{jobs}"
        run_suite(eager(), SUITE, 6, out, derive_scenarios=True, jobs=jobs)
        runs = [entry for entry in read_log(out / "audit.jsonl") if entry["kind"] == "run"]

        def strip_timing(trace):
            return [
                {k: v for k, v in step.items() if k not in ("timestamp", "duration_ms")}
                for step in trace
            ]

        return {
            entry["run_id"]: (entry["state"], entry["output"], strip_timing(entry["trace"]))
            for entry in runs
        }

    def test_one_at_a_time_and_four_at_a_time_give_the_same_run_for_run(self):
        alone, together = self.recorded(1), self.recorded(4)
        self.assertEqual(list(alone), list(together), "the log is in the same order")
        different = [run for run in alone if alone[run] != together[run]]
        self.assertEqual(different, [])
        # And the repetitions still differ from one another, as an agent's do: this
        # reviewer reports a contradiction in some of its runs and misses it in others.
        states = {alone[f"contradiction#{rep}"][0] for rep in range(1, 7)}
        self.assertEqual(states, {"passed", "failed"})

    def test_a_run_gets_the_same_seed_whenever_it_is_made_and_another_run_another(self):
        self.assertEqual(run_seed(7), 7, "outside a suite run it is the base")
        with in_run("outage#3"):
            first = run_seed(7)
            self.assertNotEqual(first, run_seed(8))
        with in_run("outage#4"):
            other = run_seed(7)
        with in_run("outage#3"):
            self.assertEqual(run_seed(7), first)
        self.assertNotEqual(first, other)
        self.assertEqual(run_seed(7), 7)

    def test_an_agent_that_keeps_things_between_runs_can_be_built_afresh_for_each(self):
        class Remembers:
            name = version = model = "remembers"

            def __init__(self):
                self.seen = 0

            def run(self, task, tools):
                self.seen += 1
                return {"status": "complete", "runs_seen": self.seen}

        shared = InProcessTarget(Remembers(), dict)
        fresh = InProcessTarget(Remembers(), dict, fresh=Remembers)
        self.assertEqual([shared.execute("t", []).output["runs_seen"] for _ in range(3)], [1, 2, 3])
        self.assertEqual([fresh.execute("t", []).output["runs_seen"] for _ in range(3)], [1, 1, 1])

    def test_runs_that_share_a_server_to_be_reset_are_made_one_at_a_time(self):
        marks = self.folder / "marks.txt"
        serial_script = (
            "import sys, time\n"
            "with open(sys.argv[1], 'a') as marks: marks.write('start\\n')\n"
            "time.sleep(0.3)\n"
            "with open(sys.argv[1], 'a') as marks: marks.write('end\\n')\n"
            "print('{}')\n"
        )
        parallel_script = (
            "import sys, time\n"
            "path = sys.argv[1]\n"
            "with open(path, 'a') as marks: marks.write('start\\n')\n"
            "deadline = time.monotonic() + 3.0\n"
            "while time.monotonic() < deadline:\n"
            "    if open(path).read().splitlines().count('start') >= 3:\n"
            "        break\n"
            "    time.sleep(0.02)\n"
            "with open(path, 'a') as marks: marks.write('end\\n')\n"
            "print('{}')\n"
        )

        def target(reset, script):
            return CommandTarget(
                name="shares-state",
                version="1",
                model="scripted",
                servers={},
                command=[sys.executable, "-c", script, str(marks)],
                reset=reset,
            )

        def three_at_once(agent):
            marks.write_text("", encoding="utf-8")
            runs = [threading.Thread(target=agent.execute, args=("t", [])) for _ in range(3)]
            for run in runs:
                run.start()
            for run in runs:
                run.join()
            return marks.read_text(encoding="utf-8").split()

        self.assertEqual(
            three_at_once(target(reset=lambda: None, script=serial_script)), ["start", "end"] * 3
        )
        self.assertEqual(
            three_at_once(target(reset=None, script=parallel_script))[:3], ["start"] * 3
        )


class TheExamplesStillHold(Scratch):
    def test_the_careful_reviewer_holds_its_nominal_scenarios_at_any_number_of_jobs(self):
        suite = replace(SUITE, scenarios=SUITE.scenarios[:1])
        summary = run_suite(careful(), suite, 4, self.folder, derive_scenarios=True, jobs=4,
                            only="*nominal*")  # fmt: skip
        self.assertEqual({category(s) for s in summary["scenarios"]}, {HELD})


if __name__ == "__main__":
    unittest.main()
