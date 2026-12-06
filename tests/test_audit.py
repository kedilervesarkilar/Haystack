"""The audit log: its signatures, and the hold one writer has on it."""

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from haystack_assure import audit
from haystack_assure import audit as audit_mod
from haystack_assure import audit as logs
from haystack_assure.audit import (
    SIGNING_KEY_ENV,
    AuditLog,
    LogBusy,
    read_log,
    read_verified_log,
    verify_anchor,
    verify_chain,
    verify_ends_at,
    verify_head_signature,
    write_anchor,
)
from haystack_assure.runner import DISPUTED, FAILED, record_decision, void_runs

KEY = "a-test-key"


class Scratch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "audit.jsonl"
        # No key from the environment of whoever runs the tests.
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(SIGNING_KEY_ENV, None)

    def signed_log(self):
        """A signed log of one run with a verdict that waits for a person."""
        log = AuditLog.resume(self.path, signing_key=KEY)
        log.append("session", {"suite": "a suite"})
        verdict = {"oracle": "grounded", "state": DISPUTED, "evidence": "two views"}
        log.append("run", {"run_id": "nominal#1", "scenario": "nominal", "verdicts": [verdict]})
        return log


class SignaturesReadFromAFile(Scratch):
    """A signature is read from a file that may have been altered: whatever it holds,
    the answer is that it matches or not, never an error."""

    def test_a_signature_that_is_not_ascii_text_is_a_mismatch(self):
        head = "0" * 64
        for signature in ("é" * 64, "\udcff", "", None, 7, ["a"], {"a": 1}):
            with self.subTest(signature=signature):
                self.assertFalse(verify_head_signature(head, signature, KEY))

    def test_a_log_whose_signature_was_replaced_by_other_text_does_not_verify(self):
        self.signed_log()
        records = read_log(self.path)
        records[1]["sig"] = "ü" * 64
        self.path.write_text(
            "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
        )
        intact, message = verify_chain(self.path, signing_key=KEY)
        self.assertFalse(intact)
        self.assertIn("record 2 signature verification failed", message)

    def test_an_anchor_whose_signature_is_not_ascii_does_not_verify(self):
        log = self.signed_log()
        anchor = self.folder / "anchor.json"
        write_anchor(anchor, self.path, log.head, signing_key=KEY)
        self.assertTrue(verify_anchor(self.path, anchor, signing_key=KEY)[0])
        written = json.loads(anchor.read_text(encoding="utf-8"))
        written["sig"] = "ß" * 64
        anchor.write_text(json.dumps(written), encoding="utf-8")
        self.assertEqual(
            verify_anchor(self.path, anchor, signing_key=KEY),
            (False, "anchor signature does not match anchor payload"),
        )


class EveryRecordOfASignedLogIsSigned(Scratch):
    def test_a_record_cannot_be_added_to_a_signed_log_without_its_key(self):
        self.signed_log()
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "is signed, and a record added without its key"):
            AuditLog.resume(self.path).append("void", {"scenario": "nominal"})
        self.assertEqual(self.path.read_bytes(), before, "nothing was added")
        self.assertTrue(verify_chain(self.path, signing_key=KEY)[0])

    def test_the_key_from_the_environment_signs_as_well(self):
        self.signed_log()
        with patch.dict(os.environ, {SIGNING_KEY_ENV: KEY}):
            AuditLog.resume(self.path).append("void", {"scenario": "nominal"})
        self.assertTrue(all("sig" in record for record in read_log(self.path)))
        self.assertTrue(verify_chain(self.path, signing_key=KEY)[0])

    def test_voids_and_decisions_given_the_key_keep_the_log_verifiable(self):
        self.signed_log()
        void_runs(self.path, "nominal", "A. Engineer", "The setup was wrong.", signing_key=KEY)
        record_decision(
            self.path, "nominal#1", "grounded", FAILED, "A. Engineer", "Read it.", signing_key=KEY
        )
        records = read_verified_log(self.path, signing_key=KEY)
        self.assertEqual([record["kind"] for record in records][-2:], ["void", "review"])
        self.assertTrue(all("sig" in record for record in records))
        self.assertTrue(all(record["actor"]["auth"] == "hmac-sha256" for record in records[-2:]))

    def test_an_unsigned_log_stays_open_to_unsigned_records(self):
        AuditLog.resume(self.path).append("review", {})
        AuditLog.resume(self.path).append("review", {})
        self.assertTrue(verify_chain(self.path)[0])

    def test_a_log_signed_only_in_part_is_not_reported_as_signed(self):
        AuditLog.resume(self.path).append("review", {})
        records = read_log(self.path)
        # Added as a writer from before every record of a signed log was signed would
        # have added it: to a log it took to be its own, without reading it again.
        signed = AuditLog.resume(self.path, signing_key=KEY)
        st = self.path.stat()
        signed.head, signed.seq = records[-1]["hash"], 1
        signed._stat = (st.st_size, st.st_mtime_ns)
        signed.append("review", {})
        intact, message = verify_chain(self.path)
        self.assertTrue(intact)
        self.assertIn("only 1 of 2 records signed", message)
        self.assertIn("with the key this log does not verify", message)
        self.assertFalse(verify_chain(self.path, signing_key=KEY)[0])


class OneWriterAtATime(Scratch):
    """The hold on a log is the operating system's lock on a file beside it."""

    def setUp(self):
        super().setUp()
        waited, logs._LOCK_WAIT = logs._LOCK_WAIT, 0.05
        self.addCleanup(setattr, logs, "_LOCK_WAIT", waited)

    @property
    def lock(self):
        return self.path.with_name(self.path.name + ".lock")

    def test_a_held_log_is_reported_busy_however_old_the_hold(self):
        # A hold judged by its age let a second writer in after a time; this one lasts
        # as long as the writer that has it.
        with logs._held(self.path):
            os.utime(self.lock, (0, 0))
            with self.assertRaisesRegex(LogBusy, "held by another writer"):
                AuditLog.resume(self.path).append("review", {})
        AuditLog.resume(self.path).append("review", {})
        self.assertEqual(len(read_log(self.path)), 1)

    def test_a_lock_file_without_a_writer_holds_nothing(self):
        self.lock.write_text("", encoding="utf-8")
        AuditLog.resume(self.path).append("review", {})
        self.assertEqual(len(read_log(self.path)), 1)
        self.assertFalse(self.lock.exists(), "no lock is left behind")

    def test_a_writer_waits_for_the_one_that_holds_the_log(self):
        logs._LOCK_WAIT = 5.0
        release = threading.Event()
        holding = threading.Event()

        def hold():
            with logs._held(self.path):
                holding.set()
                release.wait(5)

        holder = threading.Thread(target=hold)
        holder.start()
        holding.wait(5)
        threading.Timer(0.2, release.set).start()
        AuditLog.resume(self.path).append("review", {})
        holder.join()
        self.assertEqual(len(read_log(self.path)), 1)
        self.assertFalse(self.lock.exists(), "no lock is left behind")


class ALogThatIsNotJson(unittest.TestCase):
    def test_verify_chain_reports_corrupt_json_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "audit.jsonl"
            log.write_text("{not valid json\n", encoding="utf-8")
            intact, message = verify_chain(log)
            self.assertFalse(intact)
            self.assertIn("not valid JSON", message)


class ReservedKeysAndEmptyLogs(unittest.TestCase):
    def test_audit_reserved_keys_int_keys_and_empty_file_verification(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            log = AuditLog(log_path)
            # Attempt to spoof reserved envelope keys and use integer dict keys.
            log.append(
                "session",
                {
                    "hash": "spoof",
                    "prev": "spoof",
                    "kind": "fake",
                    "map": {1: "a", 10: "b", 2: "c"},
                },
            )
            ok, msg = verify_chain(log_path)
            self.assertTrue(ok, msg)

            empty = Path(td) / "empty.jsonl"
            empty.write_text("", encoding="utf-8")
            ok_empty, _ = verify_chain(empty)
            self.assertFalse(ok_empty)

            ok_missing, _ = verify_chain(Path(td) / "missing.jsonl")
            self.assertFalse(ok_missing)

            # verify_ends_at must also verify gate.jsonl endings with release decisions.
            gate_log = Path(td) / "gate.jsonl"
            glog = AuditLog(gate_log)
            rec = glog.append("gate", {"decision": "review"})
            head = rec["hash"]
            glog.append("release", {"gate_record": head, "decision": "released"})
            ok_end, msg_end = verify_ends_at(gate_log, head)
            self.assertTrue(ok_end, msg_end)


class SigningAndAnchors(unittest.TestCase):
    def test_verify_chain_detects_stripped_signatures_and_reports_honestly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            log = audit.AuditLog(log_path, session={"target": {"name": "a"}})
            log.append("run", {"run_id": "s#1"})
            ok_unsigned, msg_unsigned = audit.verify_chain(log_path)
            self.assertTrue(ok_unsigned)
            self.assertNotIn("signed", msg_unsigned)

            # Requiring a signing key must reject an unsigned log (prevents stripping attack).
            ok_req, msg_req = audit.verify_chain(log_path, signing_key="secret")
            self.assertFalse(ok_req)
            self.assertIn("unsigned", msg_req.lower())

            # Signed log reports signed status and rejects tampered actor signatures.
            signed_path = Path(tmp) / "signed.jsonl"
            slog = audit.AuditLog(
                signed_path, session={"target": {"name": "a"}}, signing_key="secret"
            )
            actor = audit.make_actor("Alice", actor_type="human", role="lead", signing_key="secret")
            slog.append("review", {"by": "Alice", "actor": actor})
            ok_signed, msg_signed = audit.verify_chain(signed_path, signing_key="secret")
            self.assertTrue(ok_signed)
            self.assertIn("signed", msg_signed)

            # Tamper actor role and re-hash without re-signing actor -> must fail.
            recs = audit.read_verified_log(signed_path, signing_key="secret")
            recs[1]["actor"]["role"] = "forged-admin"
            body = {k: v for k, v in recs[1].items() if k not in ("hash", "sig")}
            recs[1]["hash"] = audit.digest(body)
            recs[1]["sig"] = audit.sign_head(recs[1]["hash"], "secret")
            signed_path.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
            ok_bad, _ = audit.verify_chain(signed_path, signing_key="secret")
            self.assertFalse(ok_bad)

    def test_signed_anchor_binds_record_count_and_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "audit.jsonl"
            anchor_path = root / "anchor.json"
            log = audit.AuditLog(log_path, session={"target": {"name": "a"}}, signing_key="k1")
            head = log.append("summary", {"ok": True})["hash"]
            audit.write_anchor(anchor_path, log_path, head, signing_key="k1")
            data = json.loads(anchor_path.read_text(encoding="utf-8"))
            self.assertTrue(data["records_signed"])
            self.assertEqual(data["sig_scope"], "anchor")
            self.assertTrue(audit.verify_anchor(log_path, anchor_path, signing_key="k1")[0])

            # Mutating records_signed invalidates the anchor signature.
            data["records_signed"] = False
            anchor_path.write_text(json.dumps(data), encoding="utf-8")
            self.assertFalse(audit.verify_anchor(log_path, anchor_path, signing_key="k1")[0])


class SequenceSignaturesAndAnchors(unittest.TestCase):
    def test_audit_log_seq_gap_hmac_signing_and_external_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "audit.jsonl"
            anchor_path = root / "anchor.json"
            log = audit_mod.AuditLog(log_path, session={"target": {"name": "a"}})
            rec1 = log.append("run", {"run_id": "s#1", "scenario": "s"})
            rec2 = log.append("summary", {"results": []})
            self.assertEqual(rec1["seq"], 2)
            self.assertEqual(rec2["seq"], 3)

            sig = audit_mod.sign_head(rec2["hash"], "secret-hmac-key")
            self.assertTrue(audit_mod.verify_head_signature(rec2["hash"], sig, "secret-hmac-key"))
            self.assertFalse(audit_mod.verify_head_signature(rec2["hash"], sig, "wrong-key"))

            audit_mod.write_anchor(
                anchor_path, log_path, rec2["hash"], signing_key="secret-hmac-key"
            )
            ok, _ = audit_mod.verify_anchor(log_path, anchor_path, signing_key="secret-hmac-key")
            self.assertTrue(ok)
            ok_wrong, _ = audit_mod.verify_anchor(log_path, anchor_path, signing_key="bad-key")
            self.assertFalse(ok_wrong)

            # Truncating the last line is caught by the external anchor.
            lines = log_path.read_text(encoding="utf-8").splitlines()
            log_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            ok_trunc, msg = audit_mod.verify_anchor(
                log_path, anchor_path, signing_key="secret-hmac-key"
            )
            self.assertFalse(ok_trunc)
            self.assertRegex(msg.lower(), r"truncat|removed|replaced|ended at")

    def test_audit_log_detects_seq_gap_even_with_rehashed_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            log = audit_mod.AuditLog(log_path, session={"target": {"name": "a"}})
            log.append("run", {"run_id": "s#1"})
            records = audit_mod.read_verified_log(log_path)
            # Forge a valid hash chain with a seq jump (0 -> 3).
            records[1]["seq"] = 3
            prev = records[0]["hash"]
            body = {k: v for k, v in records[1].items() if k != "hash"}
            body["prev"] = prev
            records[1] = {**body, "hash": audit_mod.digest(body)}
            log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "sequence gap"):
                audit_mod.read_verified_log(log_path)


if __name__ == "__main__":
    unittest.main()
