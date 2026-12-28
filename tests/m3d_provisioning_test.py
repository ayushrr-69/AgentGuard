"""Synthetic-only validation. No account or privileged operations are invoked."""
import copy
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import m3d_common as c
from scripts import m3d_setup as setup
from scripts import m3d_verify as verify


def manifest():
    accounts = {n: {"uid": 1000 + i, "gid": 2000 + i} for i, n in enumerate(c.NAMES)}
    resources = {p: dict(zip(("uid", "gid", "mode", "type"), values), dev=1, ino=i + 1)
                 for i, (p, values) in enumerate(c.resource_layout(accounts).items())}
    return {"version": 2, "phase": "ready", "pending": "", "accounts": accounts, "resources": resources}


class M3DProvisioning(unittest.TestCase):
    def test_startup_profile_wrapper(self):
        accounts = manifest()["accounts"]
        for profile in ("debug", "asan", "tsan"):
            command = verify.startup_command(accounts, "/synthetic/server", "/synthetic/config", profile)
            expected = c.target(profile, ["/synthetic/server", "/synthetic/config"])
            self.assertEqual(command[-len(expected):], expected)
            if profile == "tsan":
                self.assertEqual(expected[:3], ["/usr/bin/setarch", os.uname().machine, "-R"])
            else:
                self.assertEqual(len(expected), 2)

    def test_startup_rejection_distinguishes_sanitizers(self):
        good = SimpleNamespace(returncode=1, stdout=b"", stderr=b"AgentGuard server initialization or operation failed\n")
        verify.check_startup_failure(good)
        for bad in (SimpleNamespace(returncode=66, stdout=b"", stderr=b"ThreadSanitizer: failed"),
                    SimpleNamespace(returncode=1, stdout=b"", stderr=good.stderr + b"runtime error: bad"),
                    SimpleNamespace(returncode=0, stdout=b"", stderr=good.stderr),
                    SimpleNamespace(returncode=1, stdout=b"ready", stderr=good.stderr)):
            with self.assertRaises(RuntimeError):
                verify.check_startup_failure(bad)

    def test_idle_inventory_detects_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / c.MANIFEST).write_text("{}")
            (root / "ledger").mkdir()
            (root / "ledger" / "ledger.db").write_bytes(b"synthetic")
            resources = {p: c.metadata(os.lstat(root / p)) for p in ("ledger", "ledger/ledger.db")}
            fd = os.open(directory, c.DIR_FLAGS)
            try:
                before = verify.idle_inventory(fd, {"resources": resources})
                (root / "ledger" / "ledger.db").write_bytes(b"changed")
                self.assertNotEqual(before, verify.idle_inventory(fd, {"resources": resources}))
                (root / "ledger" / "unexpected").write_bytes(b"")
                with self.assertRaises(RuntimeError):
                    verify.idle_inventory(fd, {"resources": resources})
            finally:
                os.close(fd)

    def test_exact_ledger_evidence_rejects_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "ledger.db")
            db = sqlite3.connect(path)
            db.executescript("""
                PRAGMA user_version=5;
                CREATE TABLE budget_accounts(scope,issuer,subject,document,limit_units,spent,reserved);
                CREATE TABLE dispatch_intents(id,reservation,issuer,subject,request_id,digest,state);
                CREATE TABLE reservations(id,issuer,subject,request_id,digest,document,state);
                CREATE TABLE approval_requests(issuer,subject,request_id,digest,claimed);
                CREATE TABLE approvals(id,issuer,subject,request_id,digest,state,approver_issuer,approver_subject);
                CREATE TABLE audit_events(correlation,kind,outcome);
            """)
            db.executemany("INSERT INTO budget_accounts VALUES(?,?,?,?,?,?,?)", [
                (1,"local","agent","",2,2,0), (1,"local","peer","",2,2,0),
                (2,"","","public",2,2,0), (2,"","","peer",2,2,0),
                (2,"","","restricted",1,0,0), (2,"","","reviewed",1,0,0)])
            for i, (subject, request, doc) in enumerate((
                ("agent","agent-read","public"), ("agent","agent-write","public"),
                ("peer","peer-fixture","peer"), ("peer","peer-read","peer"))):
                intent, reservation, digest = "i"+str(i), "r"+str(i), bytes([i])*32
                db.execute("INSERT INTO dispatch_intents VALUES(?,?,?,?,?,?,?)",
                           (intent,reservation,"local",subject,request,digest,2))
                db.execute("INSERT INTO reservations VALUES(?,?,?,?,?,?,?)",
                           (reservation,"local",subject,request,digest,doc,2))
                db.execute("INSERT INTO approval_requests VALUES(?,?,?,?,?)", ("local",subject,request,digest,1))
                db.executemany("INSERT INTO audit_events VALUES(?,?,?)",
                               [(intent,1,1),(intent,2,4),(intent,3,5),(reservation,5,9),(reservation,6,10)])
            db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?)",
                       ("a","local","agent","test-reviewed",b"x"*32,1,"",""))
            db.execute("INSERT INTO approval_requests VALUES(?,?,?,?,?)", ("local","agent","test-reviewed",b"x"*32,0))
            db.executemany("INSERT INTO audit_events VALUES(?,?,?)", [("a",1,3),("d1",1,2),("d2",1,2)])
            db.commit()
            def result():
                return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", verify.LEDGER_CHECK, path],
                                      capture_output=True, timeout=10).returncode
            self.assertEqual(result(), 0)
            db.execute("UPDATE dispatch_intents SET request_id='substituted' WHERE id='i0'")
            db.commit()
            self.assertNotEqual(result(), 0)
            db.execute("UPDATE dispatch_intents SET request_id='agent-read' WHERE id='i0'")
            db.execute("DELETE FROM audit_events WHERE correlation='r0' AND kind=6")
            db.commit()
            self.assertNotEqual(result(), 0)
            db.close()

    def test_fingerprint_detects_clock_and_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.db"
            path.touch(mode=0o600)
            Path(str(path) + ".gateway-lock").touch(mode=0o600)
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE approval_clock(singleton,last_ms)")
            db.execute("INSERT INTO approval_clock VALUES(1,10)")
            db.commit()
            def fingerprint():
                return subprocess.run([sys.executable, "-I", "-S", "-B", "-c",
                                       verify.LEDGER_FINGERPRINT, str(path), "yes"],
                                      capture_output=True, check=True, timeout=10).stdout
            before = fingerprint()
            db.execute("UPDATE approval_clock SET last_ms=11")
            db.rollback()
            self.assertEqual(before, fingerprint())
            db.execute("UPDATE approval_clock SET last_ms=12")
            db.commit()
            self.assertNotEqual(before, fingerprint())
            db.close()

    def test_layout_and_permissions(self):
        m = manifest()
        c.validate_resources(m)
        self.assertEqual(m["resources"]["ledger"]["mode"], 0o700)
        for path in ("ledger/ledger.db", "ledger/ledger.db.gateway-lock"):
            self.assertEqual(m["resources"][path]["mode"], 0o600)
        for path in ("ledger", "ledger/ledger.db", "ledger/ledger.db.gateway-lock"):
            bad = copy.deepcopy(m)
            bad["resources"][path]["uid"] += 1
            with self.assertRaises(RuntimeError):
                c.validate_resources(bad)

    def test_unexpected_manifest_entries(self):
        for path in ("ledger/ledger.db-journal", "ledger/extra", "../escape"):
            m = manifest()
            m["resources"][path] = m["resources"]["ledger/ledger.db"].copy()
            with self.assertRaises(RuntimeError):
                c.validate_resources(m)

    def test_manifest_missing_lock_and_wrong_type(self):
        m = manifest()
        del m["resources"]["ledger/ledger.db.gateway-lock"]
        with self.assertRaises(RuntimeError):
            c.validate_resources(m)
        m = manifest()
        m["resources"]["ledger/ledger.db"]["type"] = c.stat.S_IFLNK
        with self.assertRaises(RuntimeError):
            c.validate_resources(m)

    def test_unrecorded_journal_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / c.MANIFEST).write_text("{}")
            (root / "ledger").mkdir()
            (root / "ledger" / "ledger.db").write_bytes(b"synthetic")
            fd = os.open(directory, c.DIR_FLAGS)
            try:
                resources = {p: c.metadata(os.lstat(root / p)) for p in ("ledger", "ledger/ledger.db")}
                (root / "ledger" / "ledger.db-journal").write_bytes(b"unrecorded")
                with self.assertRaises(RuntimeError):
                    setup.inventory(fd, {"phase": "cleaning", "resources": resources})
                (root / "ledger" / "ledger.db-journal").unlink()
                (root / "ledger" / "ledger.db").unlink()
                (root / "ledger" / "ledger.db").symlink_to("/does-not-exist")
                with self.assertRaises(RuntimeError):
                    setup.inventory(fd, {"phase": "cleaning", "resources": resources})
            finally:
                os.close(fd)

    def test_hardlink_refused(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as other:
            root = Path(directory)
            (root / c.MANIFEST).write_text("{}")
            (root / "ledger").mkdir()
            file = root / "ledger" / "ledger.db"
            file.write_bytes(b"synthetic")
            os.link(file, Path(other) / "extra-link")
            fd = os.open(directory, c.DIR_FLAGS)
            try:
                resources = {p: c.metadata(os.lstat(root / p)) for p in ("ledger", "ledger/ledger.db")}
                with self.assertRaises(RuntimeError):
                    setup.inventory(fd, {"phase": "cleaning", "resources": resources})
            finally:
                os.close(fd)

    def test_request_contract(self):
        args = verify.client_arguments(123, "client/credential", "write", "public", "agent-write")
        self.assertEqual(args[-1], "agent-write")
        self.assertEqual(args[2], c.BASE + "/client/credential")
        self.assertEqual(verify.client_arguments(123, "fixture/stolen", "read", "peer", "peer-fixture", True)[-1],
                         "--root-fixture")
        for request_id in ("", "bad id", "x" * 65):
            with self.assertRaises(RuntimeError):
                verify.client_arguments(123, "client/credential", "read", "public", request_id)
        with self.assertRaises(RuntimeError):
            verify.client_arguments(123, "fixture/stolen", "read", "peer", "id")

    def test_interrupted_cleanup_never_mutates(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, c.DIR_FLAGS)
            m = manifest()
            m["phase"] = "cleaning"
            with patch.object(c, "open_dir", return_value=fd), patch.object(c, "load_manifest", return_value=m), \
                    patch.object(c, "command") as command, patch.object(c, "save_manifest") as save:
                with self.assertRaises(RuntimeError):
                    setup.cleanup()
                command.assert_not_called()
                save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
