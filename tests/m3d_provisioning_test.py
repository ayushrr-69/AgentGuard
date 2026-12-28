"""Synthetic-only validation. No account or privileged operations are invoked."""
import copy
import os
from pathlib import Path
import sys
import tempfile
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
