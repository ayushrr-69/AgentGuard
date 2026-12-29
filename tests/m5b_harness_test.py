"""Dependency-free checks for the M5B evidence validator."""
import importlib.util
import pathlib
import subprocess
import sys
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts/m5b_interop.py"
spec = importlib.util.spec_from_file_location("m5b_interop", SCRIPT)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)


class HarnessValidation(unittest.TestCase):
    def test_optimized_execution_rejected(self):
        p = subprocess.run([sys.executable, "-O", "-I", "-S", "-B", str(SCRIPT)],
                           capture_output=True, text=True, timeout=10)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("Optimized Python is not supported", p.stderr)

    def test_installed_version_mismatch_rejected(self):
        with patch.object(h.importlib.metadata, "version", return_value="wrong"):
            with self.assertRaises(AssertionError):
                h.check_environment()

    def fixture(self, approval=False):
        before = {k: set() for k in ("requests", "reservations", "intents", "approvals", "audit")}
        after = {k: set() for k in before}
        request = "turn-" + "a" * 32
        d = h.action_digest("document.read", "doc")
        after["requests"].add(("local", "agent", request, d, int(not approval)))
        if approval:
            after["approvals"].add(("a" * 32, "local", "agent", request, d, 1, 123, "", ""))
            after["audit"].add((1, "a" * 32, 1, 3))
        else:
            rid, iid = "b" * 32, "c" * 32
            rseal = h.field_digest(["agentguard-reservation-v1", rid, "local", "agent", request, d, "doc", 123])
            iseal = h.field_digest(["agentguard-intent-v1", iid, rid, "local", "agent", request, d, 123])
            after["reservations"].add((rid, "local", "agent", request, d, "doc", 2, 123, rseal))
            after["intents"].add((iid, rid, "local", "agent", request, d, 2, 123, iseal))
            after["audit"].update({(1, "b" * 32, 5, 9), (2, "c" * 32, 3, 5)})
        return before, after

    def test_settlement_and_binding_required(self):
        before, after = self.fixture()
        h.verify_ledger_rows(before, after, "success", "document.read", "doc")
        row = next(iter(after["reservations"]))
        after["reservations"] = {row[:6] + (1,) + row[7:]}
        with self.assertRaises(AssertionError):
            h.verify_ledger_rows(before, after, "success", "document.read", "doc")

    def test_pending_approval_must_match_action_and_request(self):
        before, after = self.fixture(True)
        h.verify_ledger_rows(before, after, "approval", "document.read", "doc")
        with self.assertRaises(AssertionError):
            h.verify_ledger_rows(before, after, "approval", "document.read", "other")
        row = next(iter(after["approvals"]))
        after["approvals"] = {row[:3] + ("turn-" + "d" * 32,) + row[4:]}
        with self.assertRaises(AssertionError):
            h.verify_ledger_rows(before, after, "approval", "document.read", "doc")

    def test_existing_rows_cannot_disappear(self):
        before, after = self.fixture()
        before["audit"].add((99, "d" * 32, 1, 2))
        with self.assertRaises(AssertionError):
            h.verify_ledger_rows(before, after, "success", "document.read", "doc")


if __name__ == "__main__":
    unittest.main()
