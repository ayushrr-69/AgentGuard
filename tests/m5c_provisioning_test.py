"""Unprivileged synthetic checks for the proposed M5C provisioning."""
import copy
import json
import os
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scripts import m5c_common as c
from scripts import m5c_prepare_sdk as sdk
from scripts import m5c_verify as verify


class M5CValidation(unittest.TestCase):
    def test_resource_layout_and_corruption(self):
        accounts = {name: {"uid": 1000+i, "gid": 2000+i} for i, name in enumerate(c.NAMES)}
        resources = {p: dict(zip(("uid", "gid", "mode", "type"), values), dev=1, ino=i+1)
                     for i, (p, values) in enumerate(c.resource_layout(accounts).items())}
        manifest = {"accounts": accounts, "resources": resources, "phase": "ready", "pending": ""}
        c.validate_resources(manifest)
        c.require_ready(manifest)
        for change in ("extra", "mode", "missing", "interrupted"):
            bad = copy.deepcopy(manifest)
            if change == "extra":
                bad["resources"]["unrelated"] = {}
            elif change == "mode":
                bad["resources"]["bin/agentguard_mcp_server"]["mode"] = 0o777
            elif change == "missing":
                del bad["resources"]["ledger/ledger.db"]
            else:
                bad["pending"] = "create-account"
            with self.assertRaises(RuntimeError):
                c.require_ready(bad) if change == "interrupted" else c.validate_resources(bad)

    def test_pins_and_wheel_sources(self):
        docs = pathlib.Path(__file__).resolve().parents[1] / "docs"
        rows = json.loads((docs / "m5b-candidate-wheel-manifest.json").read_text())
        lock = (docs / "m5b-candidate-requirements.lock").read_text()
        sdk.validate_rows(rows, lock)
        bad = copy.deepcopy(rows)
        bad[0]["url"] = "https://example.invalid/package.whl"
        with self.assertRaises(RuntimeError):
            sdk.validate_rows(bad, lock)
        with self.assertRaises(RuntimeError):
            sdk.validate_rows(rows, lock.replace("sha256:", "sha257:"))

    def test_profile_and_privilege_command(self):
        accounts = {n: {"uid": 1000+i, "gid": 2000+i} for i, n in enumerate(c.NAMES)}
        for profile in c.PROFILE_ENVS:
            command = c.user_command(accounts, c.NAMES[1], c.target(profile, ["/synthetic"]), profile)
            self.assertIn("--no-new-privs", command)
            self.assertIn("--bounding-set=-all", command)
            self.assertIn("--clear-groups", command)
            if profile == "tsan":
                self.assertEqual(command[-4:], ["/usr/bin/setarch", os.uname().machine, "-R", "/synthetic"])
        with self.assertRaises(RuntimeError):
            c.target("unknown", ["/synthetic"])

    def test_ledger_rejects_missing_and_substituted_evidence(self):
        digest = verify.action_digest("agent", "read", "public")
        self.assertEqual(len(digest), 64)
        with self.assertRaises((RuntimeError, KeyError)):
            verify.verify_ledger({"accounts": [], "claims": [], "reservations": [], "intents": [],
                                  "approvals": [], "audit": []})

    def test_exact_ledger_bindings(self):
        data = {"accounts": [[1, "local", "agent", "", 3, 3, 0], [1, "local", "peer", "", 1, 1, 0],
                 [2, "", "", "public", 2, 2, 0], [2, "", "", "peer", 2, 1, 0],
                 [2, "", "", "restricted", 1, 0, 0], [2, "", "", "reviewed", 1, 0, 0],
                 [2, "", "", "loss", 1, 1, 0]],
                "claims": [], "reservations": [], "intents": [], "approvals": [], "audit": []}
        cases = [("agent", "read", "public", None), ("agent", "write", "public", "Updated synthetic document"),
                 ("agent", "write", "loss", "Lost response synthetic"), ("peer", "read", "peer", None)]
        for n, (subject, tool, doc, content) in enumerate(cases):
            request = "turn-" + str(n) * 32 if subject == "agent" else "peer-fixture"
            digest = verify.action_digest(subject, tool, doc, content)
            intent, reservation = "i" + str(n), "r" + str(n)
            data["claims"].append(["local", subject, request, digest, 1])
            data["reservations"].append([reservation, "local", subject, request, digest, doc, 2])
            data["intents"].append([intent, reservation, "local", subject, request, digest, 2])
            data["audit"].extend([[intent, 1, 1], [intent, 2, 4], [intent, 3, 5],
                                  [reservation, 5, 9], [reservation, 6, 10]])
        digest = verify.action_digest("agent", "write", "reviewed", "Forbidden")
        request = "turn-" + "a" * 32
        data["claims"].append(["local", "agent", request, digest, 0])
        data["approvals"].append(["approval", "local", "agent", request, digest, 1, "", ""])
        data["audit"].extend([["approval", 1, 3], ["denied1", 1, 2], ["denied2", 1, 2], ["denied3", 1, 2]])
        self.assertEqual(verify.verify_ledger(data), "turn-" + "0" * 32)
        for table, column, value in (("intents", 6, 1), ("reservations", 5, "peer"),
                                     ("approvals", 5, 2), ("claims", 4, 0)):
            bad = copy.deepcopy(data)
            bad[table][0][column] = value
            with self.assertRaises(RuntimeError):
                verify.verify_ledger(bad)

    def test_privileged_scripts_refuse_unprivileged_execution(self):
        if os.geteuid() == 0:
            self.skipTest("never launch privileged helpers as root")
        scripts = pathlib.Path(__file__).resolve().parents[1] / "scripts"
        for name in ("m5c_setup.py", "m5c_verify.py", "m5c_stage.py"):
            result = subprocess.run([sys.executable, "-I", "-S", "-B", str(scripts / name)],
                                    capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
