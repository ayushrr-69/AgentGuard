"""Unprivileged synthetic checks for the proposed M5C provisioning."""
import copy
import ast
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scripts import m5c_common as c
from scripts import m5c_client as client
from scripts import m5c_prepare_sdk as sdk
from scripts import m5c_verify as verify


def check_entrypoint_order(source):
    tree = ast.parse(source)
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    launchers = {"main", "provision", "cleanup", "remove_stage"}
    for node in tree.body:
        if not isinstance(node, ast.If):
            continue
        if ast.dump(node.test) != ast.dump(ast.parse('__name__ == "__main__"', mode="eval").body):
            continue
        calls = {n.func.id for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        if calls & launchers and any(isinstance(n, definitions) and n.lineno > node.lineno for n in tree.body):
            raise AssertionError("entrypoint precedes a required definition")


class M5CValidation(unittest.TestCase):
    def test_sdk_deployment_path_and_parent(self):
        self.assertEqual(sdk.SDK_ROOT, c.SDK_ROOT)
        self.assertEqual(sdk.SDK_ROOT, "/var/lib/agentguard-m5c-sdk")
        shell = (pathlib.Path(__file__).resolve().parents[1] / "scripts/m5c_hosted.sh").read_text()
        self.assertIn("sdk=" + sdk.SDK_ROOT, shell)
        with self.assertRaises((RuntimeError, OSError)):
            sdk.validate_parent("/tmp")
        with self.assertRaises(RuntimeError):
            sdk.validate_parent("/opt/../tmp")
        with patch.object(sdk.os, "lstat") as lstat, patch.object(
                sdk.os, "access", side_effect=lambda path, mode: mode != os.W_OK):
            lstat.return_value.st_uid = 0
            lstat.return_value.st_mode = 0o40755
            sdk.validate_parent()
            for mode, reason in ((0o40777, "mode"), (0o120777, "type")):
                lstat.return_value.st_mode = mode
                with self.assertRaisesRegex(RuntimeError, "sdk_parent_" + reason):
                    sdk.validate_parent()
            lstat.return_value.st_mode = 0o40755
            lstat.return_value.st_uid = 1001
            with self.assertRaisesRegex(RuntimeError, "sdk_parent_owner"):
                sdk.validate_parent()
            lstat.return_value.st_uid = 0
            for mode, reason in ((os.R_OK, "read"), (os.X_OK, "traversal"), (os.W_OK, "writable")):
                def access(path, requested):
                    return requested == os.W_OK if requested == mode else requested != os.W_OK
                if mode != os.W_OK:
                    def access(path, requested):
                        return requested != mode and requested != os.W_OK
                with patch.object(sdk.os, "access", side_effect=access):
                    with self.assertRaisesRegex(RuntimeError, "sdk_parent_" + reason):
                        sdk.validate_parent()
            lstat.side_effect = OSError()
            with self.assertRaisesRegex(RuntimeError, "sdk_parent_unavailable"):
                sdk.validate_parent()

    def test_preflight_precedes_staging_and_early_failure_cleanup(self):
        shell = (pathlib.Path(__file__).resolve().parents[1] / "scripts/m5c_hosted.sh").read_text()
        self.assertLess(shell.index("--check-parent"), shell.index('stage=$('))
        self.assertLess(shell.index('m5c_prepare_sdk.py" "$sdk"'), shell.index('stage=$('))
        self.assertLess(shell.index('trap finish EXIT'), shell.index("--check-parent"))
        self.assertIn('elif [[ "$stage_created" == true ]]', shell)
        self.assertIn('elif [[ "$provision_started" == true ]]', shell)
        self.assertIn("Unused stage removed; stage absence verified", shell)
        self.assertIn("SDK cleanup complete; SDK absence verified", shell)

    def test_failed_sdk_preparation_cleans_only_recorded_root(self):
        if os.name != "posix":
            self.skipTest("Linux shell fixture required")
        shell = (pathlib.Path(__file__).resolve().parents[1] / "scripts/m5c_hosted.sh").read_text()
        finish = shell[shell.index("finish() {"):shell.index("trap finish EXIT")]
        # Replace every privileged operation in the extracted function with
        # synthetic fixture operations. No privileged script is launched.
        finish = finish.replace('/usr/bin/python3 -I -B "$src/m5c_prepare_sdk.py" --clean "$sdk_identity"',
                                'rmdir -- "$sdk/wheels"')
        finish = finish.replace('/usr/bin/sudo -n /usr/bin/rmdir -- "$sdk"', 'rmdir -- "$sdk"')
        self.assertNotIn("sudo", finish)
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "sdk"
            root.mkdir()
            (root / "wheels").mkdir()
            info = root.stat()
            setup = ('provisioned=false; provision_started=false; isolation_clean=false; '
                     'stage_created=false; sdk_created=true; sdk_owned=true; '
                     'sdk="$1"; sdk_identity="$2"; root_run() { return 99; }; ')
            finish = finish.replace("/var/lib/agentguard-m5c", str(pathlib.Path(temporary) / "runtime"))
            result = subprocess.run(["/bin/bash", "-c", setup + finish + "(exit 17); finish", "test",
                                     str(root), f"{info.st_dev}:{info.st_ino}"], capture_output=True)
            self.assertEqual(result.returncode, 17)
            self.assertFalse(root.exists())
            self.assertIn(b"SDK absence verified", result.stdout)

    def test_sdk_cleanup_refuses_substitution_and_unexpected_entries(self):
        if os.name != "posix" or os.geteuid() == 0:
            self.skipTest("non-root Linux fixture required")
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "sdk"
            root.mkdir(mode=0o755)
            root.chmod(0o755)
            identity = f"{root.stat().st_dev}:{root.stat().st_ino}"
            with patch.object(sdk, "SDK_ROOT", str(root)), patch.object(sdk, "validate_parent"):
                sdk.validate_root(identity, empty=True)
                with self.assertRaises(RuntimeError):
                    sdk.clean_root("wrong")
                (root / "unexpected").touch()
                with self.assertRaises(RuntimeError):
                    sdk.clean_root(identity)
                (root / "unexpected").unlink()
                (root / "venv").symlink_to(temporary, target_is_directory=True)
                with self.assertRaises(RuntimeError):
                    sdk.clean_root(identity)
                (root / "venv").unlink()
                (root / "venv").mkdir()
                (root / "wheels").mkdir()
                sdk.clean_root(identity)
                sdk.validate_root(identity, empty=True)

    def test_entrypoint_order(self):
        scripts = pathlib.Path(__file__).resolve().parents[1] / "scripts"
        for path in scripts.glob("m5c_*.py"):
            with self.subTest(script=path.name):
                check_entrypoint_order(path.read_text())
        with self.assertRaises(AssertionError):
            check_entrypoint_order('if __name__ == "__main__":\n    main()\ndef helper():\n    pass\n')

    def test_embedded_unprivileged_checks_parse(self):
        for source in (verify.DIRECT_DENIAL, verify.SDK_PREFLIGHT, verify.SDK_RUNTIME, verify.POLICY_VIEW, verify.LEDGER, verify.JOURNAL):
            ast.parse(source)

    def test_sdk_diagnostics_are_bounded_and_fail_closed(self):
        def result(code, stdout, stderr=b""):
            return subprocess.CompletedProcess([], code, stdout, stderr)
        verify.check_sdk_result(result(0, b'{"code":"ok","location":"venv"}'))
        with self.assertRaisesRegex(RuntimeError, r"owner_mismatch \(venv_entry\)"):
            verify.check_sdk_result(result(1, b'{"code":"owner_mismatch","location":"venv_entry"}'))
        for probe in (result(1, b''), result(0, b'{"code":"import_failed","location":"mcp"}'),
                      result(1, b'{"code":"secret","location":"mcp"}'),
                      result(1, b'{"code":"import_failed","location":"secret"}'),
                      result(0, b'{"code":"ok","location":"venv"}', b'secret'),
                      result(1, b'secret' * 100)):
            with self.assertRaisesRegex(RuntimeError, "sdk_process_failed") as error:
                verify.check_sdk_result(probe)
            self.assertNotIn("secret", str(error.exception))

    def test_sdk_preflight_rejects_writable_ancestor(self):
        if os.name != "posix":
            self.skipTest("Linux filesystem checks")
        with tempfile.TemporaryDirectory() as root:
            probe = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", verify.SDK_PREFLIGHT,
                                    root, str(os.getuid())], capture_output=True, check=False)
            self.assertEqual(probe.returncode, 1)
            self.assertIn(json.loads(probe.stdout)["code"], {"unsafe_mode", "caller_writable", "owner_mismatch"})
            self.assertEqual(probe.stderr, b"")

    def test_loss_cannot_be_masked_by_budget(self):
        before = {"accounts": [[1, "local", "agent", "", 4, 2, 0],
                               [2, "", "", "loss", 2, 0, 0], [2, "", "", "public", 2, 2, 0]],
                  "claims": [], "reservations": [], "intents": [], "approvals": [], "audit": []}
        after = copy.deepcopy(before)
        after["accounts"][0][5] = 3
        after["accounts"][1][5] = 1
        digest = verify.action_digest("agent", "write", "loss", "Lost response synthetic")
        request = "turn-" + "a" * 32
        after["claims"] = [["local", "agent", request, digest, 1]]
        after["reservations"] = [["r", "local", "agent", request, digest, "loss", 2]]
        after["intents"] = [["i", "r", "local", "agent", request, digest, 2]]
        after["audit"] = [["i", 1, 1], ["i", 2, 4], ["i", 3, 5], ["r", 5, 9], ["r", 6, 10]]
        verify.verify_loss_transition(before, after)
        for row in (0, 1):
            exhausted = copy.deepcopy(after)
            exhausted["accounts"][row][4] = exhausted["accounts"][row][5]
            with self.assertRaises(RuntimeError):
                verify.verify_loss_transition(before, exhausted)
        duplicated = copy.deepcopy(after)
        duplicated["accounts"][0][5] = 4
        duplicated["accounts"][1][5] = 2
        duplicated["intents"].append(["i2", "r2", "local", "agent", "turn-" + "b"*32, "other", 2])
        with self.assertRaises(RuntimeError):
            verify.verify_loss_transition(before, duplicated)
        frames = [json.loads(line) for line in client.loss_frames().splitlines()]
        self.assertEqual([f["params"]["name"] for f in frames], ["document.write"] * 2)
        self.assertEqual([f["params"]["arguments"]["document_id"] for f in frames], ["loss"] * 2)
        self.assertNotEqual(frames[0]["params"]["arguments"]["content"], frames[1]["params"]["arguments"]["content"])

    def test_loss_policy_requires_explicit_allow(self):
        rule = {"principal": {"issuer": "local", "subject": "agent"}, "tool_id": "document.write",
                "action_id": "write", "resource": {"type": "document_id", "id": "loss"}, "effect": "allow"}
        budget = {"permitted_documents": ["loss"]}
        verify.require_loss_policy({"rules": [rule]}, budget)
        for rules in ([], [dict(rule, effect="deny")], [rule, dict(rule, effect="deny")]):
            with self.assertRaises(RuntimeError):
                verify.require_loss_policy({"rules": rules}, budget)
        with self.assertRaises(RuntimeError):
            verify.require_loss_policy({"rules": [rule]}, {"permitted_documents": []})

    def test_direct_denial_requires_only_a_denial_audit(self):
        before = {"accounts": [[1, "local", "agent", "", 4, 2, 0]], "claims": [],
                  "reservations": [], "intents": [], "approvals": [], "audit": []}
        after = copy.deepcopy(before)
        after["audit"].append(["denied", 1, 2])
        verify.verify_denial_transition(before, after)
        for table, row in (("claims", ["unexpected"]), ("intents", ["unexpected"]),
                           ("audit", ["unexpected", 1, 1])):
            bad = copy.deepcopy(after)
            bad[table].append(row)
            with self.assertRaises(RuntimeError):
                verify.verify_denial_transition(before, bad)

    def test_protected_inventory_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            resources = {}
            for parent in ("documents", "server", "ledger", "client", "bin"):
                (root / parent).mkdir()
                resources[parent] = c.metadata((root / parent).stat())
            names = ["documents/" + x + ".txt" for x in ("public", "restricted", "reviewed", "peer", "loss")]
            names += ["server/config.json", "server/invalid.json", "ledger/ledger.db",
                      "ledger/ledger.db.gateway-lock", "client/credential"]
            names += ["bin/" + x for x in ("agentguard_server", "agentguard_client", "agentguard_mcp_server")]
            for name in names:
                (root / name).write_bytes(b"synthetic")
                resources[name] = c.metadata((root / name).stat())
            fd = os.open(root, c.DIR_FLAGS)
            try:
                with patch.object(c, "BASE", temp):
                    paths = verify.protected_paths(fd, {"resources": resources}, "client")
                    self.assertEqual(len(paths), len(names))
                    self.assertEqual(sum(readable for _, readable in paths), 3)
                    (root / names[0]).unlink()
                    (root / names[0]).symlink_to(root / names[1])
                    with self.assertRaises(RuntimeError):
                        verify.protected_paths(fd, {"resources": resources}, "client")
            finally:
                os.close(fd)

    def test_access_probe_rejects_missing_paths(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses synthetic permission checks")
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            protected, own = root / "protected", root / "own"
            protected.mkdir()
            own.mkdir()
            binary = protected / "binary"
            binary.write_bytes(b"synthetic")
            binary.chmod(0o500)
            protected.chmod(0o500)
            try:
                def probe(path):
                    return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", verify.DIRECT_DENIAL,
                                           json.dumps([(str(path), True)]), str(own), ""],
                                          capture_output=True, timeout=10).returncode
                self.assertEqual(probe(binary), 0)
                self.assertNotEqual(probe(protected / "missing"), 0)
                self.assertEqual(list(own.iterdir()), [])
            finally:
                protected.chmod(0o700)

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
        data = {"accounts": [[1, "local", "agent", "", 4, 3, 0], [1, "local", "peer", "", 1, 1, 0],
                 [2, "", "", "public", 2, 2, 0], [2, "", "", "peer", 2, 1, 0],
                 [2, "", "", "restricted", 1, 0, 0], [2, "", "", "reviewed", 1, 0, 0],
                 [2, "", "", "loss", 2, 1, 0]],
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
        data["audit"].extend([["approval", 1, 3], ["denied1", 1, 2], ["denied2", 1, 2],
                              ["denied3", 1, 2], ["denied4", 1, 2]])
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
