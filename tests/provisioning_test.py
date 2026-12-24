"""Unprivileged validation tests. Never invoke provisioning or system account commands."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import m2c_common as c
from scripts import m2c_setup as setup
from scripts import m2c_verify as verify


class ProvisioningValidation(unittest.TestCase):
    def test_corrupt_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, c.DIR_FLAGS)
            try:
                with patch.object(c, "read_file", return_value=b"{"):
                    with self.assertRaises(ValueError):
                        c.load_manifest(fd)
            finally:
                os.close(fd)

    def test_existing_account_refused_before_mutation(self):
        args = types.SimpleNamespace(owner=1000, profile="debug", build="/home/ayush/agentguard-build/debug")
        with patch.object(setup, "absent", return_value=False), patch.object(setup, "build_directory") as build:
            with self.assertRaises(RuntimeError):
                setup.provision(args)
            build.assert_not_called()

    def test_symlink_and_hardlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "target").write_bytes(b"x")
            (p / "target").chmod(0o600)
            (p / "link").symlink_to("target")
            os.link(p / "target", p / "hard")
            fd = os.open(d, c.DIR_FLAGS)
            try:
                with self.assertRaises(OSError):
                    c.read_file(fd, "link", os.getuid(), 0o600, 10)
                with self.assertRaises(RuntimeError):
                    c.read_file(fd, "hard", os.getuid(), 0o600, 10)
            finally:
                os.close(fd)

    def test_artifact_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "agentguard_server"
            p.write_bytes(b"synthetic artifact")
            p.chmod(0o700)
            fd = os.open(d, c.DIR_FLAGS)
            try:
                setup.artifact(fd, p.name, os.getuid(), hashlib.sha256(p.read_bytes()).hexdigest())
                with self.assertRaises(RuntimeError):
                    setup.artifact(fd, p.name, os.getuid(), "0" * 64)
            finally:
                os.close(fd)

    def test_unapproved_build_location(self):
        with self.assertRaises(RuntimeError):
            setup.build_directory("/tmp/agentguard-build/debug", os.getuid())

    def test_account_identity_mismatch(self):
        accounts = {name: {"uid": 1000 + i, "gid": 2000 + i} for i, name in enumerate(c.NAMES)}
        with patch.object(c.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=999, pw_gid=2000)), \
                patch.object(c.grp, "getgrnam", return_value=types.SimpleNamespace(gr_gid=2000)):
            with self.assertRaises(RuntimeError):
                c.validate_accounts(accounts, "synthetic-tag")

    def test_unexpected_cleanup_entries(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / c.MANIFEST).write_text("{}")
            (p / "unexpected").write_text("keep")
            fd = os.open(d, c.DIR_FLAGS)
            try:
                with self.assertRaises(RuntimeError):
                    setup.inventory(fd, {"resources": {}})
                self.assertEqual((p / "unexpected").read_text(), "keep")
            finally:
                os.close(fd)

    def test_interrupted_manifest_refused(self):
        for phase, pending in (("provisioning", ""), ("ready", "create-account"), ("cleaning", "remove:x")):
            with self.subTest(phase=phase), self.assertRaises(RuntimeError):
                c.require_ready({"phase": phase, "pending": pending})

    def test_unsafe_environment_refused(self):
        with self.assertRaises(RuntimeError):
            c.stage_guard("/tmp/m2c_setup.py")
        with self.assertRaises(RuntimeError):
            c.open_dir("/tmp/../etc", trusted=True)
        with patch.object(sys, "flags", types.SimpleNamespace(isolated=1, no_site=1)), \
                patch.object(sys, "dont_write_bytecode", True), patch.object(os, "geteuid", return_value=0), \
                patch.object(os, "getcwd", return_value="/"), patch.dict(os.environ, {"PYTHONPATH": "/tmp"}):
            with self.assertRaises(RuntimeError):
                c.stage_guard("/run/agentguard-m2c-review-abcdefgh/m2c_setup.py")

    def test_partial_readiness_times_out(self):
        r, w = os.pipe()
        try:
            os.write(w, b"AgentGuard local")
            with os.fdopen(r, "rb", buffering=0) as stream:
                with self.assertRaisesRegex(RuntimeError, "readiness timeout"):
                    verify.read_ready(stream, timeout=0.05)
        finally:
            os.close(w)

    def test_readiness_eof_and_invalid_message(self):
        for data in (b"", b"wrong\n"):
            r, w = os.pipe()
            os.write(w, data)
            os.close(w)
            with os.fdopen(r, "rb", buffering=0) as stream:
                with self.assertRaises(RuntimeError):
                    verify.read_ready(stream)

    def test_subprocess_failure_and_sanitizer(self):
        for code, stderr in ((1, b""), (0, b"runtime error: synthetic failure"),
                             (66, b"WARNING: ThreadSanitizer: synthetic failure")):
            args = [sys.executable, "-I", "-S", "-B", "-c",
                    "import sys; sys.stderr.write(sys.argv[1]); sys.exit(int(sys.argv[2]))",
                    stderr.decode(), str(code)]
            with self.assertRaises(RuntimeError):
                verify.run_process(args, b"", "debug")

    def test_diagnostics_redact_credentials(self):
        token = "a" * 64
        detail = c.diagnostic(("SUMMARY: AddressSanitizer " + token).encode())
        self.assertNotIn(token, detail)
        self.assertIn("[redacted]", detail)

    def test_profile_environment_and_wrapper(self):
        self.assertEqual(c.target("debug", ["/example"]), ["/example"])
        self.assertEqual(c.target("tsan", ["/example"])[-2:], ["-R", "/example"])
        self.assertIn("TSAN_OPTIONS", c.profile_env("tsan"))
        self.assertIn("UBSAN_OPTIONS", c.profile_env("asan"))
        with self.assertRaises(RuntimeError):
            c.profile_env("unknown")

    def test_credential_generation_uses_profile(self):
        def spawn(args, **kwargs):
            self.assertIn("/usr/bin/setarch", args)
            self.assertEqual(kwargs["env"], c.profile_env("tsan"))
            os.write(kwargs["pass_fds"][0], b"a" * 64)
            return types.SimpleNamespace(wait=lambda **kw: 0, poll=lambda: 0)
        with patch.object(c.subprocess, "Popen", side_effect=spawn):
            self.assertEqual(c.credential({c.NAMES[0]: {"uid": 123, "gid": 123}}, "/example", "tsan"), b"a" * 64)

    def test_cleanup_refuses_changed_identity_before_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, c.DIR_FLAGS)
            manifest = {"phase": "ready", "pending": "", "accounts": {}, "tag": "synthetic"}
            with patch.object(c, "open_dir", return_value=fd), patch.object(c, "load_manifest", return_value=manifest), \
                    patch.object(c, "validate_accounts", side_effect=RuntimeError("identity changed")), \
                    patch.object(c, "command") as command, patch.object(c, "save_manifest") as save:
                with self.assertRaisesRegex(RuntimeError, "identity changed"):
                    setup.cleanup()
                command.assert_not_called()
                save.assert_not_called()

    def test_cleanup_refuses_running_process_before_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, c.DIR_FLAGS)
            manifest = {"phase": "ready", "pending": "", "accounts": {n: {"uid": 100 + i}
                        for i, n in enumerate(c.NAMES)}, "tag": "synthetic"}
            with patch.object(c, "open_dir", return_value=fd), patch.object(c, "load_manifest", return_value=manifest), \
                    patch.object(c, "validate_accounts"), \
                    patch.object(c, "no_processes", side_effect=RuntimeError("running")), \
                    patch.object(c, "command") as command, patch.object(c, "save_manifest") as save:
                with self.assertRaisesRegex(RuntimeError, "running"):
                    setup.cleanup()
                command.assert_not_called()
                save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
