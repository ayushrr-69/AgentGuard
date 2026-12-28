"""Launch only the non-root operational server with private synthetic files."""
import copy
import json
import os
import pathlib
import secrets
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest

SERVER = sys.argv.pop(1)


class OperationalServer(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0, "operational tests require a non-root user")
        self.temp = tempfile.TemporaryDirectory(prefix="agentguard-operational-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        for name in ("ledger", "documents", "socket"):
            (self.root / name).mkdir(mode=0o700)
        self.doc = self.root / "documents" / "doc.txt"
        self.doc.write_text("original", encoding="utf-8")
        self.doc.chmod(0o600)
        self.db = self.root / "ledger" / "ledger.db"
        self.sock = self.root / "socket" / "gateway.sock"
        self.file = self.root / "config.json"
        self.token = secrets.token_hex(32)
        self.config = {
            "socket_path": str(self.sock), "storage_path": str(self.doc.parent),
            "database_path": str(self.db),
            "documents": [{"id": "doc", "filename": "doc.txt"}],
            "principals": [{"uid": os.geteuid(), "issuer": "local", "subject": "agent",
                            "credential": self.token}],
            "policy": {"schema_version": 1, "policy_version": "test-v1", "rules": [
                {"rule_id": action, "effect": "allow", "principal": {"issuer": "local", "subject": "agent"},
                 "tool_id": "document." + action, "action_id": action,
                 "resource": {"type": "document_id", "id": "doc"}} for action in ("read", "write")]},
            "budget": {"principals": [{"issuer": "local", "subject": "agent", "limit": 10}],
                       "documents": [{"id": "doc", "limit": 10}], "permitted_documents": ["doc"]}}
        self.save(self.config)

    def save(self, config):
        self.file.write_text(json.dumps(config), encoding="utf-8")
        self.file.chmod(0o600)

    def rejected(self):
        result = subprocess.run([SERVER, str(self.file)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.check_diagnostics(result.stderr)
        self.assertNotIn(b"local server ready", result.stdout)
        self.assertFalse(self.sock.exists())

    def start(self):
        process = subprocess.Popen([SERVER, str(self.file)], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.stop, process)
        message = b""
        import time
        deadline = time.monotonic() + 15
        while len(message) < 64:
            remaining = deadline - time.monotonic()
            self.assertGreater(remaining, 0, "startup timeout")
            self.assertTrue(select.select([process.stdout], [], [], remaining)[0], "startup timeout")
            part = os.read(process.stdout.fileno(), 64 - len(message))
            self.assertTrue(part, "server exited before readiness")
            message += part
            if b"\n" in message:
                break
        self.assertEqual(message, b"AgentGuard local server ready\n")
        return process

    @staticmethod
    def check_diagnostics(stderr):
        for marker in (b"AddressSanitizer", b"UndefinedBehaviorSanitizer", b"ThreadSanitizer",
                       b"runtime error:", b"LeakSanitizer"):
            if marker in stderr:
                raise AssertionError("sanitizer diagnostic from server")

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise
        if not process.stderr.closed:
            diagnostics = process.stderr.read(65536)
            OperationalServer.check_diagnostics(diagnostics)
            if process.returncode != 0:
                raise AssertionError("server shutdown failed")
        process.stdout.close()
        process.stderr.close()

    @staticmethod
    def receive(sock, size):
        data = b""
        while len(data) < size:
            block = sock.recv(size - len(data))
            if not block:
                raise RuntimeError("incomplete frame")
            data += block
        return data

    def call(self, version, tool, request_id, content=None):
        args = {"document_id": "doc"}
        if content is not None:
            args["content"] = content
        envelope = {"tool": "document." + tool, "arguments": args, "request_id": request_id}
        frame = bytes([version]) + self.token.encode() + json.dumps(envelope).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(10)
            client.connect(str(self.sock))
            client.sendall(struct.pack("!I", len(frame)) + frame)
            size, = struct.unpack("!I", self.receive(client, 4))
            self.assertLessEqual(size, 65572)
            return self.receive(client, size)

    def test_valid_start_restart(self):
        process = self.start()
        result = self.call(2, "read", "read1")
        self.assertEqual(result[:4], bytes([2, 0, 5, 0]))
        self.assertEqual(result[4:], b"original")
        self.assertEqual(self.call(2, "write", "write1", "changed")[:4], bytes([2, 0, 5, 0]))
        self.stop(process)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(self.doc.read_text(), "changed")
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        self.start()
        self.assertEqual(self.call(2, "write", "write1", "changed")[:4], bytes([2, 0, 10, 0]))
        self.assertEqual(self.doc.read_text(), "changed")

    def test_missing_configuration(self):
        del self.config["budget"]
        self.save(self.config)
        self.rejected()
        self.assertFalse(self.db.exists())

    def test_invalid_location(self):
        sentinel = self.root / "ledger" / "sentinel"
        sentinel.write_bytes(b"unchanged")
        sentinel.chmod(0o600)
        link = self.root / "ledger" / "link"
        link.symlink_to(sentinel)
        for path in (link, self.doc, self.file, self.root / "documents" / "new.db",
                     self.root / "socket" / "new.db", self.root / "missing" / "new.db"):
            config = copy.deepcopy(self.config)
            config["database_path"] = str(path)
            self.save(config)
            self.rejected()
            self.assertEqual(sentinel.read_bytes(), b"unchanged")
            self.assertEqual(self.doc.read_bytes(), b"original")
        self.assertFalse(self.db.exists())

    def test_invalid_existing_migration(self):
        process = self.start()
        self.stop(process)
        with sqlite3.connect(self.db) as connection:
            connection.execute("DROP TABLE dispatch_intents")
            connection.execute("PRAGMA user_version=4")
        connection.close()
        original = self.db.read_bytes()
        self.db.parent.chmod(0o755)
        try:
            self.rejected()
            self.assertEqual(self.db.read_bytes(), original)
        finally:
            self.db.parent.chmod(0o700)
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
        connection.close()

    def test_invalid_limits(self):
        self.db.write_bytes(b"existing synthetic database sentinel")
        self.db.chmod(0o600)
        original = self.db.read_bytes()
        for value in (0, -1, 1.5, 1.0, 1000000001, 2**64 - 1, 2**70, "1", True, None):
            config = copy.deepcopy(self.config)
            config["budget"]["principals"][0]["limit"] = value
            self.save(config)
            self.rejected()
            self.assertEqual(self.db.read_bytes(), original)

    def test_invalid_entries(self):
        for key in ("principals", "documents", "permitted_documents"):
            config = copy.deepcopy(self.config)
            config["budget"][key].append(copy.deepcopy(config["budget"][key][0]))
            self.save(config)
            self.rejected()
            self.assertFalse(self.db.exists())

    def test_exclusive_start(self):
        self.start()
        before = self.db.read_bytes()
        config = copy.deepcopy(self.config)
        config["socket_path"] = str(self.sock.parent / "second.sock")
        self.save(config)
        result = subprocess.run([SERVER, str(self.file)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.check_diagnostics(result.stderr)
        self.assertNotIn(b"local server ready", result.stdout)
        self.assertFalse((self.sock.parent / "second.sock").exists())
        self.assertEqual(self.db.read_bytes(), before)

    def test_legacy_rejected(self):
        self.start()
        result = self.call(1, "write", "legacy", "forbidden")
        self.assertEqual(result[:2], bytes([2, 2]))
        self.assertEqual(self.doc.read_text(), "original")


if __name__ == "__main__":
    unittest.main()
