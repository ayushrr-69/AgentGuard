"""Real loopback HTTPS tests against the opt-in synthetic composition."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from http.cookies import SimpleCookie

SERVER, FIXTURE, CASE = sys.argv[1:4]
sys.argv[1:] = []
PASSWORD = "synthetic-test-password"


class Mutations(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="agentguard-management-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.db = root / "ledger.db"
        verifier = subprocess.check_output([FIXTURE, str(root / "unused.db")], text=True, timeout=60)
        roles = {
            "reader": ["audit.global.read", "approvals.global.read", "policy.read"],
            "publisher": ["policy.publish", "audit.global.read"],
            "reviewer": ["approval.decide", "approvals.global.read", "audit.global.read"],
            "decide-only": ["approval.decide"],
        }
        config = root / "operators.json"
        config.write_text(json.dumps([{"id": k, "verifier": verifier, "permissions": v}
                                      for k, v in roles.items()]), encoding="utf-8")
        config.chmod(0o600)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-keyout", str(key), "-out", str(cert), "-subj",
                        "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        key.chmod(0o600)
        self.config, self.cert, self.key = config, cert, key
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.host = f"127.0.0.1:{self.port}"
        self.origin = "https://" + self.host
        self.context = ssl.create_default_context(cafile=str(cert))
        self.proc = subprocess.Popen([SERVER, str(self.db), str(config), str(cert), str(key), str(self.port)],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and self.proc.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=.3):
                    return
            except OSError:
                time.sleep(.05)
        self.fail("synthetic management startup failed")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        self.assertEqual(self.proc.returncode, 0)

    def call(self, path, session=None, body=None, csrf=None, headers=None, raw=None):
        h = {"Host": self.host}
        method = "POST" if body is not None or raw is not None else "GET"
        if method == "POST":
            h["Origin"] = self.origin
            if body is not None:
                h["Content-Type"] = "application/json"
        if session:
            h["Cookie"] = session
        if csrf:
            h["X-CSRF-Token"] = csrf
        if headers:
            h.update(headers)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=20)
        try:
            conn.request(method, "/api/v1/" + path, body=raw if raw is not None else
                         json.dumps(body) if body is not None else None, headers=h)
            response = conn.getresponse()
            data = json.loads(response.read())
            cookies = response.headers.get_all("Set-Cookie") or []
            return response.status, data, cookies
        finally:
            conn.close()

    def sign_in(self, name):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=20)
        try:
            conn.request("POST", "/api/v1/auth/init", headers={"Host": self.host, "Origin": self.origin})
            res = conn.getresponse()
            self.assertEqual(res.status, 200)
            pre = json.loads(res.read())["csrf"]
            jar = SimpleCookie()
            for c in res.headers.get_all("Set-Cookie") or []:
                jar.load(c)
        finally:
            conn.close()
        cookie = "__Host-agentguard-pre=" + jar["__Host-agentguard-pre"].value
        status, data, cookies = self.call("auth/login", cookie, {"id": name, "password": PASSWORD}, pre)
        self.assertEqual(status, 200)
        jar = SimpleCookie()
        for c in cookies:
            jar.load(c)
        return "__Host-agentguard=" + jar["__Host-agentguard"].value, data["csrf"]

    def post(self, path, auth, body):
        return self.call("manage/" + path, auth[0], body, auth[1])[:2]

    def scalar(self, sql):
        with sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True, timeout=2) as db:
            return db.execute(sql).fetchone()[0]

    def startup(self, path, port):
        return subprocess.Popen([SERVER, str(path), str(self.config), str(self.cert), str(self.key), str(port)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, umask=0)

    def test_private_startup(self):
        self.assertEqual(self.db.stat().st_uid, os.geteuid())
        self.assertEqual(self.db.stat().st_mode & 0o7777, 0o600)
        root = self.db.parent
        existing = root / "existing.db"
        existing.write_bytes(b"synthetic-existing")
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        link = root / "linked"
        link.symlink_to(root, target_is_directory=True)
        file_link = root / "link.db"
        file_link.symlink_to(existing)
        for path in (existing, shared / "new.db", link / "new.db", file_link, root / ".." / "bad.db",
                     root / "bad name.db"):
            with self.subTest(path=path.name):
                p = self.startup(path, self.port)
                self.assertNotEqual(p.wait(timeout=30), 0)
        self.assertEqual(existing.read_bytes(), b"synthetic-existing")
        self.assertFalse((shared / "new.db").exists())
        self.assertFalse((root / "new.db").exists())

    def test_exclusive_startup(self):
        path = self.db.parent / "race.db"
        ports = []
        for _ in range(2):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                ports.append(sock.getsockname()[1])
        ps = [self.startup(path, port) for port in ports]
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and sum(p.poll() is None for p in ps) != 1:
                time.sleep(.05)
            self.assertEqual(sum(p.poll() is None for p in ps), 1)
            self.assertEqual(sum(p.poll() not in (None, 0) for p in ps), 1)
            self.assertEqual(path.stat().st_mode & 0o7777, 0o600)
        finally:
            for p in ps:
                if p.poll() is None:
                    p.terminate()
                p.wait(timeout=30)

    def test_policy(self):
        publisher = self.sign_in("publisher")
        status, original, _ = self.call("manage/policy", publisher[0])
        self.assertEqual(status, 200)
        self.assertEqual(original["activation"], "acknowledged")
        text = json.loads(original["text"])
        text["policy_version"] = "demo-v2"
        text = json.dumps(text)
        status, v = self.post("policy/validate", publisher, {"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 1)
        payload = {"text": text, "digest": v["digest"], "expected": v["head"], "confirm": True}
        self.assertEqual(self.post("policy/publish", publisher, {**payload, "digest": "0" * 64})[0], 409)
        status, result = self.post("policy/publish", publisher, payload)
        self.assertEqual(status, 200)
        self.assertEqual((result["published"], result["activation"], result["active"]), ("demo-v2", "suspended", None))
        self.assertEqual(self.post("policy/publish", publisher, payload)[0], 409)
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 2)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=7 AND outcome=13"), 2)
        self.assertEqual(self.scalar("SELECT count(*) FROM dispatch_intents"), 0)

    def test_reviews(self):
        reviewer = self.sign_in("reviewer")
        status, listing, _ = self.call("manage/reviews", reviewer[0])
        self.assertEqual(status, 200)
        self.assertEqual(len(listing["items"]), 2)
        for item, approve in zip(listing["items"], (True, False)):
            status, view = self.post("reviews/inspect", reviewer, {"reference": item["reference"], "approve": approve})
            self.assertEqual(status, 200)
            self.assertEqual(view["request_id"], item["request_id"])
            self.assertEqual(view["tool"], "document.write")
            self.assertEqual(self.post("reviews/decision", reviewer,
                {"handle": view["handle"], "approve": not approve, "confirm": True})[0], 409)
            self.assertEqual(self.post("reviews/decision", reviewer,
                {"handle": view["handle"], "approve": approve, "confirm": True})[0], 200)
            self.assertEqual(self.post("reviews/decision", reviewer,
                {"handle": view["handle"], "approve": approve, "confirm": True})[0], 409)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=8"), 2)
        self.assertEqual(self.scalar("SELECT count(*) FROM approvals WHERE state IN (2,3)"), 2)
        self.assertEqual(self.scalar("SELECT count(*) FROM dispatch_intents"), 0)
        self.assertEqual(self.scalar("SELECT coalesce(sum(spent+reserved),0) FROM budget_accounts"), 0)

    def test_transport(self):
        reader = self.sign_in("reader")
        publisher = self.sign_in("publisher")
        self.assertEqual(self.post("policy/validate", reader, {"text": "{}"})[0], 403)
        self.assertEqual(self.call("manage/reviews", publisher[0])[0], 403)
        self.assertEqual(self.call("manage/policy")[0], 401)
        self.assertEqual(self.call("manage/policy/validate", publisher[0], {"text": "{}"})[0], 403)
        self.assertEqual(self.call("manage/policy/validate", publisher[0], {"text": "{}"}, "0" * 64)[0], 403)
        for headers in ({"Host": "evil.invalid"}, {"Origin": "https://evil.invalid"}, {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.call("manage/policy/validate", publisher[0], {"text": "{}"}, publisher[1], headers)[0], 400)
        self.assertEqual(self.call("manage/policy/validate", publisher[0], csrf=publisher[1],
            headers={"Content-Type": "application/json"}, raw='{"text":"a","text":"b"}')[0], 400)
        self.assertEqual(self.post("policy/validate", publisher, {"text": "{}", "publisher": "admin"})[0], 400)
        self.assertEqual(self.post("policy/validate", publisher, {"text": "x" * 65537})[0], 400)
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 1)
        status, rotated, cookies = self.call("auth/rotate", publisher[0], {}, publisher[1])
        # Rotation expects no request body. The malformed request must not rotate.
        self.assertEqual(status, 400)

    def proposal(self, publisher):
        status, current, _ = self.call("manage/policy", publisher[0])
        self.assertEqual(status, 200)
        text = json.loads(current["text"])
        text["policy_version"] = "demo-v2"
        text = json.dumps(text)
        status, validation = self.post("policy/validate", publisher, {"text": text})
        self.assertEqual(status, 200)
        return {"text": text, "digest": validation["digest"], "expected": validation["head"], "confirm": True}

    def test_concurrent(self):
        publisher = self.sign_in("publisher")
        body = self.proposal(publisher)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.post("policy/publish", publisher, body)[0], range(2)))
        self.assertEqual(results.count(200), 1)
        self.assertTrue(all(s in (200, 409, 429) for s in results))
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 2)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=7"), 2)

    def test_fault_audit(self):
        publisher = self.sign_in("publisher")
        body = self.proposal(publisher)
        # Trusted fault injection into this disposable synthetic database only.
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TRIGGER fail_publication BEFORE INSERT ON audit_events WHEN NEW.kind=7 "
                       "BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        status, result = self.post("policy/publish", publisher, body)
        self.assertEqual((status, result["error"]), (503, "storage_unavailable"))
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TRIGGER fail_publication")
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 1)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=7"), 1)
        self.assertEqual(self.call("manage/policy", publisher[0])[1]["activation"], "suspended")

    def test_fault_commit(self):
        publisher = self.sign_in("publisher")
        body = self.proposal(publisher)
        with sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT * FROM policy_head").fetchall()
            status, result = self.post("policy/publish", publisher, body)
            self.assertEqual((status, result["error"]), (503, "commit_uncertain"))
            reader.rollback()
        self.assertEqual(self.scalar("SELECT count(*) FROM policy_versions"), 1)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=7"), 1)
        state = self.call("manage/policy", publisher[0])[1]
        self.assertIsNone(state["published"])
        self.assertIsNone(state["active"])

    def test_sessions(self):
        reviewer = self.sign_in("reviewer")
        ref = self.call("manage/reviews", reviewer[0])[1]["items"][0]["reference"]
        status, view = self.post("reviews/inspect", reviewer, {"reference": ref, "approve": True})
        self.assertEqual(status, 200)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=20)
        try:
            conn.request("POST", "/api/v1/auth/rotate", headers={"Host": self.host, "Origin": self.origin,
                         "Cookie": reviewer[0], "X-CSRF-Token": reviewer[1]})
            res = conn.getresponse()
            self.assertEqual(res.status, 200)
            csrf = json.loads(res.read())["csrf"]
            jar = SimpleCookie()
            for c in res.headers.get_all("Set-Cookie") or []:
                jar.load(c)
            rotated = ("__Host-agentguard=" + jar["__Host-agentguard"].value, csrf)
        finally:
            conn.close()
        body = {"handle": view["handle"], "approve": True, "confirm": True}
        self.assertEqual(self.post("reviews/decision", reviewer, body)[0], 401)
        self.assertEqual(self.post("reviews/decision", rotated, body)[0], 409)
        self.assertEqual(self.post("reviews/inspect", rotated, {"reference": ref, "approve": True})[0], 409)
        self.assertEqual(self.scalar("SELECT count(*) FROM audit_events WHERE kind=8"), 0)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromName("test_" + CASE, Mutations)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
