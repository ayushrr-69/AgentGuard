"""Synthetic verified-TLS integration tests. No system trust changes."""
import http.client
import concurrent.futures
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import quote

SERVER, FIXTURE = sys.argv[1:3]
sys.argv[1:] = sys.argv[3:]
PASSWORD = "synthetic-test-password"
PERMS = ["audit.global.read", "approvals.global.read", "budgets.global.read", "policy.read"]


class ManagementHTTPS(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="agentguard-https-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.db = root / "ledger.db"
        fixture = [FIXTURE, "--review", str(self.db)] if self._testMethodName == "test_approval_decision_audit" else [FIXTURE, str(self.db)]
        verifier = subprocess.check_output(fixture, timeout=60, text=True)
        accounts = [{"id": "op" + str(mask), "verifier": verifier,
                     "permissions": [p for i, p in enumerate(PERMS) if mask & (1 << i)]}
                    for mask in range(16)]
        config = root / "operators.json"
        config.write_text(json.dumps(accounts), encoding="utf-8")
        config.chmod(0o600)
        self.cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-keyout", str(key), "-out", str(self.cert), "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        key.chmod(0o600)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.host = "127.0.0.1:" + str(self.port)
        self.origin = "https://" + self.host
        self.context = ssl.create_default_context(cafile=str(self.cert))
        self.log = tempfile.TemporaryFile()
        self.addCleanup(self.log.close)
        self.proc = subprocess.Popen([SERVER, str(self.db), str(config), str(self.cert),
                                      str(key), str(self.port)], stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=self.log)
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 30
        while True:
            if self.proc.poll() is not None:
                self.fail("server exited during startup: " + str(self.proc.returncode))
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.3):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    self.fail("server startup timed out")
                time.sleep(0.05)
        self.before = self.db.read_bytes()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
                self.fail("management service failed to shut down gracefully")
        self.assertEqual(self.proc.returncode, 0, "management service exited unexpectedly")

    def request(self, method, path, data=None, cookie=None, csrf=None, headers=None):
        h = {"Host": self.host}
        if method == "POST":
            h["Origin"] = self.origin
        if cookie:
            h["Cookie"] = cookie
        if csrf:
            h["X-CSRF-Token"] = csrf
        if isinstance(data, dict):
            data = json.dumps(data)
            h["Content-Type"] = "application/json"
        if headers:
            h.update(headers)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=15)
        try:
            conn.request(method, path, body=data, headers=h)
            res = conn.getresponse()
            raw = res.read()
            cookies = res.headers.get_all("Set-Cookie") or []
            return res.status, json.loads(raw), cookies, res.headers
        finally:
            conn.close()

    def login(self, op=15, password=PASSWORD):
        status, data, cookies, _ = self.request("POST", "/api/v1/auth/init")
        self.assertEqual(status, 200)
        pre = SimpleCookie()
        pre.load(cookies[0])
        cookie = "__Host-agentguard-pre=" + pre["__Host-agentguard-pre"].value
        status, data, cookies, _ = self.request("POST", "/api/v1/auth/login",
            {"id": "op" + str(op), "password": password}, cookie, data["csrf"])
        if status != 200:
            return status, "", ""
        jar = SimpleCookie()
        for item in cookies:
            jar.load(item)
        return status, "__Host-agentguard=" + jar["__Host-agentguard"].value, data["csrf"]

    def test_permissions_low(self):
        self.check_masks(range(0, 4))

    def test_permissions_midlow(self):
        self.check_masks(range(4, 8))

    def test_permissions_midhigh(self):
        self.check_masks(range(8, 12))

    def test_permissions_high(self):
        self.check_masks(range(12, 16))

    def check_masks(self, masks):
        routes = ["audit", "approvals", "budgets", "policy"]
        for mask in masks:
            status, cookie, _ = self.login(mask)
            self.assertEqual(status, 200)
            for i, route in enumerate(routes):
                status, body, _, headers = self.request("GET", "/api/v1/" + route, cookie=cookie)
                expected = 403 if not mask & (1 << i) else (503 if route == "policy" else 200)
                self.assertEqual(status, expected, (mask, route))
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertNotIn("synthetic-private-payload", json.dumps(body))
            status, overview, _, _ = self.request("GET", "/api/v1/overview", cookie=cookie)
            self.assertEqual(status, 200)
            self.assertEqual("approvals" in overview, bool(mask & 2))
            self.assertEqual("budgets" in overview, bool(mask & 4))
            self.assertEqual("policy" in overview, bool(mask & 8))
            self.assertEqual(overview["gateway"], "unavailable")
        self.assertEqual(self.db.read_bytes(), self.before)

    def test_auth_boundary(self):
        self.assertEqual(self.request("GET", "/api/v1/audit")[0], 401)
        self.assertEqual(self.login(1, "incorrect")[0], 401)
        self.assertEqual(self.request("POST", "/api/v1/auth/init",
                         headers={"Origin": "https://evil.invalid"})[0], 400)
        self.assertEqual(self.request("GET", "/api/v1/overview",
                         headers={"Host": "evil.invalid"})[0], 400)
        self.assertEqual(self.request("GET", "/api/v1/overview",
                         headers={"Sec-Fetch-Site": "cross-site"})[0], 400)
        self.assertEqual(self.request("POST", "/api/v1/auth/login",
            '{"id":"op1","id":"op15","password":"x"}',
            headers={"Content-Type": "application/json"})[0], 400)
        self.assertEqual(self.request("POST", "/api/v1/auth/login",
            {"id": "op1", "password": PASSWORD, "role": "admin"})[0], 400)
        _, cookie, csrf = self.login(1)
        self.assertEqual(self.request("POST", "/api/v1/execute", cookie=cookie, csrf=csrf)[0], 404)
        self.assertEqual(self.request("POST", "/api/v1/policy/publish", cookie=cookie, csrf=csrf)[0], 404)
        self.assertEqual(self.db.read_bytes(), self.before)
        self.assertEqual(self.request("POST", "/api/v1/auth/logout", cookie=cookie, csrf="bad")[0], 403)
        self.assertEqual(self.request("GET", "/api/v1/approvals", cookie=cookie,
                         headers={"X-Operator": "admin"})[0], 403)
        status, data, cookies, _ = self.request("POST", "/api/v1/auth/rotate", cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        jar = SimpleCookie()
        for item in cookies:
            jar.load(item)
        new_cookie = "__Host-agentguard=" + jar["__Host-agentguard"].value
        self.assertEqual(self.request("GET", "/api/v1/auth/session", cookie=cookie)[0], 401)
        self.assertEqual(self.request("POST", "/api/v1/auth/logout", cookie=new_cookie, csrf=data["csrf"])[0], 200)
        self.assertEqual(self.request("GET", "/api/v1/overview", cookie=new_cookie)[0], 401)

    def test_cursor(self):
        _, first, _ = self.login(1)
        _, second, _ = self.login(1)
        status, data, _, _ = self.request("GET", "/api/v1/audit", cookie=first)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["records"]), 128)
        cursor = data["next"]
        self.assertTrue(cursor)
        path = "/api/v1/audit?cursor=" + quote(cursor)
        self.assertEqual(self.request("GET", path, cookie=second)[0], 400)
        self.assertEqual(self.request("GET", path + "&correlation=00112233445566778899aabbccddeeff", cookie=first)[0], 400)
        self.assertEqual(self.request("GET", path[:-1] + ("0" if path[-1] != "0" else "1"), cookie=first)[0], 400)
        status, last, _, _ = self.request("GET", path, cookie=first)
        self.assertEqual(status, 200)
        self.assertEqual(len(last["records"]), 2)
        self.assertGreater(last["records"][0]["sequence"], data["records"][-1]["sequence"])

    def test_approval_decision_audit(self):
        _, cookie, _ = self.login(1)
        _, forbidden, _ = self.login(2)
        self.assertEqual(self.request("GET", "/api/v1/audit", cookie=forbidden)[0], 403)
        records, path = [], "/api/v1/audit"
        while path:
            status, page, _, _ = self.request("GET", path, cookie=cookie)
            self.assertEqual(status, 200, ("continuation: " if records else "first page: ") + page.get("error", "unexpected response"))
            records.extend(page["records"])
            path = "/api/v1/audit?cursor=" + quote(page["next"]) if page["next"] else None
        decisions = [r for r in records if r["kind"] == "APPROVAL_DECISION"]
        self.assertEqual([r["outcome"] for r in decisions], ["APPROVED", "REJECTED"])
        self.assertGreater(records.index(decisions[1]) // 128, records.index(decisions[0]) // 128)
        self.assertEqual(len({r["sequence"] for r in records}), len(records))
        for decision in decisions:
            status, page, _, _ = self.request("GET", "/api/v1/audit?correlation=" +
                quote(decision["correlation"]), cookie=cookie)
            self.assertEqual(status, 200)
            self.assertIn(decision, page["records"])

    def test_rate_and_capacity(self):
        for _ in range(5):
            self.assertEqual(self.login(1, "wrong")[0], 401)
        self.assertEqual(self.login(1)[0], 429)

    def test_restore_and_typed_errors(self):
        def expect(method, path, status, body, **kwargs):
            actual, data, _, headers = self.request(method, path, **kwargs)
            self.assertEqual((actual, data), (status, body))
            self.assertEqual(headers["Cache-Control"], "no-store")
        expect("GET", "/api/v1/audit", 401, {"error": "unauthenticated"})
        _, cookie, csrf = self.login(1)
        expect("GET", "/api/v1/approvals", 403, {"error": "forbidden"}, cookie=cookie)
        expect("GET", "/api/v1/audit?cursor=bad", 400, {"error": "invalid_cursor"}, cookie=cookie)
        expect("GET", "/api/v1/audit?unknown=x", 400, {"error": "invalid_query"}, cookie=cookie)
        expect("GET", "/api/v1/audit", 400, {"error": "range_unsupported"},
               cookie=cookie, headers={"Range": "bytes=0-1"})
        expect("POST", "/api/v1/auth/logout", 403, {"error": "csrf_failed"}, cookie=cookie, csrf="bad")
        expect("POST", "/api/v1/auth/restore", 403, {"error": "csrf_failed"}, cookie=cookie)
        expect("POST", "/api/v1/auth/restore", 400, {"error": "invalid_request"}, cookie=cookie,
               headers={"Origin": "https://evil.invalid", "X-AgentGuard-Request": "1"})
        expect("POST", "/api/v1/auth/restore", 401, {"error": "unauthenticated"},
               headers={"X-AgentGuard-Request": "1"})
        # A new client has only the HttpOnly cookie, with no previous CSRF state.
        def restore(_):
            return self.request("POST", "/api/v1/auth/restore", cookie=cookie,
                                headers={"X-AgentGuard-Request": "1"})[:2]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            restored = list(pool.map(restore, range(12)))
        self.assertTrue(all(x == (200, {"csrf": csrf}) for x in restored))
        status, data, _, _ = self.request("POST", "/api/v1/auth/rotate", cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        expect("POST", "/api/v1/auth/restore", 401, {"error": "unauthenticated"}, cookie=cookie,
               headers={"X-AgentGuard-Request": "1"})

    def test_quota_and_logout(self):
        _, cookie, csrf = self.login(1)
        for _ in range(59):
            self.assertEqual(self.request("GET", "/api/v1/auth/session", cookie=cookie)[0], 200)
        status, data, cookies, _ = self.request("POST", "/api/v1/auth/rotate", cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        jar = SimpleCookie()
        for item in cookies:
            jar.load(item)
        rotated = "__Host-agentguard=" + jar["__Host-agentguard"].value
        self.assertEqual(self.request("GET", "/api/v1/auth/session", cookie=rotated)[:2],
                         (429, {"error": "rate_limited"}))
        self.assertEqual(self.request("POST", "/api/v1/auth/rotate", cookie=rotated, csrf=data["csrf"])[:2],
                         (429, {"error": "rate_limited"}))
        self.assertEqual(self.request("POST", "/api/v1/auth/logout", cookie=rotated, csrf=data["csrf"])[:2],
                         (200, {"logged_out": True}))
        self.assertEqual(self.request("GET", "/api/v1/auth/session", cookie=rotated)[:2],
                         (401, {"error": "unauthenticated"}))

    def test_unavailable_classification(self):
        _, cookie, _ = self.login(15)
        status, body, _, _ = self.request("GET", "/api/v1/policy", cookie=cookie)
        self.assertEqual(status, 503)
        self.assertEqual((body["error"], body["availability"]), ("source_unavailable", "unavailable"))
        self.assertGreater(body["observed_ms"], 0)
        with sqlite3.connect(self.db) as db:
            db.execute("PRAGMA user_version=999")
        status, body, _, _ = self.request("GET", "/api/v1/audit", cookie=cookie)
        self.assertEqual(status, 503)
        self.assertEqual((body["error"], body["availability"]), ("source_unavailable", "incompatible_schema"))
        self.assertGreater(body["observed_ms"], 0)
        self.assertNotIn(str(self.db), json.dumps(body))

    def test_embedded_assets(self):
        def get(path):
            conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=10)
            try:
                conn.request("GET", path, headers={"Host": self.host})
                r = conn.getresponse()
                return r.status, r.headers, r.read()
            finally:
                conn.close()
        status, headers, html = get("/")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        assets = set(re.findall(rb'/assets/index-[A-Za-z0-9_-]+\.(?:js|css)', html))
        self.assertEqual(len(assets), 2)
        for asset in assets:
            path = asset.decode()
            status, headers, data = get(path)
            self.assertEqual(status, 200)
            self.assertTrue(data)
            expected = "text/javascript" if path.endswith(".js") else "text/css"
            self.assertTrue(headers["Content-Type"].startswith(expected))
        for path in ("/assets/", "/assets/unknown.js", "/../index.html", "/assets/%2e%2e/index.html",
                     "/assets/%252e%252e/index.html", "/index.html", "/assets/index.js"):
            self.assertNotEqual(get(path)[0], 200, path)

    def raw_tls(self):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=4)
        return self.context.wrap_socket(raw, server_hostname="127.0.0.1")

    def test_complete_framing(self):
        _, cookie, _ = self.login(1)
        cases = [
            ("Content-Length: 0\r\nContent-Length: 0\r\n", ""),
            ("Content-Length: 1\r\nContent-Length: 2\r\n", "x"),
            ("Content-Length: 0\r\nTransfer-Encoding: chunked\r\n", "0\r\n\r\n"),
            ("X-CSRF-Token: a\r\nX-CSRF-Token: a\r\n", ""),
            ("Origin: " + self.origin + "\r\nOrigin: " + self.origin + "\r\n", ""),
            ("Content-Length: 1\r\n", "x"),
            ("X-Large: " + "a" * 3000 + "\r\n", ""),
        ]
        for extra, body in cases:
            with self.raw_tls() as tls:
                wire = ("GET /api/v1/auth/session HTTP/1.1\r\nHost: " + self.host +
                        "\r\nCookie: " + cookie + "\r\n" + extra + "\r\n" + body)
                tls.sendall(wire.encode())
                try:
                    response = tls.recv(4096)
                except (ConnectionResetError, ssl.SSLEOFError):
                    response = b""
                self.assertNotIn(b" 200 ", response)

    def occupied_workers(self):
        clients = []
        try:
            for _ in range(4):
                tls = self.raw_tls()
                tls.sendall(b"GET /api/v1/overview HTTP/1.1\r\n")
                clients.append(tls)
            return clients
        except BaseException:
            for client in clients:
                client.close()
            raise

    def test_queue_overflow_and_recovery(self):
        clients = self.occupied_workers()
        queued = []
        try:
            for _ in range(16):
                queued.append(socket.create_connection(("127.0.0.1", self.port), timeout=4))
            with socket.create_connection(("127.0.0.1", self.port), timeout=4) as overflow:
                overflow.settimeout(4)
                try:
                    self.assertEqual(overflow.recv(1), b"")
                except ConnectionResetError:
                    pass
            for client in clients:
                client.close()
            clients.clear()
            # All sixteen admitted sockets can complete a verified TLS request.
            for raw in queued:
                with self.context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    tls.sendall(("GET /api/v1/auth/session HTTP/1.1\r\nHost: " +
                                 self.host + "\r\n\r\n").encode())
                    self.assertIn(b" 401 ", tls.recv(4096))
            queued.clear()
            self.assertEqual(self.request("GET", "/api/v1/auth/session")[:2],
                             (401, {"error": "unauthenticated"}))
        finally:
            for client in clients + queued:
                client.close()

    def test_idle_handshake_header_body_and_shutdown(self):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=4)
        header, body = self.raw_tls(), self.raw_tls()
        try:
            header.sendall(b"GET /api/v1/overview HTTP/1.1\r\n")
            body.sendall(("POST /api/v1/auth/init HTTP/1.1\r\nHost: " + self.host +
                          "\r\nOrigin: " + self.origin + "\r\nContent-Length: 10\r\n\r\nx").encode())
            # The three idle operations must terminate without a successful response.
            for client in (raw, header, body):
                client.settimeout(12)
                try:
                    response = client.recv(4096)
                except (ConnectionResetError, ssl.SSLError):
                    response = b""
                self.assertNotIn(b" 200 ", response)
        finally:
            for client in (raw, header, body):
                client.close()
        clients = self.occupied_workers()
        queued = [socket.create_connection(("127.0.0.1", self.port), timeout=4) for _ in range(4)]
        try:
            self.proc.terminate()
        finally:
            for client in clients + queued:
                client.close()
        self.proc.wait(timeout=20)
        self.assertEqual(self.proc.returncode, 0)

    def test_tls_and_framing(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as raw:
            with self.assertRaises(ssl.SSLCertVerificationError):
                ssl.create_default_context().wrap_socket(raw, server_hostname="127.0.0.1")
        for extra in ["Content-Length: 1\r\nContent-Length: 2\r\n",
                      "Transfer-Encoding: chunked\r\n", "Origin: x\r\nOrigin: y\r\n",
                      "Content-Length: 20000\r\n"]:
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
                with self.context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    tls.sendall(("POST /api/v1/auth/init HTTP/1.1\r\nHost: " + self.host +
                                 "\r\nOrigin: " + self.origin + "\r\n" + extra + "\r\n").encode())
                    response = tls.recv(4096)
                    self.assertNotIn(b" 200 ", response)
        self.assertEqual(self.db.read_bytes(), self.before)

    def test_slow_clients_and_shutdown(self):
        clients = []
        try:
            for _ in range(4):
                raw = socket.create_connection(("127.0.0.1", self.port), timeout=3)
                tls = self.context.wrap_socket(raw, server_hostname="127.0.0.1")
                tls.sendall(b"GET /api/v1/overview HTTP/1.1\r\n")
                clients.append(tls)
            # A queued connection must not create a fifth worker.
            queued = socket.create_connection(("127.0.0.1", self.port), timeout=3)
            clients.append(queued)
        finally:
            for client in clients:
                client.close()
        self.assertEqual(self.request("GET", "/api/v1/overview")[0], 401)
        self.stop()
        self.assertIsNotNone(self.proc.poll())
        self.assertEqual(self.proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
