"""Synthetic verified-TLS integration tests. No system trust changes."""
import http.client
import json
import os
import socket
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
sys.argv[1:] = []
PASSWORD = "synthetic-test-password"
PERMS = ["audit.global.read", "approvals.global.read", "budgets.global.read", "policy.read"]


class ManagementHTTPS(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="agentguard-https-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.db = root / "ledger.db"
        verifier = subprocess.check_output([FIXTURE, str(self.db)], timeout=60, text=True)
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

    def test_rate_and_capacity(self):
        for _ in range(5):
            self.assertEqual(self.login(1, "wrong")[0], 401)
        self.assertEqual(self.login(1)[0], 401)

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
