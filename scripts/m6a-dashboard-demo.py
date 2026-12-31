"""Run the local synthetic dashboard. No system trust changes are made."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import urllib.request
import ssl


def private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path, help="dashboard-enabled CMake build directory")
    parser.add_argument("--smoke", action="store_true", help="verify TLS and embedded index, then stop")
    args = parser.parse_args()
    os.umask(0o077)
    build = args.build.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="agentguard-dashboard-") as directory:
        root = Path(directory)
        fixture = subprocess.run([str(build / "management_fixture"), "--demo", str(root / "ledger.db")],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, check=True, timeout=60, text=True)
        credentials = json.loads(fixture.stdout)
        permissions = ["audit.global.read", "approvals.global.read", "budgets.global.read", "policy.read"]
        private_file(root / "operators.json", json.dumps([{
            "id": "demo-operator", "verifier": credentials["verifier"], "permissions": permissions}]))
        private_file(root / "operator-login.txt", "Operator: demo-operator\nPassword: " + credentials["password"] + "\n")
        del credentials, fixture
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-keyout", str(key), "-out", str(cert),
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=30)
        fingerprint = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-noout",
                                               "-fingerprint", "-sha256"], text=True, timeout=10).strip()
        with (root / "server.log").open("w", encoding="utf-8") as log:
            proc = subprocess.Popen([str(build / "agentguard_management"), str(root / "ledger.db"),
                                     str(root / "operators.json"), str(cert), str(key)],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                context = ssl.create_default_context(cafile=str(cert))
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=context),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                origin = "https://127.0.0.1:18443"
                deadline = time.monotonic() + 20
                while True:
                    if proc.poll() is not None:
                        raise RuntimeError("management service exited during startup")
                    try:
                        with opener.open(origin + "/", timeout=2) as response:
                            if response.status != 200 or response.headers.get_content_type() != "text/html":
                                raise RuntimeError("dashboard index unavailable")
                        break
                    except (OSError, TimeoutError):
                        if time.monotonic() >= deadline:
                            raise RuntimeError("management startup timed out") from None
                        time.sleep(0.1)
                if args.smoke:
                    def api(path, method="GET", csrf=None, body=None):
                        headers = {"Origin": origin} if method == "POST" else {}
                        if csrf:
                            headers["X-CSRF-Token"] = csrf
                        if path == "auth/restore":
                            headers["X-AgentGuard-Request"] = "1"
                        if body is not None:
                            headers["Content-Type"] = "application/json"
                        req = urllib.request.Request(origin + "/api/v1/" + path,
                            data=json.dumps(body).encode() if body is not None else None,
                            headers=headers, method=method)
                        with opener.open(req, timeout=15) as response:
                            return json.load(response)
                    pre = api("auth/init", "POST")["csrf"]
                    password = (root / "operator-login.txt").read_text(encoding="utf-8").splitlines()[1].split(": ", 1)[1]
                    csrf = api("auth/login", "POST", pre, {"id": "demo-operator", "password": password})["csrf"]
                    csrf = api("auth/restore", "POST")["csrf"]
                    csrf = api("auth/rotate", "POST", csrf)["csrf"]
                    if api("auth/session")["operator"] != "demo-operator":
                        raise RuntimeError("session verification failed")
                    overview = api("overview")
                    if overview["gateway"] != "unavailable" or overview["approvals"]["count_at_least"] != 1:
                        raise RuntimeError("fixture verification failed")
                    if not api("audit")["records"] or not api("budgets")["accounts"]:
                        raise RuntimeError("ledger verification failed")
                    if api("auth/logout", "POST", csrf).get("logged_out") is not True:
                        raise RuntimeError("logout verification failed")
                    print("Verified local TLS, embedded index, login, restoration, rotation, ledger reads and logout.")
                    return
                print("Open https://127.0.0.1:18443/ from Windows.")
                print("Private login file:", root / "operator-login.txt")
                print("Temporary certificate:", cert)
                print(fingerprint)
                print("Compare the browser certificate fingerprint before any local exception. Ctrl+C stops and removes the fixture.", flush=True)
                while proc.poll() is None:
                    time.sleep(1)
                raise RuntimeError("management service exited unexpectedly")
            except KeyboardInterrupt:
                pass
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("Synthetic dashboard startup failed; check build and local port availability.") from None
