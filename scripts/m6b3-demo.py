"""Run the private, synthetic-only M6B3 HTTPS composition."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request
import ssl
import sqlite3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--browser-fixture", action="store_true",
                        help="send private fixture location and public pin to the test runner")
    args = parser.parse_args()
    os.umask(0o077)
    build = args.build.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="agentguard-m6b3-") as directory:
        root = Path(directory)
        roles = {
            "reader": ["audit.global.read", "approvals.global.read", "policy.read"],
            "publisher": ["audit.global.read", "policy.read", "policy.publish"],
            "reviewer": ["audit.global.read", "approvals.global.read", "approval.decide"],
        }
        operators, logins = [], {}
        for name, permissions in roles.items():
            raw = subprocess.check_output([str(build / "management_fixture"), "--demo", str(root / (name + ".db"))],
                                          text=True, timeout=60, stderr=subprocess.DEVNULL)
            data = json.loads(raw)
            operators.append({"id": name, "verifier": data["verifier"], "permissions": permissions})
            logins[name] = data["password"]
        (root / "operators.json").write_text(json.dumps(operators), encoding="utf-8")
        (root / "login.json").write_text(json.dumps(logins), encoding="utf-8")
        del operators, logins, raw, data
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        public = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"], timeout=10)
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public, check=True,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout
        spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
        with (root / "server.log").open("w") as log:
            proc = subprocess.Popen([str(build / "agentguard_management_synthetic"), str(root / "ledger.db"),
                                     str(root / "operators.json"), str(cert), str(key)],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                deadline = time.monotonic() + 30
                while True:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("startup failed")
                    try:
                        with opener.open("https://127.0.0.1:18443/", timeout=2) as response:
                            if response.status != 200:
                                raise RuntimeError("dashboard unavailable")
                        break
                    except OSError:
                        time.sleep(.1)
                if args.browser_fixture:
                    print(json.dumps({"directory": str(root), "spki": spki}), flush=True)
                    sys.stdin.buffer.read()
                else:
                    print("Open https://127.0.0.1:18443/ with the temporary certificate.")
                    print("Private synthetic login file:", root / "login.json")
                    print("Temporary certificate:", cert)
                    print("Compare the certificate public-key pin before a local exception:", spki)
                    print("Ctrl+C stops the service and removes the fixture.", flush=True)
                    while proc.poll() is None:
                        time.sleep(1)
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
            if proc.returncode != 0:
                raise RuntimeError("synthetic service failed")
            if args.browser_fixture:
                with sqlite3.connect((root / "ledger.db").as_uri() + "?mode=ro", uri=True) as db:
                    counts = [db.execute(sql).fetchone()[0] for sql in (
                        "SELECT count(*) FROM audit_events WHERE kind=8",
                        "SELECT count(*) FROM policy_versions",
                        "SELECT count(*) FROM dispatch_intents",
                        "SELECT coalesce(sum(spent+reserved),0) FROM budget_accounts")]
                if counts != [2, 2, 0, 0]:
                    raise RuntimeError("synthetic evidence mismatch")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("Synthetic management fixture failed.") from None
