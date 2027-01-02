"""Launch an isolated, same-UID synthetic security lab."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error


def private_file(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--test-port", type=int, help="use the separately built test executable")
    parser.add_argument("--browser-fixture", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    build = args.build.resolve(strict=True)
    port = args.test_port or 18443
    if not 1024 <= port <= 65535:
        raise ValueError("invalid port")
    with tempfile.TemporaryDirectory(prefix="ag-lab-", dir="/tmp") as directory:
        root = Path(directory)
        for doc in ("public", "review", "blocked", "quota", "uncertain"):
            private_file(root / (doc + ".txt"), "synthetic:" + doc)
        operators, passwords = [], {}
        roles = {
            "runner": ["lab.run", "audit.global.read", "budgets.global.read", "policy.read"],
            "reviewer": ["approval.decide", "approvals.global.read", "audit.global.read"],
        }
        for name, permissions in roles.items():
            raw = subprocess.check_output([str(build / "management_fixture"), "--demo", str(root / (name + ".db"))],
                                          text=True, timeout=60, stderr=subprocess.DEVNULL)
            data = json.loads(raw)
            operators.append({"id": name, "verifier": data["verifier"], "permissions": permissions})
            passwords[name] = data["password"]
        private_file(root / "operators.json", json.dumps(operators))
        private_file(root / "login.json", json.dumps(passwords))
        del operators, passwords, raw, data
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-keyout", str(key), "-out", str(cert),
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        public = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"], timeout=10)
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public, check=True,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout
        pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
        exe = "agentguard_management_lab_test" if args.test_port else "agentguard_management_lab"
        cmd = [str(build / exe), str(root / "ledger.db"), str(root / "operators.json"), str(cert), str(key)]
        if args.test_port:
            cmd.append(str(port))
        with (root / "server.log").open("w", encoding="utf-8") as log:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                deadline = time.monotonic() + 30
                while True:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        # Only fixed diagnostic codes are exposed.
                        codes = {"synthetic_lab_start_database", "synthetic_lab_start_policy", "synthetic_lab_start_budget",
                                 "synthetic_lab_start_documents", "synthetic_lab_start_gateway", "synthetic_lab_start_seed"}
                        for code in (root / "server.log").read_text(encoding="utf-8", errors="replace").splitlines():
                            if code in codes:
                                print(code, file=sys.stderr)
                        raise RuntimeError("lab startup failed")
                    try:
                        with opener.open(f"https://127.0.0.1:{port}/", timeout=2) as response:
                            if response.status != 200:
                                raise RuntimeError("dashboard unavailable")
                        break
                    except urllib.error.HTTPError as e:
                        if e.code == 404 and args.test_port:
                            break
                        raise
                    except OSError:
                        time.sleep(0.1)
                if args.browser_fixture:
                    print(json.dumps({"directory": str(root), "spki": pin}), flush=True)
                    sys.stdin.buffer.read()
                else:
                    print(f"Open https://127.0.0.1:{port}/")
                    print("Private synthetic logins:", root / "login.json")
                    print("Temporary certificate:", cert)
                    print("Compare the certificate public-key pin before a local exception:", pin)
                    print("Sign in as runner or reviewer. Ctrl+C stops and removes this fixture.", flush=True)
                    while proc.poll() is None:
                        time.sleep(1)
                    raise RuntimeError("lab stopped unexpectedly")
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
        raise SystemExit("Synthetic lab failed; check build and local port availability.") from None
