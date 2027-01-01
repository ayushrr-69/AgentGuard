"""Private synthetic HTTPS fixture for the separately authorized browser suite."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import ssl
import urllib.request


def main():
    if len(sys.argv) != 2:
        raise SystemExit(2)
    build = Path(sys.argv[1]).resolve(strict=True)
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    with tempfile.TemporaryDirectory(prefix="agentguard-browser-") as directory:
        root = Path(directory)
        def run(args, **kwargs):
            return subprocess.run(args, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  check=True, timeout=60, **kwargs)
        operators = []
        login = {}
        for name, db, permissions in [
            ("full", "ledger.db", ["audit.global.read", "approvals.global.read", "budgets.global.read", "policy.read"]),
            ("limited", "unused.db", [])]:
            result = run([str(build / "management_fixture"), "--demo", str(root / db)],
                         stdout=subprocess.PIPE, text=True)
            values = json.loads(result.stdout)
            operators.append({"id": name, "verifier": values["verifier"], "permissions": permissions})
            login[name] = values["password"]
        for name, data in [("operators.json", operators), ("login.json", login)]:
            fd = os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream)
        cert, key = root / "cert.pem", root / "key.pem"
        run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-keyout", str(key), "-out", str(cert),
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], stdout=subprocess.DEVNULL)
        public = run(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"], stdout=subprocess.PIPE).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=10).stdout
        spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
        before = hashlib.sha256((root / "ledger.db").read_bytes()).digest()
        with (root / "server.log").open("w") as log:
            server = subprocess.Popen([str(build / "agentguard_management"), str(root / "ledger.db"),
                str(root / "operators.json"), str(cert), str(key)], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                end = time.monotonic() + 20
                while True:
                    if server.poll() is not None or time.monotonic() > end:
                        raise RuntimeError("startup failed")
                    try:
                        with opener.open("https://127.0.0.1:18443/", timeout=2) as response:
                            if response.status != 200:
                                raise RuntimeError("dashboard unavailable")
                        break
                    except OSError:
                        time.sleep(.1)
                # Only a private directory path and a public key pin cross this pipe.
                print(json.dumps({"directory": str(root), "spki": spki}), flush=True)
                sys.stdin.buffer.read()
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=10)
            if server.returncode != 0 or hashlib.sha256((root / "ledger.db").read_bytes()).digest() != before:
                raise RuntimeError("ledger changed or server failed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
        raise SystemExit("Synthetic browser fixture failed.") from None
