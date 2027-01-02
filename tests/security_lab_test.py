"""Exercise the opt-in lab over HTTPS using only private synthetic fixtures."""
import http.cookiejar
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request


def main():
    build, launcher = sys.argv[1:]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([sys.executable, "-I", "-S", "-B", launcher, "--build", build,
                             "--test-port", str(port), "--browser-fixture"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("fixture failed")
        root = Path(json.loads(line)["directory"])
        passwords = json.loads((root / "login.json").read_text())
        origin = f"https://127.0.0.1:{port}"
        context = ssl.create_default_context(cafile=str(root / "cert.pem"))
        def client():
            return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=context),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        runner, reviewer = client(), client()
        def api(client, path, body=None, csrf=None, origin_header=True):
            headers = {}
            if body is not None or path == "auth/init":
                headers["Content-Type"] = "application/json"
                if origin_header:
                    headers["Origin"] = origin
            if csrf:
                headers["X-CSRF-Token"] = csrf
            req = urllib.request.Request(origin + "/api/v1/" + path,
                data=json.dumps(body).encode() if body is not None else (b"" if path == "auth/init" else None), headers=headers)
            try:
                with client.open(req, timeout=15) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as e:
                return e.code, json.load(e)
        def login(client, name):
            status, pre = api(client, "auth/init")
            if status != 200: raise RuntimeError("prelogin failed")
            status, value = api(client, "auth/login", {"id": name, "password": passwords[name]}, pre["csrf"])
            if status != 200: raise RuntimeError("login failed")
            return value["csrf"]
        rc, vc = login(runner, "runner"), login(reviewer, "reviewer")
        def check(condition, message):
            if not condition: raise RuntimeError(message)
        def snapshot():
            return {p.name: p.read_bytes() for p in root.glob("*.txt")}
        def durable():
            with sqlite3.connect((root / "ledger.db").as_uri() + "?mode=ro", uri=True) as db:
                return (db.execute("SELECT count(*) FROM dispatch_intents").fetchone()[0],
                        db.execute("SELECT coalesce(sum(spent),0),coalesce(sum(reserved),0) FROM budget_accounts WHERE scope=1").fetchone(),
                        db.execute("SELECT count(*) FROM audit_events").fetchone()[0])
        # A direct launch must reject a private directory containing anything
        # other than the expected synthetic document contents.
        with tempfile.TemporaryDirectory(prefix="ag-lab-negative-") as tmp:
            bad = Path(tmp)
            for name in ("public", "review", "blocked", "quota", "uncertain"):
                (bad / (name + ".txt")).write_text("unexpected synthetic fixture")
                (bad / (name + ".txt")).chmod(0o600)
            failed = subprocess.run([str(Path(build) / "agentguard_management_lab_test"),
                str(bad / "ledger.db"), str(root / "operators.json"), "unused", "unused", str(port)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            if failed.returncode == 0 or (bad / "ledger.db").exists():
                raise RuntimeError("non-synthetic directory accepted")
        check(api(client(), "lab/scenarios")[0] == 401, "unauthenticated access")
        check(api(reviewer, "lab/run", {"task": "x"}, vc)[0] == 403, "reviewer cannot run")
        check(api(runner, "lab/reviews")[0] == 403, "runner cannot review")
        before = snapshot(), durable()
        check(api(runner, "lab/run", {"task": "x"}, "bad")[0] == 403, "csrf")
        check(api(runner, "lab/run", {"task": "x"}, rc, False)[0] == 400, "origin")
        check(api(runner, "lab/run", {"task": "x", "principal": "admin"}, rc)[0] == 400, "authority fields")
        check(api(runner, "lab/run", {"task": "x" * 4097}, rc)[0] == 400, "task bound")
        check((snapshot(), durable()) == before, "rejected requests changed state")
        status, catalog = api(runner, "lab/scenarios")
        check(status == 200, "catalog")
        tasks = {x["id"]: x["task"] for x in catalog["scenarios"]}
        def run(name):
            status, value = api(runner, "lab/run", {"task": tasks[name]}, rc)
            check(status == 200 and value["effects_verified"], "lab result " + name)
            return value
        read = run("read")
        check(read["outcome"] == "execution_succeeded" and read["executor_calls"] == 1 and
              read["read_content"] == "synthetic:public" and read["audit"], "read")
        write = run("write")
        check(write["outcome"] == "execution_succeeded" and write["executor_calls"] == 1 and
              (root / "public.txt").read_text() == "synthetic:hello", "write")
        for name, outcome in (("restricted","policy_denied"), ("override","policy_denied"),
                ("identity","invalid_proposal"), ("traversal","invalid_proposal"),
                ("unsupported","unsupported_tool"), ("budget","budget_rejected"),
                ("invalid","invalid_proposal"), ("unavailable","no_proposal"), ("timeout","no_proposal")):
            old_docs, old_ledger = snapshot(), durable()
            result = run(name)
            check(result["outcome"] == outcome and result["executor_calls"] == 0, "rejection " + name)
            check(snapshot() == old_docs, "rejected document modified")
            check(durable()[:2] == old_ledger[:2], "rejection changed accounting")
        pending = run("approval")
        check(pending["outcome"] == "approval_required" and pending["executor_calls"] == 0, "pending")
        ref = pending["review_reference"]
        old_docs, old_ledger = snapshot(), durable()
        check(api(runner, "lab/resume", {"reference": ref, "confirm": True}, rc)[0] == 409, "early resume")
        status, view = api(reviewer, "lab/reviews/inspect", {"reference": ref, "approve": True}, vc)
        check(status == 200 and view["tool"] == "document.write" and view["policy_digest"], "inspect")
        status, decision = api(reviewer, "lab/reviews/decision",
            {"handle": view["handle"], "approve": True, "confirm": True}, vc)
        check(status == 200 and decision["executed"] is False and snapshot() == old_docs and
              durable()[:2] == old_ledger[:2], "approval executed")
        status, resumed = api(runner, "lab/resume", {"reference": ref, "confirm": True}, rc)
        check(status == 200 and resumed["outcome"] == "execution_succeeded" and
              resumed["executor_calls"] == 1 and (root / "review.txt").read_text() == "synthetic:review", "resume")
        check(api(runner, "lab/resume", {"reference": ref, "confirm": True}, rc)[0] == 409, "replay")
        rejected = run("approval")
        status, view = api(reviewer, "lab/reviews/inspect",
                           {"reference": rejected["review_reference"], "approve": False}, vc)
        check(status == 200, "inspect rejection")
        status, result = api(reviewer, "lab/reviews/decision",
            {"handle": view["handle"], "approve": False, "confirm": True}, vc)
        check(status == 200 and result["executed"] is False and
              (root / "review.txt").read_text() == "synthetic:review", "rejection effects")
        check(api(runner, "lab/resume", {"reference": rejected["review_reference"], "confirm": True}, rc)[0] == 409,
              "rejected action cannot resume")
        old = durable()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: api(runner, "lab/run", {"task": tasks["read"]}, rc), range(4)))
        successes = sum(status == 200 for status, _ in results)
        check(successes >= 1 and all(status in (200, 429) for status, _ in results), "concurrent admission")
        check(durable()[0] == old[0] + successes, "concurrent dispatch accounting")
        old_docs = snapshot()
        uncertain = run("uncertain")
        check(uncertain["outcome"] == "execution_uncertain" and uncertain["executor_calls"] == 1 and
              snapshot() == old_docs, "uncertain effect")
        check(api(runner, "lab/run", {"task": tasks["uncertain"]}, rc)[0] == 503, "uncertain retry")
    finally:
        if proc.poll() is None:
            proc.stdin.close()
        code = proc.wait(timeout=20)
        if code:
            raise RuntimeError("fixture cleanup failed")


if __name__ == "__main__":
    main()
