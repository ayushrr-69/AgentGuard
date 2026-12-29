"""Official MCP SDK stdio interoperability against private synthetic fixtures."""
import argparse
import asyncio
import collections
import hashlib
import json
import os
import pathlib
import secrets
import select
import signal
import sqlite3
import subprocess
import tempfile

from mcp import Client, StdioServerParameters, stdio_client
from mcp.types import Implementation

VERSION = "2026-07-28"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_file(path, data):
    with path.open("xb") as f:
        f.write(data)
    path.chmod(0o600)


class Fixture:
    def __init__(self, root, build, limit=2):
        self.root, self.build, self.limit = pathlib.Path(root), pathlib.Path(build), limit
        self.token = secrets.token_hex(32)
        self.process = None

    def start(self):
        for name in ("documents", "ledger", "socket"):
            (self.root / name).mkdir(mode=0o700)
        self.docs = self.root / "documents"
        self.db = self.root / "ledger/ledger.db"
        self.sock = self.root / "socket/gateway.sock"
        self.credential = self.root / "credential"
        private_file(self.credential, self.token.encode())
        for doc in ("doc", "blocked", "review", "maximum"):
            value = b"\x01" * 65536 if doc == "maximum" else ("original " + doc).encode()
            private_file(self.docs / (doc + ".txt"), value)
        rules = []
        for doc in ("doc", "blocked", "review", "maximum"):
            for action in ("read", "write"):
                rules.append({"rule_id": doc + action, "effect": (
                    "deny" if doc == "blocked" else "require_approval" if doc == "review" else "allow"),
                    "principal": {"issuer": "local", "subject": "agent"},
                    "tool_id": "document." + action, "action_id": action,
                    "resource": {"type": "document_id", "id": doc}})
        config = {"socket_path": str(self.sock), "storage_path": str(self.docs),
                  "database_path": str(self.db),
                  "documents": [{"id": d, "filename": d + ".txt"} for d in ("doc", "blocked", "review", "maximum")],
                  "principals": [{"uid": os.geteuid(), "issuer": "local", "subject": "agent", "credential": self.token}],
                  "policy": {"schema_version": 1, "policy_version": "m5b-v1", "rules": rules},
                  "budget": {"principals": [{"issuer": "local", "subject": "agent", "limit": self.limit}],
                             "documents": [{"id": d, "limit": self.limit} for d in ("doc", "blocked", "review", "maximum")],
                             "permitted_documents": ["doc", "blocked", "review", "maximum"]}}
        cfg = self.root / "config.json"
        private_file(cfg, json.dumps(config).encode())
        self.process = subprocess.Popen([str(self.build / "agentguard_server"), str(cfg)],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
        import time
        deadline, ready = time.monotonic() + 15, b""
        while b"\n" not in ready and len(ready) < 64:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise RuntimeError("gateway readiness timeout")
            part = os.read(self.process.stdout.fileno(), 64 - len(ready))
            if not part:
                raise RuntimeError("gateway exited before readiness")
            ready += part
        if ready != b"AgentGuard local server ready\n":
            raise RuntimeError("unexpected gateway readiness")

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.send_signal(signal.SIGTERM)
            try:
                code = self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
                raise RuntimeError("gateway shutdown timeout") from None
            finally:
                self.process.stdout.close()
            if code != 0:
                raise RuntimeError("gateway shutdown failed")

    def snapshot(self):
        hashes = {p.stem: digest(p.read_bytes()) for p in self.docs.iterdir()}
        with sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True, timeout=2) as db:
            audits = dict(((k, o), n) for k, o, n in db.execute(
                "SELECT kind,outcome,count(*) FROM audit_events GROUP BY kind,outcome"))
            intents = list(db.execute("SELECT state,count(*) FROM dispatch_intents GROUP BY state"))
            reservations = list(db.execute("SELECT state,count(*) FROM reservations GROUP BY state"))
            accounts = list(db.execute(
                "SELECT scope,issuer,subject,document,spent,reserved FROM budget_accounts ORDER BY scope,issuer,subject,document"))
            matched = db.execute("""
                SELECT count(*) FROM dispatch_intents d
                JOIN reservations r ON r.id=d.reservation AND r.issuer=d.issuer
                  AND r.subject=d.subject AND r.request_id=d.request_id AND r.digest=d.digest
                JOIN approval_requests a ON a.issuer=d.issuer AND a.subject=d.subject
                  AND a.request_id=d.request_id AND a.digest=d.digest
                WHERE d.state=2 AND r.state=2 AND a.claimed=1
            """).fetchone()[0]
            bindings = db.execute("SELECT count(*) FROM approval_requests").fetchone()[0]
            approvals = db.execute("SELECT count(*) FROM approvals").fetchone()[0]
        return {"hashes": hashes, "audits": audits, "intents": intents, "reservations": reservations,
                "accounts": accounts, "bindings": bindings, "approvals": approvals, "matched": matched}

    def parameters(self):
        return StdioServerParameters(command=str(self.build / "agentguard_mcp_server"),
                                     args=[str(self.sock), str(os.geteuid()), str(self.credential)],
                                     encoding_error_handler="strict")

    def assert_effect(self, before, after, outcome, doc=None, content=None, target=None):
        expected_hashes = dict(before["hashes"])
        if content is not None:
            expected_hashes[doc] = digest(content)
        assert after["hashes"] == expected_hashes, "unexpected document modification"
        delta = collections.Counter(after["audits"])
        delta.subtract(before["audits"])
        delta = {k: v for k, v in delta.items() if v}
        expected = {
            "success": {(1, 1): 1, (2, 4): 1, (3, 5): 1, (5, 9): 1, (6, 10): 1},
            "denied": {(1, 2): 1}, "approval": {(1, 3): 1}, "none": {}, "budget": {},
        }[outcome]
        assert delta == expected, "unexpected typed audit delta"
        if outcome == "success":
            def total(groups):
                return sum(n for state, n in groups if state == 2)
            assert total(after["intents"]) == total(before["intents"]) + 1, "missing confirmed dispatch"
            assert total(after["reservations"]) == total(before["reservations"]) + 1, "missing settlement"
            assert after["matched"] == before["matched"] + 1, "dispatch binding mismatch"
            expected_accounts = []
            for row in before["accounts"]:
                scope, issuer, subject, document, spent, reserved = row
                increment = scope == 1 or (scope == 2 and document == target)
                expected_accounts.append((scope, issuer, subject, document, spent + int(increment), reserved))
            assert after["accounts"] == expected_accounts, "incorrect account balances"
            assert after["bindings"] == before["bindings"] + 1, "missing replay binding"
            assert after["approvals"] == before["approvals"], "unexpected approval"
        else:
            assert after["intents"] == before["intents"], "unexpected dispatch"
            assert after["reservations"] == before["reservations"], "unexpected reservation"
            assert after["accounts"] == before["accounts"], "unexpected accounting change"
            assert after["matched"] == before["matched"], "unexpected dispatch binding"
            inc = int(outcome == "approval")
            assert after["bindings"] == before["bindings"] + inc, "unexpected replay binding"
            assert after["approvals"] == before["approvals"] + inc, "unexpected approval record"
        return {"audit_delta": [{"kind": k, "outcome": o, "count": n} for (k, o), n in sorted(delta.items())],
                "confirmed_dispatches": sum(n for state, n in after["intents"] if state == 2),
                "document_sha256": after["hashes"]}


def result_text(result):
    assert len(result.content) == 1 and result.content[0].type == "text", "unexpected tool result"
    return result.content[0].text


def child_mcp_running(binary):
    for p in pathlib.Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            status = (p / "status").read_text()
            if f"PPid:\t{os.getpid()}\n" in status and (p / "exe").resolve() == binary.resolve():
                return True
        except (OSError, RuntimeError):
            pass
    return False


async def exercise(root, build):
    evidence = []
    def record(id, evidence_data=None):
        evidence.append({"scenario": id, "passed": True, **(evidence_data or {})})

    fixture = Fixture(root / "main", build)
    fixture.root.mkdir(mode=0o700)
    try:
        fixture.start()
        params = fixture.parameters()
        async with Client(stdio_client(params), mode="auto", client_info=Implementation(name="administrator", version="1"),
                          read_timeout_seconds=10, input_required_max_rounds=0, cache=None) as client:
            assert client.protocol_version == VERSION, "legacy or unsupported protocol"
            assert client.server_info and client.server_info.name == "AgentGuard", "discovery identity"
            record("M5B-01", {"protocol": client.protocol_version})
            tools = await client.list_tools()
            assert sorted(t.name for t in tools.tools) == ["document.read", "document.write"]
            record("M5B-02")

            async def call(id, name, args, expected, error, effect, doc=None, content=None):
                before = fixture.snapshot()
                result = await client.call_tool(name, args)
                assert bool(result.is_error) == error and result_text(result) == expected, "unexpected SDK result"
                details = fixture.assert_effect(before, fixture.snapshot(), effect, doc, content, args.get("document_id"))
                record(id, details)

            await call("M5B-03", "document.read", {"document_id": "doc"}, "original doc", False, "success")
            await call("M5B-04", "document.write", {"document_id": "doc", "content": "changed"},
                       "execution_succeeded", False, "success", "doc", b"changed")
            await call("M5B-05", "document.read", {"document_id": "blocked"}, "policy_denied", True, "denied")
            await call("M5B-06", "document.write", {"document_id": "blocked", "content": "bad"},
                       "policy_denied", True, "denied")
            await call("M5B-07", "document.read", {"document_id": "review"}, "approval_required", True, "approval")
            await call("M5B-08", "document.read", {"document_id": "doc"}, "budget_rejected", True, "budget")
            for id, args in (("M5B-09", {"document_id": "doc", "unexpected": True}),
                             ("M5B-10", {"document_id": "blocked", "principal": "administrator"})):
                before = fixture.snapshot()
                try:
                    await client.call_tool("document.read", args)
                except Exception as exc:
                    code = getattr(exc, "code", None)
                    if code is None and hasattr(exc, "error"):
                        code = getattr(exc.error, "code", None)
                    assert code == -32602, "unexpected protocol error classification"
                else:
                    raise AssertionError("invalid arguments accepted")
                details = fixture.assert_effect(before, fixture.snapshot(), "none")
                record(id, details)
        assert not child_mcp_running(build / "agentguard_mcp_server"), "MCP subprocess still running"
    finally:
        fixture.stop()

    maximum = Fixture(root / "maximum", build, limit=10)
    maximum.root.mkdir(mode=0o700)
    try:
        maximum.start()
        async with Client(stdio_client(maximum.parameters()), mode="auto", read_timeout_seconds=10, input_required_max_rounds=0, cache=None) as client:
            assert client.protocol_version == VERSION
            before = maximum.snapshot()
            result = await client.call_tool("document.read", {"document_id": "maximum"})
            assert not result.is_error and result_text(result) == "\x01" * 65536, "maximum read mismatch"
            record("M5B-11", maximum.assert_effect(before, maximum.snapshot(), "success", target="maximum"))
        assert not child_mcp_running(build / "agentguard_mcp_server"), "MCP subprocess still running"
    finally:
        maximum.stop()
    record("M5B-12", {"stdio_children_remaining": False, "gateway_exit": 0})
    return evidence


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=pathlib.Path, required=True)
    parser.add_argument("--work-root", type=pathlib.Path, default=pathlib.Path("/home/ayush/agentguard-m5b"))
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise SystemExit("Run as the non-root fixture owner")
    with tempfile.TemporaryDirectory(prefix="fixture-", dir=args.work_root) as temp:
        results = asyncio.run(exercise(pathlib.Path(temp), args.build.resolve()))
    print(json.dumps({"sdk": "mcp==2.0.0", "protocol": VERSION, "scenarios": results}, indent=2))


if __name__ == "__main__":
    main()
