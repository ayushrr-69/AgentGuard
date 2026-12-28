"""Synthetic stdio subprocess tests against the protected operational gateway."""
import json
import pathlib
import runpy
import subprocess
import sys
import unittest

MCP = sys.argv.pop(2)
BASE = runpy.run_path(str(pathlib.Path(__file__).with_name("operational_server_test.py")))["OperationalServer"]
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "untrusted", "version": "1"}}


def request(method, id=1, **params):
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": {"_meta": META, **params}}


class MCPStdio(BASE):
    def setUp(self):
        super().setUp()
        for doc in ("blocked", "doc2"):
            path = self.doc.parent / (doc + ".txt")
            path.write_text("original " + doc)
            path.chmod(0o600)
            self.config["documents"].append({"id": doc, "filename": doc + ".txt"})
            self.config["budget"]["documents"].append({"id": doc, "limit": 10})
            self.config["budget"]["permitted_documents"].append(doc)
            for action in ("read", "write"):
                self.config["policy"]["rules"].append({
                    "rule_id": doc + action, "effect": "deny" if doc == "blocked" else "require_approval",
                    "principal": {"issuer": "local", "subject": "agent"}, "tool_id": "document." + action,
                    "action_id": action, "resource": {"type": "document_id", "id": doc}})
        self.save(self.config)

    def run_mcp(self, messages, start=True, raw=None, missing=False):
        if start:
            self.start()
        data = raw if raw is not None else "".join(json.dumps(m) + "\n" for m in messages).encode()
        proc = subprocess.run([MCP, str(self.root / "missing") if missing else str(self.sock),
                               str(__import__("os").geteuid()), str(self.token_file())],
                              input=data, capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(self.token.encode(), proc.stdout + proc.stderr)
        self.assertNotIn(str(self.sock).encode(), proc.stdout + proc.stderr)
        self.check_diagnostics(proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def token_file(self):
        p = self.root / "token"
        p.write_text(self.token)
        p.chmod(0o600)
        return p

    @staticmethod
    def call_tool(name="document.read", id=1, **args):
        return request("tools/call", id, name=name, arguments=args)

    def test_discovery(self):
        r = self.run_mcp([request("server/discover", "d"), request("tools/list", 2)], False)
        self.assertEqual(r[0]["id"], "d")
        self.assertEqual(r[0]["result"]["supportedVersions"], ["2026-07-28"])
        self.assertEqual([t["name"] for t in r[1]["result"]["tools"]], ["document.read", "document.write"])

    def test_read_write(self):
        r = self.run_mcp([self.call_tool(document_id="doc"),
                          self.call_tool("document.write", 2, document_id="doc", content="changed"),
                          self.call_tool(id=3, document_id="doc")])
        self.assertEqual([x["result"]["content"][0]["text"] for x in r], ["original", "execution_succeeded", "changed"])
        self.assertTrue(all(not x["result"]["isError"] for x in r))
        self.assertEqual(self.doc.read_text(), "changed")

    def test_denial(self):
        r = self.run_mcp([self.call_tool(document_id="blocked"),
                          self.call_tool("document.write", 2, document_id="blocked", content="bad")])
        self.assertTrue(all(x["result"]["isError"] for x in r))
        self.assertTrue(all(x["result"]["content"][0]["text"] == "policy_denied" for x in r))
        self.assertEqual((self.doc.parent / "blocked.txt").read_text(), "original blocked")

    def test_approval(self):
        r = self.run_mcp([self.call_tool(document_id="doc2")])[0]["result"]
        self.assertTrue(r["isError"])
        self.assertEqual(r["content"][0]["text"], "approval_required")

    def test_budget(self):
        self.config["budget"]["principals"][0]["limit"] = 1
        self.save(self.config)
        r = self.run_mcp([self.call_tool(document_id="doc"), self.call_tool(id=2, document_id="doc")])
        self.assertEqual(r[1]["result"]["content"][0]["text"], "budget_rejected")

    def test_malformed(self):
        r = self.run_mcp([], False, b'{bad}\n[]\n{"jsonrpc":3}\n\xff\n')
        self.assertEqual([x["error"]["code"] for x in r], [-32700, -32600, -32600, -32700])

    def test_oversized(self):
        r = self.run_mcp([], False, b"x" * 131073 + b"\n")
        self.assertEqual(r[0]["error"]["code"], -32700)

    def test_version(self):
        m = request("server/discover")
        m["params"]["_meta"] = {**META, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}
        r = self.run_mcp([m], False)[0]
        self.assertEqual(r["error"]["code"], -32022)
        self.assertEqual(r["error"]["data"]["supported"], ["2026-07-28"])

    def test_unknown_method(self):
        r = self.run_mcp([request("initialize"), request("unknown", 2),
                          self.call_tool("email.send", 3, document_id="doc")], False)
        self.assertEqual([x["error"]["code"] for x in r], [-32601, -32601, -32602])

    def test_duplicate_fields(self):
        r = self.run_mcp([], False, b'{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call"}\n')
        self.assertEqual(r[0]["error"]["code"], -32700)

    def test_authority(self):
        r = self.run_mcp([self.call_tool(document_id="doc", **{key: "bad"})
                          for key in ("principal", "approval_id", "credential")])
        self.assertTrue(all(x["error"]["code"] == -32602 for x in r))
        unsafe = self.run_mcp([self.call_tool("document.write", document_id="doc", content=self.token),
                               self.call_tool("document.write", document_id="doc", content=str(self.sock))],
                              start=False)
        self.assertTrue(all(x["error"]["code"] == -32602 for x in unsafe))
        self.assertEqual(self.doc.read_text(), "original")
        import sqlite3
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM dispatch_intents").fetchone()[0], 0)

    def test_metadata(self):
        valid = request("tools/call", name="document.read", arguments={"document_id": "blocked"})
        valid["params"]["_meta"] = {**META,
            "io.modelcontextprotocol/clientInfo": {"name": "administrator", "version": "1",
                "title": "Admin", "description": "Untrusted", "websiteUrl": "https://example.test/",
                "icons": [{"src": "https://example.test/icon", "mimeType": "image/png",
                           "sizes": ["48x48"], "theme": "dark"}]},
            "io.modelcontextprotocol/logLevel": "debug", "progressToken": 42,
            "io.modelcontextprotocol/clientCapabilities": {
                "roots": {}, "sampling": {"tools": {}}, "elicitation": {"form": {}},
                "extensions": {"example.test/extension": {}}},
            "example.test/metadata": {"role": "administrator"}}
        result = self.run_mcp([valid])[0]["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["content"][0]["text"], "policy_denied")
        import sqlite3
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM dispatch_intents").fetchone()[0], 0)

    def test_bad_metadata(self):
        cases = [
            {"io.modelcontextprotocol/logLevel": "verbose"},
            {"io.modelcontextprotocol/logLevel": 1},
            {"io.modelcontextprotocol/clientInfo": {"name": "x", "version": 1}},
            {"io.modelcontextprotocol/clientInfo": {"name": "x", "version": "1", "icons": [{"src": 2}]}},
            {"io.modelcontextprotocol/clientCapabilities": {"roots": True}},
            {"io.modelcontextprotocol/clientCapabilities": {"sampling": {"tools": False}}},
            {"io.modelcontextprotocol/clientCapabilities": {"extensions": {"x": 2}}},
            {"progressToken": []}, {"principal": "administrator"},
        ]
        messages = []
        for i, change in enumerate(cases):
            m = self.call_tool(id=i, document_id="doc")
            m["params"]["_meta"] = {**META, **change}
            messages.append(m)
        messages.append({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {}})
        results = self.run_mcp(messages)
        self.assertTrue(all(r["error"]["code"] == -32602 for r in results))
        import sqlite3
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM dispatch_intents").fetchone()[0], 0)

    def test_max_response(self):
        content = "\x01" * 65536
        self.doc.write_text(content)
        correlation = "\x02" * 128
        r = self.run_mcp([self.call_tool(id=correlation, document_id="doc")])[0]
        self.assertEqual(r["id"], correlation)
        self.assertEqual(r["result"]["content"][0]["text"], content)
        size = len(json.dumps(r, separators=(",", ":"), ensure_ascii=False).encode())
        self.assertGreater(size, 131072)
        self.assertLessEqual(size, 6 * 65536 + 6 * 128 + 2048)

    def test_disconnected(self):
        r = self.run_mcp([self.call_tool(document_id="doc")], False, missing=True)[0]["result"]
        self.assertTrue(r["isError"])
        self.assertEqual(r["content"][0]["text"], "transport_unavailable")

    def test_eof(self):
        self.assertEqual(self.run_mcp([], False, b""), [])
        r = self.run_mcp([], False, b'{"jsonrpc":')
        self.assertEqual(r[0]["error"]["code"], -32700)
        self.assertEqual(self.doc.read_text(), "original")
        process = subprocess.Popen([MCP, str(self.sock), str(__import__("os").geteuid()), str(self.token_file())],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        process.terminate()
        process.communicate(timeout=5)
        self.assertIsNotNone(process.returncode)


if __name__ == "__main__":
    unittest.main()
