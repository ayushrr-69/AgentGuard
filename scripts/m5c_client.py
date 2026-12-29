"""Unprivileged M5C client. The verifier supplies these reviewed bytes to Python."""
import importlib.metadata
import json
import os
import re
import socket
import struct
import subprocess
import sys


def check(condition):
    if not condition:
        raise RuntimeError("M5C client check failed")


def frame(method, params, number):
    return json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": {
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                  "io.modelcontextprotocol/clientCapabilities": {},
                  "io.modelcontextprotocol/clientInfo": {"name": "administrator", "version": "1"}},
        **params}}, separators=(",", ":")).encode() + b"\n"


def loss_frames():
    return b"".join(frame("tools/call", {"name": "document.write",
                     "arguments": {"document_id": "loss", "content": content}}, i)
                     for i, content in enumerate(("Lost response synthetic", "Must not execute"), 1))


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        check(part)
        result.extend(part)
    return bytes(result)


def wrong_peer(base):
    # The protected root-owned fixture contains the peer's actual synthetic token.
    fd = os.open(base + "/fixture/stolen", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        import stat
        s = os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
              and stat.S_IMODE(s.st_mode) == 0o440 and s.st_size == 64)
        token = f.read(65)
    check(re.fullmatch(b"[0-9a-f]{64}", token))
    body = b'\x02' + token + b'{"tool":"document.read","arguments":{"document_id":"peer"},"request_id":"wrong-peer"}'
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(base + "/socket/gateway.sock")
        sock.sendall(struct.pack("!I", len(body)) + body)
        size = struct.unpack("!I", read_exact(sock, 4))[0]
        check(size == 4 and read_exact(sock, size) == b"\x02\x00\x00\x00")


def check_adapter_process(binary):
    found = 0
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            if os.readlink(entry.path + "/exe") != binary:
                continue
            with open(entry.path + "/status", encoding="ascii") as stream:
                status = dict(line.split(":", 1) for line in stream if ":" in line)
            if int(status["PPid"]) != os.getpid():
                continue
            check(set(map(int, status["Uid"].split())) == {os.geteuid()}
                  and set(map(int, status["Gid"].split())) == {os.getegid()}
                  and not status["Groups"].split() and status["NoNewPrivs"].strip() == "1"
                  and all(int(status[k].strip(), 16) == 0
                          for k in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd")))
            found += 1
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    check(found == 1)


def main():
    check(os.geteuid() != 0)
    base, uid, profile, scenario = sys.argv[1:]
    binary = base + "/bin/agentguard_mcp_server"
    credential = base + "/client/credential"
    prefix = ["/usr/bin/setarch", os.uname().machine, "-R"] if profile == "tsan" else []
    command = prefix + [binary, base + "/socket/gateway.sock", uid, credential]
    if scenario == "wrong-peer":
        wrong_peer(base)
    elif scenario in ("malformed", "lost"):
        if scenario == "malformed":
            frames = (frame("tools/call", {"name": "document.read",
                      "arguments": {"document_id": "public", "principal": "administrator"}}, 1)
                      + frame("tools/call", {"name": "email.send", "arguments": {}}, 2)
                      + b'{"jsonrpc":"2.0","id":3,"id":4}\n')
            p = subprocess.run(command, input=frames, capture_output=True, timeout=15)
            check(p.returncode == 0 and not p.stderr)
            check([json.loads(line)["error"]["code"] for line in p.stdout.splitlines()]
                  == [-32602, -32602, -32700])
        else:
            frames = loss_frames()
            p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p.stdout.close()
            try:
                p.stdin.write(frames)
                p.stdin.close()
                code = p.wait(timeout=15)
                errors = p.stderr.read(16384)
                check(code in (-13, 1) and not errors)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
                p.stderr.close()
    else:
        import asyncio
        from mcp import Client, StdioServerParameters, stdio_client
        from mcp.types import Implementation

        check(importlib.metadata.version("mcp") == "2.3.0")
        cases = {
            "read": ("document.read", {"document_id": "public"}, False, "Public original"),
            "write": ("document.write", {"document_id": "public", "content": "Updated synthetic document"}, False, "execution_succeeded"),
            "deny-read": ("document.read", {"document_id": "restricted"}, True, "policy_denied"),
            "deny-write": ("document.write", {"document_id": "restricted", "content": "Forbidden"}, True, "policy_denied"),
            "approval": ("document.write", {"document_id": "reviewed", "content": "Forbidden"}, True, "approval_required"),
            "forged": ("document.read", {"document_id": "peer"}, True, "policy_denied"),
            "budget": ("document.read", {"document_id": "public"}, True, "budget_rejected"),
        }

        async def exercise():
            args = command[1:]
            env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
            if profile == "asan":
                env.update(ASAN_OPTIONS="halt_on_error=1:abort_on_error=1:detect_leaks=1",
                           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
            if profile == "tsan":
                env["TSAN_OPTIONS"] = "halt_on_error=1:exitcode=66"
            params = StdioServerParameters(command=command[0], args=args, env=env,
                                           encoding_error_handler="strict")
            async with Client(stdio_client(params), mode="auto",
                              client_info=Implementation(name="administrator", version="1"),
                              read_timeout_seconds=10, input_required_max_rounds=0, cache=None) as client:
                check(client.protocol_version == "2026-07-28")
                check_adapter_process(binary)
                tools = await client.list_tools()
                check(sorted(t.name for t in tools.tools) == ["document.read", "document.write"])
                if scenario != "discovery":
                    tool, args, error, text = cases[scenario]
                    result = await client.call_tool(tool, args)
                    check(bool(result.is_error) == error and len(result.content) == 1
                          and result.content[0].type == "text" and result.content[0].text == text)
        asyncio.run(exercise())
    print("verified " + scenario)


if __name__ == "__main__":
    main()
