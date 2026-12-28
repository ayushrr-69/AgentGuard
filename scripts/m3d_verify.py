"""Privileged M3D verification. Only run from the verified root-owned stage."""
import os
import stat
import sys

if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and os.geteuid() == 0):
        raise SystemExit("Use the reviewed isolated root staging procedure")
    directory = os.path.dirname(os.path.abspath(__file__))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in directory[1:].split("/"):
            if part in ("", ".", ".."):
                raise SystemExit("Invalid stage")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise SystemExit("Untrusted stage parent")
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700 or not directory.startswith("/run/agentguard-m3d-review-"):
            raise SystemExit("Invalid stage")
        for name in (os.path.basename(__file__), "m3d_common.py"):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o400:
                raise SystemExit("Invalid staged file")
    finally:
        os.close(fd)
    sys.path.insert(0, directory)
    import m3d_common as c
else:
    from scripts import m3d_common as c

import argparse
from contextlib import contextmanager
import hashlib
import json
import re
import os
import select
import subprocess
import sys
import tempfile
import time


def check_process(pid, account, groups):
    with open("/proc/" + str(pid) + "/status", encoding="ascii") as f:
        status = dict(s.split(":", 1) for s in f if ":" in s)
    c.require(set(map(int, status["Uid"].split())) == {account["uid"]} and
              set(map(int, status["Gid"].split())) == {account["gid"]} and
              set(map(int, status["Groups"].split())) == set(groups) and
              status["NoNewPrivs"].strip() == "1" and
              all(int(status[k].strip(), 16) == 0 for k in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd")),
              "unsafe running process")


def record_public(root, manifest):
    directory = os.open("documents", c.DIR_FLAGS, dir_fd=root)
    try:
        c.require(c.metadata(os.fstat(directory)) == manifest["resources"]["documents"], "directory changed")
        fd = os.open("public.txt", c.FILE_FLAGS, dir_fd=directory)
        try:
            s = os.fstat(fd)
            c.require(c.stat.S_ISREG(s.st_mode) and s.st_uid == manifest["accounts"][c.NAMES[0]]["uid"]
                      and c.stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1, "invalid document")
            data = os.read(fd, 65537)
            c.require(data == b"Updated synthetic document", "unexpected document content")
            manifest["resources"]["documents/public.txt"] = c.metadata(s)
            c.save_manifest(root, manifest)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def read_ready(stream, timeout=15):
    deadline = time.monotonic() + timeout
    message = bytearray()
    while len(message) < 128:
        remaining = deadline - time.monotonic()
        c.require(remaining > 0 and select.select([stream], [], [], remaining)[0], "server readiness timeout")
        chunk = os.read(stream.fileno(), 128 - len(message))
        c.require(chunk, "server exited before readiness")
        message.extend(chunk)
        if b"\n" in message:
            c.require(message == b"AgentGuard local server ready\n", "invalid server readiness")
            return
    raise RuntimeError("invalid server readiness")


def run_process(args, data, profile, allowed=(0,)):
    try:
        result = subprocess.run(args, input=data, capture_output=True, cwd="/",
                                env=c.profile_env(profile), close_fds=True, timeout=15)
    except subprocess.TimeoutExpired:
        raise RuntimeError("subprocess timeout") from None
    c.check_result(result.returncode, result.stderr, allowed)
    return result


@contextmanager
def server_process(accounts, args, profile):
    with tempfile.TemporaryFile() as errors:
        proc = subprocess.Popen(c.user_command(accounts, c.NAMES[0], c.target(profile, args), profile),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
                                cwd="/", env=c.profile_env(profile), close_fds=True)
        try:
            read_ready(proc.stdout)
            yield proc
        finally:
            failing = sys.exc_info()[0] is not None
            if proc.poll() is None:
                proc.terminate()
            try:
                code = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise RuntimeError("server shutdown timeout") from None
            finally:
                proc.stdout.close()
            errors.seek(0)
            detail = errors.read(16384)
            if failing:
                if detail:
                    print("server: " + c.diagnostic(detail), file=sys.stderr)
            else:
                c.check_result(code, detail)


LEDGER_CHECK = r"""
import sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
db.execute("PRAGMA query_only=ON")
db.set_progress_handler(lambda: 1, 100000)
def one(sql):
    return db.execute(sql).fetchone()[0]
ok = (one("PRAGMA user_version") == 5 and
      one("SELECT count(*) FROM dispatch_intents WHERE state=2") == 4 and
      one("SELECT count(*) FROM dispatch_intents") == 4 and
      one("SELECT count(*) FROM reservations WHERE state=2") == 4 and
      one("SELECT count(*) FROM approval_requests WHERE claimed=1") == 4 and
      one("SELECT count(*) FROM approvals WHERE state=1") == 1 and
      one("SELECT count(*) FROM budget_accounts WHERE scope=1 AND spent=2 AND reserved=0") == 2 and
      one("SELECT count(*) FROM budget_accounts WHERE scope=2 AND spent=2 AND reserved=0") == 2 and
      one("SELECT count(*) FROM audit_events WHERE kind=1 AND outcome=2") == 2 and
      one("SELECT count(*) FROM audit_events WHERE kind=1 AND outcome=3") == 1 and
      one("SELECT count(*) FROM audit_events WHERE kind=3 AND outcome=5") == 4 and
      one("SELECT count(*) FROM audit_events WHERE kind=6 AND outcome=10") == 4)
db.close()
sys.exit(0 if ok else 1)
"""

JOURNAL_HOLD = r"""
import sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=rw", uri=True, timeout=1)
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE approval_clock SET last_ms=last_ms+1 WHERE singleton=1")
print("journal ready", flush=True)
sys.stdin.buffer.read(1)
db.rollback()
db.close()
"""


def client_arguments(server_uid, credential, action, doc, request_id, fixture=False):
    c.require(credential in ("client/credential", "peer/credential", "fixture/stolen") and
              action in ("read", "write") and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", request_id),
              "invalid client invocation")
    c.require(fixture == (credential == "fixture/stolen"), "invalid fixture mode")
    args = [c.BASE + "/bin/agentguard_client", c.BASE + "/socket/gateway.sock",
            c.BASE + "/" + credential, str(server_uid), action, doc, request_id]
    return args + (["--root-fixture"] if fixture else [])


def main(profile):
    root = c.open_dir(c.BASE, trusted=True)
    try:
        m = c.load_manifest(root)
        c.require_ready(m)
        c.require(profile == m["profile"], "build profile mismatch")
        c.validate_accounts(m["accounts"], m["tag"])
        c.validate_resources(m)
        accounts = m["accounts"]
        c.no_processes({a["uid"] for a in accounts.values()})
        binary_dir = os.open("bin", c.DIR_FLAGS, dir_fd=root)
        try:
            c.require(c.metadata(os.fstat(binary_dir)) == m["resources"]["bin"], "binary directory changed")
            for name, expected in m["artifacts"].items():
                data = c.read_file(binary_dir, name, 0, 0o555, 268435456)
                c.require(hashlib.sha256(data).hexdigest() == expected and
                          c.metadata(os.stat(name, dir_fd=binary_dir, follow_symlinks=False)) ==
                          m["resources"]["bin/" + name], "installed artifact changed")
        finally:
            os.close(binary_dir)
        server, client, peer = (accounts[n] for n in c.NAMES)
        def run(name, args, data=b"", allowed=(0,)):
            return run_process(c.user_command(accounts, name, args, profile), data, profile, allowed)
        for name in c.NAMES:
            run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", "pass"])
            print(name + ": identity and capabilities verified")
        executable = c.BASE + "/bin/agentguard_server"
        args = [executable, c.BASE + "/server/config.json"]
        for config in ("invalid.json", "missing.json"):
            bad = subprocess.run(c.user_command(accounts, c.NAMES[0], [executable, c.BASE + "/server/" + config], profile),
                                 stdin=subprocess.DEVNULL, capture_output=True, cwd="/", env=c.profile_env(profile), timeout=15)
            c.require(bad.returncode == 1 and not bad.stdout and
                      bad.stderr == b"AgentGuard server initialization or operation failed\n",
                      "invalid or missing configuration did not fail cleanly")
        ledger = c.BASE + "/ledger/ledger.db"
        def call(name, credential, action, doc, request_id, data=b"", fixture=False, allowed=(0,)):
            argv = client_arguments(server["uid"], credential, action, doc, request_id, fixture)
            return run(name, c.target(profile, argv), data, allowed)
        def expect(result, code):
            c.require(result.stdout.strip() == code, "unexpected gateway outcome")
        check = r"""
import errno, os, sys
b, pid, other = sys.argv[1], int(sys.argv[2]), sys.argv[3]
checks = [
 lambda: os.open(b+'/documents/public.txt', os.O_RDONLY),
 lambda: os.open(b+'/documents/public.txt', os.O_WRONLY),
 lambda: os.open(b+'/documents/new.txt', os.O_CREAT|os.O_WRONLY, 0o600),
 lambda: os.unlink(b+'/documents/public.txt'),
 lambda: os.open(b+'/server/config.json', os.O_RDONLY),
 lambda: os.open(b+'/'+other+'/credential', os.O_RDONLY),
 lambda: os.open(b+'/bin/agentguard_server', os.O_WRONLY),
 lambda: os.unlink(b+'/socket/gateway.sock'),
 lambda: os.rename(b+'/socket/gateway.sock', b+'/socket/other.sock'),
 lambda: os.open(b+'/socket/new.sock', os.O_CREAT|os.O_WRONLY, 0o600),
 lambda: os.open(b+'/fixture/stolen', os.O_WRONLY),
 lambda: os.chmod(b+'/fixture/stolen', 0o600),
 lambda: os.unlink(b+'/fixture/stolen'),
 lambda: os.listdir(b+'/ledger'),
 lambda: os.stat(b+'/ledger/ledger.db'),
 lambda: os.open(b+'/ledger/ledger.db', os.O_RDONLY),
 lambda: os.open(b+'/ledger/ledger.db', os.O_WRONLY|os.O_TRUNC),
 lambda: os.unlink(b+'/ledger/ledger.db'),
 lambda: os.rename(b+'/ledger/ledger.db', b+'/ledger/other.db'),
 lambda: os.open(b+'/ledger/new', os.O_CREAT|os.O_WRONLY, 0o600),
 lambda: os.open(b+'/ledger/ledger.db.gateway-lock', os.O_RDWR),
 lambda: os.kill(pid, 0),
 lambda: os.open('/proc/'+str(pid)+'/mem', os.O_RDONLY)]
for op in checks:
    try: result = op()
    except OSError as e:
        if e.errno not in (errno.EACCES, errno.EPERM): sys.exit(1)
    else:
        if isinstance(result, int): os.close(result)
        sys.exit(1)
"""
        with server_process(accounts, args, profile) as proc:
            check_process(proc.pid, server, [])
            for name, credential in ((c.NAMES[1], "client/credential"), (c.NAMES[2], "peer/credential")):
                other = "peer" if name == c.NAMES[1] else "client"
                run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", check, c.BASE, str(proc.pid), other])
            result = call(c.NAMES[1], "client/credential", "read", "public", "agent-read")
            c.require(result.stdout == b"execution_succeeded\nPublic original\n", "read failed")
            expect(call(c.NAMES[1], "client/credential", "write", "public", "agent-write",
                        b"Updated synthetic document"), b"execution_succeeded")
            record_public(root, m)
            for doc, outcome in (("restricted", b"policy_denied"), ("reviewed", b"approval_required")):
                result = call(c.NAMES[1], "client/credential", "write", doc, "test-" + doc,
                              b"forbidden", allowed=(3,))
                if doc == "reviewed":
                    c.require(re.fullmatch(rb"approval_required\napproval_id [0-9a-f]{32}\n", result.stdout),
                              "invalid approval reference")
                else:
                    expect(result, outcome)
            result = call(c.NAMES[2], "fixture/stolen", "read", "peer", "peer-fixture", fixture=True)
            c.require(result.stdout == b"execution_succeeded\nPeer original\n", "peer fixture failed")
            expect(call(c.NAMES[1], "fixture/stolen", "read", "peer", "stolen",
                        fixture=True, allowed=(3,)), b"authentication_rejected")
            expect(call(c.NAMES[2], "peer/credential", "read", "public", "peer-denied",
                        allowed=(3,)), b"policy_denied")
            expect(call(c.NAMES[1], "client/credential", "read", "../public", "traversal",
                        allowed=(3,)), b"request_invalid")
            result = call(c.NAMES[2], "peer/credential", "read", "peer", "peer-read")
            c.require(result.stdout == b"execution_succeeded\nPeer original\n", "peer read failed")
            expect(call(c.NAMES[1], "client/credential", "write", "public", "agent-write",
                        b"Updated synthetic document", allowed=(3,)), b"replay_rejected")
            expect(call(c.NAMES[1], "client/credential", "write", "public", "agent-full",
                        b"forbidden", allowed=(3,)), b"budget_rejected")
            legacy = r"""
import socket, struct, sys
s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
p=b'\x01'+b'0'*64+b'{}'; s.sendall(struct.pack('!I',len(p))+p)
def read(n):
    b=b''
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: sys.exit(1)
        b+=x
    return b
n=struct.unpack('!I',read(4))[0]
sys.exit(0 if n==4 and read(n)[:2]==bytes([2,2]) else 1)
"""
            run(c.NAMES[1], ["/usr/bin/python3", "-I", "-S", "-B", "-c", legacy,
                             c.BASE + "/socket/gateway.sock"])
        with server_process(accounts, args, profile) as proc:
            check_process(proc.pid, server, [])
            expect(call(c.NAMES[1], "client/credential", "write", "public", "agent-write",
                        b"Updated synthetic document", allowed=(3,)), b"replay_rejected")
            expect(call(c.NAMES[2], "peer/credential", "read", "peer", "peer-full",
                        allowed=(3,)), b"budget_rejected")
        c.require(not os.path.lexists(c.BASE + "/socket/gateway.sock"), "socket cleanup failed")
        for doc, expected in (("restricted", b"Restricted original"), ("reviewed", b"Review original"),
                              ("peer", b"Peer original"), ("public", b"Updated synthetic document")):
            directory = os.open("documents", c.DIR_FLAGS, dir_fd=root)
            try:
                c.require(c.read_file(directory, doc + ".txt", server["uid"], 0o600, 65536) == expected,
                          "document content changed unexpectedly")
            finally:
                os.close(directory)
        run(c.NAMES[0], ["/usr/bin/python3", "-I", "-S", "-B", "-c", LEDGER_CHECK, ledger])
        # Hold a real rollback journal as the unprivileged server identity.
        proc = subprocess.Popen(c.user_command(accounts, c.NAMES[0],
                                ["/usr/bin/python3", "-I", "-S", "-B", "-c", JOURNAL_HOLD, ledger], profile),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                cwd="/", env=c.profile_env(profile), close_fds=True)
        try:
            c.require(select.select([proc.stdout], [], [], 10)[0] and
                      os.read(proc.stdout.fileno(), 64) == b"journal ready\n", "journal startup failed")
            journal = os.stat(ledger + "-journal", follow_symlinks=False)
            c.require(c.stat.S_ISREG(journal.st_mode) and journal.st_uid == server["uid"] and
                      journal.st_nlink == 1 and c.stat.S_IMODE(journal.st_mode) == 0o600,
                      "invalid live journal")
            for name in c.NAMES[1:]:
                run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c",
                           "import os,sys,errno\ntry: os.open(sys.argv[1],os.O_RDWR)\nexcept OSError as e: sys.exit(0 if e.errno in (errno.EACCES,errno.EPERM) else 1)\nsys.exit(1)",
                           ledger + "-journal"])
            _, errors = proc.communicate(b"x", timeout=10)
            c.check_result(proc.returncode, errors)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        c.require(not os.path.lexists(ledger + "-journal"), "journal remains after rollback")
        print("M3D transport, isolation, accounting, restart and journal checks passed")
    finally:
        os.close(root)


if __name__ == "__main__":
    c.stage_guard(__file__)
    p = argparse.ArgumentParser()
    p.add_argument("--profile", choices=tuple(c.PROFILE_ENVS), required=True)
    main(p.parse_args().profile)
