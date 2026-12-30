"""Privileged M5C verification. Only run from the verified root-owned stage."""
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
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700 or not directory.startswith("/run/agentguard-m5c-review-"):
            raise SystemExit("Invalid stage")
        for name in (os.path.basename(__file__), "m5c_common.py"):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o400:
                raise SystemExit("Invalid staged file")
    finally:
        os.close(fd)
    sys.path.insert(0, directory)
    import m5c_common as c
else:
    from scripts import m5c_common as c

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


def run_process(args, data, profile, allowed=(0,), timeout=15):
    try:
        result = subprocess.run(args, input=data, capture_output=True, cwd="/",
                                env=c.profile_env(profile), close_fds=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("subprocess timeout") from None
    c.check_result(result.returncode, result.stderr, allowed)
    return result


def startup_command(accounts, executable, config, profile):
    return c.user_command(accounts, c.NAMES[0], c.target(profile, [executable, config]), profile)


def check_startup_failure(result):
    c.require(result.returncode == 1 and not result.stdout and
              result.stderr == b"AgentGuard server initialization or operation failed\n",
              "invalid or missing configuration did not fail cleanly")


def idle_inventory(root, manifest):
    """Check the complete idle tree without opening document or credential contents."""
    resources = manifest["resources"]
    c.require(set(os.listdir(root)) == {p for p in resources if "/" not in p} | {c.MANIFEST},
              "unexpected runtime entry")
    result = {}
    for name, expected in resources.items():
        parts = name.split("/")
        fd = root
        if len(parts) == 2:
            fd = os.open(parts[0], c.DIR_FLAGS, dir_fd=root)
        try:
            if fd != root:
                c.require(c.metadata(os.fstat(fd)) == resources[parts[0]], "directory changed")
            s = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            c.require(c.metadata(s) == expected and
                      (c.stat.S_ISDIR(s.st_mode) or (c.stat.S_ISREG(s.st_mode) and s.st_nlink == 1)),
                      "runtime entry changed")
            if c.stat.S_ISREG(s.st_mode):
                result[name] = (s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            if c.stat.S_ISDIR(s.st_mode):
                child = os.open(name, c.DIR_FLAGS, dir_fd=root)
                try:
                    c.require(c.metadata(os.fstat(child)) == expected and
                              set(os.listdir(child)) == {p.split("/")[1] for p in resources
                                                         if p.startswith(name + "/")},
                              "unexpected directory entry")
                finally:
                    os.close(child)
        finally:
            if fd != root:
                os.close(fd)
    return result


def document_snapshot(root, uid):
    fd = os.open("documents", c.DIR_FLAGS, dir_fd=root)
    try:
        result = []
        for name in ("public", "restricted", "reviewed", "peer"):
            path = name + ".txt"
            info = os.stat(path, dir_fd=fd, follow_symlinks=False)
            result.append((c.metadata(info), info.st_mtime_ns, info.st_ctime_ns,
                           c.read_file(fd, path, uid, 0o600, 65536)))
        return tuple(result)
    finally:
        os.close(fd)


def check_protected_file(path, server, expected=None):
    info = os.stat(path, follow_symlinks=False)
    c.require(c.stat.S_ISREG(info.st_mode) and info.st_uid == server["uid"] and
              info.st_gid == server["gid"] and info.st_nlink == 1 and
              c.stat.S_IMODE(info.st_mode) == 0o600, "invalid protected file")
    if expected is not None:
        c.require(c.metadata(info) == expected, "protected file changed")


def recorded_file(root, manifest, path):
    parent, name = path.split("/")
    fd = os.open(parent, c.DIR_FLAGS, dir_fd=root)
    try:
        c.require(c.metadata(os.fstat(fd)) == manifest["resources"][parent], "protected directory changed")
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        c.require(c.stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                  c.metadata(info) == manifest["resources"][path], "protected file changed")
    finally:
        os.close(fd)


def protected_paths(root, manifest, other):
    files = ["documents/" + name + ".txt" for name in ("public", "restricted", "reviewed", "peer", "loss")]
    files += ["server/config.json", "server/invalid.json", "ledger/ledger.db",
              "ledger/ledger.db.gateway-lock", other + "/credential"]
    binaries = ["bin/" + name for name in ("agentguard_server", "agentguard_client", "agentguard_mcp_server")]
    for path in files + binaries:
        recorded_file(root, manifest, path)
    return [(c.BASE + "/" + p, False) for p in files] + [(c.BASE + "/" + p, True) for p in binaries]


LEDGER = r"""
import json, sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True, timeout=2)
db.execute("PRAGMA query_only=ON")
db.set_progress_handler(lambda: 1, 100000)
def rows(sql):
    result = db.execute(sql).fetchmany(257)
    if len(result) > 256: sys.exit(1)
    return result
result = {
    "accounts": rows("SELECT scope,issuer,subject,document,limit_units,spent,reserved FROM budget_accounts"),
    "claims": rows("SELECT issuer,subject,request_id,lower(hex(digest)),claimed FROM approval_requests"),
    "reservations": rows("SELECT id,issuer,subject,request_id,lower(hex(digest)),document,state FROM reservations"),
    "intents": rows("SELECT id,reservation,issuer,subject,request_id,lower(hex(digest)),state FROM dispatch_intents"),
    "approvals": rows("SELECT id,issuer,subject,request_id,lower(hex(digest)),state,approver_issuer,approver_subject FROM approvals"),
    "audit": rows("SELECT correlation,kind,outcome FROM audit_events"),
    "clock": rows("SELECT last_ms FROM approval_clock WHERE singleton=1"),
}
db.close()
print(json.dumps(result))
"""

JOURNAL = r"""
import sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=rw", uri=True, timeout=2)
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE approval_clock SET last_ms=last_ms+1 WHERE singleton=1")
print("ready", flush=True)
sys.stdin.buffer.read(1)
db.rollback()
db.close()
"""

DIRECT_DENIAL = r"""
import errno, json, os, sys
paths, own, pid = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
source = own + "/.m5c-probe"
fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
os.close(fd)
try:
    def denied(op):
        try: value = op()
        except OSError as e:
            if e.errno not in (errno.EACCES, errno.EPERM): sys.exit(1)
        else:
            if isinstance(value, int): os.close(value)
            sys.exit(1)
    for path, readable in paths:
        if readable:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            os.close(fd)
            if not os.access(path, os.X_OK): sys.exit(1)
        else:
            denied(lambda: os.open(path, os.O_RDONLY | os.O_NOFOLLOW))
        for op in (lambda: os.open(path, os.O_WRONLY | os.O_NOFOLLOW),
                   lambda: os.rename(path, path + ".moved"), lambda: os.replace(source, path),
                   lambda: os.unlink(path)):
            denied(op)
    if pid:
        denied(lambda: os.kill(int(pid), 0))
        denied(lambda: os.open("/proc/" + pid + "/mem", os.O_RDONLY))
finally:
    if os.path.exists(source): os.unlink(source)
"""

SDK_PREFLIGHT = r"""
import json, os, stat, sys
root, owner = sys.argv[1], int(sys.argv[2])
venv = root + "/venv"
system_python = os.path.realpath("/usr/bin/python3")
def fail(code, location):
    print(json.dumps({"code": code, "location": location}))
    sys.exit(1)
def label(path):
    known = {"/": "root", "/home": "home", "/home/runner": "runner_home",
             "/home/runner/agentguard-build": "build_root", "/var": "var",
             "/var/lib": "sdk_parent", root: "sdk_root",
             venv: "venv", venv + "/bin": "venv_bin", venv + "/lib": "venv_lib",
             venv + "/bin/python": "venv_python"}
    if path in known: return known[path]
    if path == os.path.dirname(root): return "profile"
    for package in ("mcp", "mcp_types", "pip"):
        if ("/site-packages/" + package + "/") in path: return package
    return "venv_entry" if path.startswith(venv + "/") else "ancestor"
def check(path, directory):
    loc = label(path)
    try:
        link = os.path.islink(path)
        target = os.path.realpath(path) if link else path
        if link and not (target.startswith(venv + "/") or target == system_python):
            fail("symlink_target", loc)
        s = os.stat(path)
    except OSError:
        fail("path_unavailable", loc)
    if directory and not stat.S_ISDIR(s.st_mode) or not directory and not stat.S_ISREG(s.st_mode):
        fail("wrong_type", loc)
    if s.st_uid not in (0, owner): fail("owner_mismatch", loc)
    if s.st_mode & 0o022: fail("unsafe_mode", loc)
    if os.access(path, os.W_OK): fail("caller_writable", loc)
    if not os.access(path, os.R_OK): fail("read_denied", loc)
    if directory and not os.access(path, os.X_OK): fail("traversal_denied", loc)
parents = []
path = venv
while True:
    parents.append(path)
    if path == "/": break
    path = os.path.dirname(path)
for path in reversed(parents): check(path, True)
def walk_error(error):
    fail("tree_unavailable", "venv")
for directory, dirs, files in os.walk(venv, onerror=walk_error, followlinks=False):
    check(directory, True)
    for name in dirs: check(os.path.join(directory, name), True)
    for name in files: check(os.path.join(directory, name), False)
if not os.access(venv + "/bin/python", os.X_OK): fail("execute_denied", "venv_python")
print(json.dumps({"code": "ok", "location": "venv"}))
"""

SDK_RUNTIME = r"""
import contextlib, importlib, importlib.metadata, io, json, os, sys
expected = sys.argv[1] + "/venv"
def fail(code, location):
    print(json.dumps({"code": code, "location": location}))
    sys.exit(1)
if sys.version_info[:2] != (3, 10) or sys.prefix != expected or sys.prefix == sys.base_prefix:
    fail("interpreter_mismatch", "venv_python")
for distribution, module, version in (("mcp", "mcp", "2.3.0"),
                                       ("mcp-types", "mcp_types", "2.3.0"),
                                       ("pip", "pip", "26.3.1")):
    try:
        actual = importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        fail("metadata_missing", module)
    if actual != version: fail("version_mismatch", module)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            loaded = importlib.import_module(module)
    except Exception:
        fail("import_failed", module)
    if not os.path.abspath(loaded.__file__).startswith(expected + "/"):
        fail("import_origin", module)
print(json.dumps({"code": "ok", "location": "venv"}))
"""

SDK_CODES = {"ok", "symlink_target", "path_unavailable", "wrong_type", "owner_mismatch",
             "unsafe_mode", "caller_writable", "read_denied", "traversal_denied", "tree_unavailable",
             "execute_denied", "interpreter_mismatch", "metadata_missing", "version_mismatch",
             "import_failed", "import_origin"}
SDK_LOCATIONS = {"root", "home", "runner_home", "build_root", "var", "sdk_parent", "profile", "sdk_root", "venv",
                 "venv_bin", "venv_lib", "venv_python", "venv_entry", "ancestor", "mcp", "mcp_types", "pip"}


def check_sdk_result(result):
    # Never relay subprocess text, paths, environment values or tracebacks.
    try:
        if result.stderr or len(result.stdout) > 256:
            raise ValueError()
        value = json.loads(result.stdout)
        if (set(value) != {"code", "location"} or value["code"] not in SDK_CODES or
                value["location"] not in SDK_LOCATIONS or
                result.returncode != (0 if value["code"] == "ok" else 1)):
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise RuntimeError("SDK access check failed: sdk_process_failed") from None
    if value["code"] != "ok":
        raise RuntimeError("SDK access check failed: %s (%s)" % (value["code"], value["location"]))


def action_digest(subject, tool, document, content=None):
    fields = ["agentguard-action-v1", "local", subject, "document." + tool, tool,
              "document_id", document, "synthetic-m5c"]
    if content is not None:
        fields += ["content", content]
    fields += ["document_id", document]
    parts = [s.encode() for s in fields]
    return hashlib.sha256(b"".join(len(s).to_bytes(4, "big") + s for s in parts)).hexdigest()


def require_loss_capacity(data):
    # Both queued writes have the same policy resource and each costs one unit.
    accounts = {tuple(row[:4]): row[4:] for row in data["accounts"]}
    c.require(len(accounts) == len(data["accounts"]), "duplicate budget account")
    for key in ((1, "local", "agent", ""), (2, "", "", "loss")):
        c.require(key in accounts, "missing loss budget account")
        limit, spent, reserved = accounts[key]
        c.require(limit - spent - reserved >= 1, "queued write lacks budget headroom")


def require_loss_policy(policy, budget):
    matches = [r for r in policy["rules"] if
               r["principal"] == {"issuer": "local", "subject": "agent"} and
               r["tool_id"] == "document.write" and r["action_id"] == "write" and
               r["resource"] == {"type": "document_id", "id": "loss"}]
    c.require(len(matches) == 1 and matches[0]["effect"] == "allow" and
              "loss" in budget["permitted_documents"], "queued writes not explicitly permitted")


POLICY_VIEW = r"""
import json, sys
with open(sys.argv[1], "rb") as f:
    raw = f.read(1048577)
if len(raw) > 1048576: sys.exit(1)
config = json.loads(raw)
print(json.dumps({"policy": config["policy"], "budget": config["budget"]}))
"""


def verify_loss_transition(before, after):
    """Require exactly one completed write and enough capacity for the second."""
    from collections import Counter
    require_loss_capacity(before)
    require_loss_capacity(after)
    expected_accounts = []
    for row in before["accounts"]:
        row = list(row)
        if tuple(row[:4]) in ((1, "local", "agent", ""), (2, "", "", "loss")):
            row[5] += 1
        expected_accounts.append(tuple(row))
    c.require(Counter(map(tuple, after["accounts"])) == Counter(expected_accounts), "loss accounting mismatch")
    additions = {}
    for table, count in (("claims", 1), ("reservations", 1), ("intents", 1), ("approvals", 0), ("audit", 5)):
        old, new = Counter(map(tuple, before[table])), Counter(map(tuple, after[table]))
        c.require(not (old - new), "loss removed durable records")
        additions[table] = new - old
        c.require(sum(additions[table].values()) == count, "unexpected loss " + table)
    claim = next(iter(additions["claims"]))
    issuer, subject, request, digest, claimed = claim
    c.require((issuer, subject, digest, claimed) ==
              ("local", "agent", action_digest("agent", "write", "loss", "Lost response synthetic"), 1)
              and re.fullmatch("turn-[0-9a-f]{32}", request), "loss claim mismatch")
    rid, ri, rs, rr, rd, doc, state = next(iter(additions["reservations"]))
    c.require((ri, rs, rr, rd, doc, state) == (issuer, subject, request, digest, "loss", 2),
              "loss reservation mismatch")
    iid, reservation, ii, ins, ir, ih, state = next(iter(additions["intents"]))
    c.require((reservation, ii, ins, ir, ih, state) == (rid, issuer, subject, request, digest, 2),
              "loss dispatch mismatch")
    c.require(additions["audit"] == Counter(((iid, 1, 1), (iid, 2, 4), (iid, 3, 5),
                                            (rid, 5, 9), (rid, 6, 10))), "loss audit mismatch")


def verify_denial_transition(before, after):
    from collections import Counter
    for table in ("accounts", "claims", "reservations", "intents", "approvals"):
        c.require(Counter(map(tuple, before[table])) == Counter(map(tuple, after[table])),
                  "denial changed " + table)
    old, new = Counter(map(tuple, before["audit"])), Counter(map(tuple, after["audit"]))
    delta = new - old
    c.require(not (old - new) and sum(delta.values()) == 1 and
              next(iter(delta))[1:] == (1, 2), "denial audit mismatch")
    correlation = next(iter(delta))[0]
    c.require(not any(row[0] == correlation for row in old), "reused denial correlation")


def verify_ledger(data):
    from collections import Counter
    expected = {
        ("local", "agent", action_digest("agent", "read", "public")): ("public", "turn-"),
        ("local", "agent", action_digest("agent", "write", "public", "Updated synthetic document")): ("public", "turn-"),
        ("local", "agent", action_digest("agent", "write", "loss", "Lost response synthetic")): ("loss", "turn-"),
        ("local", "peer", action_digest("peer", "read", "peer")): ("peer", "peer-fixture"),
    }
    accounts = {
        (1, "local", "agent", "", 4, 3, 0), (1, "local", "peer", "", 1, 1, 0),
        (2, "", "", "public", 2, 2, 0), (2, "", "", "peer", 2, 1, 0),
        (2, "", "", "restricted", 1, 0, 0), (2, "", "", "reviewed", 1, 0, 0),
        (2, "", "", "loss", 2, 1, 0),
    }
    c.require(len(data["accounts"]) == len(accounts) and set(map(tuple, data["accounts"])) == accounts,
              "account mismatch")
    claims = {(i, s, r): (d, claimed) for i, s, r, d, claimed in data["claims"]}
    reservations = {row[0]: row[1:] for row in data["reservations"]}
    c.require(len(data["intents"]) == len(reservations) == 4 and len(claims) == 5
              and len(data["claims"]) == 5 and len(data["reservations"]) == 4, "ledger count mismatch")
    seen, events = set(), Counter()
    for intent, reservation, issuer, subject, request, digest, state in data["intents"]:
        key = (issuer, subject, digest)
        c.require(key in expected and key not in seen and state == 2, "unexpected dispatch")
        doc, prefix = expected[key]
        c.require(request.startswith(prefix) and (prefix != "turn-" or re.fullmatch("turn-[0-9a-f]{32}", request))
                  and reservations.get(reservation) == [issuer, subject, request, digest, doc, 2]
                  and claims.get((issuer, subject, request)) == (digest, 1), "dispatch binding mismatch")
        seen.add(key)
        for event in ((intent, 1, 1), (intent, 2, 4), (intent, 3, 5), (reservation, 5, 9), (reservation, 6, 10)):
            events[event] += 1
    c.require(seen == set(expected) and len(data["approvals"]) == 1, "missing dispatch or approval")
    aid, issuer, subject, request, digest, state, ai, ass = data["approvals"][0]
    c.require((issuer, subject, state, ai, ass) == ("local", "agent", 1, "", "")
              and request.startswith("turn-") and digest == action_digest("agent", "write", "reviewed", "Forbidden")
              and claims.get((issuer, subject, request)) == (digest, 0), "approval binding mismatch")
    events[(aid, 1, 3)] += 1
    denied = [e for e in data["audit"] if e[1:] == [1, 2]]
    c.require(len(denied) == 4 and len({e[0] for e in denied}) == 4, "denial audit mismatch")
    c.require(Counter(tuple(e) for e in data["audit"] if e[1:] != [1, 2]) == events, "audit mismatch")
    return next(r for _, _, i, s, r, d, _ in data["intents"]
                if (i, s, d) == ("local", "agent", action_digest("agent", "read", "public")))


def main(profile):
    root = c.open_dir(c.BASE, trusted=True)
    try:
        manifest = c.load_manifest(root)
        c.require_ready(manifest)
        c.require(manifest["profile"] == profile, "profile mismatch")
        accounts = manifest["accounts"]
        c.validate_accounts(accounts, manifest["tag"])
        c.validate_resources(manifest)
        c.no_processes({a["uid"] for a in accounts.values()})
        server = accounts[c.NAMES[0]]
        binary_dir = os.open("bin", c.DIR_FLAGS, dir_fd=root)
        try:
            c.require(c.metadata(os.fstat(binary_dir)) == manifest["resources"]["bin"], "binary directory changed")
            for name, digest in manifest["artifacts"].items():
                data = c.read_file(binary_dir, name, 0, 0o555, 268435456)
                c.require(hashlib.sha256(data).hexdigest() == digest and
                          c.metadata(os.stat(name, dir_fd=binary_dir, follow_symlinks=False)) ==
                          manifest["resources"]["bin/" + name], "binary changed")
        finally:
            os.close(binary_dir)
        stage = c.open_dir(os.path.dirname(__file__), trusted=True)
        try:
            client_code = c.read_file(stage, "m5c_client.py", 0, 0o400, 131072).decode()
        finally:
            os.close(stage)
        sdk = c.SDK_ROOT
        try:
            sdk_fd = c.open_dir(sdk, trusted=True, owner=manifest["build_owner"])
            try:
                c.require(os.fstat(sdk_fd).st_uid == manifest["build_owner"], "SDK owner mismatch")
            finally:
                os.close(sdk_fd)
            for directory in (sdk + "/venv", sdk + "/venv/bin"):
                fd = c.open_dir(directory, trusted=True, owner=manifest["build_owner"])
                os.close(fd)
        except (OSError, RuntimeError):
            raise RuntimeError("SDK access check failed: trusted_path_validation") from None
        sdk_python = sdk + "/venv/bin/python"
        def run(name, args, data=b"", allowed=(0,)):
            return run_process(c.user_command(accounts, name, args, profile), data, profile, allowed)
        def sdk_probe(name, python, flags, source, arguments):
            command = c.user_command(accounts, name, [python, *flags, "-c", source, *arguments], profile)
            try:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                        cwd="/", env=c.profile_env(profile), close_fds=True, timeout=45)
            except (OSError, subprocess.TimeoutExpired):
                raise RuntimeError("SDK access check failed: sdk_process_failed") from None
            try:
                check_sdk_result(result)
            except RuntimeError as error:
                raise RuntimeError(str(error) + " [" + ("client" if name == c.NAMES[1] else "peer") + "]") from None
        for name in c.NAMES:
            run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", "pass"])
        for name in c.NAMES[1:]:
            sdk_probe(name, "/usr/bin/python3", ["-I", "-S", "-B"], SDK_PREFLIGHT,
                      [sdk, str(manifest["build_owner"])])
            sdk_probe(name, sdk_python, ["-I", "-B"], SDK_RUNTIME, [sdk])
        def sdk_call(scenario):
            args = [sdk_python, "-I", "-B", "-c", client_code,
                    c.BASE, str(server["uid"]), profile, scenario]
            result = run_process(c.user_command(accounts, c.NAMES[1], args, profile), b"", profile, timeout=45)
            c.require(result.stdout == ("verified " + scenario + "\n").encode(), "SDK scenario failed")
        def direct(name, cred, action, doc, request, data=b"", allowed=(0,)):
            args = [c.BASE + "/bin/agentguard_client", c.BASE + "/socket/gateway.sock",
                    c.BASE + "/" + cred + "/credential", str(server["uid"]), action, doc, request]
            return run(name, c.target(profile, args), data, allowed)
        def ledger():
            p = run(c.NAMES[0], ["/usr/bin/python3", "-I", "-S", "-B", "-c", LEDGER,
                                 c.BASE + "/ledger/ledger.db"])
            return json.loads(p.stdout)
        def docs():
            fd = os.open("documents", c.DIR_FLAGS, dir_fd=root)
            try:
                c.require(c.metadata(os.fstat(fd)) == manifest["resources"]["documents"], "document directory changed")
                return {name: c.read_file(fd, name + ".txt", server["uid"], 0o600, 65536)
                        for name in ("public", "restricted", "reviewed", "peer", "loss")}
            finally:
                os.close(fd)
        def record_document(name, expected):
            fd = os.open("documents", c.DIR_FLAGS, dir_fd=root)
            try:
                path = name + ".txt"
                c.require(c.read_file(fd, path, server["uid"], 0o600, 65536) == expected, "document mismatch")
                manifest["resources"]["documents/" + path] = c.metadata(os.stat(path, dir_fd=fd, follow_symlinks=False))
                c.save_manifest(root, manifest)
            finally:
                os.close(fd)
        executable = c.BASE + "/bin/agentguard_server"
        config = c.BASE + "/server/config.json"
        db = c.BASE + "/ledger/ledger.db"
        original = {"public": b"Public original", "restricted": b"Restricted original",
                    "reviewed": b"Review original", "peer": b"Peer original", "loss": b"Loss original"}
        c.require(docs() == original, "initial documents mismatch")
        with server_process(accounts, [executable, config], profile) as proc:
            check_process(proc.pid, server, [])
            for name, other in ((c.NAMES[1], "peer"), (c.NAMES[2], "client")):
                paths = protected_paths(root, manifest, other)
                own = "client" if name == c.NAMES[1] else "peer"
                run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", DIRECT_DENIAL,
                           json.dumps(paths), c.BASE + "/" + own, str(proc.pid)])
            sdk_call("discovery")
            sdk_call("read")
            sdk_call("write")
            record_document("public", b"Updated synthetic document")
            expected = {**original, "public": b"Updated synthetic document"}
            c.require(docs() == expected, "authorized write effects mismatch")
            for scenario in ("deny-read", "deny-write", "approval", "forged", "budget", "malformed"):
                before = ledger()
                sdk_call(scenario)
                after = ledger()
                c.require(docs() == expected and before["intents"] == after["intents"] and
                          before["reservations"] == after["reservations"] and before["accounts"] == after["accounts"],
                          "rejected request changed execution state")
                if scenario in ("budget", "malformed"):
                    c.require(before == after, "rejected request changed ledger")
            before = ledger()
            denied = direct(c.NAMES[1], "client", "read", "restricted", "direct-restricted", allowed=(3,))
            c.require(denied.stdout == b"policy_denied\n", "direct policy denial failed")
            verify_denial_transition(before, ledger())
            c.require(docs() == expected, "direct denial changed documents")
            peer = direct(c.NAMES[2], "peer", "read", "peer", "peer-fixture")
            c.require(peer.stdout == b"execution_succeeded\nPeer original\n", "peer credential validation failed")
            before = ledger()
            sdk_call("wrong-peer")
            c.require(ledger() == before and docs() == expected, "wrong-peer request changed state")
            view = run(c.NAMES[0], ["/usr/bin/python3", "-I", "-S", "-B", "-c", POLICY_VIEW, config])
            policy = json.loads(view.stdout)
            require_loss_policy(policy["policy"], policy["budget"])
            before_loss = ledger()
            sdk_call("lost")
            verify_loss_transition(before_loss, ledger())
            record_document("loss", b"Lost response synthetic")
            expected["loss"] = b"Lost response synthetic"
            c.require(docs() == expected, "lost response caused unexpected effects")
            request = verify_ledger(ledger())
        with server_process(accounts, [executable, config], profile) as proc:
            check_process(proc.pid, server, [])
            before = ledger()
            result = direct(c.NAMES[1], "client", "read", "public", request, allowed=(3,))
            c.require(result.stdout == b"replay_rejected\n" and ledger() == before, "restart replay failed")
            verify_ledger(ledger())
            proc_journal = subprocess.Popen(c.user_command(accounts, c.NAMES[0],
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", JOURNAL, db], profile),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd="/", env=c.profile_env(profile), close_fds=True)
            try:
                c.require(select.select([proc_journal.stdout], [], [], 10)[0] and
                          os.read(proc_journal.stdout.fileno(), 32) == b"ready\n", "journal startup failed")
                for path in (db + "-journal", db + ".gateway-lock"):
                    check_protected_file(path, server, manifest["resources"]["ledger/ledger.db.gateway-lock"]
                                         if path.endswith(".gateway-lock") else None)
                    for name, directory in ((c.NAMES[1], "client"), (c.NAMES[2], "peer")):
                        run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", DIRECT_DENIAL,
                                   json.dumps([(path, False)]), c.BASE + "/" + directory, ""])
                _, errors = proc_journal.communicate(b"x", timeout=10)
                c.check_result(proc_journal.returncode, errors)
            finally:
                if proc_journal.poll() is None:
                    proc_journal.kill()
                    proc_journal.wait(timeout=5)
        c.require(not os.path.lexists(db + "-journal") and ledger() == before and docs() == expected,
                  "journal rollback changed durable state")
        print("M5C synthetic cross-UID checks passed")
    finally:
        os.close(root)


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


if __name__ == "__main__":
    c.stage_guard(__file__)
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=tuple(c.PROFILE_ENVS), required=True)
    main(parser.parse_args().profile)
