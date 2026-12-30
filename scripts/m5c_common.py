"""Root-side M5C helpers. Load only from a verified, root-owned staging directory."""
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import subprocess

BASE = "/var/lib/agentguard-m5c"
SDK_ROOT = "/var/lib/agentguard-m5c-sdk"
NAMES = ("ag-m5c-server", "ag-m5c-client", "ag-m5c-peer")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
PROFILE_ENVS = {
    "debug": {},
    "asan": {"ASAN_OPTIONS": "halt_on_error=1:abort_on_error=1:detect_leaks=1",
             "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"},
    "tsan": {"TSAN_OPTIONS": "halt_on_error=1:exitcode=66"},
}
MANIFEST = "manifest.json"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(args, **kwargs):
    return subprocess.run(args, check=True, cwd="/", env=ENV, close_fds=True,
                          stdin=subprocess.DEVNULL, **kwargs)


def open_dir(path, trusted=False, owner=None):
    require(path.startswith("/") and path != "/" and all(p not in ("", ".", "..") for p in path[1:].split("/")),
            "invalid absolute directory")
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path[1:].split("/"):
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            s = os.fstat(fd)
            if trusted:
                require(s.st_uid in ({0, owner} if owner is not None else {0}) and not s.st_mode & 0o022,
                        "untrusted directory component")
        return fd
    except BaseException:
        os.close(fd)
        raise


def stage_guard(script):
    import sys
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use -I -S -B")
    require(os.geteuid() == 0 and os.getcwd() == "/" and dict(os.environ) == ENV,
            "use the documented root staging invocation")
    directory = os.path.dirname(os.path.abspath(script))
    require(re.fullmatch(r"/run/agentguard-m5c-review-[A-Za-z0-9_]+", directory), "invalid stage location")
    fd = open_dir(directory, trusted=True)
    try:
        s = os.fstat(fd)
        require(stat.S_IMODE(s.st_mode) == 0o700, "invalid staging permissions")
        for name in (os.path.basename(script), "m5c_common.py"):
            s = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
                    stat.S_IMODE(s.st_mode) == 0o400, "invalid staged file")
    finally:
        os.close(fd)
    sys.path.insert(0, directory)


def metadata(s):
    return {"dev": s.st_dev, "ino": s.st_ino, "uid": s.st_uid, "gid": s.st_gid,
            "mode": stat.S_IMODE(s.st_mode), "type": stat.S_IFMT(s.st_mode)}


def read_file(fd, name, uid, mode, limit, exact=None):
    require("/" not in name and name not in (".", ".."), "invalid filename")
    f = os.open(name, FILE_FLAGS, dir_fd=fd)
    try:
        s = os.fstat(f)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == uid and stat.S_IMODE(s.st_mode) == mode and
                s.st_nlink == 1 and 0 <= s.st_size <= limit and (exact is None or s.st_size == exact),
                "invalid file metadata")
        data = bytearray()
        while True:
            block = os.read(f, min(65536, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            require(len(data) <= limit, "file too large")
        require(exact is None or len(data) == exact, "invalid file length")
        return bytes(data)
    finally:
        os.close(f)


def write_new(fd, name, data, uid=0, gid=0, mode=0o600):
    require("/" not in name and name not in (".", ".."), "invalid filename")
    f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    try:
        with os.fdopen(f, "wb", closefd=False) as out:
            out.write(data)
            out.flush()
        os.fchown(f, uid, gid)
        os.fchmod(f, mode)
        os.fsync(f)
        return metadata(os.fstat(f))
    finally:
        os.close(f)


def save_manifest(fd, manifest):
    name = ".manifest-" + secrets.token_hex(16)
    write_new(fd, name, json.dumps(manifest, sort_keys=True).encode())
    os.replace(name, MANIFEST, src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def load_manifest(fd):
    data = read_file(fd, MANIFEST, 0, 0o600, 131072)
    value = json.loads(data)
    require(value.get("version") == 2 and isinstance(value.get("resources"), dict) and
            isinstance(value.get("accounts"), dict) and set(value["accounts"]).issubset(NAMES),
            "invalid manifest")
    require(value.get("root") == metadata(os.fstat(fd)), "runtime directory identity changed")
    return value


def resource_layout(accounts):
    require(set(accounts) == set(NAMES), "incomplete accounts")
    server, client, peer = (accounts[n] for n in NAMES)
    expected = {}
    def add(path, uid, gid, mode, kind):
        expected[path] = (uid, gid, mode, kind)
    for path, uid, gid, mode in (
        ("bin", 0, 0, 0o755), ("server", server["uid"], server["gid"], 0o700),
        ("documents", server["uid"], server["gid"], 0o700),
        ("ledger", server["uid"], server["gid"], 0o700),
        ("client", client["uid"], client["gid"], 0o700), ("peer", peer["uid"], peer["gid"], 0o700),
        ("socket", server["uid"], client["gid"], 0o2750), ("fixture", 0, 0, 0o711)):
        add(path, uid, gid, mode, stat.S_IFDIR)
    for path in ("bin/agentguard_server", "bin/agentguard_client", "bin/agentguard_mcp_server"):
        add(path, 0, 0, 0o555, stat.S_IFREG)
    for path in ("server/config.json", "server/invalid.json", "ledger/ledger.db",
                 "ledger/ledger.db.gateway-lock", *("documents/" + n + ".txt"
                 for n in ("public", "restricted", "reviewed", "peer", "loss"))):
        add(path, server["uid"], server["gid"], 0o600, stat.S_IFREG)
    add("client/credential", client["uid"], client["gid"], 0o600, stat.S_IFREG)
    add("peer/credential", peer["uid"], peer["gid"], 0o600, stat.S_IFREG)
    add("fixture/stolen", 0, client["gid"], 0o440, stat.S_IFREG)
    return expected


def validate_resources(manifest):
    expected = resource_layout(manifest["accounts"])
    resources = manifest["resources"]
    require(set(resources) == set(expected), "unexpected manifest resources")
    for path, (uid, gid, mode, kind) in expected.items():
        info = resources[path]
        require(set(info) == {"dev", "ino", "uid", "gid", "mode", "type"} and
                all(type(v) is int and v >= 0 for v in info.values()) and
                (info["uid"], info["gid"], info["mode"], info["type"]) == (uid, gid, mode, kind),
                "invalid resource provenance")


def require_ready(manifest):
    require(manifest.get("phase") == "ready" and manifest.get("pending") == "",
            "interrupted state requires manual review")


def shadow_locked(name):
    # Never return or log password hashes.
    with open("/etc/shadow", encoding="ascii") as shadow:
        for line in shadow:
            fields = line.split(":")
            if fields[0] == name:
                return len(fields) > 1 and fields[1].startswith(("!", "*"))
    return False


def validate_accounts(accounts, tag):
    require(set(accounts) == set(NAMES), "incomplete account records")
    ids = [accounts[n]["uid"] for n in NAMES]
    gids = [accounts[n]["gid"] for n in NAMES]
    require(all(isinstance(n, int) and n > 0 for n in ids + gids) and
            len(set(ids)) == 3 and len(set(gids)) == 3, "invalid identities")
    for name in NAMES:
        a, g, record = pwd.getpwnam(name), grp.getgrnam(name), accounts[name]
        require(a.pw_uid == record["uid"] and a.pw_gid == record["gid"] == g.gr_gid and
                a.pw_shell == "/usr/sbin/nologin" and a.pw_gecos == tag and shadow_locked(name),
                "account identity changed")
        require({p.pw_name for p in pwd.getpwall() if p.pw_uid == a.pw_uid} == {name} and
                {group.gr_name for group in grp.getgrall() if group.gr_gid == g.gr_gid} == {name},
                "duplicate account or group identity")
        expected = {g.gr_gid}
        if name == NAMES[2]:
            expected.add(accounts[NAMES[1]]["gid"])
        require(set(os.getgrouplist(name, a.pw_gid)) == expected, "unexpected group membership")
        members = {NAMES[2]} if name == NAMES[1] else set()
        require(set(g.gr_mem) == members, "unexpected group members")
        require({p.pw_name for p in pwd.getpwall() if p.pw_gid == g.gr_gid} == {name},
                "unexpected primary group member")


def no_processes(uids):
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            with open(entry.path + "/status", encoding="ascii") as stream:
                line = next((s for s in stream if s.startswith("Uid:")), "")
        except (FileNotFoundError, ProcessLookupError):
            continue
        require(not set(map(int, line.split()[1:])).intersection(uids), "synthetic process still running")


def profile_env(profile):
    require(profile in PROFILE_ENVS, "invalid build profile")
    return {**ENV, **PROFILE_ENVS[profile]}


def target(profile, args):
    require(profile in PROFILE_ENVS, "invalid build profile")
    return (["/usr/bin/setarch", os.uname().machine, "-R"] if profile == "tsan" else []) + list(args)


def diagnostic(data):
    # Never return arbitrary subprocess output or credential-sized hex strings.
    text = data[:16384].decode("utf-8", "replace")
    lines = [s for s in text.splitlines() if any(marker in s for marker in
             ("Sanitizer", "runtime error:", "SUMMARY:", "    #"))][:16]
    return "\n".join(re.sub(r"[0-9a-fA-F]{32,}", "[redacted]", s)[:300] for s in lines) or "no sanitizer detail"


def check_result(code, stderr, allowed=(0,)):
    if stderr or code not in allowed:
        raise RuntimeError("subprocess exit %s; %s" % (code, diagnostic(stderr)))


CHECK_EXEC = "PROFILE_ENVS = " + repr(PROFILE_ENVS) + "\n" + r"""
import os, sys
profile = sys.argv[1]
uid, gid = int(sys.argv[2]), int(sys.argv[3])
groups = set(map(int, sys.argv[4].split(','))) if sys.argv[4] else set()
with open('/proc/self/status', encoding='ascii') as f:
    status = dict(s.split(':', 1) for s in f if ':' in s)
ok = (os.getresuid() == (uid, uid, uid) and uid != 0 and os.getresgid() == (gid, gid, gid)
      and set(os.getgroups()) == groups and status['NoNewPrivs'].strip() == '1'
      and all(int(status[k].strip(), 16) == 0 for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd')))
if not ok or profile not in PROFILE_ENVS:
    sys.exit(125)
env = {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C', **PROFILE_ENVS[profile]}
os.execve(sys.argv[5], sys.argv[5:], env)
"""


def user_command(accounts, name, args, profile):
    profile_env(profile)
    record = accounts[name]
    groups = [accounts[NAMES[1]]["gid"]] if name == NAMES[2] else []
    group_args = ["--groups", ",".join(map(str, groups))] if groups else ["--clear-groups"]
    return ["/usr/bin/setpriv", "--reuid", str(record["uid"]), "--regid", str(record["gid"]),
            *group_args, "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all",
            "--no-new-privs", "/usr/bin/python3", "-I", "-S", "-B", "-c", CHECK_EXEC,
            profile, str(record["uid"]), str(record["gid"]), ",".join(map(str, groups)), *map(str, args)]


def credential(accounts, executable, profile):
    import tempfile
    r, w = os.pipe2(os.O_CLOEXEC)
    try:
        with tempfile.TemporaryFile() as errors:
            proc = subprocess.Popen(user_command(accounts, NAMES[0],
                                    target(profile, [executable, "--generate-credential-fd", str(w)]), profile),
                                    cwd="/", env=profile_env(profile), close_fds=True, pass_fds=(w,),
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors)
            os.close(w)
            w = -1
            return read_credential(proc, r, errors)
    finally:
        os.close(r)
        if w >= 0:
            os.close(w)


def read_credential(proc, r, errors):
    import select
    import time
    data = bytearray()
    deadline = time.monotonic() + 10
    try:
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([r], [], [], remaining)[0], "credential generation timeout")
            block = os.read(r, 65 - len(data))
            if not block:
                break
            data.extend(block)
            require(len(data) <= 64, "invalid generated credential")
        code = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
        errors.seek(0)
        check_result(code, errors.read(16384))
        require(re.fullmatch(b"[0-9a-f]{64}", data), "credential generation failed")
        return bytes(data)
    except subprocess.TimeoutExpired:
        raise RuntimeError("credential generation timeout") from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
