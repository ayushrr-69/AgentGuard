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
import hashlib
import json
import re

BUILD_ROOTS = ("/home/runner/agentguard-build",)


def absent(name):
    try:
        pwd = c.pwd.getpwnam(name)
    except KeyError:
        pwd = None
    try:
        group = c.grp.getgrnam(name)
    except KeyError:
        group = None
    return pwd is None and group is None


def build_directory(path, owner):
    c.require(path in {root + "/" + profile for root in BUILD_ROOTS for profile in ("debug", "asan", "tsan")},
              "build directory is not an approved location")
    fd = c.open_dir(path, trusted=True, owner=owner)
    try:
        c.require(os.fstat(fd).st_uid == owner, "unexpected build directory owner")
        with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as f:
            mount = next(s.split()[1] for s in f if s.startswith("mnt_id:"))
        with open("/proc/self/mountinfo", encoding="utf-8") as f:
            fs = next(s.split(" - ", 1)[1].split()[0] for s in f if s.split()[0] == mount)
        c.require(fs in ("ext4", "xfs", "btrfs", "tmpfs"), "build must use native Linux storage")
        return fd
    except BaseException:
        os.close(fd)
        raise


def artifact(fd, name, owner, expected, destination=None):
    c.require(re.fullmatch("[0-9a-f]{64}", expected), "invalid artifact hash")
    source = os.open(name, c.FILE_FLAGS, dir_fd=fd)
    target = None
    try:
        s = os.fstat(source)
        c.require(c.stat.S_ISREG(s.st_mode) and s.st_uid == owner and s.st_nlink == 1 and
                  s.st_mode & 0o111 and not s.st_mode & 0o022 and 0 < s.st_size <= 268435456,
                  "invalid artifact metadata")
        if destination is not None:
            target = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=destination)
        digest, total = hashlib.sha256(), 0
        while True:
            data = os.read(source, 65536)
            if not data:
                break
            total += len(data)
            c.require(total <= 268435456, "artifact too large")
            digest.update(data)
            if target is not None:
                with os.fdopen(target, "wb", closefd=False) as out:
                    out.write(data)
        c.require(digest.hexdigest() == expected and total == s.st_size, "artifact hash mismatch")
        if target is not None:
            os.lseek(target, 0, os.SEEK_SET)
            copied = hashlib.sha256()
            while data := os.read(target, 65536):
                copied.update(data)
            c.require(copied.hexdigest() == expected, "copied artifact hash mismatch")
            os.fchmod(target, 0o555)
            os.fsync(target)
            return c.metadata(os.fstat(target))
    finally:
        os.close(source)
        if target is not None:
            os.close(target)


def provision(args):
    c.require(args.profile in c.PROFILE_ENVS and args.build.rsplit("/", 1)[-1] == args.profile,
              "build profile does not match directory")
    c.require(args.owner > 0 and all(absent(n) for n in c.NAMES), "existing or invalid accounts")
    build = build_directory(args.build, args.owner)
    try:
        hashes = {"agentguard_server": args.server_sha, "agentguard_client": args.client_sha,
                  "agentguard_mcp_server": args.mcp_sha}
        for name, digest in hashes.items():
            artifact(build, name, args.owner, digest)
        parent = c.open_dir("/var/lib", trusted=True)
        try:
            os.mkdir("agentguard-m5c", 0o755, dir_fd=parent)  # Existing entry, including a symlink, fails.
        finally:
            os.close(parent)
        root = c.open_dir(c.BASE, trusted=True)
        try:
            os.fchmod(root, 0o755)
            m = {"version": 2, "phase": "provisioning", "pending": "initialize", "artifacts": hashes,
                 "build_owner": args.owner,
                 "profile": args.profile, "tag": "agentguard-m5c-" + c.secrets.token_hex(16), "root": c.metadata(os.fstat(root)),
                 "accounts": {}, "resources": {}}
            c.save_manifest(root, m)
            for name in c.NAMES:
                m["pending"] = "create-account:" + name
                c.save_manifest(root, m)
                cmd = ["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                       "--shell", "/usr/sbin/nologin", "--password", "!", "--comment", m["tag"]]
                if name == c.NAMES[2]:
                    cmd += ["--groups", c.NAMES[1]]
                c.command(cmd + [name])
                a = c.pwd.getpwnam(name)
                c.require(a.pw_uid > 0 and a.pw_gid > 0, "invalid new account")
                m["accounts"][name] = {"uid": a.pw_uid, "gid": a.pw_gid}
                m["pending"] = ""
                c.save_manifest(root, m)
            c.validate_accounts(m["accounts"], m["tag"])
            server, client, peer = (m["accounts"][n] for n in c.NAMES)

            def intent(path):
                m["pending"] = "create:" + path
                c.save_manifest(root, m)

            def recorded(path, info):
                m["resources"][path] = info
                m["pending"] = ""
                c.save_manifest(root, m)

            def directory(name, uid, gid, mode):
                intent(name)
                os.mkdir(name, 0o700, dir_fd=root)
                fd = os.open(name, c.DIR_FLAGS, dir_fd=root)
                try:
                    os.fchown(fd, uid, gid)
                    os.fchmod(fd, mode)
                    recorded(name, c.metadata(os.fstat(fd)))
                finally:
                    os.close(fd)

            def child(name):
                fd = os.open(name, c.DIR_FLAGS, dir_fd=root)
                if c.metadata(os.fstat(fd)) != m["resources"][name]:
                    os.close(fd)
                    raise RuntimeError("directory changed")
                return fd

            def file_in(directory_name, name, data, uid, gid, mode=0o600):
                path = directory_name + "/" + name
                intent(path)
                fd = child(directory_name)
                try:
                    recorded(path, c.write_new(fd, name, data, uid, gid, mode))
                finally:
                    os.close(fd)

            for name, uid, gid, mode in (
                ("bin", 0, 0, 0o755), ("server", server["uid"], server["gid"], 0o700),
                 ("documents", server["uid"], server["gid"], 0o700),
                 ("ledger", server["uid"], server["gid"], 0o700),
                ("client", client["uid"], client["gid"], 0o700), ("peer", peer["uid"], peer["gid"], 0o700),
                ("socket", server["uid"], client["gid"], 0o2750), ("fixture", 0, 0, 0o711)):
                directory(name, uid, gid, mode)
            # Empty files are initialized by SQLite only after the server
            # acquires this lock. Their inodes remain recorded for cleanup.
            file_in("ledger", "ledger.db", b"", server["uid"], server["gid"])
            file_in("ledger", "ledger.db.gateway-lock", b"", server["uid"], server["gid"])
            binary_dir = child("bin")
            try:
                for name, digest in hashes.items():
                    intent("bin/" + name)
                    recorded("bin/" + name, artifact(build, name, args.owner, digest, binary_dir))
            finally:
                os.close(binary_dir)
            for name, data in (("public", b"Public original"), ("restricted", b"Restricted original"),
                               ("reviewed", b"Review original"), ("peer", b"Peer original"), ("loss", b"Loss original")):
                file_in("documents", name + ".txt", data, server["uid"], server["gid"])
            exe = c.BASE + "/bin/agentguard_server"
            tokens = [c.credential(m["accounts"], exe, args.profile) for _ in range(2)]
            file_in("client", "credential", tokens[0], client["uid"], client["gid"])
            file_in("peer", "credential", tokens[1], peer["uid"], peer["gid"])
            file_in("fixture", "stolen", tokens[1], 0, client["gid"], 0o440)

            def rule(name, effect, subject, tool, action, doc):
                return {"rule_id": name, "effect": effect, "principal": {"issuer": "local", "subject": subject},
                        "tool_id": tool, "action_id": action, "resource": {"type": "document_id", "id": doc}}
            rules = [rule("read", "allow", "agent", "document.read", "read", "public"),
                     rule("write", "allow", "agent", "document.write", "write", "public"),
                     rule("deny-read", "deny", "agent", "document.read", "read", "restricted"),
                     rule("deny-write", "deny", "agent", "document.write", "write", "restricted"),
                     rule("review", "require_approval", "agent", "document.write", "write", "reviewed"),
                     rule("peer-read", "allow", "peer", "document.read", "read", "peer"),
                     rule("loss", "allow", "agent", "document.write", "write", "loss")]
            config = {"socket_path": c.BASE + "/socket/gateway.sock", "storage_path": c.BASE + "/documents",
                      "database_path": c.BASE + "/ledger/ledger.db",
                      "budget": {"principals": [{"issuer": "local", "subject": s, "limit": 4 if s == "agent" else 1}
                                                 for s in ("agent", "peer")],
                                 "documents": [{"id": n, "limit": 2 if n in ("public", "peer", "loss") else 1}
                                               for n in ("public", "restricted", "reviewed", "peer", "loss")],
                                 "permitted_documents": ["public", "restricted", "reviewed", "peer", "loss"]},
                      "documents": [{"id": n, "filename": n + ".txt"} for n in ("public", "restricted", "reviewed", "peer", "loss")],
                      "principals": [{"uid": a["uid"], "issuer": "local", "subject": subject, "credential": token.decode()}
                                     for a, subject, token in ((client, "agent", tokens[0]), (peer, "peer", tokens[1]))],
                      "policy": {"schema_version": 1, "policy_version": "synthetic-m5c", "rules": rules}}
            file_in("server", "config.json", json.dumps(config).encode(), server["uid"], server["gid"])
            file_in("server", "invalid.json", b"{}", server["uid"], server["gid"])
            m["phase"], m["pending"] = "ready", ""
            c.save_manifest(root, m)
        finally:
            os.close(root)
    finally:
        os.close(build)
    print("Synthetic provisioning completed")


def inventory(root, m):
    if m["phase"] == "ready":
        c.validate_resources(m)
    resources = m["resources"]
    expected_dirs = {p for p, v in resources.items() if v["type"] == c.stat.S_IFDIR}
    c.require(all(len(p.split("/")) <= 2 and all(x not in ("", ".", "..") for x in p.split("/"))
                  for p in resources), "invalid resource paths")
    c.require(set(os.listdir(root)) == {p for p in resources if "/" not in p} | {c.MANIFEST},
              "unexpected runtime entries")
    for path, expected in resources.items():
        parts = path.split("/")
        if len(parts) == 1:
            actual = os.stat(path, dir_fd=root, follow_symlinks=False)
        else:
            c.require(parts[0] in expected_dirs, "unrecorded directory")
            fd = os.open(parts[0], c.DIR_FLAGS, dir_fd=root)
            try:
                c.require(c.metadata(os.fstat(fd)) == resources[parts[0]], "directory changed")
                actual = os.stat(parts[1], dir_fd=fd, follow_symlinks=False)
            finally:
                os.close(fd)
        c.require(c.metadata(actual) == expected and (c.stat.S_ISDIR(actual.st_mode) or
                  (c.stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1)), "resource changed")
    for name in expected_dirs:
        fd = os.open(name, c.DIR_FLAGS, dir_fd=root)
        try:
            c.require(c.metadata(os.fstat(fd)) == resources[name] and
                      set(os.listdir(fd)) == {p.split("/")[1] for p in resources if p.startswith(name + "/")},
                      "unexpected directory entries")
        finally:
            os.close(fd)


def cleanup():
    root = c.open_dir(c.BASE, trusted=True)
    try:
        m = c.load_manifest(root)
        c.require_ready(m)
        c.validate_accounts(m["accounts"], m["tag"])
        c.no_processes({a["uid"] for a in m["accounts"].values()})
        inventory(root, m)
        m["phase"] = "cleaning"
        c.save_manifest(root, m)
        # Freeze only recorded synthetic directories before removing their entries.
        for name, info in list(m["resources"].items()):
            if "/" in name or info["type"] != c.stat.S_IFDIR or info["uid"] == 0:
                continue
            m["pending"] = "freeze:" + name
            c.save_manifest(root, m)
            fd = os.open(name, c.DIR_FLAGS, dir_fd=root)
            try:
                c.require(c.metadata(os.fstat(fd)) == info, "directory changed before freeze")
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o700)
                m["resources"][name] = c.metadata(os.fstat(fd))
            finally:
                os.close(fd)
            m["pending"] = ""
            c.save_manifest(root, m)
        c.no_processes({a["uid"] for a in m["accounts"].values()})
        inventory(root, m)
        for path in sorted(list(m["resources"]), key=lambda p: (p.count("/"), p), reverse=True):
            info = m["resources"][path]
            m["pending"] = "remove:" + path
            c.save_manifest(root, m)
            if "/" in path:
                parent, name = path.split("/")
                fd = os.open(parent, c.DIR_FLAGS, dir_fd=root)
                try:
                    c.require(c.metadata(os.fstat(fd)) == m["resources"][parent] and
                              c.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)) == info, "file changed")
                    os.unlink(name, dir_fd=fd)
                finally:
                    os.close(fd)
            else:
                c.require(c.metadata(os.stat(path, dir_fd=root, follow_symlinks=False)) == info, "directory changed")
                os.rmdir(path, dir_fd=root)
            del m["resources"][path]
            m["pending"] = ""
            c.save_manifest(root, m)
        c.validate_accounts(m["accounts"], m["tag"])
        c.no_processes({a["uid"] for a in m["accounts"].values()})
        for name in reversed(c.NAMES):
            a = c.pwd.getpwnam(name)
            record = m["accounts"][name]
            c.require(a.pw_uid == record["uid"] and a.pw_gid == record["gid"] and a.pw_gecos == m["tag"]
                      and c.grp.getgrnam(name).gr_gid == record["gid"] and c.shadow_locked(name), "account changed")
            m["pending"] = "delete-account:" + name
            c.save_manifest(root, m)
            c.command(["/usr/sbin/userdel", name])
            try:
                group = c.grp.getgrnam(name)
            except KeyError:
                group = None  # userdel may remove the matching private group.
            if group is not None:
                c.require(group.gr_gid == record["gid"] and not group.gr_mem and
                          not any(p.pw_gid == group.gr_gid for p in c.pwd.getpwall()), "group changed")
                c.command(["/usr/sbin/groupdel", name])
            del m["accounts"][name]
            m["pending"] = ""
            c.save_manifest(root, m)
        os.unlink(c.MANIFEST, dir_fd=root)
        os.fsync(root)
    finally:
        os.close(root)
    parent = c.open_dir("/var/lib", trusted=True)
    try:
        os.rmdir("agentguard-m5c", dir_fd=parent)
    finally:
        os.close(parent)
    print("Recorded synthetic resources removed")


if __name__ == "__main__":
    c.stage_guard(__file__)
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="action", required=True)
    p = subs.add_parser("provision")
    p.add_argument("--build", required=True)
    p.add_argument("--profile", choices=tuple(c.PROFILE_ENVS), required=True)
    p.add_argument("--owner", type=int, required=True)
    p.add_argument("--server-sha", required=True)
    p.add_argument("--client-sha", required=True)
    p.add_argument("--mcp-sha", required=True)
    subs.add_parser("cleanup")
    args = parser.parse_args()
    if args.action == "provision":
        provision(args)
    else:
        cleanup()
