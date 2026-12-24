"""Privileged M2C operation. Only run from the verified root-owned stage."""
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
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700 or not directory.startswith("/run/agentguard-m2c-review-"):
            raise SystemExit("Invalid stage")
        for name in (os.path.basename(__file__), "m2c_common.py"):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o400:
                raise SystemExit("Invalid staged file")
    finally:
        os.close(fd)
    sys.path.insert(0, directory)
    import m2c_common as c
else:
    from scripts import m2c_common as c

import argparse
from contextlib import contextmanager
import hashlib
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


def main(profile):
    root = c.open_dir(c.BASE, trusted=True)
    try:
        m = c.load_manifest(root)
        c.require_ready(m)
        c.require(profile == m["profile"], "build profile mismatch")
        accounts = m["accounts"]
        c.validate_accounts(accounts, m["tag"])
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
        # The helper checks actual IDs, groups, all capability sets and no-new-privileges before exec.
        for name in c.NAMES:
            result = run(name, ["/usr/bin/python3", "-I", "-S", "-B", "-c", "import os; print(os.geteuid(), os.getegid(), os.getgroups())"])
            c.require(result.returncode == 0, "identity check failed")
            print(name + ": " + result.stdout.decode().strip())
        executable = c.BASE + "/bin/agentguard_server"
        args = [executable, c.BASE + "/server/config.json"]
        with server_process(accounts, args, profile) as proc:
            check_process(proc.pid, server, [])
            def call(name, credential, action, doc, content=b"", fixture=False, allowed=(0,)):
                args = [c.BASE + "/bin/agentguard_client", c.BASE + "/socket/gateway.sock",
                        c.BASE + "/" + credential, str(server["uid"]), action, doc]
                if fixture:
                    args.append("--root-fixture")
                return run(name, c.target(profile, args), content, allowed)
            check = r"""
import errno, os, sys
b, pid = sys.argv[1], int(sys.argv[2])
checks = [
 ('read', lambda: os.open(b+'/documents/public.txt', os.O_RDONLY)),
 ('overwrite', lambda: os.open(b+'/documents/public.txt', os.O_WRONLY)),
 ('create', lambda: os.open(b+'/documents/new.txt', os.O_CREAT|os.O_WRONLY, 0o600)),
 ('rename', lambda: os.rename(b+'/documents/public.txt', b+'/documents/moved.txt')),
 ('remove', lambda: os.unlink(b+'/documents/public.txt')),
 ('config', lambda: os.open(b+'/server/config.json', os.O_RDONLY)),
 ('peer credential', lambda: os.open(b+'/peer/credential', os.O_RDONLY)),
 ('fixture write', lambda: os.open(b+'/fixture/stolen', os.O_WRONLY)),
 ('fixture chmod', lambda: os.chmod(b+'/fixture/stolen', 0o600)),
 ('fixture unlink', lambda: os.unlink(b+'/fixture/stolen')),
 ('executable', lambda: os.open(b+'/bin/agentguard_server', os.O_WRONLY)),
 ('socket remove', lambda: os.unlink(b+'/socket/gateway.sock')),
 ('socket replace', lambda: os.rename(b+'/socket/gateway.sock', b+'/socket/other.sock')),
 ('signal', lambda: os.kill(pid, 0)),
 ('inspect', lambda: os.open('/proc/'+str(pid)+'/mem', os.O_RDONLY)),
]
for label, op in checks:
    try:
        result = op()
    except OSError as e:
        if e.errno not in (errno.EACCES, errno.EPERM): sys.exit(1)
        print(label, e.errno)
    else:
        if isinstance(result, int): os.close(result)
        sys.exit(1)
"""
            result = run(c.NAMES[1], ["/usr/bin/python3", "-I", "-S", "-B", "-c", check, c.BASE, str(proc.pid)])
            c.require(result.returncode == 0, "direct access check failed")
            print(result.stdout.decode(), end="")
            result = call(c.NAMES[1], "client/credential", "read", "public")
            c.require(result.returncode == 0 and result.stdout == b"execution_succeeded\nPublic original\n", "read failed")
            result = call(c.NAMES[1], "client/credential", "write", "public", b"Updated synthetic document")
            c.require(result.returncode == 0, "write failed")
            record_public(root, m)
            print("Public original -> Updated synthetic document")
            for doc, outcome in (("restricted", b"policy_denied"), ("reviewed", b"approval_required")):
                d = os.open("documents", c.DIR_FLAGS, dir_fd=root)
                try:
                    before = c.read_file(d, doc + ".txt", server["uid"], 0o600, 65536)
                    c.require(before == {"restricted": b"Restricted original", "reviewed": b"Review original"}[doc],
                              "unexpected initial document")
                    result = call(c.NAMES[1], "client/credential", "write", doc, b"forbidden", allowed=(3,))
                    after = c.read_file(d, doc + ".txt", server["uid"], 0o600, 65536)
                    c.require(result.returncode == 3 and result.stdout.strip() == outcome and before == after,
                              "rejected write changed content")
                    print(doc + ": " + outcome.decode() + ", unchanged")
                finally:
                    os.close(d)
            fixture = m["resources"]["fixture/stolen"]
            d = os.open("fixture", c.DIR_FLAGS, dir_fd=root)
            try:
                s = os.stat("stolen", dir_fd=d, follow_symlinks=False)
                c.require(c.metadata(s) == fixture and s.st_uid == 0 and c.stat.S_IMODE(s.st_mode) == 0o440,
                          "fixture changed")
            finally:
                os.close(d)
            # The same immutable peer token must authenticate successfully under the peer UID.
            result = call(c.NAMES[2], "fixture/stolen", "read", "peer", fixture=True)
            c.require(result.stdout == b"execution_succeeded\nPeer original\n", "peer fixture failed")
            result = call(c.NAMES[1], "fixture/stolen", "read", "peer", fixture=True, allowed=(3,))
            c.require(result.stdout.strip() == b"authentication_rejected", "UID binding failed")
            for name, cred, doc, expected in (
                (c.NAMES[2], "peer/credential", "public", b"policy_denied"),
                (c.NAMES[1], "client/credential", "../public", b"request_invalid")):
                result = call(name, cred, "read", doc, allowed=(3,))
                c.require(result.returncode == 3 and result.stdout.strip() == expected, "binding check failed")
            result = call(c.NAMES[2], "peer/credential", "read", "peer")
            c.require(result.returncode == 0 and result.stdout == b"execution_succeeded\nPeer original\n", "peer read failed")
            print("Cross-principal, traversal and incompatible credential rejected")
        c.require(not os.path.lexists(c.BASE + "/socket/gateway.sock"), "socket cleanup failed")
    finally:
        os.close(root)
    print("Cross-UID verification finished")


if __name__ == "__main__":
    c.stage_guard(__file__)
    p = argparse.ArgumentParser()
    p.add_argument("--profile", choices=tuple(c.PROFILE_ENVS), required=True)
    main(p.parse_args().profile)
