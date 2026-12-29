"""Stage approved source bytes. Invoke only through the documented hash-checking bootstrap."""
import argparse
import hashlib
import os
import re
import stat
import tempfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main(stage_bytes):
    p = argparse.ArgumentParser()
    p.add_argument("--source", required=True)
    p.add_argument("--owner", type=int, required=True)
    p.add_argument("--stage-sha", required=True)
    p.add_argument("--setup-sha", required=True)
    p.add_argument("--verify-sha", required=True)
    p.add_argument("--common-sha", required=True)
    p.add_argument("--client-sha", required=True)
    a = p.parse_args()
    import sys
    require(os.geteuid() == 0 and os.getcwd() == "/" and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and dict(os.environ) ==
            {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, "unsafe bootstrap environment")
    require(a.owner > 0 and hashlib.sha256(stage_bytes).hexdigest() == a.stage_sha, "invalid stage hash")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    def directory(path, trusted=False):
        require(path.startswith("/") and all(x not in ("", ".", "..") for x in path[1:].split("/")), "invalid path")
        fd = os.open("/", flags)
        try:
            for part in path[1:].split("/"):
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                s = os.fstat(fd)
                if trusted:
                    require(s.st_uid == 0 and not s.st_mode & 0o022, "untrusted staging parent")
            return fd
        except BaseException:
            os.close(fd)
            raise
    run = directory("/run", True)
    os.close(run)
    source = directory(a.source)
    files = {"m5c_stage.py": stage_bytes}
    try:
        for name, digest in (("m5c_setup.py", a.setup_sha), ("m5c_verify.py", a.verify_sha),
                             ("m5c_common.py", a.common_sha), ("m5c_client.py", a.client_sha)):
            f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=source)
            try:
                s = os.fstat(f)
                require(stat.S_ISREG(s.st_mode) and s.st_uid == a.owner and s.st_nlink == 1
                        and 0 < s.st_size <= 131072, "invalid source file")
                data = bytearray()
                while len(data) <= 131072:
                    chunk = os.read(f, 131073 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                require(len(data) <= 131072 and hashlib.sha256(data).hexdigest() == digest, "source hash mismatch")
                files[name] = bytes(data)
            finally:
                os.close(f)
    finally:
        os.close(source)
    path = tempfile.mkdtemp(prefix="agentguard-m5c-review-", dir="/run")
    target = directory(path, True)
    try:
        for name, data in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o400, dir_fd=target)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fchmod(out.fileno(), 0o400)
                os.fsync(out.fileno())
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=target)
            with os.fdopen(fd, "rb") as inp:
                require(hashlib.sha256(inp.read(131073)).digest() == hashlib.sha256(data).digest(),
                        "staged hash mismatch")
        os.fsync(target)
    finally:
        os.close(target)
    print(path)


def remove_stage(path):
    import sys
    require(os.geteuid() == 0 and os.getcwd() == "/" and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and dict(os.environ) ==
            {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, "unsafe cleanup environment")
    require(re.fullmatch(r"/run/agentguard-m5c-review-[a-z0-9_]{8}", path), "invalid stage path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open("/run", flags)
    try:
        info = os.fstat(parent)
        require(info.st_uid == 0 and not info.st_mode & 0o022, "untrusted parent")
        name = path.rsplit("/", 1)[1]
        fd = os.open(name, flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "invalid stage")
            names = {"m5c_stage.py", "m5c_setup.py", "m5c_verify.py", "m5c_common.py", "m5c_client.py"}
            require(set(os.listdir(fd)) == names, "unexpected staging entries")
            for entry in names:
                s = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                        and stat.S_IMODE(s.st_mode) == 0o400, "invalid staged file")
            for entry in names:
                os.unlink(entry, dir_fd=fd)
        finally:
            os.close(fd)
        os.rmdir(name, dir_fd=parent)
    finally:
        os.close(parent)


# The system-Python bootstrap supplies bytes only after checking the independent hash.
if __name__ == "__main__":
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == "--remove-stage":
        remove_stage(sys.argv[2])
    else:
        if "APPROVED_STAGE" not in globals():
            raise SystemExit("Use the reviewed isolated root staging bootstrap")
        main(APPROVED_STAGE)
