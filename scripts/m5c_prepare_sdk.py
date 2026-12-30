"""Prepare the pinned SDK on a disposable runner as its non-root build user."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import urllib.parse
import urllib.request

SDK_ROOT = "/var/lib/agentguard-m5c-sdk"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_parent(parent="/var/lib"):
    require(parent == "/var/lib", "sdk_parent_path (unapproved)")
    for path in ("/", "/var", "/var/lib"):
        def reject(condition):
            raise RuntimeError(f"sdk_parent_{condition} ({path})")
        try:
            info = os.lstat(path)
        except OSError:
            reject("unavailable")
        if not stat.S_ISDIR(info.st_mode): reject("type")
        if info.st_uid != 0: reject("owner")
        if info.st_mode & 0o022: reject("mode")
        if not os.access(path, os.R_OK): reject("read")
        if not os.access(path, os.X_OK): reject("traversal")
        if os.access(path, os.W_OK): reject("writable")


def validate_root(identity=None, empty=False):
    validate_parent()
    info = os.lstat(SDK_ROOT)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o755, "unsafe SDK root")
    if identity is not None:
        require(identity == f"{info.st_dev}:{info.st_ino}", "SDK root identity changed")
    if empty:
        require(not os.listdir(SDK_ROOT), "SDK root already populated")


def clean_root(identity):
    require(os.geteuid() != 0, "non-root cleanup required")
    validate_root(identity)
    entries = os.listdir(SDK_ROOT)
    require(set(entries) <= {"wheels", "venv"} and shutil.rmtree.avoids_symlink_attacks,
            "unexpected SDK cleanup entries")
    for name in entries:
        info = os.lstat(os.path.join(SDK_ROOT, name))
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid(), "unsafe SDK cleanup entry")
    for name in entries:
        shutil.rmtree(os.path.join(SDK_ROOT, name))
    validate_root(identity, empty=True)


def validate_rows(rows, lock):
    require(len(rows) == 30 and len({r["filename"] for r in rows}) == 30, "invalid manifest size")
    require(set(lock.splitlines()) == {
        f'{r["name"]}=={r["version"]} --hash=sha256:{r["sha256"]}' for r in rows}, "lock mismatch")
    require({r["name"].lower(): r["version"] for r in rows}.get("mcp") == "2.3.0"
            and {r["name"].lower(): r["version"] for r in rows}.get("pip") == "26.3.1",
            "unexpected SDK or pip pin")
    for row in rows:
        url = urllib.parse.urlparse(row["url"])
        require(url.scheme == "https" and url.hostname == "files.pythonhosted.org"
                and urllib.parse.unquote(url.path.rsplit("/", 1)[-1]) == row["filename"]
                and re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", row["filename"])
                and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "invalid wheel source")


def main():
    require(os.geteuid() != 0 and sys.version_info[:2] == (3, 10), "non-root Python 3.10 required")
    if sys.argv[1:] == ["--check-parent"]:
        validate_parent()
        return
    if len(sys.argv) == 3 and sys.argv[1] == "--clean":
        clean_root(sys.argv[2])
        return
    require(len(sys.argv) == 2 and sys.argv[1] == SDK_ROOT, "invalid SDK directory")
    validate_root(empty=True)
    root = pathlib.Path(SDK_ROOT)
    wheels = root / "wheels"
    wheels.mkdir(mode=0o755)
    docs = pathlib.Path(__file__).resolve().parents[1] / "docs"
    rows = json.loads((docs / "m5b-candidate-wheel-manifest.json").read_text())
    lock = docs / "m5b-candidate-requirements.lock"
    validate_rows(rows, lock.read_text())
    for row in rows:
        with urllib.request.urlopen(row["url"], timeout=90) as response:
            require(urllib.parse.urlparse(response.url).hostname == "files.pythonhosted.org", "unexpected redirect")
            data = response.read(128 * 1024 * 1024 + 1)
        require(len(data) <= 128 * 1024 * 1024 and hashlib.sha256(data).hexdigest() == row["sha256"],
                "wheel hash mismatch")
        with (wheels / row["filename"]).open("xb") as output:
            output.write(data)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": str(root),
           "PIP_CONFIG_FILE": "/dev/null"}
    python = str(root / "venv/bin/python")
    subprocess.run(["/usr/bin/python3", "-I", "-B", "-m", "venv", "--without-pip", str(root / "venv")],
                   check=True, env=env, cwd="/", close_fds=True)
    bootstrap = ('import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); '
                 'runpy.run_module("pip",run_name="__main__")')
    subprocess.run([python, "-I", "-B", "-c", bootstrap, str(wheels / "pip-26.3.1-py3-none-any.whl"),
                    "--isolated", "install", "--ignore-installed", "--no-index", "--find-links", str(wheels),
                    "--require-hashes", "--only-binary=:all:", "-r", str(lock)],
                   check=True, env=env, cwd="/", close_fds=True)
    subprocess.run([python, "-I", "-B", "-m", "pip", "--isolated", "check"],
                   check=True, env=env, cwd="/", close_fds=True)


if __name__ == "__main__":
    main()
