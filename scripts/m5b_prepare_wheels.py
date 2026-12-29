"""Prepare the pinned M5B wheels without installing or executing them."""
import configparser
import hashlib
import json
import pathlib
import re
import stat
import sys
import urllib.request
import zipfile
from urllib.parse import unquote, urlparse

ROOT = pathlib.Path("/home/ayush/agentguard-m5b")
DOCS = pathlib.Path(__file__).resolve().parents[1] / "docs"
PIP_SHA = "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd"


def fetch(url, limit):
    with urllib.request.urlopen(url, timeout=90) as response:
        if urlparse(response.url).hostname not in {"pypi.org", "files.pythonhosted.org", "api.osv.dev"}:
            raise ValueError("unexpected redirect")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download too large")
    return data


def check_archive(path):
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            parts = pathlib.PurePosixPath(entry.filename).parts
            if (not parts or entry.filename.startswith("/") or "\\" in entry.filename or
                    ".." in parts or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("unsafe wheel member")
            if entry.filename.endswith(".dist-info/entry_points.txt"):
                cfg = configparser.ConfigParser(interpolation=None)
                cfg.read_string(archive.read(entry).decode())
                for section in ("console_scripts", "gui_scripts"):
                    if cfg.has_section(section):
                        for key in cfg[section]:
                            if not re.fullmatch("[A-Za-z0-9_.-]+", key) or key in (".", ".."):
                                raise ValueError("unsafe entry point")


def main():
    if not ROOT.is_dir() or ROOT.is_symlink():
        raise SystemExit("Create the private M5B root directory first")
    rows = json.loads((DOCS / "m5b-wheel-manifest.json").read_text())
    pip_meta = json.loads(fetch("https://pypi.org/pypi/pip/25.3/json", 2 * 1024 * 1024))
    pip = next(x for x in pip_meta["urls"] if x["filename"] == "pip-25.3-py3-none-any.whl")
    if pip["digests"]["sha256"] != PIP_SHA:
        raise ValueError("pip metadata hash mismatch")
    rows.append({"name": "pip", "version": "25.3", "url": pip["url"], "sha256": PIP_SHA})
    queries = [{"package": {"name": r["name"], "ecosystem": "PyPI"}, "version": r["version"]} for r in rows]
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        results = json.load(response)["results"]
    if len(results) != len(rows):
        raise ValueError("incomplete advisory check")
    known = dict(json.loads((DOCS / "m5b-advisories.json").read_text()))
    for row, result in zip(rows, results):
        ids = {v["id"] for v in result.get("vulns", [])}
        if ids - set(known.get(row["name"].lower(), [])):
            raise ValueError("new advisory for " + row["name"])
    wheels = ROOT / "wheels"
    wheels.mkdir()
    for row in rows:
        url = urlparse(row["url"])
        name = unquote(url.path.rsplit("/", 1)[-1])
        if (url.scheme != "https" or url.hostname != "files.pythonhosted.org" or
                not re.fullmatch("[A-Za-z0-9_.+-]+[.]whl", name) or
                not re.fullmatch("[0-9a-f]{64}", row["sha256"])):
            raise ValueError("invalid wheel manifest")
        data = fetch(row["url"], 64 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError("wheel hash mismatch")
        path = wheels / name
        with path.open("xb") as f:
            f.write(data)
        check_archive(path)
    print("Verified", len(rows), "wheels. Review the recorded advisories before installation.")


if __name__ == "__main__":
    main()
