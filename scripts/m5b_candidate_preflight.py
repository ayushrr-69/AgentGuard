"""Verify resolved PyPI wheels and scan advisories without installing them."""
import hashlib
import json
import pathlib
import re
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path("/home/ayush/agentguard-m5b-candidate")
DOCS = pathlib.Path(__file__).resolve().parents[1] / "docs"


def fetch(url, limit, data=None):
    request = urllib.request.Request(url, data=data, headers=(
        {"Content-Type": "application/json"} if data is not None else {}))
    with urllib.request.urlopen(request, timeout=90) as response:
        if urllib.parse.urlparse(response.url).hostname not in {
                "pypi.org", "files.pythonhosted.org", "api.osv.dev"}:
            raise ValueError("unexpected redirect")
        result = response.read(limit + 1)
    if len(result) > limit:
        raise ValueError("response exceeds limit")
    return result


def main():
    report = json.loads((ROOT / "resolution.json").read_text())
    rows = []
    directory = ROOT / "wheels"
    directory.mkdir()
    for item in report["install"]:
        name, version = item["metadata"]["name"], item["metadata"]["version"]
        url = item["download_info"]["url"]
        sha = item["download_info"]["archive_info"]["hashes"]["sha256"]
        parsed = urllib.parse.urlparse(url)
        filename = urllib.parse.unquote(parsed.path.rsplit("/", 1)[-1])
        if (parsed.scheme != "https" or parsed.hostname != "files.pythonhosted.org"
                or not re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", filename)
                or not re.fullmatch(r"[a-f0-9]{64}", sha)):
            raise ValueError("invalid artifact")
        metadata = json.loads(fetch(
            "https://pypi.org/pypi/" + urllib.parse.quote(name) + "/" +
            urllib.parse.quote(version) + "/json", 4 * 1024 * 1024))
        matches = [f for f in metadata["urls"] if f["filename"] == filename
                   and f["url"] == url and f["digests"]["sha256"] == sha
                   and not f.get("yanked")]
        if len(matches) != 1:
            raise ValueError("official metadata mismatch: " + name)
        content = fetch(url, 128 * 1024 * 1024)
        if hashlib.sha256(content).hexdigest() != sha:
            raise ValueError("wheel hash mismatch: " + name)
        path = directory / filename
        with path.open("xb") as output:
            output.write(content)
        with zipfile.ZipFile(path) as wheel:
            for member in wheel.infolist():
                p = pathlib.PurePosixPath(member.filename)
                if p.is_absolute() or ".." in p.parts or "\\" in member.filename:
                    raise ValueError("unsafe archive path")
        rows.append({"name": name, "version": version, "url": url, "sha256": sha,
                     "filename": filename, "bytes": len(content),
                     "requires_python": matches[0].get("requires_python")})
    queries = [{"package": {"name": r["name"], "ecosystem": "PyPI"},
                "version": r["version"]} for r in rows]
    results = json.loads(fetch("https://api.osv.dev/v1/querybatch", 8 * 1024 * 1024,
                               json.dumps({"queries": queries}).encode()))["results"]
    if len(results) != len(rows):
        raise ValueError("incomplete advisory scan")
    advisories = [{"name": r["name"], "version": r["version"],
                   "ids": sorted(v["id"] for v in result.get("vulns", []))}
                  for r, result in zip(rows, results)]
    for filename, value in (
        ("m5b-candidate-wheel-manifest.json", rows),
        ("m5b-candidate-advisories.json", advisories),
    ):
        (DOCS / filename).write_text(json.dumps(value, indent=2) + "\n")
    (DOCS / "m5b-candidate-requirements.lock").write_text("".join(
        f'{r["name"]}=={r["version"]} --hash=sha256:{r["sha256"]}\n'
        for r in sorted(rows, key=lambda r: r["name"].lower())))
    print("Verified wheels:", len(rows), "bytes:", sum(r["bytes"] for r in rows))
    print("Advisory matches:", sum(len(r["ids"]) for r in advisories))


if __name__ == "__main__":
    main()
