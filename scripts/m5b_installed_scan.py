"""Scan the exact installed candidate distributions against OSV."""
import importlib.metadata
import json
import pathlib
import urllib.request


def main():
    manifest = pathlib.Path(__file__).resolve().parents[1] / "docs/m5b-candidate-wheel-manifest.json"
    rows = json.loads(manifest.read_text())
    queries = []
    for row in rows:
        installed = importlib.metadata.version(row["name"])
        if installed != row["version"]:
            raise SystemExit("Installed version mismatch: " + row["name"])
        queries.append({"package": {"name": row["name"], "ecosystem": "PyPI"},
                        "version": installed})
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch", data=json.dumps({"queries": queries}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        results = json.load(response)["results"]
    if len(results) != len(queries):
        raise SystemExit("Incomplete advisory scan")
    report = [{"name": row["name"], "version": query["version"],
               "ids": sorted(v["id"] for v in result.get("vulns", []))}
              for row, query, result in zip(rows, queries, results)]
    print(json.dumps(report, indent=2))
    if any(row["ids"] for row in report):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
