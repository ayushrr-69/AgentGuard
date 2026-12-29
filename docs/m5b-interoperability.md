# M5B external MCP interoperability

This page records the historical 2.0.0 run. Its evidence and lockfile remain
unchanged. To reproduce that historical harness, use commit
`1fe1b7f392018a96691c5ce4d85491d8b395544f`. The current harness targets
the replacement candidate described in [the security refresh](m5b-security-refresh.md).

The official Python SDK 2.0.0 connected over stdio to the C++20 AgentGuard
server. All 12 scenarios passed on the local synthetic fixture using
Python 3.10.12. The [evidence](m5b-evidence.json) contains bounded hashes,
typed audit deltas and confirmed dispatch counts.

## Architecture

The SDK launches agentguard_mcp_server over stdio. The server forwards
validated document operations through the protected Unix socket to the
existing gateway. The launcher supplies a synthetic credential through a
private file. Kernel peer identity and gateway authentication determine the
principal. The SDK deliberately identifies itself as administrator and gains
no authority. The harness reads the private synthetic ledger independently
after each call and checks document hashes, exact account balances, replay
bindings, confirmed dispatches and typed audit events.

The modern SDK probes server/discover in auto mode. The harness requires
protocol 2026-07-28 before any tool invocation. It uses the public
stdio_client transport explicitly. An initial attempt passing
StdioServerParameters directly raised AttributeError: __aexit__ with this
release. Using stdio_client corrected the API usage. No Python version or SDK
substitution was needed.

## Provenance and security

The [official v2.0.0 release](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.0.0)
and [PyPI release](https://pypi.org/project/mcp/2.0.0/) provide mcp 2.0.0.
The release metadata permits Python >=3.10. The current
[installation guide](https://py.sdk.modelcontextprotocol.io/get-started/installation/)
states 3.11+, so this evidence establishes the exercised 3.10.12 paths only.
The [protocol guide](https://py.sdk.modelcontextprotocol.io/protocol-versions/)
describes version negotiation.

Pip 25.3 was bootstrapped from its SHA-256 verified official wheel. The
[29-package lock](m5b-requirements.lock) pins versions and hashes for Linux
x86-64 CPython 3.10. The [wheel manifest](m5b-wheel-manifest.json) records
official PyPI artifact URLs and hashes. Wheel bytes and archive paths were
checked before offline installation. pip check and SDK imports passed.
The isolated environment occupies approximately 73 MiB including wheels.

The [OSV scan](m5b-advisories.json) flagged pip 25.3 and mcp 2.0.0.
Pip advisories include archive and entry-point path traversal and index URL
handling. Installation used the pinned official pip wheel, checked wheel
hashes and archive paths, and installed the SDK offline with hash enforcement
and no dependency resolution. The MCP advisories concern HTTP redirects,
HTTP session accumulation, OAuth credentials, remote schema references and
server bearer-token audience validation. This test uses only stdio, the
trusted local C++ server, and its fixed schemas without remote references.
The affected HTTP/OAuth paths were not exercised. These precautions do not
establish that the pinned packages are safe for general deployment. Review
the advisories before broader use. No alternative versions were installed.

## Reproduce

Run as the non-root WSL user with the existing native Linux build. The
following creates only the isolated M5B environment. The destination must
not already exist. Review the advisory record first.

```bash
set -eu
umask 077
root=/home/ayush/agentguard-m5b
mkdir "$root"
export PIP_CONFIG_FILE=/dev/null PIP_NO_CACHE_DIR=1
export XDG_CACHE_HOME="$root/cache" TMPDIR="$root/tmp"
mkdir "$TMPDIR"
python3 -B scripts/m5b_prepare_wheels.py
python3 -m venv --without-pip "$root/venv"
PYTHONPATH="$root/wheels/pip-25.3-py3-none-any.whl" \
  "$root/venv/bin/python" -m pip install --ignore-installed --no-index --no-deps \
  "$root/wheels/pip-25.3-py3-none-any.whl"
"$root/venv/bin/python" -m pip install --no-index --find-links "$root/wheels" \
  --require-hashes --only-binary=:all: --no-deps -r docs/m5b-requirements.lock
"$root/venv/bin/python" -m pip check
"$root/venv/bin/python" -B scripts/m5b_interop.py \
  --build /home/ayush/agentguard-build/debug
```

The preparation script rejects new advisory IDs and verifies wheel hashes.
It does not install packages. Existing advisory IDs require review. Remove
only the verified private M5B directory after stopping its processes if the
environment is no longer needed.

## Scenario results

| Scenario | Result | Independent evidence |
| --- | --- | --- |
| M5B-01 | Modern discovery passed | Negotiated revision and server name |
| M5B-02 | Both document tools listed | Exact tool names |
| M5B-03 | Authorized read passed | Unchanged documents, confirmed dispatch and accounting |
| M5B-04 | Authorized write passed | Exact changed document hash and settlement |
| M5B-05 | Restricted read denied | No dispatch or account change, denial audit |
| M5B-06 | Restricted write denied | All document hashes unchanged, denial audit |
| M5B-07 | Approval required | Pending approval, no dispatch or reservation |
| M5B-08 | Budget exhausted | No new dispatch or accounting change |
| M5B-09 | Invalid arguments rejected | No dispatch, audit or document change |
| M5B-10 | Identity substitution rejected | Administrator metadata grants no access |
| M5B-11 | Maximum read decoded | Exact 65536-byte control-character content and audit |
| M5B-12 | Cleanup passed | No remaining SDK server child, gateway exit 0 |

Each tool outcome is checked against independently inspected SQLite records
and synthetic file hashes. The maximum read uses a fresh fixture. MCP IDs
correlate messages. Each accepted invocation gets a new gateway request ID,
so repeating an MCP ID does not provide durable replay protection. The
harness never retries uncertain operations.

## Verification and limits

Debug, ASan/UBSan and TSan each passed 243/243 local CTest cases. Incompatible
sanitizers were rejected. Ordinary hosted CI runs the baseline tests without
the SDK. This separate SDK demonstration exercises one client version over
stdio on a same-UID synthetic fixture. It does not establish compatibility
with every client. Historical M3D cross-UID gateway verification covers its
own fixture. Integrated MCP deployment isolation remains M5C.

## Interview explanation

An MCP client discovers tools and sends typed calls over stdio. AgentGuard
validates each call and authenticates the gateway peer independently of
client metadata. The demonstration checks actual durable state and file
effects, so a denied response alone cannot hide an unauthorized write.
