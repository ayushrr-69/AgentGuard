# M5B dependency refresh preflight

The historical SDK 2.0.0 evidence and advisory report remain unchanged.
The refreshed environment uses SDK 2.3.0 and pip 26.3.1. The original
environment remains available. The owner authorized the pinned offline install.

## Selection and provenance

PyPI release metadata identifies 2.3.0 as the newest non-yanked stable MCP
release with a wheel permitting Python 3.10. The latest release, 2.4.1,
requires Python 3.11 or newer. MCP 2.2.0 also permits 3.10. The selected
versions were resolved with the existing pip 25.3 using Python 3.10.12,
binary wheels only, and a dry run against https://pypi.org/simple.

The [lock](m5b-candidate-requirements.lock) and
[manifest](m5b-candidate-wheel-manifest.json) cover all 30 resolved wheels,
including pip. Each downloaded wheel was checked against the matching
official PyPI release URL and SHA-256. Archive member paths were checked.
The [OSV scan](m5b-candidate-advisories.json) returned zero matching
advisories for this exact set at preflight time. OSV still returned the five
historical SDK 2.0.0 advisories. A clean scan is not proof of absence of
vulnerabilities. Rescan before installation.

Wheels and the resolver report reside in
`/home/ayush/agentguard-m5b-candidate` with private permissions. The wheels
total 11,937,954 bytes and their uncompressed members total 37,131,976 bytes.
Allow additional space for a virtual environment and installation overhead.
Windows C: had 84.29 GiB free at preflight. No system packages or Python
installations were changed.

The SDK and types wheel source contains the 2026-07-28 protocol definitions.
The installed SDK negotiated that revision and passed all 12 interoperability
scenarios. The [separate evidence](m5b-refreshed-evidence.json) records the
actual runtime versions and expected artifact hashes. The
[installed advisory scan](m5b-installed-advisories.json) found zero matches
across the 30 installed distributions. Imports and pip check passed.

## Harness and verification

The harness rejects optimized Python and uses unconditional checks. It checks
installed distribution versions, records Python and SDK versions and the
expected wheel hashes and manifest hash. The ledger verifier checks exact
new replay, reservation, dispatch and pending-approval rows, action digests,
settlement states, correlation IDs and seals. Existing rows must remain
unchanged. Document hashes, accounting and typed audit deltas are checked
separately.

Five dependency-free harness checks passed. The updated harness passed 12
scenarios with the historical SDK 2.0.0 and then separately with SDK 2.3.0.
The historical evidence is preserved unchanged.

Debug, ASan/UBSan and TSan each passed 244/244 local CTest entries, including
the new harness test entry. The TSan invocation used process-local
`setarch -R`. All configure, build and test commands exited zero.

## Reproduce

Use the existing private candidate environment as the non-root WSL user.

```bash
root=/home/ayush/agentguard-m5b-candidate
"$root/venv/bin/python" -I -B -m pip --isolated check
"$root/venv/bin/python" -I -B scripts/m5b_installed_scan.py
"$root/venv/bin/python" -I -B scripts/m5b_interop.py \
  --build /home/ayush/agentguard-build/debug --work-root "$root"
```

The installation used a new virtual environment created without pip. The
verified pip wheel bootstrapped an offline install with `--no-index`,
`--find-links`, `--require-hashes` and `--only-binary=:all:` using the
candidate lockfile. All 30 wheel hashes were rechecked before installation.
The refreshed environment is recommended for this local stdio verification.
It does not establish broader transport safety or integrated cross-UID
deployment isolation. M5C remains unstarted.
