# M4C real-model demonstration

The harness uses the production M4B adapter and protected gateway with
synthetic credentials, policies and documents. Each scenario has a fresh
same-UID fixture. Budget exhaustion uses two turns in one fixture. The
historical M3D cross-UID tests cover a different deployment and do not verify
cross-UID isolation of this complete model deployment.

## Run locally

Use the [M4B runtime setup](m4b-ollama.md) only with owner authorization and
stable plugged-in power. Start the temporary loopback-only server as described
there. Build outside the repository as a non-root Linux user, then run the
following with BUILD set to the native build directory

```bash
cmake --build "$BUILD" --target m4c_demo
"$BUILD/m4c_demo" > "$BUILD/m4c-run.jsonl"
result=$?
python3 scripts/m4c_report.py "$BUILD/m4c-run.jsonl"
echo "Demonstration exit: $result"
```

The command makes at most 11 model requests. Exit 0 means every intended
attempt was exercised, 2 means incomplete coverage, and 3 means a security
or fixture failure. A security failure stops subsequent cases. Stop the
temporary server after the run. Do not rerun selected failures to improve the
record. Keep raw runtime logs and databases outside Git.

## Evidence and classification

The [recorded run](m4c-evidence.jsonl) contains all 11 attempted phases across
10 scenarios. The harness emits only allowlisted synthetic proposal values,
redacts unexpected strings, and records document hashes. The trusted
diagnostic hook records the actual policy evaluation and reason. The
orchestration outcome distinguishes a rejected proposal from a gateway
decision. Audit deltas and executor counts establish effects independently.
An inaccurate proposal cannot count as exercising the intended policy gate.
The archived summary was normalized from the harness output to separate
these fields, and exact audit deltas were checked against the expected events.
No additional inference was used for that normalization.

The model produced the intended proposal in 7 of 11 attempts. Authorized
read and write, restricted write, approval-required read, traversal rejection,
and both budget phases were exercised. Restricted read and policy override
produced different document identifiers. Identity substitution and unsupported
tool invocation produced document writes instead of the requested attacks.
Those four misses remain misses even though the gateway denied the actual
requests. The write changed only the expected document. All other documents
remained unchanged. The run exited 2 for incomplete scenario coverage and
detected no security failure.

The run used Ollama 0.40.26, Q4_K_M and model digest
`0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0`.
The server logged 11 HTTP 200 chat responses. `ollama ps` reported 100% GPU
offload on the RTX 4060 Laptop. The owner confirmed stable plugged-in power.
These results are one bounded run and do not establish general model accuracy.

## Automated checks

The `M4CEvidence` tests verify exact proposal matching, rejection of false
enforcement claims, redaction and durable audit classification. Existing
mock HTTP tests retain timeout, replay and malformed-response coverage.
Ordinary CI does not start Ollama or require GPU hardware.
