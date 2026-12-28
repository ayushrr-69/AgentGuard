# M4B local Ollama adapter

The Linux C++20 adapter sends a single non-streaming chat request to
`127.0.0.1:11434/api/chat` using the fixed `qwen3:4b-instruct` model.
It uses a numeric loopback socket directly, so proxy environment variables,
redirects and arbitrary URLs are unavailable. It bounds headers to 16 KiB,
response bodies to 256 KiB, task text to 4 KiB, connect time to two seconds
and the complete exchange to 300 seconds. HTTP transfer and content
encodings are rejected. A cold load can be slow.

The host supplies only curated model-visible task text. The adapter checks
for literal credential, socket path and current request ID values before
sending it. This is not comprehensive data-loss prevention. The host must
exclude other secrets, approval references and private configuration.
The response must be complete, identify the expected model and contain one
assistant content object. Duplicate keys, arrays in the response, unexpected
message fields and incomplete generations are rejected. The M4A validator
checks the proposal contract and the protected gateway retains all
authorization, approval, replay, budget, audit and data-control decisions.
No model output grants authority. There is no automatic retry or approval.

Loopback does not authenticate the inference server or confine other local
processes. Protect the host, socket credentials and runtime separately.
The adapter has no executor interface. No new library dependency is needed.
Mock HTTP tests use ephemeral loopback ports and never require Ollama.

## Turn lifecycle

The adapter atomically claims the originating orchestrator's turn before
checking task text or connecting. Invalid tasks, connection failures,
timeouts, malformed responses, rejected proposals and successful executions
all spend the turn. Direct M4A execution uses the same claim. Concurrent
callers can initiate at most one inference or direct execution. A foreign
orchestrator is rejected before the claim and leaves the owner's turn usable.
The host must keep both objects alive until all calls return. A new turn
requires a deliberate host decision.

The internal mock seam changes the loopback port and deadline for tests only.
The public API has no endpoint override. The adapter returns no approval
reference. Successful read content remains subject to the M4A withholding
checks and the host's data-handling contract.

## Runtime provenance

The user-space installation used [Ollama v0.40.26](https://github.com/ollama/ollama/releases/tag/v0.40.26).
GitHub release metadata and the downloaded `ollama-linux-amd64.tar.zst`
both matched SHA-256
`af4d3fd9162092b20626fcf1c28903d45fffe4b32a58a10343121467122a802d`.
Ubuntu's signed Jammy package index supplied zstd 1.4.8+dfsg-3build1,
package SHA-256 `ed24d3ce81f08cce91010b65202301c3193ae22b0e08f50b8829929ff56b0b2a`.
It was extracted locally without modifying system packages.

The installed model digest was
`0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0`,
quantization Q4_K_M. Model files occupied 2,497,346,533 bytes, extracted
runtime 2,759,414,555 bytes and archive 1,757,318,934 bytes. The RTX 4060
Laptop GPU reported 100% GPU offload and approximately 3137 MiB used during
verification. The first cold request timed out at 180 seconds; a warm
structured request succeeded in 66.8 seconds. Runtime and model tags are
distinct from immutable digests.

## Reproduce after owner authorization

Follow [the preflight installation procedure](m4b-preflight.md) with the
recorded hashes and use the extracted zstd on PATH. Start the user-owned
runtime in a terminal with the following environment and command

```bash
export PATH="$HOME/opt/agentguard-zstd-1.4.8/root/usr/bin:$PATH"
base="$HOME/opt/agentguard-ollama-0.40.26"
export OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_MODELS="$base/models"
"$base/runtime/bin/ollama" serve
```

Confirm the listening address with `ss -ltn 'sport = :11434'` and the
cloud-disabled startup message. In a second terminal use
`OLLAMA_HOST=127.0.0.1:11434 "$HOME/opt/agentguard-ollama-0.40.26/runtime/bin/ollama" ps`
to inspect offload.
For a native Linux build, run `cmake --build BUILD --target ollama_demo`
then `BUILD/ollama_demo` as a non-root user. Replace BUILD with the build
directory. The demo uses synthetic documents and actual model responses.
It checks gateway outcomes, unchanged document contents, executor count and
durable audit counts. It exits nonzero if outcomes differ. Stop the server
with Ctrl-C after testing. The demo is deliberately excluded from hosted CI.

## Acceptance evidence

The local demonstration produced an authorized read, a policy denial, an
approval requirement and an invalid proposal rejection. Audit counts were
one allowed decision, one denied decision, one approval-required decision
and one successful execution. Exactly one executor call occurred and all
three documents remained unchanged. This is a same-UID synthetic gateway
fixture. Existing cross-UID deployment evidence remains separate.

| Requirement | Verification |
| --- | --- |
| HTTP success and gateway mediation | `OllamaHTTP.ValidResponseReachesProtectedGateway` |
| Connection failure and deadline | `OllamaHTTP.ConnectionFailureAndDeadline` |
| Redirects, incomplete and oversized bodies | `OllamaHTTP.RejectsRedirectTruncationAndOversizedBodies` |
| Malformed and ambiguous responses | `OllamaHTTP.RejectsMalformedIncompleteAndAmbiguousResponses` |
| Malicious proposals without dispatch | `OllamaHTTP.MaliciousProposalsCannotDispatch` |
| Protected task values | `OllamaHTTP.WithholdsProtectedTaskValuesBeforeConnection` |

At M4B review time M4C was unstarted. Real-model outputs can vary. A successful demonstration
does not establish resistance to every adversarial prompt.

Local Debug, ASan/UBSan and TSan each passed 209/209 tests, including the
203 baseline tests and six new mock HTTP tests. The first Ollama startup
generated a user-local key pair. It was moved to the private runtime directory
after shutdown without exposing the private key.

## Focused correction verification

The owner confirmed stable plugged-in power before the repeat run. The
existing archive matched its approved SHA-256. The extracted runtime matched
archive contents with expected non-root ownership differences. All five
model blobs and their sizes matched the local manifest. The local manifest
SHA-256 was `6214d088d3846e16c9fe00adcbabdbfddc61ce4a70daacc46cb2310c38603054`.
The API reported model digest
`0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0`
and Q4_K_M. These are distinct identifiers.

The fresh same-UID fixture produced `execution_succeeded`, `policy_denied`,
`approval_required` and `invalid_proposal`. The last was a valid HTTP/model
response containing a rejected proposal. There were four chat requests,
four HTTP 200 responses, one executor call, one successful execution audit,
and unchanged documents. The first request took 2m20s according to the
server log. GPU offload was 100% in `ollama ps`. No cold or warm request
failed in this repeat. The earlier 180-second timeout had no established
cause. These observations do not support a power-mode performance comparison.

The `OllamaAdapter` tests cover complete adapter-to-gateway decisions,
private prompt fields, terminal failures, ownership, concurrent claims and
exact mock request and executor counts. Debug, ASan/UBSan and TSan each
passed 215/215 local tests, including all 209 baseline tests. TSan used the
process-local `setarch -R` workaround.
