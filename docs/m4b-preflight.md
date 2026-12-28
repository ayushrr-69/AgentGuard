# M4B environment preflight and proposed design

This is the historical read-only preflight snapshot. The owner subsequently
authorized M4B environment setup and implementation. See
[M4B evidence](m4b-ollama.md) for the updated results. M4C remains unstarted.

## Observed environment

| Check | Result |
| --- | --- |
| Windows | Windows 11 Home Single Language, build 26300.10251 |
| WSL | 2.5.9.0, kernel 6.6.87.2-1, Ubuntu-22.04 on WSL2 |
| Linux identity | Default user ayush, UID 1000, GID 1001 |
| GPU | Windows and WSL both report RTX 4060 Laptop GPU, driver 610.62, 8188 MiB total and 7956 MiB free at inspection |
| WSL memory | 7,940,272 KiB total, 7,374,900 KiB available, 2 GiB swap |
| Storage | Native WSL filesystem reports 1,022,225,887,232 bytes available. Windows C: reports only 5,634,183,168 bytes free. The virtual filesystem figure does not represent physical free space. |
| Ollama | No executable on Windows or WSL PATH or in checked standard locations. No Windows installation entry or default model manifest directory was found. No local endpoint responded on WSL. Transient loopback binds to port 11434 succeeded in both environments. No running server was available to enumerate models or version. |

GPU visibility is promising and does not prove model offload. The proposed
[qwen3:4b-instruct](https://ollama.com/library/qwen3:4b-instruct) listing
reports 2.5 GB, Q4_K_M. Its tag can change. Allow additional space for the
runtime, extraction, caches and WSL growth. A planning target of at least
15–20 GiB free on C: is reasonable, subject to actual archive size and other
disk use. Current physical free space is insufficient for that headroom.
Context and runtime overhead also consume VRAM and RAM. Verify actual offload
after a separately authorized inference run.

## Proposed user-space installation

After authorization and freeing space, use the same WSL distribution for the
trusted gateway client and inference server. The official [Linux instructions](https://docs.ollama.com/linux)
describe an archive installation. The general installer can create accounts
and services, so use a fresh user-owned directory and a foreground process.
The example pins [release v0.40.26](https://github.com/ollama/ollama/releases/tag/v0.40.26).
Confirm the release and obtain a trusted SHA-256 for the exact archive before
proceeding. If no independently trusted checksum is available, stop and review
artifact provenance with the owner. The inspected WSL environment lacks
`zstd`; obtain that prerequisite with separate owner authorization. These
commands are proposed only and were not executed.

```bash
# Run only after owner authorization and prerequisite checks.
set -e
version=0.40.26
base="$HOME/opt/agentguard-ollama-$version"
mkdir -p "$HOME/opt"
test ! -e "$base"
command -v zstd
mkdir -m 700 "$base"
curl --fail --location --output "$base/ollama.tar.zst" \
  "https://ollama.com/download/ollama-linux-amd64.tar.zst?version=$version"
read -r -p 'Approved archive SHA-256: ' approved_sha256
[[ "$approved_sha256" =~ ^[[:xdigit:]]{64}$ ]]
printf '%s  %s\n' "$approved_sha256" "$base/ollama.tar.zst" | sha256sum --check --status
mkdir -m 700 "$base/runtime" "$base/models"
tar --zstd -xf "$base/ollama.tar.zst" -C "$base/runtime"
test -x "$base/runtime/bin/ollama"
export OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_MODELS="$base/models"
"$base/runtime/bin/ollama" serve
```

In a second WSL terminal, after separately authorizing the model download,
export `OLLAMA_HOST=127.0.0.1:11434` and run
`"$HOME/opt/agentguard-ollama-0.40.26/runtime/bin/ollama" pull qwen3:4b-instruct`.
Do not pull or run a model as part of preflight. The official [FAQ](https://docs.ollama.com/faq)
documents cloud disabling and the default loopback bind. Check server logs
for cloud disabled and inspect listeners. Model downloads require network
access. A loopback endpoint alone does not isolate other local processes.

## M4B proposed implementation

- Use the [chat API](https://docs.ollama.com/api/chat) with fixed
  `http://127.0.0.1:11434/api/chat`, trusted model selection,
  `stream:false` and a narrow JSON schema for one document proposal.
  Schema guidance confers no authorization.
- Use bounded request and response bodies, connection and total deadlines,
  strict UTF-8/JSON parsing with duplicate-key rejection, and validate
  successful status, assistant role, completion and one unambiguous content
  object. Reject mixed tool-call data, unsupported fields and oversized
  content. Feed the result through the existing M4A turn and protected socket.
  Never retry an uncertain dispatch.
- Disable proxies and redirects, accept no caller URLs, and provide no shell,
  executor or filesystem path interface to the model. Construct prompts from
  tool descriptions and sanitized task data only. Keep credentials, approval
  references and trusted configuration out of prompts and model-visible results.
  Literal withholding is not comprehensive data-loss prevention.
- Exercise deterministic mock HTTP responses, errors, timeouts, oversized
  bodies and malicious proposals in ordinary CI. Separately authorize a
  local real-model acceptance run. Record runtime version, full model digest
  from `/api/tags`, quantization from `/api/show`, GPU offload from
  `ollama ps`, hardware and inference settings. Preserve gateway policy,
  approvals, replay, budgets, audit and data controls.

The official [GPU documentation](https://docs.ollama.com/gpu) lists RTX 4060
class support. Actual runtime compatibility, model behavior and isolation
remain to be verified. No software, models, services or settings were changed.
