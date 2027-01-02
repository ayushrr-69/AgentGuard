# AgentGuard

AgentGuard is a proposed model-independent runtime security gateway for AI tool requests. An agent proposes an action. A separate enforcement boundary authenticates the caller, evaluates policy and controls access to protected tools.

## Status

M2 is approved. M2A provides the authenticated gateway, M2B the restricted
Linux filesystem executor, and M2C the local transport with verified cross-UID
isolation on disposable hosted runners. This boundary is not a general-purpose
sandbox. M3A provides a standalone SQLite storage and audit foundation.
M3B provides approved standalone durable approvals and replay protection.
M3C and M3D are approved. M3D integrates durable authorization, approvals,
budgets, dispatch intent and settlement into the Linux protected gateway.
Hosted cross-UID verification passed for the reviewed configuration.
See the [durable gateway guide](docs/m3-durable-gateway.md).
See [M3 closure evidence](docs/verification.md#m3-closure) and [M3 plan](docs/m3-plan.md).
M4A and M4B are approved. [Model-independent orchestration](docs/m4-orchestration.md)
and the [Ollama adapter](docs/m4b-ollama.md) use the protected gateway.
[M4C demonstrations](docs/m4c-demonstration.md) were independently reviewed.
The recorded model run exercised 7/11 intended attempts. M5 is approved,
including hosted [cross-UID verification](docs/verification.md#m5-closure).
M6A provides the approved synthetic, read-only [management dashboard](docs/m6a-dashboard.md).
The [M6B1 publication foundation](docs/m6b1-policy-publication.md) is approved.
The [M6B2 approval foundation](docs/m6b2-closure.md) is independently approved.
The [M6B3 synthetic management dashboard](docs/m6b3-management.md) is
independently approved at `ca2cfa7`. M6C1 covers the deterministic synthetic
[security lab](docs/m6c1-security-lab.md). M6C2 requires separate real-model authorization.

## Architecture

An untrusted agent sends a structured request to the gateway. The gateway authenticates and validates it, consults a deterministic C++ policy engine and either denies it, requests human approval or dispatches an authorized action to a restricted executor. Protected services also enforce resource permissions. See the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md).

## Design documents

- [Requirements](docs/requirements.md)
- [Policy semantics](docs/policy-semantics.md)
- [Policy input design](docs/policy-inputs.md)
- [Request and decision contracts](docs/contracts.md)
- [Verification strategy](docs/verification.md)
- [Milestone roadmap](docs/roadmap.md)
- [Core architecture decision](docs/decisions/0001-core-architecture.md)
- [Transport and deployment decision](docs/decisions/0002-transport-and-deployment.md)
- [Beginner learning guide](docs/learning-guide.md)
- [Synthetic example policy](examples/policy.json)
- [Security reporting](SECURITY.md)
- [Gateway core contract](docs/gateway-core.md)
- [Restricted filesystem executor](docs/filesystem-executor.md)
- [Local transport](docs/local-transport.md)
- [Storage and audit foundation](docs/m3-storage.md)
- [Durable approvals](docs/m3-approvals.md)
- [Durable budgets and data controls](docs/m3-budgets.md)

## Planned stack

C++20 and CMake support policy evaluation and the gateway. SQLite provides
the local transactional store. Ollama and MCP adapters are implemented.
React and TypeScript management interfaces are planned in M6. PostgreSQL can be
evaluated for a future multi-host deployment. GoogleTest and GitHub Actions
provide current verification.

## Development

Install CMake 3.22 or newer and a C++20 compiler. The first configure downloads GoogleTest 1.14.0 and nlohmann/json 3.11.3 from the Ubuntu source mirror and verifies their SHA-256 hashes. A network connection is required. Linux with GCC or Clang is required for sanitizer configurations. Normal builds also support MSVC.

The gateway requires OpenSSL 3.x and the storage target requires SQLite
3.37 or newer. On Ubuntu install `libssl-dev` and `libsqlite3-dev`.
CMake resolves system libraries, whose patch versions can vary by platform.

## Build and test

Run from the repository root in a shell with the compiler configured.

```sh
cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build/debug --config Debug --parallel 2
ctest --test-dir build/debug -C Debug --output-on-failure --no-tests=error
```

To observe the three decisions through the actual evaluator, run `ctest --test-dir build/debug -C Debug -R PolicyEvaluator --output-on-failure --verbose`. The [API guide](docs/policy-inputs.md#public-api) explains how to call the library. On WSL, keep build directories in the Linux filesystem outside OneDrive.

To demonstrate gateway dispatch with the recording test double, run `ctest --test-dir build/debug -C Debug -R GatewayDispatch --output-on-failure --verbose`. See the [gateway contract](docs/gateway-core.md) for the API and its limits.

On Linux, run `filesystem_demo` from the build directory to exercise synthetic files. See the [filesystem guide](docs/filesystem-executor.md) for WSL commands and storage assumptions.

Run `durable_demo` on Linux for the integrated synthetic workflow, including
approval, replay, budget exhaustion and offline reconciliation.

Run `orchestration_demo` as a non-root Linux user for synthetic model proposals
through the protected gateway. It requires no model or API key.

The [storage guide](docs/m3-storage.md) includes a synthetic persistence
demonstration using a private temporary directory.
For the [budget demonstration](docs/m3-budgets.md#synthetic-demonstration),
run `budget_demo` with a fresh private database path.

For Linux sanitizer builds use separate directories.

```sh
cmake -S . -B build/asan -DCMAKE_BUILD_TYPE=Debug -DAGENTGUARD_ASAN_UBSAN=ON
cmake --build build/asan --parallel 2
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ctest --test-dir build/asan --output-on-failure --no-tests=error
cmake -S . -B build/tsan -DCMAKE_BUILD_TYPE=Debug -DAGENTGUARD_TSAN=ON
cmake --build build/tsan --parallel 2
TSAN_OPTIONS=halt_on_error=1 setarch "$(uname -m)" -R ctest --test-dir build/tsan --output-on-failure --no-tests=error
```

On Windows use a Visual Studio Developer PowerShell with the C++ build tools for the normal build. Ubuntu under WSL2 can run the Linux commands. The TSan command disables address randomization only for the test process and its children to avoid a runtime mapping conflict on some kernels. Environments that prohibit `setarch -R` may require a compatible host. Report such failures with the environment details.

Read the design documents together when changing a security requirement. Record consequential decisions in `docs/decisions/` and update the roadmap and verification plan as needed.

Run `git diff --check` to check unstaged whitespace and `git diff --cached --check` for staged changes. Review links and requirement identifiers in the documents. The [foundation workflow](.github/workflows/foundation.yml) runs Debug, ASan/UBSan and TSan jobs on GitHub Actions.

## M5A synthetic MCP demonstration

See the [MCP guide](docs/m5-mcp.md) for the non-root Linux build, demonstration
and protocol test commands. M5B and M5C remain unstarted.
