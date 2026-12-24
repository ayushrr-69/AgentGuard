# AgentGuard

AgentGuard is a proposed model-independent runtime security gateway for AI tool requests. An agent proposes an action. A separate enforcement boundary authenticates the caller, evaluates policy and controls access to protected tools.

## Status

Milestone 0 contains the design baseline and a minimal C++20 build foundation. The foundation exposes build metadata only. There is no implemented gateway, policy engine, tool executor or model integration. Security properties described here await implementation and verification. M0 requires independent review before M1 begins.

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

## Planned stack

C++20 and CMake for policy evaluation, Python and FastAPI for application integration, PostgreSQL for persistent state, React and TypeScript for the dashboard, Ollama for local inference and MCP for client compatibility. GoogleTest, Pytest and GitHub Actions are planned for verification. Docker Compose and Mailpit support synthetic local demonstrations. gRPC and Protobuf will be considered if a process boundary warrants them.

## Development

Install CMake 3.22 or newer and a C++20 compiler. The first configure downloads GoogleTest 1.14.0 from the Ubuntu source mirror and verifies its SHA-256. A network connection is required. Linux with GCC or Clang is required for sanitizer configurations. Normal builds also support MSVC.

## Build and test

Run from the repository root in a shell with the compiler configured.

```sh
cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build/debug --config Debug --parallel 2
ctest --test-dir build/debug -C Debug --output-on-failure --no-tests=error
```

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
