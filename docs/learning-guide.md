# Foundation learning guide

## Build tools

A C++ compiler translates source files into machine code. A linker combines compiled objects and libraries into an executable. The AgentGuard foundation library contains two functions that report build metadata. It makes no security decisions.

CMake describes targets and generates build instructions for tools such as Ninja, Make or Visual Studio. A target is a library or executable with its own compilation settings and dependencies. Configure with `cmake -S . -B build/debug` and build with `cmake --build build/debug`. The build directory contains generated files and stays out of Git.

GoogleTest supplies assertions and runs C++ test cases. CTest discovers and runs registered tests. `ctest --test-dir build/debug --output-on-failure` shows failing output. A successful build alone does not establish that tests passed.

## Sanitizers

Sanitizers instrument compiled code to detect certain runtime problems. AddressSanitizer detects classes of memory errors. UndefinedBehaviorSanitizer detects selected undefined operations. ThreadSanitizer detects data races in executed code. These tools cover only paths exercised during a run. The foundation tests do not establish memory safety or concurrency safety for future code.

ASan/UBSan and TSan use separate builds because their instrumentation is incompatible. Linux sanitizer commands and the process-local TSan address-layout workaround are in the [README](../README.md).

## Continuous integration

CI runs checks on a clean hosted environment after a push or pull request. The [workflow](../.github/workflows/foundation.yml) builds and tests three configurations. A green job means its configured checks passed for that commit. Review the job logs and commit SHA when evaluating evidence.

## Trust boundaries

A trust boundary separates components with different authority. Model output and agent requests are untrusted. The planned gateway will authenticate callers, validate requests and consult the deterministic C++ policy engine. A restricted executor will perform only authorized actions, and protected services will enforce their own permissions. Human approvals and audit records will be handled by trusted components.

The agent must lack protected credentials and alternate routes to services. Containers can help separate components, but configuration and host security determine the actual boundary. See the [architecture](architecture.md) and [threat model](threat-model.md) for assumptions. The current foundation implements none of these enforcement components.
