# AgentGuard learning guide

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

The agent must lack protected credentials and alternate routes to services. Containers can help separate components, but configuration and host security determine the actual boundary. See the [architecture](architecture.md) and [threat model](threat-model.md) for assumptions. The standalone evaluator implements policy decisions only.

## Policy engine fundamentals

A pure function returns a result from its inputs without changing external state. `evaluate` uses a snapshot, principal, tool and resources. Determinism means the same inputs produce the same decision and reason, even when rules or resources are reordered. No clock or random generator participates.

A principal is an issuer and subject pair. Both must match exactly. The future gateway will establish identity. A trusted tool registry maps known tool IDs to actions and resource types. A caller cannot choose an action independently. The current registry describes synthetic tools only.

A policy snapshot owns validated rules. Immutability keeps them from changing while readers evaluate them. Concurrent read-only evaluation can share a snapshot. Callers must avoid modifying a request or assigning to the same snapshot object while another thread reads it.

Default deny means an unmatched resource is rejected. An explicit deny overrides any grant. An approval-required grant takes precedence over an allow grant. Each resource in a request needs a grant, and one missing grant denies the entire request. Exact matching compares full typed IDs without wildcards or prefixes.

Strict parsing rejects unexpected fields and types. JSON objects can contain repeated keys in some parsers, which can make two systems interpret the same policy differently. AgentGuard checks keys as they are parsed and rejects duplicates before insertion. Input and collection limits bound parsing work.

Randomized invariant tests generate synthetic cases using a fixed seed. Repeating the seed reproduces the sequence with the same standard library implementation. A reference implementation uses sets to independently compute expected results. The tests compare results and check transformations such as rule reordering.

For R rules and Q requested resources, the evaluator scans up to R rules per resource and checks duplicates in O(Q²) time. Its additional working space is constant apart from the returned version string. Parsing stores the input DOM and validated rules within documented limits. These tests and sanitizers exercise selected paths and do not prove universal security or thread safety.
