# AgentGuard learning guide

## M6A management dashboard

The [synthetic dashboard guide](m6a-dashboard.md) shows how to build and run
the read-only workspace. The browser renders typed observations and keeps CSRF
values in memory. Navigation does not grant access. The service checks every
permission and the dashboard cannot dispatch tools or decide approvals.

## M6B1 synthetic policy publication

Run `publication_demo` from the native Linux CMake build. It creates a private
temporary SQLite ledger, validates and publishes a synthetic policy, rejects
conflicting and stale updates, and demonstrates a synthetic acknowledgement.
Reopening the ledger recovers the publication but leaves activation
unacknowledged. The demo removes its private directory on exit.

The published head is the latest durable version. The activation gate is a
separate host-side contract. A gateway must acknowledge the exact version
and digest before the gate admits a new binding. An in-flight request keeps
its original snapshot. No running gateway is reloaded by the demo.
See [the publication contract](m6b1-policy-publication.md) for recovery
and deployment limitations.

## M3D in practice

On Linux, run `durable_demo` from the CMake build directory. It creates a
private temporary directory with synthetic documents and a SQLite ledger,
then removes it. The demo uses a synthetic reviewer and settlement authority.
It does not install a human authentication system.

The gateway first authenticates and validates the request. SQLite commits
the replay claim, budget hold and dispatch intent together. The executor
then operates on the file. A second transaction records the outcome and
settles the hold. If the process stops between those steps, the file may
already have changed. An offline trusted operator must inspect evidence
before reconciliation. The gateway never retries the operation automatically.
See [the durable gateway guide](m3-durable-gateway.md).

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

A trust boundary separates components with different authority. Model output
and agent requests are untrusted. The gateway authenticates callers,
validates requests and consults the deterministic C++ policy engine. The
restricted executor performs authorized file operations. M2C verifies
selected UID and file permissions on disposable hosted runners. Human
approval consumption and gateway audit enforcement are integrated in M3D.

The agent must lack protected credentials and alternate routes to services. Containers can help separate components, but configuration and host security determine the actual boundary. See the [architecture](architecture.md) and [threat model](threat-model.md) for assumptions. The standalone evaluator implements policy decisions only.

## Policy engine fundamentals

A pure function returns a result from its inputs without changing external state. `evaluate` uses a snapshot, principal, tool and resources. Determinism means the same inputs produce the same decision and reason, even when rules or resources are reordered. No clock or random generator participates.

A principal is an issuer and subject pair. Both must match exactly. The gateway establishes identity through its authenticator. A trusted tool registry maps known tool IDs to actions and resource types. A caller cannot choose an action independently. The current registry describes synthetic tools only.

A policy snapshot owns validated rules. Immutability keeps them from changing while readers evaluate them. Concurrent read-only evaluation can share a snapshot. Callers must avoid modifying a request or assigning to the same snapshot object while another thread reads it.

Default deny means an unmatched resource is rejected. An explicit deny overrides any grant. An approval-required grant takes precedence over an allow grant. Each resource in a request needs a grant, and one missing grant denies the entire request. Exact matching compares full typed IDs without wildcards or prefixes.

Strict parsing rejects unexpected fields and types. JSON objects can contain repeated keys in some parsers, which can make two systems interpret the same policy differently. AgentGuard checks keys as they are parsed and rejects duplicates before insertion. Input and collection limits bound parsing work.

Randomized invariant tests generate synthetic cases using a fixed seed. Repeating the seed reproduces the sequence with the same standard library implementation. A reference implementation uses sets to independently compute expected results. The tests compare results and check transformations such as rule reordering.

For R rules and Q requested resources, the evaluator scans up to R rules per resource and checks duplicates in O(Q²) time. Its additional working space is constant apart from the returned version string. Parsing stores the input DOM and validated rules within documented limits. These tests and sanitizers exercise selected paths and do not prove universal security or thread safety.

## Gateway fundamentals

Authentication establishes which principal possesses a credential. Authorization decides whether that principal may perform a particular operation. A bearer credential is usable by whoever possesses it. It does not establish the inherent identity of a model or human.

Cryptographically secure randomness makes tokens hard to predict. OpenSSL generates 32 random bytes and the gateway encodes them as 64 lowercase hexadecimal characters. The registry stores SHA-256 digests. Constant-time comparison avoids stopping at the first differing digest byte. The registry checks every entry. The host must still protect plaintext tokens and prevent theft.

External JSON and credentials are untrusted. Strict schemas reject extra fields and duplicate keys. The gateway derives the principal from authentication and the resource from a validated document ID. It holds the decoded operation in an owned representation and passes that same operation to the executor after policy approval.

A confused deputy is a trusted component tricked into using its authority for an untrusted caller. Complete mediation means every protected operation must pass through authorization. Failing closed means errors never grant access. A future isolated deployment must prevent routes around the gateway.

Dependency injection supplies the authenticator and executor when the trusted host constructs the gateway. A recording test double records calls in memory so tests can check exact arguments and counts. It provides no filesystem protection. C++ private members help preserve invariants, while process isolation and OS permissions protect boundaries against hostile code.

An ALLOW decision permits dispatch. Execution may still fail. If an executor throws after dispatch starts, a side effect may have occurred. The gateway reports an uncertain outcome and does not retry. See [gateway core](gateway-core.md) for the current scope.

The gateway cannot be copied or moved, so moving it cannot leave a usable object with missing dependencies. Several threads can call `handle` while the gateway remains alive. A custom authenticator must support concurrent reads with stable identities, and a custom executor must protect shared mutable state. The concurrency test gives each write a unique payload and checks each recorded document/payload pair exactly once.

## Restricted files

A file descriptor is a process-local handle to an opened file or directory.
The M2B executor keeps a directory descriptor and opens registered filenames
relative to it. Linux no-follow flags and file metadata checks help reject
links and special files. The host still needs to protect the directory from
other writers. A mutex serializes operations in one executor. Writes prepare
a complete temporary file, sync it and rename it over the old file. Readers
therefore see complete versions under the documented storage assumptions.
Run the synthetic demo using the commands in the [storage guide](filesystem-executor.md).

## Durable state and audit

SQLite stores tables in a local database file. A transaction groups changes
so they commit together or roll back. The M3A store uses RAII to roll back
an unfinished transaction when its C++ object leaves scope. Prepared
statements bind values separately from SQL syntax.

The standalone store records typed events with a non-secret correlation ID.
It has no audit message or document content field. A required audit failure
poisons the transaction, so a caller cannot commit earlier state changes.
The gateway does not yet use this store. See [storage](m3-storage.md) and
the [M3 plan](m3-plan.md) for the future dispatch boundary.

## Budgets and reservations

A budget counts operations against both a principal and a document. A
reservation holds one unit in each account while the outcome is unknown.
Confirmed success moves the unit to spent. Confirmed no-effect releases it.
Uncertain results retain the hold until a trusted reviewer reconciles it.
The transaction claims the request ID, consumes any approval and records
the reservation and audit together. See [budgets](m3-budgets.md) for the
synthetic demonstration and limits of this standalone component.

## M3 closure

The [M3 closure](verification.md#m3-closure) records the approved commit and
hosted checks. Separate Linux identities demonstrated denial of direct access
to provisioned resources. They do not isolate all files or network access.

## M4B model turns

An Ollama response is untrusted text. The adapter validates the HTTP response
and passes a proposal to M4A, which uses the protected gateway for decisions.
The model cannot approve an operation. A turn is a one-use host object.
The adapter claims it before contacting the model, so a timeout or invalid
task still spends it. Two concurrent callers cannot both start inference.
The originating orchestrator owns the turn and a foreign instance cannot
consume it. A trusted host must deliberately create a new turn when appropriate.
See [M4B](m4b-ollama.md) for mock tests and the separate real-model evidence.

## M4C evidence

The model can propose an unrelated action even when the gateway safely denies
it. M4C records proposal accuracy, adapter validation, policy decisions and
executor effects separately. A denial only exercises a scenario when the
actual proposal matches its intended action. See the
[demonstration guide](m4c-demonstration.md) for the complete run and commands.
## M6B2 synthetic approval demonstration

Build `review_demo` in the existing management-enabled Linux build and run it
from the build directory. The [review contract](m6b2-human-approval.md)
explains the session, action binding and transaction boundaries. The demo
checks real synthetic file effects and audit records. A reviewer decision
alone never dispatches a tool.

## M6B3 synthetic dashboard

Follow the [local demonstration](m6b3-management.md#local-demonstration).
The reader sees read-only views. The reviewer inspects exact action material
and confirms a decision. The publisher validates an edited policy and confirms
its digest against the current head. Publishing leaves activation suspended.
The audit explorer reads the actual synthetic ledger. Restart the demo for
a fresh fixture after publication.
