# Milestone roadmap

Each milestone depends on review and approval of the preceding milestone. Acceptance criteria below are planned gates.

| Milestone | Scope and deliverables | Acceptance and security gate |
| --- | --- | --- |
| M0 | Requirements, architecture, threat model, contracts, policy input design, verification plan, learning guide and minimal C++20/CMake foundation with pinned GoogleTest and CTest | Documents agree and links resolve. Debug, ASan/UBSan and TSan builds and tests pass in supported CI. Incompatible sanitizers are rejected. Workflows use minimal permissions and immutable action pins. Independent review has no blocking findings. |
| M1 | C++20 policy parser, immutable snapshots and deterministic evaluator | Strict bounded parsing, exact matching, precedence, multi-resource decisions, seeded invariants and concurrent reads pass Debug and sanitizer CI. Independent review is required before M2. |
| M2 | M2A authenticated gateway core, M2B restricted filesystem executor, M2C transport and process isolation | M2A verifies logical mediation with a recording double. M2B verifies registered-file restrictions on Linux. M2C must verify deployment isolation and failed bypass attempts before M2 approval. |
| M3 | Approval state, replay protection, budgets, data controls and audit persistence | Tests cover expiry, exact binding, concurrent consumption, limits and audit failures. |
| M4 | Ollama orchestration and real local model requests | Capture real requests and decisions; model output cannot bypass gateway enforcement. |
| M5 | MCP adapter for external clients | Compatible client requests pass through the same authentication and policy checks. |
| M6 | React dashboard, policy editing, approvals and synthetic testing lab | Authorized users can operate the interface; unauthorized changes and approvals are rejected. |
| M7 | Adversarial tests and reproducible benchmarks | Publish scripts, raw measurements, environment details and limitations; verify synthetic isolation. |
| M8 | Final audit, documentation and portfolio release | Resolve blocking findings and link claims to reproducible evidence and CI. |

M0 requires a C++20 toolchain, CMake 3.22 or newer and the pinned test dependency. M1 extends the foundation after M0 approval. M2 introduces deployment isolation and service identities. M3 needs durable transactional state. M4 requires a local model and sufficient memory. M5 and M6 depend on stable gateway contracts. M7 and M8 depend on the integrated system.
