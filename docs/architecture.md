# Architecture

M2A implements the in-process authentication, validation, policy and typed
dispatch pipeline. M2B adds a Linux [restricted filesystem executor](filesystem-executor.md).
M2C adds a [local Unix socket transport](local-transport.md) with kernel UID
binding and a hosted cross-UID verification procedure. UID separation
protects the tested resources under the stated permissions. Gateway tests
retain the recording double. See the [gateway contract](gateway-core.md).

## Components

```mermaid
flowchart TD
    A[Untrusted agent or model] -->|Tool request| G[Gateway]
    G --> I[Authenticate and validate]
    I --> P[C++ policy engine]
    P --> G
    G <--> H[Authenticated human approval]
    G -->|Authorized exact action| E[Restricted executor]
    E --> S[Protected service]
    G --> L[Audit storage]
    E -->|Outcome| G
```

The gateway owns authentication, request validation, policy invocation and
dispatch. The policy engine is a deterministic library with no network
access or ambient identity. The executor exposes fixed operations. Protected
services enforce their own permissions where applicable. The diagram also
shows the approval and audit boundaries. The Linux protected gateway implements
the durable transaction described below.

M3A adds a standalone [SQLite storage library](m3-storage.md) for bounded
state and typed audit events. Its transactions can group state changes and
audit inserts. The [M3 plan](m3-plan.md) describes the approval, budget
and dispatch boundaries.
M3B adds standalone approval claims. M3C adds an integrated standalone
authorization and budget reservation transaction. See [budgets](m3-budgets.md).
M3D uses these primitives in the [durable gateway](m3-durable-gateway.md).
It commits authorization and intent before dispatch, then records outcome and
settlement together. Offline recovery requires exclusive ownership.

The agent and all model output are untrusted. Identity comes from verified credentials at the gateway. The agent cannot access executor credentials, protected service endpoints, the Docker socket or protected host paths. Deployment must enforce these restrictions with separate identities, network access controls and filesystem permissions. A shared network or container alone is insufficient.

## Request flow

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Gateway
    participant P as Policy engine
    participant H as Human approver
    participant E as Executor
    participant S as Protected service
    A->>G: Authenticated tool request
    G->>G: Verify identity and validate action
    G->>P: Evaluate explicit inputs
    P-->>G: Decision and reason
    opt Approval required
        G->>H: Present exact action
        H-->>G: Approve or reject
        G->>G: Reevaluate and atomically consume valid approval
    end
    opt Authorized for execution
        G->>E: Dispatch validated action
        E->>S: Restricted operation
        S-->>E: Result
        E-->>G: Outcome
    end
    G->>G: Record decision and outcome
    G-->>A: Result or denial
```

Denials and failed validation never reach the executor. The protected server
requires a confirmed authorization transaction before dispatch. External
filesystem effects cannot be committed atomically with SQLite. Dispatch
preserves the validated arguments and uses the restricted executor.

See [policy semantics](policy-semantics.md), [contracts](contracts.md) and the [threat model](threat-model.md).

## M3 closure and orchestration

M3 is independently approved. [Closure evidence](verification.md#m3-closure)
records the reviewed commit and hosted UID boundary. An orchestration client
may propose actions through the protected socket. The gateway retains all
authorization and execution authority. See [M4 plan](m4-plan.md).

## M4A orchestration

The [M4A client](m4-orchestration.md) validates a single model proposal and
uses the protected Unix socket. It has no executor reference. The gateway
remains the authority for policy, approval, budgets and durable execution.

## M4B closure

The approved [Ollama adapter](m4b-ollama.md) sends bounded requests to a fixed
loopback endpoint and shares the M4A atomic turn claim. Model output remains
untrusted. The protected gateway retains execution authority. The real-model
evidence uses a same-UID synthetic fixture and does not establish cross-UID
isolation of the complete model deployment. See [closure evidence](verification.md#m4b-closure).

## M4 closure

M4C evidence corrections at [5e0ecbb](https://github.com/ayushrr-69/AgentGuard/commit/5e0ecbb051f9bde917bef0497c4b667ef667a6a6) passed independent review. The [ordinary CI run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52278268205) passed 221 tests in each profile. The archived same-UID run exercised 7/11 intended scenarios. Raw model responses are unavailable; complete model deployment cross-UID isolation has not been verified.

## M5A MCP adapter

The [MCP adapter](m5-mcp.md) accepts untrusted stdio requests and forwards
validated document operations through the existing protected gateway. Client
metadata and JSON-RPC IDs carry no gateway authority. M5B will verify external
clients and M5C will verify deployment isolation.

## M5 deployment closure

M5B verified an external SDK client and M5C verified the integrated
synthetic deployment across Linux UIDs. The [M5 evidence](verification.md#m5-closure)
records the exact reviewed commit and hosted jobs. The MCP adapter still
uses the authenticated gateway. M6 management interfaces are planned
separately in [the M6 plan](m6-plan.md).
# M6A management boundary

The separate [HTTPS management service](m6a-backend.md) owns operator
authentication and read permissions. It uses the typed read-only projection
library and has no credential-bearing gateway transport. Runtime status and
active policy remain unavailable without a trusted acknowledgement bridge.
Browser integration and management mutations remain separate work.

## M6B1 publication boundary

M6B2 adds a separate trusted [review coordinator](m6b2-human-approval.md).
It combines server-side operator sessions, the acknowledged policy fence and
an atomic approval transaction. The read-only management executable does not
link this coordinator or the gateway.

Managed snapshots carry the verified canonical content digest into the
approval and replay binding. Legacy parsed snapshots retain their separate
version-only binding domain. The activation authority binds acknowledgements
to a fresh random incarnation as well as gateway, generation, version and
digest. See the [publication contract](m6b1-policy-publication.md) for the
transition and in-flight admission rules.

The [publication component](m6b1-policy-publication.md) validates and stores
immutable policy versions, the published head and audit evidence in one
transaction. A separate synthetic activation gate binds acknowledgements to
the intended gateway, version, digest and generation. A stored head does
not establish runtime activation. A fixed-snapshot durable gateway can
check the synthetic admission fence. Coordinating all deployed gateways
and publication callers remains a separately reviewed integration.

## M6B3 synthetic management

The [synthetic management composition](m6b3-management.md) owns its Store,
publication service, activation fence and review coordinator in one process.
The read-only executable retains its independent link boundary. The synthetic
executable exposes no gateway transport or tool executor. Publication suspends
admission and cannot acknowledge a live gateway.

M6B3 is independently approved at
[`ca2cfa7`](https://github.com/ayushrr-69/AgentGuard/commit/ca2cfa7530b4089cd8e1eba41719aa6d7f562f84).
The Store lease retains ownership through transaction scope cleanup. The
historical hosted concurrency failure remains incompletely explained.

## M6C1 synthetic lab

The [opt-in lab executable](m6c1-security-lab.md) owns an isolated synthetic
gateway, ledger and protected socket. A deterministic mock proposes actions
through the existing orchestrator. The review coordinator authorizes decisions,
and a separate explicit submission consumes the bound receipt. Management
executables retain their independent link boundaries.
