# Architecture

M2A implements the in-process authentication, validation, policy and typed dispatch pipeline. M2B adds a Linux [restricted filesystem executor](filesystem-executor.md) for registered documents. Gateway tests retain the recording double. OS isolation remains M2C work. See the [gateway contract](gateway-core.md) for implemented boundaries.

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

The gateway owns authentication, request validation, policy invocation, approval consumption and dispatch. The policy engine is a deterministic library with no network access or ambient identity. The executor exposes fixed operations and uses scoped credentials. Protected services enforce their own permissions where applicable. The approval interface authenticates human approvers and displays the exact action. Audit storage is restricted to trusted components.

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

Denials and failed validation never reach the executor. Audit persistence and failure handling must be specified and tested before protected execution is enabled. For consequential actions, fail closed if required audit recording is unavailable. Dispatch must preserve the validated arguments and use resource restrictions at the service boundary to address time-of-check/time-of-use races.

See [policy semantics](policy-semantics.md), [contracts](contracts.md) and the [threat model](threat-model.md).
