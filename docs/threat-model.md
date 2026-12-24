# Threat model

M2A enforces logical mediation inside a trusted process. It cannot prevent a hostile process or code with direct executor access from bypassing it. Credential theft permits replay. M2B and M2C must establish restricted resource access and process isolation. See [gateway core](gateway-core.md).

## Assets and actors

Assets include service credentials, restricted data, policy integrity, approval authority, execution budgets and audit records. Actors include an untrusted agent, an attacker controlling retrieved content or tool arguments, an authenticated human approver and a trusted operator.

## Boundaries and assumptions

The agent-to-gateway boundary accepts hostile input. The gateway-to-policy boundary carries validated structured data. The gateway-to-executor boundary permits only authorized operations. Service access and audit storage have separate permissions. The human approval endpoint requires authenticated, authorized users.

The trusted computing base includes the gateway, policy engine, executor, approval handling, credential and policy provisioning, relevant service controls and host operating system. Assume attackers cannot initially compromise these components or trusted administrators. The deployment must verify that agent environments lack alternate routes and credentials. An administrator with host control can defeat these boundaries.

## Threats

| Threat | Planned mitigation |
| --- | --- |
| Prompt injection | Treat proposals as hostile and authorize every action independently. |
| Identity spoofing | Derive principal from verified authentication. |
| Unauthorized tool access | Default deny, explicit grants and independent service restrictions. |
| Argument substitution | Validate and bind approval to the immutable action. |
| Path traversal and filesystem races | Prefer fixed resource IDs and restricted handles; enforce permissions at access time. |
| SQL or command injection | Fixed operations, parameterized queries and no shell interpolation. |
| Replay and approval races | Expiry, single-use state and atomic consumption and dispatch control. |
| Data exfiltration | Restrict destinations and data flows; minimize sensitive output. |
| Resource exhaustion | Bound input sizes, concurrency, rates and execution time. |
| Audit tampering | Restrict writes, record correlated events and protect integrity. |
| Gateway bypass | Isolate credentials and network routes; test access from the agent environment. |

## Residual risk

Universal prompt-injection prevention is outside the guarantee. An allowed action can still be harmful under an overly broad policy. Approvers can be deceived, services can contain bugs and privileged host compromise defeats isolation. Containers provide useful isolation features with configuration-dependent limits. Demonstrations use synthetic data and local services only. All mitigations remain planned until verified.
