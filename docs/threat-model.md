# Threat model

M2A enforces logical mediation inside a trusted process. M2B restricts file
operations to registered documents in a trusted private directory. M2C binds
Unix socket peers to authenticated principals and verifies selected direct
access denials with distinct Linux UIDs. A hostile directory writer,
privileged host compromise or mount changes can defeat these assumptions.
Direct executor access can bypass the gateway. Credential theft permits
replay within the bound identity. See [gateway core](gateway-core.md),
the [storage contract](filesystem-executor.md) and [local transport](local-transport.md).

The synthetic [management dashboard boundary](m6a-dashboard-boundary.md)
separates browser sessions from gateway credentials and execution. Same-UID
local testing does not establish cross-UID management isolation.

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
| Path traversal and filesystem races | M2B maps fixed IDs to checked files using a trusted directory descriptor. Hostile directory writers remain outside the contract. |
| SQL or command injection | Fixed operations, parameterized queries and no shell interpolation. |
| Replay and approval races | Expiry, single-use state and atomic consumption and dispatch control. |
| Data exfiltration | Restrict destinations and data flows; minimize sensitive output. |
| Resource exhaustion | Bound input sizes, concurrency, rates and execution time. |
| Audit tampering | Restrict writes, record correlated events and protect integrity. |
| Gateway bypass | Isolate credentials and network routes; test access from the agent environment. |

## Residual risk

Universal prompt-injection prevention is outside the guarantee. An allowed
action can still be harmful under an overly broad policy. Approvers can be
deceived, services can contain bugs and privileged host compromise defeats
isolation. M2C verifies selected filesystem and peer boundaries on hosted
Linux runners. UID separation does not confine network access, syscalls,
resource consumption or all filesystem access. Demonstrations use synthetic data.

## M3A storage boundary

The standalone store trusts the database directory, its owner and the host
filesystem. The audit API accepts typed codes and non-secret correlation IDs
only. A database administrator can alter or delete records. The store is
not a tamper-evident ledger and does not encrypt data. Required audit failures
poison the active transaction. The M3D protected gateway fails closed before
dispatch and requires trusted reconciliation for uncertain outcomes. Protect
database and journal permissions and monitor disk capacity.

## M3C budget boundary

The standalone budget service trusts host-provisioned limits, authenticated
principals, immutable policy versions and an outcome authority. An attacker
cannot supply costs through the request API. Uncertain outcomes retain their
charge until trusted reconciliation. The private database and its backups
remain trusted. Exact document allowlists and payload limits do not detect
semantic exfiltration or prompt injection. M3D adds gateway mediation and
offline external-effect reconciliation.

## M3D durable execution boundary

The protected server requires a confirmed durable claim and intent before
calling the restricted executor. A crash can leave the filesystem effect
unknown. Offline reconciliation requires trusted evidence and exclusive
ownership. The database, lock, policy, host code and filesystem directories
must remain trusted. Hosted cross-UID verification passed for the reviewed
M3D configuration. Deployment-specific permissions and alternate routes still
require independent validation.
UID separation does not provide general operating-system confinement.

Operational startup validates private native database placement and acquires
the ownership lock before SQLite initialization. The host must protect
ancestor directories and the database from replacement. Admission audit
writes are bounded and deduplicated; authenticated callers can still consume
the finite admission capacity. Monitor capacity and plan trusted maintenance.
Denied or pending decisions contain no plaintext credentials or payloads.

## M4A proposal boundary

Model text can contain instructions, forged identities or oversized JSON.
The client accepts one bounded allowlisted proposal, generates its own
request ID and forwards through the authenticated socket. Model output
cannot supply credentials, approval references or policy. Rejected proposals
do not reach the gateway. The host must isolate the credential-bearing client
from the model and protect its process memory and socket configuration.
Successful read content remains untrusted and may contain sensitive data.
Literal configured credentials and socket paths are withheld from results,
but this is not general data-loss prevention. The client cannot prevent an
overbroad policy from allowing a harmful action.

## M5 deployment boundary

The [approved M5C evidence](verification.md#m5-closure) covers the tested
synthetic cross-UID deployment, including protected file and credential
access, process restrictions and cleanup. The runner, root, server and
their trusted configuration remain trusted. UID separation does not confine
network access, system calls or all filesystem access. A management plane
will introduce a separate authority boundary as described in the
[M6 plan](m6-plan.md).
# M6A management boundary

The HTTPS service authenticates operators independently of gateway callers.
Browser-provided roles and identities never select permissions. The service
has read-only ledger projections and no gateway dispatch transport. A hostile
browser is constrained by Host, Origin, Fetch Metadata, CSRF and session checks.
The service assumes trusted configuration, database ancestors and certificate
keys. Same-UID processes may access those files. Loopback is not isolation.

The pinned HTTP parser bounds fields and counts before routing. Aggregate
header validation occurs after parsing. Per-I/O timeouts do not guarantee an
absolute deadline against slow-drip clients. Four workers and sixteen queued
connections bound concurrent work. See [the backend contract](m6a-backend.md)
for residual deployment obligations.

Host-only cookies are scoped to a host, not a port. Another service on the
same host can receive cookies sent to its port. The operator must trust the
local deployment environment. Origin checks and CSRF do not isolate hostile
local processes. Restrict this service to controlled synthetic local testing.
The pinned server clears the stream maximum timeout after header parsing
and exposes no server-wide absolute deadline through the configured API.
Slow progress can therefore extend an individual request beyond five seconds.

## M6B1 policy publication

M6B2 review material is synthetic and process-local. The coordinator checks
session authority, exact action and current policy within the documented
locking boundary. A compromised trusted host or database remains outside
this protection. Session handles are not production approval credentials.
No writable HTTP route is exposed.

Same-name legacy policies cannot be distinguished by their historical action
hashes. Managed snapshots use a separate content-bound hash domain, preventing
legacy approvals from crossing into managed publication. Legacy hosts must
still keep names immutable. A trusted activation authority must bind proofs
to the fresh incarnation and all policy and gateway fields. Randomness alone
does not authenticate a gateway. A failed or stale acknowledgement leaves
admission closed.

Publisher proofs must authorize the exact digest and expected head. Agents
and reviewers must not receive publisher authority. A trusted host is
responsible for implementing that separation and the gateway acknowledgement
channel. SQLite transaction integrity assumes a trusted private database
directory. Immutable version triggers protect normal writes, not a hostile
database owner.

Publication is not activation. The synthetic gate blocks new bindings while
suspended, pending or uncertain and rejects stale acknowledgements. A
fixed-snapshot durable gateway can require the gate at admission. Legacy
gateways without the optional fence retain their startup behavior. A future
integration must coordinate all admissions and approval claims across
gateways before enabling publication in a deployment. In-flight snapshots
remain immutable. Uncertain commits and acknowledgements require trusted
reconciliation without automatic retries.

M6B2 review handles bind the authenticated session, inspected request identity,
principal, action, expiry, decision and acknowledged activation generation.
The final session check occurs inside the durable transaction while the
session and activation fences are held. A concurrent revocation or suspension
that wins the fence prevents authorization. An already authorized transaction
may finish before the change takes effect. The private database and trusted
host remain security preconditions. Coordinated unrestricted database writes
are outside this boundary. The read-only deployment has no writable routes.

The separate [M6B3 synthetic service](m6b3-management.md) requires HTTPS,
same-origin CSRF validation and independent publisher/reviewer permissions.
Session revocation and rotation serialize with the final authorization check
under storage contention. A bounded operation gate limits concurrent mutations.
No management route can execute tools or acknowledge activation. The host,
private database and synthetic material are trusted. An uncertain commit
requires reconciliation and is never automatically retried.

The dashboard tracks mutations beyond individual view lifetimes. It stores
only unresolved operation categories in tab session storage. A lost response
or browser cancellation cannot establish rollback. Local acknowledgement
requires trusted-host reconciliation and cannot change durable state. Closing
the tab or clearing storage can lose the warning. The host must reconcile
before resubmission when browser evidence is unavailable.

The synthetic writable service exclusively creates its database in a private
native directory with trusted ancestors. The trusted host controls this
directory throughout SQLite use. Failure can leave a newly created file for
manual inspection. Existing files are never removed by startup.

## M6C1 synthetic lab boundary

The [lab](m6c1-security-lab.md) is an opt-in, same-UID demonstration. Its
operator session, agent credential and reviewer authority are separate.
Untrusted task and proposal text cannot select identities, policies, paths or
approval proofs. The protected gateway remains the execution authority.
The host UID can inspect or modify the fixture and process memory, so this
does not establish cross-UID isolation or general-purpose sandboxing.
