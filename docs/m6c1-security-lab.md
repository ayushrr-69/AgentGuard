# M6C1 synthetic security lab

The opt-in `agentguard_management_lab` executable composes the existing HTTPS
session authority with a private synthetic lab. Neither the read-only
management executable nor the M6B synthetic management executable links
the lab, gateway or socket client. The lab is not a production deployment.
M6C2 real-model acceptance requires separate authorization.

## Trust boundaries

The browser has an operator session and CSRF token. It never receives the
gateway credential, socket path, approval ID or a database connection. Host,
Origin, TLS, session and request bounds are checked by the server. The
server grants `lab.run` independently of review authority. The reviewer
must have `approval.decide` and `approvals.global.read` and must differ
from the submitting operator. Client fields cannot select an agent, policy,
credential, request ID or approval proof.

The trusted lab owns a fresh private directory, synthetic documents,
SQLite ledger, fixed acknowledged policy, random credential and Unix socket.
The socket checks the peer UID and the gateway authenticates the credential.
The mock adapter maps exact catalog tasks to deterministic untrusted
proposals. Unknown tasks refuse. Timeout and unavailability are simulated
adapter outcomes. Valid proposals pass through the M4A validator and the
protected gateway. Policy, approval binding, replay, reservation, settlement
and audit remain gateway responsibilities. The quota document is initially
read through the gateway to exhaust its one-unit budget.

The server retains an opaque, single-use receipt for an approval-required
proposal. The existing review coordinator binds the decision to the exact
action and policy. Approval never dispatches. The original operator must
explicitly submit the retained receipt, which sends the unchanged request
and approval binding through the gateway. A failed or uncertain attempt
consumes the receipt. Restarting the fixture discards receipts and sessions.
There is no policy editing or activation endpoint in this composition.

The lab serializes operations with a nonblocking admission lock, limits
pending receipts and review handles, and uses the bounded socket transport.
It compares synthetic document contents, executor counts, principal budget
changes and typed audit deltas. Unexpected effects stop the lab and emit
a fixed diagnostic code. An uncertain result also stops further lab
operations. Inspect the ledger before restarting. The browser retains
unresolved operation warnings across navigation and session changes.

This is same-UID synthetic isolation. A user with that UID can modify the
fixture or inspect process memory. It is not a sandbox, and historical M3D
cross-UID checks do not verify this complete deployment. The mock catalog
does not establish real-model accuracy, latency or safety. No real model,
external service, arbitrary file path or shell tool is available.

## Run on the existing WSL toolchain

Use the already configured dashboard-enabled native Debug build. Its CMake
cache must reference the verified private dependency prefix and built
dashboard assets. For the development build used in verification, run

```bash
cd /mnt/c/Users/Asus/OneDrive/Documents/ChatGPT/AgentGuard
cmake --build /home/ayush/agentguard-build/m6a-backend-debug-93kWq5 \
  --target agentguard_management_lab management_fixture -j 2
python3 -I -S -B scripts/m6c1-demo.py \
  --build /home/ayush/agentguard-build/m6a-backend-debug-93kWq5
```

Open the printed loopback HTTPS address. Compare the temporary certificate's
public-key pin before accepting a browser exception. The private login file
contains the synthetic runner and reviewer passwords. Sign in as runner,
load the lab, select a scenario and press Run task. Selection alone does
nothing. For the approval scenario, sign out, sign in as reviewer, inspect
and confirm a decision. Sign back in as runner and explicitly submit the
approved action. Inspect the timeline and audit evidence. An uncertain
scenario stops the lab; never retry it automatically.

Ctrl+C terminates the server and removes only the launcher's fresh
`/tmp/ag-lab-*` directory. Do not use this launcher for real files. If the
launcher is forcibly killed, first confirm its server has stopped and
identify the exact private directory from the launch session. Remove only
that directory after inspection. Do not use a wildcard cleanup command.

## Verification and limits

`SecurityLab.SyntheticHttpsWorkflow` exercises real HTTPS, role and CSRF
checks, bounded inputs, policy denial, invalid proposals, budget exhaustion,
approval, rejection, replay, concurrent submissions and uncertain effects.
It checks actual files and ledger counts. Browser tests cover explicit
submission, text rendering, reviewer transitions and accessibility.

| Boundary | Evidence |
| --- | --- |
| Session, origin, CSRF, role and input checks | `tests/security_lab_test.py` |
| Proposal validation, policy, budget and filesystem effects | `SecurityLab.SyntheticHttpsWorkflow` |
| Exact review, no dispatch on decision, explicit resume and replay | `SecurityLab.SyntheticHttpsWorkflow`, `dashboard/integration/m6c1.spec.mjs` |
| Browser text rendering and explicit run | `dashboard/browser/lab.spec.ts` |
| Link separation | `ManagementBoundary.NoExecutionSymbols`, `ManagementBoundary.SyntheticNoExecutionSymbols` |
The [desktop](screenshots/m6c1/desktop-lab.png) and
[mobile](screenshots/m6c1/mobile-lab.png) screenshots use synthetic data.
The same-UID process and temporary certificate are intended for controlled
local demonstrations. Real identity provisioning, cross-UID deployment,
production certificate management and real-model verification remain separate.
