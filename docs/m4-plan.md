# M4 staged plan

M3, M4A and M4B are approved. M4A provides a model-independent client of the
protected gateway. M4B environment preflight is documented in
[M4B preflight](m4b-preflight.md). The [M4B adapter](m4b-ollama.md) is approved.
M4C covers the [real-model demonstration suite](m4c-demonstration.md) and awaits
independent review. M5 remains unstarted.

| Stage | Scope and dependencies | Acceptance and owner action |
| --- | --- | --- |
| M4A | C++20 proposal validation and one-turn orchestration over the M3D Unix socket. Existing OpenSSL and JSON dependencies. | Synthetic proposals exercise the real protected transport and durable gateway. Reject malformed or authority-bearing input before dispatch. Review the security boundary independently. |
| M4B | A future adapter for the actual local Ollama API. Requires an owner-approved runtime, model and bounded local endpoint. | Verify the actual API response format and runtime with a locally installed model. The owner selects and authorizes installation and model resources. No model compatibility is established by M4A. |
| M4C | Reproducible end-to-end demonstrations using the verified M4B adapter. | Record synthetic tasks, adversarial proposals, gateway decisions and limits. The owner authorizes local model runs and reviews evidence. |

## Boundaries and state

The trusted host creates a turn and generates a random request ID. A single
untrusted proposal is validated and the turn is spent even on rejection or
transport failure. Only a valid proposal is forwarded to the protected socket.
The gateway authenticates the credential and kernel peer, reevaluates policy,
and owns approval, replay, budget, audit and execution state. A transport
uncertainty or gateway uncertainty ends the turn without retry. A new turn
requires a new host decision. The client cannot approve or settle an action.

The host protects credentials and socket configuration from the model and
restricts direct access to services. The client has no executor, shell or
network client. Same-UID synthetic tests exercise mediation and durable state,
while the separate M3 hosted tests cover the provisioned UID boundary.

## Future adapter contract

An adapter may translate a model response into one bounded M4A proposal.
It must reject multiple tool calls, unknown fields and ambiguous content
without forwarding them. It receives only tool descriptions and sanitized
results. It must never receive the credential, socket configuration, request
ID or approval reference. A future Ollama adapter needs its own verified
response mapping, timeouts, local endpoint restrictions and tests against the
actual runtime. No Ollama API compatibility is claimed here.
