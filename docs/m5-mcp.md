# M5 — MCP over stdio

M5A implements a Linux C++20 stdio adapter for the
[2026-07-28 MCP revision](https://modelcontextprotocol.io/specification/2026-07-28/basic).
The [versioning rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
and [discovery specification](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
define per-request metadata and server/discover. This server has no initialize
handshake. It does not support legacy revisions.

## Stages

- M5A implements the bounded protocol adapter and synthetic gateway tests.
- M5B will verify an actual external client against the pinned revision and
  document its compatibility and owner setup.
- M5C will verify the deployment boundary and integrated security behavior.
  It requires separately authorized deployment verification.

## Wire contract

Each UTF-8 JSON object occupies one line, with a 131072-byte maximum.
Duplicate keys, excessive nesting, malformed JSON and incomplete frames are
rejected. Request IDs are bounded strings or safe integers. Notifications never
execute tools. Requests carry params._meta with
io.modelcontextprotocol/protocolVersion and
io.modelcontextprotocol/clientCapabilities. Optional clientInfo is descriptive
and has no authentication authority. Unsupported versions receive -32022
with supported versions. Results include resultType complete.

Supported methods are server/discover, tools/list and tools/call. Discovery
advertises tools only, with private, zero-duration cache hints. Tool names are
document.read and document.write. Arguments contain document_id and, for
writes, content. Unknown fields and unsupported names are rejected. Identifier
and content constraints are also enforced by the existing orchestrator.
Protocol errors use JSON-RPC errors. Gateway outcomes use tool results with
isError set for unsuccessful operations. Approval references are never returned.

Example discovery input, on one line

```json
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
```

## Trust boundary

The trusted launcher supplies the protected socket path, expected server UID
and a private credential file to agentguard_mcp_server. Keep the file owned by
the launching non-root UID with mode 0400 or 0600 in a trusted private directory.
The file path is a launch argument, and the credential is read from the file.
Never put credentials in MCP messages or command arguments.

The adapter creates a fresh orchestrator turn and gateway request ID for each
accepted invocation. JSON-RPC IDs correlate responses only. The protected
gateway authenticates the credential and kernel peer, evaluates policy,
enforces durable approval, replay and budget rules, and records audit effects.
Uncertain execution is reported without retry. A new client invocation can
have new effects, so clients must avoid retrying uncertain writes.

There is no HTTP listener, shell, filesystem tool, network client, approval
endpoint, subscription, resource or prompt capability. The stdio process
inherits its operating-system identity and permissions. Protect its launch
configuration and credential directory. This adapter does not sandbox the
client or establish cross-UID isolation. Historical M3D evidence applies to
its separately provisioned gateway fixture.

## Synthetic demonstration

Build in the native Linux build directory as a non-root user, then run

```bash
cmake --build /home/ayush/agentguard-build/debug --target mcp_demo
/home/ayush/agentguard-build/debug/mcp_demo
ctest --test-dir /home/ayush/agentguard-build/debug -R '^(MCPProtocol|MCPStdio)' --output-on-failure
```

The demonstration creates private synthetic documents and a same-UID
protected gateway, then shows an authorized read, write and denied read.
The subprocess tests launch the operational gateway with synthetic private
configuration. No Ollama or external MCP client is needed.

## Acceptance traceability

| Requirement | Verification |
| --- | --- |
| Discovery and metadata | MCPProtocol.DiscoveryWithoutGateway, MCPStdio.discovery, version |
| Authorized effects and budget | MCPStdio.read_write, budget |
| Denial and approval | MCPStdio.denial, approval |
| Strict input and no dispatch | MCPStdio.malformed, oversized, duplicate_fields, authority, unknown_method |
| Failure and lifecycle | MCPStdio.disconnected, eof, MCPProtocol.IncompleteFrameIsRejected |
| Existing gateway controls | Baseline gateway, durable and transport suites |

M5B and M5C remain unstarted. External client interoperability and complete
cross-UID MCP deployment have not been verified.

## Metadata and response boundaries

The [2026-07-28 schema](https://modelcontextprotocol.io/specification/2026-07-28/schema)
defines optional clientInfo, logLevel and progressToken. The adapter accepts
clientInfo name, version, title, description, websiteUrl and bounded icons,
plus the standard log levels and progress tokens. It validates the standard
roots, sampling, elicitation, experimental and extensions capability shapes.
Namespaced extension metadata is ignored. Metadata is limited to 8192 serialized
bytes, with additional string and collection bounds. URLs and icon data are
never fetched. This adapter sends no progress or log notifications.

Requests are limited to 131072 UTF-8 bytes excluding the newline. Serialized
responses are separately limited to 396032 bytes excluding the newline.
The limit allows six JSON bytes per document byte and per correlation-ID byte,
plus 2048 bytes for the envelope. Document content remains bounded to 65536
bytes and string IDs to 128 bytes. Successful reads are never truncated.
An unexpected response overflow returns an internal error with the request ID
and warns that the operation may have completed.

The stdio loop stops after a failed write or flush, and checks output health
before reading another request. An operation may already have completed when
its response is lost. Clients must inspect durable state before deciding
whether to submit another write. The adapter never retries automatically.

Regression coverage includes MCPStdio.metadata, bad_metadata and max_response,
and MCPProtocol.ResponseBounds, OutputFailureStopsQueuedDispatch and
FailedOutputPreventsDispatch. The output-failure test uses the protected
synthetic gateway and checks that the queued second write is never dispatched.
