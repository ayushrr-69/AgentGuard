# M2A gateway core contract

This page describes the legacy in-process compatibility API. The operational
Linux server uses the [M3D durable gateway](m3-durable-gateway.md) and does
not fall back to this API.

M3D validates data controls before creating a pending approval and records
typed denial and initial approval decisions. Approval creation and its audit
are atomic. See [the durable contract](m3-durable-gateway.md) for capacity
and failure behavior.

The gateway is an in-process logical enforcement pipeline. A trusted host constructs it with an authenticator, immutable policy snapshot and restricted executor. Only `Gateway::handle` accepts external requests. The host must protect these dependencies and control who can construct or call them. C++ access control does not isolate hostile code in the same process.

## Trust and flow

An external request is untrusted JSON. The bearer credential is supplied separately. The gateway checks the outer size, authenticates possession of the credential, parses strict tool arguments, derives the policy principal from authentication and the resource from the owned validated operation, evaluates the fixed snapshot and dispatches only on ALLOW. The executor receives the same typed operation used to derive the resource. No JSON is reparsed after authorization. REQUIRE_APPROVAL returns without dispatch.

The trusted host provisions random 256-bit credentials. The registry stores
SHA-256 digests of their lowercase hexadecimal representation and compares
fixed-size digests using OpenSSL's constant-time comparison. A bearer token
proves possession only. M2C binds it to a kernel peer UID. Theft permits
reuse by that identity. TLS, rotation, expiry and replay protection remain
future work. The host must protect provisioning copies of plaintext credentials.

## Request format

The root contains exactly `tool` and `arguments`. `document.read` arguments contain exactly `document_id`. `document.write` arguments contain exactly `document_id` and `content`. No identity, action, resource list or policy selection is accepted. `email.send` has no executor and is rejected.

Document IDs are 1–128 ASCII bytes, start with an alphanumeric character and contain only alphanumerics, `_` and `-`. Windows device names such as `CON` and `COM1` are rejected case-insensitively. Dots, separators, colons, whitespace and traversal syntax are rejected. No normalization occurs. This logical grammar is a prerequisite for future safe mapping; it does not establish filesystem confinement.

Content is UTF-8 without NUL, up to 65,536 bytes. The request is at most 131,072 bytes. JSON has at most two container levels, two members per object, 64 bytes per key and no arrays. Duplicate keys are rejected. The byte bound is checked before parsing, container and key checks occur in the DOM callback, and string tokens have already been decoded when checked. Tool-specific limits are checked on the parsed values. Peak heap use is not strictly capped.

## Dispatch and failure

Authentication failure, invalid input, unsupported tools, DENY and REQUIRE_APPROVAL never dispatch. An executor may report success, a known no-effect failure or an uncertain outcome. An exception after dispatch begins is uncertain. There is no automatic retry. Exceptions before dispatch produce an internal failure. Process termination and severe allocation failure cannot be reliably recovered in-process.

The executor must be thread-safe for concurrent calls. Gateway dependencies
are held by shared ownership and must remain logically immutable except for
synchronized executor state. Callers must keep the credential and request
buffers valid and unchanged during `handle`. The recording executor remains
in tests. M2B provides a [Linux filesystem executor](filesystem-executor.md)
and M2C provides [local transport and UID separation](local-transport.md).

## Lifecycle and concurrency

`Gateway` cannot be copied, moved or assigned. Its dependency handles and policy snapshot are fixed at construction, and null dependencies are rejected. Shared ownership keeps the authenticator and executor alive until the gateway releases them. The host must keep the gateway alive until all calls finish and must not destroy it concurrently with calls.

Concurrent `handle` calls are supported when the supplied authenticator keeps identity mappings stable and supports concurrent calls, and the executor synchronizes its mutable state. Shared ownership does not make arbitrary custom implementations thread-safe. The built-in bearer registry and policy snapshot are immutable.

## API and dependency

Include `agentguard/gateway.hpp` and link `agentguard_gateway`. A trusted host creates registrations with `generate_credential()` and a `policy::Principal`, then calls `BearerAuthenticator::create`. The result is a shared immutable authenticator or an `AuthError`. The host constructs `Gateway` with the authenticator, a validated `PolicySnapshot` and a shared `DocumentExecutor`. Null dependencies throw during construction. Call `handle(credential, request_json)` to obtain an `Outcome`, optional policy result and read content on success. Unexpected pre-dispatch exceptions return `internal_failure`. An executor exception returns `execution_uncertain`.

OpenSSL 3.x supplies `RAND_bytes`, `EVP_Digest` with SHA-256, and `CRYPTO_memcmp`. CMake resolves the system libcrypto and rejects versions outside 3.x. The local Ubuntu 22.04 package is OpenSSL 3.0.2; CI records its installed package versions. Distribution updates can change the patch version, so this dependency is not an immutable source pin. The existing JSON and GoogleTest archives remain hash-pinned.

Example requests are `{"tool":"document.read","arguments":{"document_id":"public"}}` and `{"tool":"document.write","arguments":{"document_id":"draft","content":"synthetic"}}`. The content is a JSON string and is retained exactly after JSON decoding. A successful authorization can still produce a failed or uncertain execution result. The executor is trusted to report `failed_no_effect` only when it can establish that no side effect occurred.

Run `ctest --test-dir <build-directory> -R GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor --verbose --output-on-failure` to see real policy decisions and the recording test double's call count. The test uses deterministic synthetic credentials. Runtime provisioning must use securely generated credentials and protect the caller's plaintext copies.
