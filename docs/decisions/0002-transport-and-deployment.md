# 0002 — Transport and deployment

## Status

Accepted for the M0 design baseline.

## Decision

Start with a C++ library and a narrow local integration boundary. Choose the concrete binding during M1 or M2 after testing portability and failure behavior. Define versioned data contracts before introducing remote transport. Evaluate gRPC and Protobuf if cross-process or remote communication needs strongly typed RPC and the additional operational cost is justified.

An in-process binding avoids a network hop but shares the gateway's failure boundary. A local subprocess can isolate crashes and needs a bounded protocol and process supervision. gRPC and Protobuf provide generated contracts and RPC tooling with additional build and transport configuration. The policy library remains on the trusted side for every option.

Use Docker Compose for reproducible synthetic services. Separate agent and protected service identities and network access. Keep service credentials on the trusted side. Restrict host mounts and never expose the Docker socket to the agent. Verify the actual network topology and permissions in integration tests.

Place the agent on a network that can reach the gateway's client endpoint. Place protected services on a separate network reachable by the restricted executor. Do not publish protected service ports to the agent or host for the demonstration. Use distinct service accounts and verify denied connections from the agent environment. Authenticate gateway clients with provisioned credentials and restrict credential access to the intended client identity.

## Consequences

A local boundary reduces deployment complexity. Any remote deployment needs authenticated, encrypted transport and explicit authorization at each service. Compose networking and container isolation have limits. Production deployment requires a separate security assessment.
