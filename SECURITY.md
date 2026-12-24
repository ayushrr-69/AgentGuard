# Security scope

AgentGuard provides a policy evaluator, an authenticated gateway, a Linux
restricted filesystem executor and a local UID-bound transport. The executor
requires a trusted private native Linux directory and exclusive control of
its contents. See the [storage contract](docs/filesystem-executor.md) and
[transport boundary](docs/local-transport.md). Hostile directory writers,
privileged compromise and mount changes are outside its protection.
UID separation is not general-purpose sandboxing. TLS, credential rotation
and replay protection remain unimplemented. C++ encapsulation provides no OS
security boundary.

For a suspected vulnerability, use GitHub's private vulnerability reporting feature if available on this repository. If it is unavailable, contact the repository owner through a private channel listed on their GitHub profile. Avoid posting secrets or exploit details publicly. Include the affected commit, a minimal synthetic reproducer and the observed impact.
