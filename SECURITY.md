# Security scope

AgentGuard provides a policy evaluator and an in-process authenticated gateway core. The gateway dispatches typed document operations to a trusted executor. Only a recording test double is implemented. Filesystem protection, process isolation, TLS, credential rotation and replay protection remain outside M2A. C++ encapsulation provides no OS security boundary.

For a suspected vulnerability, use GitHub's private vulnerability reporting feature if available on this repository. If it is unavailable, contact the repository owner through a private channel listed on their GitHub profile. Avoid posting secrets or exploit details publicly. Include the affected commit, a minimal synthetic reproducer and the observed impact.
