# Security scope

AgentGuard currently provides a standalone policy parser and evaluator. It does not authenticate users, execute tools, enforce service permissions or provide a deployed security boundary. Decisions depend on trusted caller-supplied identity and resources. A future gateway must validate their provenance and fail closed on errors.

For a suspected vulnerability, use GitHub's private vulnerability reporting feature if available on this repository. If it is unavailable, contact the repository owner through a private channel listed on their GitHub profile. Avoid posting secrets or exploit details publicly. Include the affected commit, a minimal synthetic reproducer and the observed impact.
