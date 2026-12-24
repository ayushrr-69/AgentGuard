# M2C provisioning closure

Independent review approved M2C at commit
`7f337d1152908c4a0f0f0dc9091495f54be22321`.
The [hosted isolation run](https://github.com/ayushrr-69/AgentGuard/actions/runs/51658519126)
completed successfully for Debug, ASan/UBSan and TSan. Each profile passed
63 CTest tests and performed synthetic account provisioning, cross-UID
verification and cleanup on a disposable GitHub-hosted Linux runner.

The verifier exercised denied direct filesystem access, authorized reads
and writes, explicit denial, approval-required decisions, cross-principal
isolation, traversal and rejection of a valid credential bound to a different
UID. It checked process IDs, groups, capability sets and no-new-privileges.
Cleanup checked recorded identities and entries and verified account and
directory removal. These results cover the tested configuration and paths.

UID separation does not provide general network, filesystem, syscall or
resource confinement. Root, the kernel, the server identity and the trusted
build and deployment remain in the trust base. Credentials remain replayable
by their bound identity. See [local transport](local-transport.md) for the
boundary and recovery procedure. No privileged provisioning is required on
the owner's personal WSL installation.
