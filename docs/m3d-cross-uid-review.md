# M3D cross-UID proposal for separate static review

This is a design proposal only. The approved M2C scripts and privileged
workflow are unchanged. No privileged workflow has been dispatched for M3D.
The historical fixture cannot start the M3D server with its old configuration.

## Proposed changes

1. In a separately reviewed revision of `m2c_setup.py`, add a server-owned
   0700 native directory for the SQLite database and record its creation in
   the root-owned manifest. Keep the database separate from documents,
   credentials and socket directories. Supply an absolute database path
   within it and the exact immutable budget configuration in the 0600
   server-owned configuration file. Use the existing synthetic principals and
   document IDs. Do not give client or peer identities access to the database.
2. Update `m2c_verify.py` client invocations for the required request ID
   argument. Use distinct deterministic IDs for independent actions, and reuse
   the same ID for replay checks. Retain the protected root-owned stolen-token
   fixture and check the mismatched UID/principal rejection. Verify denied
   document bytes and the private directory permissions from the appropriate
   identities. Add a legacy-version rejection check and missing-config
   startup failure check. Do not pass credentials in arguments.
3. Preserve staging, hash approval, isolated Python, absolute commands,
   capability dropping, no-new-privileges, sanitizer settings and environment
   approval. Build as a non-root user. Do not execute project binaries as root.
4. Extend manifest-based cleanup to recognize only the newly provisioned
   directory and its expected database, lock and SQLite journal files.
   Stop and verify all test processes first. Use descriptor-relative,
   no-follow operations and validate ownership, type, link count and names.
   Refuse unexpected entries or ambiguous provenance. Account deletion must
   retain the existing identity checks. Preserve ambiguous resources for
   manual inspection. SQLite may leave a rollback journal after interruption.
5. Review the exact proposed code, new source hashes, manifest version and
   cleanup recovery paths independently. Update reviewed SHA validation and
   workflow inputs only after approval. Request explicit environment
   authorization before any hosted privileged execution.

## Example non-secret configuration additions

Use the provisioner's actual protected native base path in place of the
illustrative path below.

```json
{
  "database_path": "/var/lib/agentguard-m2c/ledger/ledger.db",
  "budget": {
    "principals": [
      {"issuer": "local", "subject": "agent", "limit": 100},
      {"issuer": "local", "subject": "peer", "limit": 100}
    ],
    "documents": [
      {"id": "public", "limit": 100},
      {"id": "restricted", "limit": 100},
      {"id": "reviewed", "limit": 100},
      {"id": "peer", "limit": 100}
    ],
    "permitted_documents": ["public", "restricted", "reviewed", "peer"]
  }
}
```

Confirm issuer and subject against the existing provisioned policy when
implementing the proposal. No approval or settlement authority is exposed by
the operational server. Full approval and reconciliation cross-UID testing
would need a separately reviewed trusted host mechanism. Same-UID synthetic
tests do not establish cross-UID isolation. UID separation alone does not
confine network access, syscalls or all filesystem access.
