# M6B1 policy publication contract

## Scope and authority

A trusted host supplies a PublisherAuthority. Its proof must authenticate a
publisher and authorize the exact version, digest and expected head. Agent
credentials and reviewer proofs confer no publication authority. The host
must keep these authorities distinct. The synthetic adapter is for tests
only. Proofs and policy contents never enter audit records.

## Identity and transaction

Validate with the existing strict M1 parser. Canonical bytes are the validated
JSON serialized with sorted object keys and compact UTF-8 formatting using
the pinned JSON library. Array order remains significant. SHA-256 identifies
those bytes. A version name is permanently bound to its canonical content.
Reject reuse, including identical content, so a caller cannot mistake a
replay for a new publication. Validation and bounded rule-difference counts
are advisory until publication checks the expected head inside the write
transaction.

SQLite BEGIN IMMEDIATE serializes publishers. Insert the immutable version,
advance the published head with an expected-version check, and append the
required typed audit event in one transaction. A failure rolls back all three.
An uncertain commit is returned as uncertain and is never automatically retried.
Inspect durable state through a trusted recovery procedure before any new
attempt. Bound canonical input to 64 KiB and the registry to 128 versions;
existing SQLite page, busy and operation limits still apply.

## Activation contract

Publication changes the durable head only. Each trusted gateway must explicitly
acknowledge the exact version and digest it loaded. A synthetic activation gate
blocks new bindings while activation is pending or uncertain. Acknowledgements
for an earlier generation or another digest are rejected. Already acquired
immutable snapshots retain their original binding. Approval claims must match
the action and policy version; a new version cannot silently replace it.
A host must suspend admission before beginning publication, keep it closed on
failure or uncertainty, and stage and acknowledge the verified head before
reopening. The fixed-snapshot durable gateway accepts an optional admission
fence and checks it after authentication. The gate requires the exact shared
snapshot instance, so a separately parsed same-name policy cannot pass.
Requests passing that check retain the original snapshot as in-flight work,
including any exactly bound approval claim. New approval-bearing requests
must pass the same fence and the existing action-binding checks.
Legacy gateways without a fence retain their startup behavior. No live
reload is enabled. Deployment must coordinate all gateway instances and
publication callers through a trusted fence before enabling publication.

After restart, read the published head and immutable bytes, verify the digest
and parser again, and start with activation unacknowledged. A persisted
publication is never evidence of current runtime activation. Do not retry
uncertain operations automatically. A trusted operator must reconcile.

## Storage and readers

Schema v6 adds the policy registry and head and extends the typed audit
contract. Migrate transactionally after validating the prior schema and
running a bounded SQLite integrity check of existing tables, indexes and
declared constraints. Audit rows are also validated and copied in batches,
preserving sequence numbers and all other tables. Application-level
authorization bindings remain subject to their existing validation on use.
Read-only management projections must validate the new schema and must not
infer active policy from the published head. Only an acknowledged runtime
snapshot may supply the active-policy projection. No writable browser
endpoint or live reload is enabled in this checkpoint.

## Acceptance traceability

| Requirement | Evidence |
| --- | --- |
| Strict validation, canonical digest and bounded differences | `Publication.ValidatesCanonicalContentAndBoundedDifferences` |
| Publisher authority and exact proof binding | `Publication.AuthorityVersionAndExpectedHeadAreIndependent`, `Publication.PublisherProofMustBindVersionDigestAndExpectedHead` |
| Concurrent expected-head comparison | `Publication.ConcurrentExpectedHeadHasOneWinner` |
| Required audit and rollback | `Publication.AuditFailureRollsBackHeadAndVersion` |
| Uncertain commit without retry | `Publication.BusyCommitIsUncertainAndNeverRetried` |
| Persistence, immutability and proof exclusion | `Publication.RestartVerifiesImmutableVersionsAndExcludesProof` |
| Pending, acknowledged, uncertain and stale acknowledgements | `Publication.ActivationFencesNewBindingsAndRejectsStaleAcknowledgements` |
| Migration rollback and preservation | `Publication.MigrationFailurePreservesV5AndSuccessfulMigrationPreservesState` and existing migration tests |
| Stale approval binding | `Publication.OldApprovalCannotBindToNewPolicy` |
| Synthetic end-to-end contract | `PublicationDemo.Synthetic` |

The SQLite connection length limit is 128 KiB to accommodate the bounded
canonical policy. Other stored fields retain their smaller application
limits. The registry is capped at 128 versions and the database retains its
existing page limit. Policy contents are stored in the protected registry,
never in audit events. The digest is SHA-256 of the canonical bytes.

Run `publication_demo` from the Linux build directory for a synthetic
demonstration. No gateway or executor is contacted. The demo's proof strings
are test doubles and are unsuitable for authentication.
