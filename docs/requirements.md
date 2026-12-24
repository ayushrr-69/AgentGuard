# Requirements

These are planned product requirements. Acceptance checks apply when the corresponding milestone is implemented.

| ID | Requirement | Acceptance check | Milestone |
| --- | --- | --- | --- |
| SEC-001 | Deny by default. | An unmatched request is denied. | M1 |
| SEC-002 | Enforce least privilege and restricted execution. | A principal cannot perform a tool operation outside its resource grant. | M2 |
| SEC-003 | Authenticate callers independently of tool arguments. | Spoofed identity fields cannot change the authenticated principal. | M2 |
| FUN-001 | Accept structured, versioned tool requests. | Invalid or unsupported requests are rejected before execution. | M2 |
| SEC-004 | Evaluate policy deterministically. | Identical explicit inputs produce the same decision and reason. | M1 |
| FUN-002 | Return ALLOW, DENY or REQUIRE_APPROVAL. | Each outcome is covered by a policy test. | M1 |
| SEC-005 | Require expiring, single-use human approvals. | Expired or consumed approvals cannot authorize execution, including under concurrency. | M3 |
| SEC-006 | Bind approval to the exact action. | Changing principal, tool, arguments or policy version prevents reuse. | M3 |
| SEC-007 | Protect against replay. | Repeated execution identifiers cannot produce a second dispatch. | M3 |
| SEC-008 | Enforce execution budgets. | Requests exceeding configured limits are rejected or stopped safely. | M3 |
| SEC-009 | Protect sensitive data. | Tests verify restricted destinations and redaction of sensitive audit fields. | M3 |
| SEC-010 | Record security decisions and execution outcomes. | Correlated audit records cover allowed, denied and approval paths without secrets. | M3 |
| SEC-011 | Use synthetic data and isolated services for adversarial demonstrations. | Demo configuration cannot deliver external email or access production resources. | M2, M7 |
| SEC-012 | Prevent direct agent access to protected capabilities. | Bypass tests from the agent environment cannot reach protected services or credentials. | M2 |
