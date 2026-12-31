# M6A dashboard security boundary

The [dashboard guide](m6a-dashboard.md) describes the synthetic build and
demonstration. The service embeds the allowlisted assets and never serves
filesystem paths. The browser uses same-origin requests and keeps CSRF values
in memory. Session cookies are HttpOnly and Secure. Server-side checks enforce
every management permission. Navigation does not grant access.

The service has no writable Store, gateway credential or executor linkage.
The dashboard cannot change policy or decide approvals. Runtime status and
policy information remain unavailable without a trusted runtime bridge.
Persisted pending records do not establish approval eligibility.

An absolute slow-client deadline, host-wide cookie exposure assumptions,
production enrollment and cross-UID management deployment remain open.
Historical intermittent durable concurrency failures remain unexplained.
