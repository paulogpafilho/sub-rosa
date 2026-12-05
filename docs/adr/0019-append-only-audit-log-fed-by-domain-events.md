# ADR-019: Append-only audit log fed by domain events

- **Status:** Accepted
- **Context:** An IdP without an audit trail is not credible. Cross-cutting logging calls would clutter the services.
- **Decision:** Services publish domain events, and an `AuditLog` port implementation writes append-only rows (no update or delete paths in code). Events cover login success/failure, lockout, token issuance, code reuse, refresh-family revocation, SAML responses, and every admin change. Never log secrets or full tokens.
- **Alternatives:** AOP-based logging (implicit and easy to miss events); log files only (not queryable).
- **Consequences:** The same events can feed metrics later. Tamper-evidence (hash chaining) is a possible extension.

## Implementation note (2026-12-04)

Services synchronously call the AuditLog port with AuditEvent values. There is no asynchronous event listener: security-sensitive audit writes join mutation/issuance transactions and failures roll back those mutations. V7 database triggers reject updates, deletes and truncation.
