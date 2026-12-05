# ADR-009: Stable, opaque subject identifier

- **Status:** Accepted
- **Context:** The OIDC `sub` claim must be unique and never reassigned, and usernames and emails change.
- **Decision:** `sub` is the user's UUID. Username and email are claims, never identifiers. The SAML NameID defaults to the same persistent UUID (ADR-021).
- **Alternatives:** Username or email as `sub` (breaks on rename, and leaks PII in logs and URLs); pairwise subject identifiers (better privacy, but needs per-client derivation. Roadmap).
- **Consequences:** Downstream apps key users by `sub`.
