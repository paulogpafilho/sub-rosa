# ADR-015: Refresh token rotation with reuse detection

- **Status:** Accepted
- **Context:** A stolen refresh token is a long-lived credential.
- **Decision:** Each refresh issues a new token in the same `family_id` and marks the old one `rotated_at`. Presenting an already-rotated token revokes the entire family.
- **Alternatives:** Static refresh tokens (simpler, no theft detection); sender-constrained tokens (DPoP/mTLS: roadmap).
- **Consequences:** Needs an atomic "rotate if current" `@Modifying` query (ADR-004) and careful handling of legitimate client retries (a short grace window can be added later).
