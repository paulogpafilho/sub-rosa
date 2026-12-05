# ADR-013: PKCE (S256) required for every authorization code request

- **Status:** Accepted
- **Context:** PKCE protects against code interception, and OAuth 2.1 requires it for all clients, not just public ones.
- **Decision:** Reject authorization requests without `code_challenge`. Accept only `S256`, so `plain` is rejected. Verify `code_verifier` at the token endpoint.
- **Alternatives:** Optional PKCE for confidential clients (more flexible, weaker default).
- **Consequences:** Some legacy clients without PKCE support cannot connect, which is acceptable for a modern showcase and should be documented.
