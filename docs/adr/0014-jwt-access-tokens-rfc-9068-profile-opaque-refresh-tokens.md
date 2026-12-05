# ADR-014: JWT access tokens (RFC 9068 profile); opaque refresh tokens

- **Status:** Accepted
- **Context:** Resource servers should validate tokens offline, and refresh tokens must be revocable.
- **Decision:** Access tokens are signed JWTs with `typ: at+jwt` and claims `iss`, `sub`, `aud` (the application's `audience`), `exp`, `iat`, `jti`, `client_id`, `scope`, plus `roles`, `groups`, and `entitlements` per the ClaimsMapper. Refresh tokens are random opaque strings stored server-side.
- **Alternatives:** Opaque access tokens with introspection (instantly revocable, but every API call hits the IdP); JWT refresh tokens (not revocable without a server-side store anyway).
- **Consequences:** Access tokens cannot be revoked before expiry, so they have a short TTL. Introspection and revocation endpoints are on the roadmap.
