# ADR-022: Testing strategy and external verification

- **Status:** Accepted
- **Context:** With no framework behind the protocol layers, confidence has to come from tests and independent validation.
- **Decision:**
  1. **Unit tests** on the pure core (validators, grant handlers, AccessResolver, ClaimsMapper, rotation logic) with a fake `Clock`.
  2. **Integration tests** with Testcontainers (Postgres) and MockMvc/HTTP for each endpoint, including negative cases.
  3. **End-to-end** with the demo apps in Compose.
  4. **External validation:** the OIDC conformance suite and an independent SAML SP.
- **Alternatives:** Happy-path-only tests (misses exactly the cases that matter); relying on manual testing.
- **Consequences:** Slower CI, but the README can cite concrete conformance results as evidence.

## Implementation note (2026-12-04)

See the [verification report](../verification.md) for recorded results and outstanding conformance limitations. No certification is claimed.
