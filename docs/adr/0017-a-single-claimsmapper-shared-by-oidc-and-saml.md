# ADR-017: A single `ClaimsMapper` shared by OIDC and SAML

- **Status:** Accepted
- **Context:** Token claims and SAML attributes both express the same effective access, and divergence would be a correctness and security bug.
- **Decision:** `ClaimsMapper` produces a protocol-neutral claim set from `(User, EffectiveAccess, grantedScopes)`. OIDC serializes it to JSON claims and SAML to attribute statements, each with its own naming rules.
- **Alternatives:** Separate mappings per protocol (duplication, drift).
- **Consequences:** One place to unit-test and extend (e.g., for SCIM or federation later).
