# ADR-002: Build protocol layers by hand; use libraries only for primitives

- **Status:** Accepted
- **Context:** Spring Authorization Server would implement the authorization endpoint, token endpoint, PKCE, and refresh handling. The project exists to show that this knowledge is held. Conversely, hand-rolling crypto and XML signatures is a known source of vulnerabilities.
- **Decision:** Hand-build: request validation, code and token lifecycles, grant handling, claim assembly, discovery, userinfo, SAML request/response logic, and metadata. Use libraries for: JWT/JWK (Nimbus JOSE+JWT), SAML objects and XML signature (OpenSAML), certificate generation (BouncyCastle), and bcrypt (`spring-security-crypto`).
- **Alternatives:** Spring Authorization Server (fast, low signal); fully hand-rolled including crypto (high signal on paper, negative signal to security reviewers).
- **Consequences:** Phases 4 and 6 are larger. Conformance testing (ADR-022) becomes essential, since there is no framework to trust.
