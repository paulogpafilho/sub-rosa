# Architecture decisions

These decisions were split from the implementation plan. Implementation notes identify differences between the original proposal and current code.

See [verification](../verification.md) and [threat model](../threat-model.md).

| ADR | Decision |
| --- | --- |
| 001 | [Java 21 with Spring Boot as plumbing only](0001-java-21-with-spring-boot-as-plumbing-only.md) |
| 002 | [Build protocol layers by hand; use libraries only for primitives](0002-build-protocol-layers-by-hand-use-libraries-only-for-primitives.md) |
| 003 | [Maven multi-module, hexagonal layout](0003-maven-multi-module-hexagonal-layout.md) |
| 004 | [PostgreSQL, Flyway, and Spring Data JPA (Hibernate) in the persistence adapter](0004-postgresql-flyway-and-spring-data-jpa-hibernate-in-the-persistence-adapter.md) |
| 005 | [Docker Compose with a consistent issuer hostname](0005-docker-compose-with-a-consistent-issuer-hostname.md) |
| 006 | [bcrypt for password hashing](0006-bcrypt-for-password-hashing.md) |
| 007 | [Spring Security and Spring Session as the web-hardening layer only](0007-spring-security-and-spring-session-as-the-web-hardening-layer-only.md) |
| 008 | [Roles are scoped to applications; entitlements are flat strings on roles](0008-roles-are-scoped-to-applications-entitlements-are-flat-strings-on-roles.md) |
| 009 | [Stable, opaque subject identifier](0009-stable-opaque-subject-identifier.md) |
| 010 | [RS256 with a single RSA-2048 key pair](0010-rs256-with-a-single-rsa-2048-key-pair.md) |
| 011 | [Keys in the database with a lifecycle, private key encrypted](0011-keys-in-the-database-with-a-lifecycle-private-key-encrypted.md) |
| 012 | [Supported grant types](0012-supported-grant-types.md) |
| 013 | [PKCE (S256) required for every authorization code request](0013-pkce-s256-required-for-every-authorization-code-request.md) |
| 014 | [JWT access tokens (RFC 9068 profile); opaque refresh tokens](0014-jwt-access-tokens-rfc-9068-profile-opaque-refresh-tokens.md) |
| 015 | [Refresh token rotation with reuse detection](0015-refresh-token-rotation-with-reuse-detection.md) |
| 016 | [Hash all bearer secrets at rest; show client secrets once](0016-hash-all-bearer-secrets-at-rest-show-client-secrets-once.md) |
| 017 | [A single `ClaimsMapper` shared by OIDC and SAML](0017-a-single-claimsmapper-shared-by-oidc-and-saml.md) |
| 018 | [Server-rendered admin UI (Thymeleaf), no SPA](0018-server-rendered-admin-ui-thymeleaf-no-spa.md) |
| 019 | [Append-only audit log fed by domain events](0019-append-only-audit-log-fed-by-domain-events.md) |
| 020 | [OpenSAML for objects and signatures; hand-built IdP endpoints](0020-opensaml-for-objects-and-signatures-hand-built-idp-endpoints.md) |
| 021 | [SAML bindings, signing, and defaults](0021-saml-bindings-signing-and-defaults.md) |
| 022 | [Testing strategy and external verification](0022-testing-strategy-and-external-verification.md) |
