# ADR-021: SAML bindings, signing, and defaults

- **Status:** Accepted
- **Context:** The MVP should be spec-adherent yet minimal.
- **Decision:** Accept `AuthnRequest` over HTTP-Redirect and HTTP-POST; always respond over HTTP-POST. Always sign the Assertion, and also the Response by default (configurable). Algorithms: RSA-SHA256 with SHA-256 digests. NameID defaults to `persistent` using the user UUID (ADR-009), configurable per SP (`emailAddress`, `unspecified`). Attribute mapping defaults: `uid`, `email`, `displayName`, `groups`, `roles`, `entitlements`, configurable per SP.
- **Alternatives:** Artifact binding (more moving parts); encrypted assertions (needs SP certificates and key management: roadmap); IdP-initiated SSO (unsolicited responses weaken CSRF and replay protection: optional later with explicit warnings).
- **Consequences:** Covers the majority of real SPs. Single Logout and encryption are deferred.
