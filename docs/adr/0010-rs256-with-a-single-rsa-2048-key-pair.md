# ADR-010: RS256 with a single RSA-2048 key pair

- **Status:** Accepted
- **Context:** The brief asked for the simplest signing algorithm. OIDC requires RS256 support, and every client library handles it. SAML signatures are also RSA-based.
- **Decision:** RS256 with RSA-2048. The same key pair backs the SAML signing certificate (the self-signed cert wraps the same public key).
- **Alternatives:** ES256 (smaller tokens and faster signatures, but no simpler to implement and weaker SAML support); separate keys per protocol (better isolation, more to manage).
- **Consequences:** Maximum interoperability. Sharing one key across protocols is acceptable for a showcase, and the README should name it as a simplification. Splitting them later is a data change, not a code change, because both consumers go through `KeyProvider`.

## Implementation note (2026-12-04)

OIDC and SAML share the active RSA signing key. Active and unexpired retiring public keys are published; signing and validation pin RSA-SHA256/RS256.
