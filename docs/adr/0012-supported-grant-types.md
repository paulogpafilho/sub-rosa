# ADR-012: Supported grant types

- **Status:** Accepted
- **Context:** The OAuth 2.1 direction removes weak grants.
- **Decision:** Authorization Code (with PKCE), Client Credentials, and Refresh Token. Implicit and Resource Owner Password Credentials are **not implemented**, and the discovery document does not advertise them.
- **Alternatives:** Including them for completeness (adds attack surface and contradicts current best practice); Device flow (roadmap).
- **Consequences:** Pure SPAs and mobile apps use code + PKCE as a public client.
