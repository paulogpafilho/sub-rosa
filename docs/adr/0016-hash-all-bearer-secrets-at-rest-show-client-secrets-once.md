# ADR-016: Hash all bearer secrets at rest; show client secrets once

- **Status:** Accepted
- **Context:** A database leak must not yield usable credentials.
- **Decision:** Authorization codes, refresh tokens, and client secrets are generated as 256-bit random values and stored as SHA-256 hashes, compared in constant time. Client secrets are displayed once at creation. User passwords use bcrypt (ADR-006).
- **Alternatives:** bcrypt for everything (slower on every token call, and unnecessary for high-entropy secrets); plaintext (rejected).
- **Consequences:** Lost client secrets can only be regenerated, not recovered.
