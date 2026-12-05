# ADR-006: bcrypt for password hashing

- **Status:** Accepted
- **Context:** The brief asked for the simplest acceptable option.
- **Decision:** bcrypt via `BCryptPasswordEncoder` from `spring-security-crypto`.
- **Alternatives:** Argon2id (stronger against GPU attacks, but needs BouncyCastle or native bindings and parameter tuning); PBKDF2 (also fine, worse defaults).
- **Consequences:** Zero extra dependencies. bcrypt truncates passwords at 72 bytes, so enforce a maximum length. Hash upgrades are possible later via `DelegatingPasswordEncoder` ID prefixes.
