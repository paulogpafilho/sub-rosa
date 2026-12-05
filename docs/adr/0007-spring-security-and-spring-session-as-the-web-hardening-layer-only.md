# ADR-007: Spring Security and Spring Session as the web-hardening layer only

- **Status:** Accepted
- **Context:** CSRF, security headers, session fixation, and cookie handling are classic places to introduce bugs, and they are not the showcase.
- **Decision:** Use Spring Security for the filter chain, form login, CSRF, and headers, and Spring Session JDBC for server-side sessions. Spring Security's OAuth2 and SAML modules are *not* used on the IdP side. Protocol endpoints are plain controllers using the SSO session via a small port (`AuthenticatedSessionProvider`) so the protocol modules stay framework-free.
- **Alternatives:** Custom filters and session store (more code, more risk, little added signal); in-memory sessions (lost on restart, no cross-instance support).
- **Consequences:** Sessions live in Postgres, which makes the "list and kill sessions" roadmap item trivial.

## Implementation note (2026-12-04)

Controllers use the Spring-authenticated session directly in the web adapter. There is no separate AuthenticatedSessionProvider port; protocol modules remain framework-free.
