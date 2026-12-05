# Threat model

Reviewed 2026-12-04. This model covers the implemented first-party demo IdP,
including both browser protocols and administration. It does not assert
certification or suitability for an Internet-facing deployment.

## Assets and trust boundaries

Assets are passwords and their hashes, session cookies, authorization codes,
refresh families, client secrets, private signing keys and their encryption key,
registrations, effective access, signed tokens/assertions and the audit trail.

The browser crosses the untrusted HTTP boundary into the IdP. Registered clients
and SPs cross a separate protocol boundary: an entity ID or callback supplied by
a caller is not trusted until matched against current registration. Web adapters
cross into framework-free protocol/domain code; persistence owns transactional
state changes. PostgreSQL and the process environment are privileged boundaries.
Demo applications are independent relying parties and own their own sessions.

Attackers include anonymous remote callers, a malicious or compromised relying
party, an authenticated user without administrator rights, a compromised admin,
and an attacker who obtains a database backup. A host/process administrator can
read runtime secrets and is outside the application's protection boundary.

## STRIDE by flow

S = spoofing, T = tampering, R = repudiation, I = information disclosure,
D = denial of service, E = elevation of privilege. The last column describes
remaining exposure; mitigations are implementation properties, not guarantees.

| Flow | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| Login | S: password guessing, stolen cookie | bcrypt cost 12, dummy verification for unknown users, account lockout, bounded socket-IP throttle, session ID rotation | No MFA; a stolen active cookie remains usable until expiry/logout |
| Login | T/E: forged login/logout or fixation | CSRF on both forms; server-side JDBC sessions; idle and absolute expiry | Browser/host compromise defeats these controls |
| Login | R/I: enumeration and credential disclosure | Generic public errors; identifier-only audit; HttpOnly, SameSite=Lax cookies; no-store and no-referrer; CSP/frame denial | Account lockout timing can reveal state; local dev uses HTTP |
| Login | D: credential floods or deliberate lockout | Atomic lockout and bounded per-instance IP window | Distributed floods and victim account lockout remain possible; IP windows reset on restart |
| Authorization | S/T/E: untrusted callback, code interception, login CSRF | Exact registered callback; S256 required; client/code/redirect binding; authorization POST retains CSRF; registered first-party clients only | RP must validate state and nonce; no consent UI or arbitrary third-party onboarding |
| Authorization | R/I: code/identity leakage | Identifier-only issuance audit; no-store redirects and no-referrer; generic local errors before callback trust | Browser history and RP/proxy access logs can contain callback codes |
| Authorization | D: large/duplicate parameters and repeated pending requests | Parameter/count bounds; revalidation on login resume; code expiry | No global request quota; pending login replacement can interrupt a flow |
| Token/userinfo | S/T/E: forged JWT, wrong audience, replay, concurrent redemption | Pinned RS256/local kid; issuer/audience/type/time checks; hashed opaque secrets; atomic consume/rotation; replay revokes refresh family; current enabled-user access checked | Already-issued JWTs cannot be revoked early; generic resource servers must implement their own validation |
| Token/userinfo | R/I: token or client secret leakage | Issuance/replay audit shares transaction; no-store; header-based userinfo bearer tokens; restricted registered-origin CORS | Runtime compromise and trusting RP code can expose bearer tokens |
| Token/userinfo | D: expensive verification and transaction contention | Input bounds, short lifetimes and bounded serialization retries | No cluster-wide token-endpoint rate limiter |
| SAML SSO | S/T/E: forged issuer/signature, wrapping/XXE, wrong ACS, replay | Exact registration/destination/ACS; registered certificate; pinned RSA-SHA256; bounded parser with external resources disabled; signed assertions; database replay claim; request/recipient/audience/time binding | Unsigned requests are allowed only by explicit SP policy; the administrator establishes certificate trust |
| SAML SSO | R/I: assertion leakage or disputed issuance | Identifier-only transactional audit; no-store/no-referrer; nonce CSP permits only registered callback origin; metadata exposes public keys only | Assertion contains claims; trusted SP and browser can read it; shared signing key spans both protocols |
| SAML SSO | D: decompression/XML abuse, replay table growth | Encoded/inflated size and depth limits; unique replay claim; bounded validity | No scheduled replay-row cleanup; database growth requires operational monitoring |
| Admin | S/E: stale privileges or username-based authority | Current enabled-user and application-scoped IDP_ADMIN checks on every request; bootstrap grants no authority | A compromised authorized admin can change trust and access; no step-up/MFA |
| Admin | T: CSRF, stale forms, malicious metadata | CSRF on mutations/import; server validation; optimistic versions; bounded metadata review without external fetches | Admin must verify uploaded entity/ACS/certificate out of band |
| Admin | R/I: hidden changes or secret disclosure | Mutations and identifier-only audit in one transaction; append-only DB triggers; safe projections; regenerated client secrets shown once with no-store | Database owner can bypass triggers; audit is not externally anchored or cryptographically tamper-evident |
| Admin | D: destructive changes and audit/database outage | Explicit delete UI; stale writes return 409; audit failure rolls back mutations | Authorized deletion can interrupt service; audit availability is required for security-critical writes |

## Deployment and operational assumptions

- Local Compose binds application HTTP ports to loopback; PostgreSQL has no host
  port. Containers run Java as a non-root user. Dependencies and base images need
  rescanning and rebuilding as advisories change.
- Outside `dev`, HTTPS issuer validation, HTTPS redirect and Secure cookies apply.
  A production TLS/proxy deployment is not included. Forwarding headers are not
  trusted by the IdP; explicitly design that boundary before placing a proxy in
  front of it. Never enable arbitrary forwarded-header trust.
- The AES-256-GCM master key is supplied via environment and must be backed up
  separately from the database. Database-only theft does not reveal encrypted
  signing keys, but theft of both defeats this separation. Loss requires recovery,
  not automatic replacement of signing-key history.
- Sessions contain serialized pending protocol data. Database read access can
  expose pending requests and session material. Restrict database backups and
  database roles; application-level hashing does not protect the whole database.
- The UUID subject is public and shared across registrations, including the
  default persistent SAML NameID. Relying parties can correlate identities;
  pairwise subjects are not implemented.
- Keep HTTP request-detail/debug/access logging disabled in deployments. Query
  strings, authorization headers, cookies and SAML messages must not enter proxy
  logs or support artifacts. Existing application audit events contain identifiers.
- Password resets and user disablement do not enumerate and kill all sessions.
  Protocol issuance and admin access recheck enabled status; demo sessions and
  previously issued JWTs retain their own lifetimes. IdP logout is local; neither
  SAML SLO nor OIDC RP/back-channel logout is implemented.

See [verification results](verification.md) for measured evidence and limitations,
and [architecture decisions](adr/README.md) for the design rationale.
