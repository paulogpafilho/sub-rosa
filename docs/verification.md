# Verification and security review

Run date: 2026-12-04. This is local engineering evidence for a demonstration IdP,
not a certification result or a production deployment assessment.

## Build and regression checks

The full Maven reactor was verified on Temurin Java 21 in a container, with
PostgreSQL 16 Testcontainers through Docker Desktop. Spotless and Checkstyle were
enabled throughout. Results: **47 unit tests and 80 integration tests, zero
failures, errors or skips**. The new HTTP header test first failed on the absent
login CSP; after the fix it passed. Existing tests were neither weakened nor
removed. Existing SAML HTTP tests and the independent demo confirmed that its
nonce/callback CSP still works.

Equivalent normal development command, with JDK 21/Maven 3.9+ and Docker:

```shell
mvn -B -ntp verify
```

On this machine the host JDK was 26; verification used the existing trusted
`sub-rosa-build21` container to keep the project's Java 21 baseline. A newer
advertised Tomcat patch was unavailable from Maven; the implemented override is
the available 11.0.25 security patch verified by the scan below.

## Security review and changes

| Area | Review/evidence |
| --- | --- |
| Headers | Default CSP denies resources, base changes and framing; form submissions default to self. Global no-referrer prevents callback/query leakage through Referer. SAML supplies its own registered-origin form-action and script nonce, preserved by the default writer. Existing nosniff, frame denial and cache protection remain enabled. |
| Cookies/session | HttpOnly and SameSite=Lax; Secure outside dev. Session ID rotates on login; JDBC storage, idle and absolute limits, logout invalidation, current admin authority and enabled-user checks are covered by existing integration tests. HTTP dev deliberately has no Secure flag. |
| CSRF | Login, logout, authorization POST and admin mutations/import retain CSRF. Token, header-based userinfo and SAML SSO are deliberate exceptions. SAML request trust/replay and RP correlation protect the cross-site protocol callback. |
| Errors | Generic login failures; untrusted callbacks return local errors; invalid protocol responses avoid detailed internal exception messages. Health hides components/details; unimplemented routes are denied. |
| Logs/audit | Static review plus isolated runtime inspection found no configured passwords/master key/client secrets, raw JWT/SAML payloads or private-key material. Audit uses identifiers; issuance/mutation audit shares transactions. Request-detail logging is not enabled. This is bounded evidence, not a proof covering future deployments or proxy logs. |
| Dependencies | Scan-driven overrides: Tomcat 11.0.24 to 11.0.25, Jackson 2.21.5 to 2.21.7, Jackson 3.1.5 to 3.1.7 and transitive Guava 33.0.0-jre to 33.7.2-jre. Bouncy Castle modules are aligned to the IdP's existing 1.85 pin; the SAML demo previously selected vulnerable 1.84. No new production dependency was added. |
| Runtime image | Refreshing the published Temurin tag alone left available OS fixes unapplied. The Dockerfile now upgrades installed packages, clears package indexes and retains the non-root runtime user. |

The [STRIDE model](threat-model.md) records remaining risks, including absent MFA,
per-instance IP throttling, no global logout, no early JWT revocation, public UUID
subject correlation, shared signing keys and privileged database/host compromise.

## Dependency and image scan

Trivy **0.77.0** scanned the existing image, the Java-patched image and the final
IdP image with its downloaded advisory database. Only vulnerability scanning was
enabled; this was not a secret/configuration scan. Results count package/advisory
matches, not necessarily unique CVEs or exploitable paths.

| Image state | Java critical/high/medium | OS medium/low | Findings with a listed fix |
| --- | --- | --- | --- |
| Original | 4 / 11 / 4 | 127 / 28 | 112 |
| Java patches | 0 / 0 / 0 | 127 / 28 | 93 |
| Final, OS packages updated | 0 / 0 / 0 | 34 / 28 | 0 |

There were no final high/critical findings. The **62 remaining OS findings** have
no listed fixed version in the advisory snapshot; they remain open and must be
rescanned. No findings were suppressed. See the committed
[scan summary](verification/image-scan-summary.json) for the final image ID.
Upstream patch references include [Tomcat's security
advisories](https://tomcat.apache.org/security-11.html),
[Jackson 2.21 releases](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.21)
and [Guava 33.7.2](https://github.com/google/guava/releases/tag/v33.7.2).

The final independent demo images also have zero Java findings and the same
34 medium/28 low OS findings with no listed fixes. Scanning them caught one critical and one
high Bouncy Castle finding unique to the SAML demo's dependency selection
(CVE-2026-8763 and CVE-2026-13506). Aligning its crypto modules to 1.85 addresses
both; [Bouncy Castle](https://www.bouncycastle.org/download/bouncy-castle-java/)
publishes the Java artifacts through Maven Central.

Reproduce against a freshly built image, substituting its actual image name:

```shell
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image --scanners vuln --format json <image>
```

For a CI-style high/critical threshold, add `--severity HIGH,CRITICAL --exit-code 1`.
Do not interpret a zero exit code without that flag as a vulnerability-free image.
Tags and advisory data change; record the image ID, scanner version and date.

## Isolated runtime and passive baseline

The `sub-rosa-phase7` Compose project used a fresh database, random verification
credentials/master key and ports **19000 / 18081 / 18082**. The normal development
database, accounts and grants were not changed. The demo helper built and started
all services and explicitly seeded access and both registrations. Runtime checks
verified real Spring OIDC PKCE login, SSO in both protocol directions, the
independent Spring SP's response/claim validation, tamper and replay rejection,
and exact ACS rejection. Login required one password prompt in each fresh flow.
The final rebuilt images also passed the explicit admin grant, CSRF-protected
group creation and filtered group/SAML audit-view walkthrough. An immediate
post-restart attempt reached a demo before its listener was ready; repeating
after explicit HTTP readiness passed. Compose's demo services have no health
probes, so `--wait` alone does not prove their HTTP endpoints are ready.

Both isolated projects were removed afterward, including their disposable
PostgreSQL/MongoDB volumes. The normal development state was preserved.

ZAP **2.17.1** ran a one-minute baseline spider/passive scan against the isolated
IdP. It reported **0 failure rules, 5 warning categories and 63 passing rules**.
Warnings were Non-Storable Content (intentional no-store), Permissions Policy
Header Not Set, Authentication Request Identified, Session Management Response
Identified and the Cross-Origin browser-policy rule (missing COEP/COOP/CORP).
The [sanitized ZAP summary](verification/zap-summary.json) lists its seven alerts
across these five rule categories. The two
identified-flow alerts are informational observations. Optional browser-policy
warnings remain documented; the scan did not demonstrate an exploit. The spider
performed unauthenticated navigation/login discovery; it did not assess an
authenticated admin session, perform an active attack scan or prove protocol
security. `-I` retained warnings without treating them as process failures.

Equivalent baseline command from a container attached to the isolated network:

```shell
docker run --rm --network sub-rosa-phase7_default ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://idp.localtest.me:19000 -I -m 1 -T 3
```

## Official OpenID Basic OP evaluation

The unmodified [OpenID Foundation conformance
suite](https://openid.net/certification/about-conformance-suite/) was built from
the official read-only mirror at commit
`f3711e8eedea61ab1c0684587d98f823abd23ac7` (suite version 5.3.5).
The selected plan was `oidcc-basic-certification-test-plan`, with discovery,
static client registration, code/query responses, and the plan's Basic/Post
client-authentication variants. The runner used its development mode with a local
dummy operator and its own HTTPS listener backed by a short-lived self-signed
certificate. It was bound to host loopback and not published externally.

The target was the isolated **HTTP dev issuer**, so these results cannot establish
production TLS compliance. A local browser driver followed redirects, submitted
the IdP's CSRF login form when needed, and performed the callback page's empty
fragment POST for code responses. On Windows it connected the suite callback's
`host.docker.internal` address through localhost; the protocol redirect URI was
unchanged. Self-signed suite TLS verification was relaxed only in this local test
driver, never in the IdP's protocol implementation.

All 35 modules were attempted: **2 passed, 27 failed, 3 skipped, 1 warning and 2 incomplete**. See the [per-module results](verification/oidc-basic-results.json). The unregistered-redirect and request-object/invalid-redirect modules require screenshot uploads; local HTTP errors were observed, but no screenshots were uploaded, so these two modules remain incomplete. The authorization POST module warned after no callback (CSRF protection rejects an unprotected POST). Skipped modules request unsupported phone/address scopes. Most failures are authorization errors on requests without the mandatory PKCE challenge, so their downstream token/userinfo checks were not reached. No certification is claimed.

To reproduce with the official suite UI:

1. Follow its [local build/run
   instructions](https://gitlab.com/openid/conformance-suite/wikis/Developers/Build-&-Run)
   and use a distinct verification project/database. Ensure its network can reach
   the issuer under the exact discovery hostname, and the browser can reach the
   suite's callback hostname.
2. Explicitly register two confidential, first-party test clients with the exact
   suite alias callback, authorization_code/refresh_token grants and the supported
   openid/profile/email/offline_access scopes. One client uses client_secret_basic,
   the other client_secret_post. Store only their secret hashes at the IdP.
3. Select the Basic OP plan with discovery and static clients. Supply `alias`,
   `server.discoveryUrl`, `client.client_id/client_secret`, `client2` and
   `client_secret_post.client_id/client_secret`. Keep this configuration private;
   suite exports can contain credentials, codes and tokens.
4. Run every module and complete its browser interactions. Record actual failures
   and skips. Do not remove the mandatory PKCE policy, add arbitrary third-party
   consent or advertise unsupported claims/request features merely to pass.

The project deliberately requires S256 on every code request and rejects
unsupported request features; Basic OP includes happy paths without PKCE and
broader interoperability expectations. A failure at that initial step prevents
the same module from evaluating later token/userinfo assertions. Local demo and
integration results therefore complement the external report; they do not turn
the Basic OP failures into passes.

## Evidence and limits

Private local evidence is under ignored `.local_notes/phase7-*`: the failing header
test, full Maven log, demo build/start, E2E checks, three raw scans, ZAP report,
suite build/run and private per-module logs. Only sanitized summaries are committed.
Do not publish raw suite configuration or exports. No commit, push, hosted GitHub
Actions inspection or certification submission was performed.
