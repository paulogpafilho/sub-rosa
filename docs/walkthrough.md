# Demo walkthrough

Use a fresh local development database for this walkthrough. An existing volume
keeps its users, credentials and registrations; the seed scripts preserve existing
trust. The commands below assume the default ports from `.env-example`.

## Start and register

Install Java 21/Maven 3.9+ for local builds and Docker with Compose for the demo.
From the repository root, copy `.env-example` to `.env`. Replace the database and
bootstrap passwords with random values, and set `IDP_KEY_ENCRYPTION_SECRET` to 64
random hexadecimal characters. See the README's key-generation commands. Keep
the file private. The Compose build runs formatting/style checks and packages the
apps; PostgreSQL must be available for a separate `mvn verify`.

After that configuration, one PowerShell command starts all four services and
explicitly seeds the two demos for the bootstrap username chosen in `.env`:

```powershell
./deploy/demo.ps1 -Username admin
```

Substitute your chosen existing enabled username. This grants Invoice Demo
Reader directly and Approver through Finance. It registers the public OIDC client
with the exact callback and the SAML SP with the exact ACS. It does not create
users, change passwords, replace existing registrations or grant IdP admin access.
On Linux/macOS use the equivalent Compose and three seed commands in the README.

Check health:

```powershell
curl.exe --fail http://idp.localtest.me:9000/actuator/health
```

Expected: `{"status":"UP"}`. If ports change, the issuer, published ports and
registered callbacks must agree. The helper reads configured demo ports.

## Show cross-protocol SSO

1. Open a new private browser window at `http://localhost:8081/`. Start OIDC login
   and authenticate at `http://idp.localtest.me:9000/login`. The demo displays
   verified claims from its independent Spring Security client. Check that the
   subject is a UUID and roles/groups match the seeded user.
2. In the same window open `http://saml.localtest.me:8082/` and start SAML login.
   The IdP session supplies SSO without another password prompt. The independent
   SP verifies the signed response/assertion and displays the same user and
   application-scoped access. Use `saml.localtest.me`, since a localhost SAML POST
   callback would lose the demo's SameSite=Lax cookie.
3. Sign out of each demo using its form. This ends that demo's session. Repeat
   starting with SAML and then OIDC; the IdP should again prompt only once in a
   fresh private window.
4. Open the IdP home page and use its sign-out form to end the IdP session.
   Existing app sessions remain independent. Global logout is outside the MVP.

IdP metadata is public at `/saml/metadata`; discovery is public at
`/.well-known/openid-configuration`. Restart the SAML demo after key rotation
because it loads metadata trust at startup.

## Show administration and audit

The bootstrap username grants no administrative authority. For this local demo,
deliberately grant the built-in role to an existing enabled user using the
following SQL through psql. Substitute `.env` database values and your username;
keep credentials out of command history. This is an explicit privilege grant.

```sql
\set ON_ERROR_STOP on
BEGIN;
INSERT INTO user_roles(user_id, role_id)
SELECT id, '00000000-0000-0000-0000-000000000002'::uuid
FROM users WHERE username = :'demo_username' AND enabled
ON CONFLICT DO NOTHING;
COMMIT;
```

For example, start psql interactively (the container already has DB credentials):

```powershell
docker compose --env-file .env -f deploy/docker-compose.yml exec postgres psql -U <DB_USER> -d <DB_NAME> -p <DB_PORT> -v demo_username=admin
```

Paste the SQL, then `\q`. This initial SQL grant is outside application auditing;
subsequent console mutations are audited. Log in as that user at the IdP, visit
`/admin`, create a temporary group, and rename it. Visit `/admin/audit`, filter by
the user's UUID and inspect the group create/update events. Show login, OAuth and
SAML issuance events separately by event type. Events contain identifiers rather
than passwords, tokens or SAML payloads. Two edit tabs demonstrate stale-write
HTTP 409 without losing the first edit. A non-admin user is denied console access.

## Stop

```powershell
docker compose --env-file .env -f deploy/docker-compose.yml down
```

The database volume remains. Do not delete an existing development volume merely
to rerun the demo. For verification use a distinct Compose project, issuer/ports
and fresh database volume; see [verification](verification.md).
