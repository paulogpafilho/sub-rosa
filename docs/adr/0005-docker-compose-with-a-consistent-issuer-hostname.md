# ADR-005: Docker Compose with a consistent issuer hostname

- **Status:** Accepted
- **Context:** The `iss` claim and discovery URLs must be reachable identically from the browser and from other containers. `localhost` fails inside containers.
- **Decision:** Use `idp.localtest.me` (resolves to 127.0.0.1 on the host) as the issuer host, publish the port as `9000:9000`, and add a Docker network alias with the same name so containers reach the IdP under the same URL. Run HTTP in a `dev` profile; HTTPS is terminated by a reverse proxy (Caddy or Traefik) with forwarded-header support for non-local use.
- **Alternatives:** Editing `/etc/hosts` (manual per machine); `host.docker.internal` (platform-dependent).
- **Consequences:** Zero host configuration. The "HTTPS only" baseline is satisfied by deployment, not by the dev profile, and the README must say so.

## Implementation note (2026-12-04)

The local issuer and network alias are implemented. A non-local TLS reverse proxy and trusted forwarding configuration are not included. The IdP currently ignores forwarding headers.
