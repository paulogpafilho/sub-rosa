# ADR-018: Server-rendered admin UI (Thymeleaf), no SPA

- **Status:** Accepted
- **Context:** The admin UI is not the showcase, and a SPA adds a build pipeline, token handling, and a second app.
- **Decision:** Server-rendered pages with Thymeleaf and minimal CSS, with the admin authenticated through the same session as everyone else.
- **Alternatives:** React/Vue SPA (heavier, and would itself need to be an OIDC client); REST-only admin API (it can be added alongside later).
- **Consequences:** Fast to build and CSRF-friendly. Not API-first, so automation uses SQL or a future REST API.
