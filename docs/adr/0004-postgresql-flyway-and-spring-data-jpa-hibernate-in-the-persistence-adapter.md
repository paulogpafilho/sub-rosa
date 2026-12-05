# ADR-004: PostgreSQL, Flyway, and Spring Data JPA (Hibernate) in the persistence adapter

- **Status:** Accepted (revised: supersedes the earlier `JdbcClient` proposal)
- **Context:** JPA/Hibernate is a widely expected skill and a natural part of a Java showcase. The domain must still stay framework-free (ADR-003).
- **Decision:** PostgreSQL 16 with Flyway owning the schema (`spring.jpa.hibernate.ddl-auto=validate`, never `update`). JPA entities and Spring Data repositories live **only** in `idp-persistence`, are package-private, and are mapped to and from plain domain objects by explicit mappers (hand-written or MapStruct) inside adapters that implement the domain ports. Rules:
  - `spring.jpa.open-in-view=false`; all associations `LAZY`; no entity escapes the module.
  - Security-critical transitions (consume an authorization code, rotate a refresh token, increment failed login attempts) use `@Modifying` queries with conditional `WHERE` clauses and check the affected-row count, rather than read-modify-write on entities, so they stay atomic under concurrency.
  - Queries used by `AccessResolver` use fetch joins, `@EntityGraph`, or projections to avoid N+1.
  - `@Version` optimistic locking on aggregates edited through the admin UI.
- **Alternatives:** `JdbcClient` with hand-written SQL (explicit, less mapping, but a less commonly showcased skill); JPA annotations directly on domain classes (no mapping layer, but couples the domain to Jakarta Persistence, and is the documented fallback if the mapping overhead proves too heavy).
- **Consequences:** Mapping code between entities and domain objects, and Hibernate behaviors (lazy loading, flush ordering, N+1) that need discipline and Testcontainers-based tests. In exchange, the project shows both JPA proficiency and a clean boundary around it.
