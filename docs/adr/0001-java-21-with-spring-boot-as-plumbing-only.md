# ADR-001: Java 21 with Spring Boot as plumbing only

- **Status:** Accepted
- **Context:** Java is the preferred stack, and the project needs HTTP, DI, config, and metrics without distraction.
- **Decision:** Use Java 21 and Spring Boot for the web layer, wiring, configuration, and actuator. Spring is *not* used for the OAuth/OIDC or SAML protocol logic (see ADR-002).
- **Alternatives:** Quarkus or Micronaut (faster startup, but less familiar to most reviewers); plain servlet container (more code, little extra signal).
- **Consequences:** Large ecosystem and easy demo apps. The risk is accidentally letting Spring do the interesting work, which the module boundaries guard against.
