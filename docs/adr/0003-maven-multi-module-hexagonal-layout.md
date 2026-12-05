# ADR-003: Maven multi-module, hexagonal layout

- **Status:** Accepted
- **Context:** The project should demonstrate design, and protocol logic must be testable without a container.
- **Decision:** `idp-domain` holds domain and ports with zero framework dependencies; protocol modules depend only on the domain; adapters implement ports. Code review guards package-level rules; architecture tests are intentionally omitted.
- **Alternatives:** Single module with package conventions (cheaper, but boundaries erode silently).
- **Consequences:** More build files, but dependency direction is enforced by the compiler, and unit tests run in milliseconds.
