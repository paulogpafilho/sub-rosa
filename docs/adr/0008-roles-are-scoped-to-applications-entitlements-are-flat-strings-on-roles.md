# ADR-008: Roles are scoped to applications; entitlements are flat strings on roles

- **Status:** Accepted
- **Context:** Groups, roles, and entitlements are easy to blur. Groups express *membership*, roles express *job function within an application*, and entitlements are the *atomic permissions* a role carries.
- **Decision:** `Role` belongs to one `Application`. A role holds a flat set of entitlement strings. Users receive roles directly or through groups. There are **no direct user-to-entitlement grants**. Groups are global and may map to roles in multiple applications.
- **Alternatives:** Global roles (name collisions across apps, and tokens leak other apps' roles); direct entitlements (ad-hoc grants, which belong to governance products); hierarchical roles (more power, more complexity).
- **Consequences:** Tokens for an application only carry that application's roles, which limits information disclosure. Adding direct grants later means one new table and one extra union in `AccessResolver`.
