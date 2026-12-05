# ADR-020: OpenSAML for objects and signatures; hand-built IdP endpoints

- **Status:** Accepted
- **Context:** XML canonicalization and signature are famously error-prone (signature wrapping, XXE). Spring Security's SAML support targets the SP side, so the IdP flow would need building regardless.
- **Decision:** Use OpenSAML for building, marshalling, and signing messages, and for metadata, with the flow logic, validation rules, and attribute mapping written by hand in `idp-saml`. Note that OpenSAML is published on the Shibboleth Maven repository, not Maven Central.
- **Alternatives:** Raw Apache Santuario plus hand-built XML (maximum control, high risk, little benefit); Spring Security SAML as an IdP (not supported).
- **Consequences:** A heavier dependency tree, in exchange for battle-tested signature code.
