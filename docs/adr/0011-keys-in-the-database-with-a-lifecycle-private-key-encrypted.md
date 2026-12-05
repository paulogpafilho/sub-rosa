# ADR-011: Keys in the database with a lifecycle, private key encrypted

- **Status:** Accepted
- **Context:** Rotation must never invalidate tokens already issued, and containers are ephemeral.
- **Decision:** Persist keys in `signing_keys`. Only one key is ACTIVE for signing. RETIRING keys stay in the JWKS strictly before `retire_at`, which exceeds the maximum token lifetime plus skew; RETIRED keys are not published. The private key is AES-GCM encrypted with an env-provided master secret.
- **Alternatives:** PKCS#12 file on a volume (simple, but rotation is manual and harder to demo); plaintext in DB (rejected: a DB dump would expose signing keys).
- **Consequences:** Rotation is a data operation (a UI and scheduler are on the roadmap). The master secret is a deployment concern and must be documented.

## Implementation note (2026-12-04)

The master key is exactly 32 random bytes encoded as 64 hexadecimal characters.
The versioned AES-256-GCM envelope binds key ID/version as authenticated data.
Rotation is internal only; automatic transition/cleanup scheduling is deferred.
