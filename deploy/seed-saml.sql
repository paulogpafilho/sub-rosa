-- Explicit local first-party SAML demo registration, after deploy/seed.sql.
-- Requires exact seed_entity_id and seed_acs_url; never overwrites existing trust.
\set ON_ERROR_STOP on
\if :{?seed_entity_id}
\else
DO $$ BEGIN RAISE EXCEPTION 'Set seed_entity_id to the exact demo entity ID.'; END $$;
\endif
\if :{?seed_acs_url}
\else
DO $$ BEGIN RAISE EXCEPTION 'Set seed_acs_url to the exact demo POST callback.'; END $$;
\endif
BEGIN;
INSERT INTO saml_sps (
    id, application_id, entity_id, acs_url, name_id_format,
    signing_cert_pem, want_authn_requests_signed, attribute_mapping
) VALUES (
    '40000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000001',
    :'seed_entity_id', :'seed_acs_url', 'persistent', NULL, false,
    '{"uid":"uid","email":"email","displayName":"displayName","groups":"groups",'
    '"roles":"roles","entitlements":"entitlements"}'::jsonb
)
ON CONFLICT DO NOTHING;
COMMIT;
