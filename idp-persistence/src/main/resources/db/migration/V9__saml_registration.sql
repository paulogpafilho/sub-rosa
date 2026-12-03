CREATE TABLE saml_sps (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    entity_id varchar(2000) NOT NULL UNIQUE CHECK (btrim(entity_id) <> ''),
    acs_url varchar(2000) NOT NULL,
    name_id_format varchar(32) NOT NULL
        CHECK (name_id_format IN ('persistent', 'emailAddress', 'unspecified')),
    signing_cert_pem varchar(16000),
    want_authn_requests_signed boolean NOT NULL,
    attribute_mapping jsonb NOT NULL DEFAULT '{}',
    version bigint NOT NULL DEFAULT 0,
    CHECK (NOT want_authn_requests_signed OR signing_cert_pem IS NOT NULL),
    CHECK (jsonb_typeof(attribute_mapping) = 'object')
);
CREATE INDEX saml_sps_application ON saml_sps(application_id);
