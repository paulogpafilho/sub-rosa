CREATE TABLE saml_requests (
    provider_id uuid NOT NULL REFERENCES saml_sps(id) ON DELETE CASCADE,
    request_id varchar(200) NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (provider_id, request_id)
);
CREATE INDEX saml_requests_expiry ON saml_requests(expires_at);
