-- Built-in console scope only. Administrator grants must always be explicit.
INSERT INTO applications (id, name, audience, description)
VALUES ('00000000-0000-0000-0000-000000000001', 'Sub-Rosa IdP',
        'urn:subrosa:idp', 'Identity provider administration');

INSERT INTO roles (id, application_id, name)
VALUES ('00000000-0000-0000-0000-000000000002',
        '00000000-0000-0000-0000-000000000001', 'IDP_ADMIN');
