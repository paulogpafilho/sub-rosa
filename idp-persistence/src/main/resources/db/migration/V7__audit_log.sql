-- Identifiers deliberately have no foreign keys: deletion must preserve audit history.
-- No free-form JSON/request fields are accepted by the event model.
CREATE TABLE audit_log (
    id bigserial PRIMARY KEY,
    ts timestamptz NOT NULL,
    actor varchar(256) NOT NULL,
    event_type varchar(64) NOT NULL,
    target varchar(256) NOT NULL
);
CREATE INDEX audit_log_actor_ts ON audit_log(actor, ts);
CREATE INDEX audit_log_type_ts ON audit_log(event_type, ts);
CREATE INDEX audit_log_ts ON audit_log(ts);

CREATE FUNCTION reject_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;
CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation();
