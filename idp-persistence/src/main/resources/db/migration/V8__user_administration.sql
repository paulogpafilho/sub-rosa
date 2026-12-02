-- Authentication counters remain independent of the version used by admin forms.
ALTER TABLE users ADD COLUMN version bigint NOT NULL DEFAULT 0 CHECK (version >= 0);
