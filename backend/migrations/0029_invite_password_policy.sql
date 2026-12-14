-- Snapshot of password complexity rules for invitations where the user chooses their password.

CREATE SCHEMA IF NOT EXISTS auth;

ALTER TABLE auth.user_invitations
    ADD COLUMN IF NOT EXISTS password_policy JSONB NOT NULL DEFAULT '{
        "min_length": 10,
        "require_uppercase": false,
        "require_lowercase": false,
        "require_digit": false,
        "require_symbol": false
    }'::jsonb;
