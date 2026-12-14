-- User invitations for Tenant Manager + configurable user profile JSON.

CREATE SCHEMA IF NOT EXISTS auth;

ALTER TABLE auth.tenants
    ADD COLUMN IF NOT EXISTS corporate_mail_domain TEXT,
    ADD COLUMN IF NOT EXISTS user_profile_schema JSONB NOT NULL DEFAULT '[
        {"key":"last_name","label":"Фамилия","field_type":"string","required":true,"visible":true,"manager_fills":true},
        {"key":"first_name","label":"Имя","field_type":"string","required":true,"visible":true,"manager_fills":true},
        {"key":"middle_name","label":"Отчество","field_type":"string","required":false,"visible":true,"manager_fills":true}
    ]'::jsonb;

ALTER TABLE auth.users
    ADD COLUMN IF NOT EXISTS profile_data JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS auth.user_invitations (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES auth.tenants(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    profile_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    email_mode TEXT NOT NULL CHECK (email_mode IN ('corporate', 'explicit', 'user_provided')),
    email_local TEXT,
    email TEXT,
    email_verified_on_accept BOOLEAN NOT NULL DEFAULT false,
    password_mode TEXT NOT NULL CHECK (password_mode IN ('manager_set', 'user_provided')),
    password_hash TEXT,
    target_client_id TEXT NOT NULL,
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    pending_email TEXT,
    email_code_hash TEXT,
    email_code_verified_at TIMESTAMPTZ,
    email_code_sent_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_user_invitations_tenant_id ON auth.user_invitations (tenant_id);
CREATE INDEX IF NOT EXISTS idx_user_invitations_expires_at ON auth.user_invitations (expires_at)
    WHERE used_at IS NULL;
