-- Dev portal access keys: developers configure a single OAuth client via dauth host.
CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE IF NOT EXISTS auth.client_dev_portal_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    key_hash TEXT NOT NULL,
    key_prefix VARCHAR(8) NOT NULL,
    client_row_id UUID REFERENCES auth.clients (id) ON DELETE SET NULL,
    preset_client_id VARCHAR(12),
    label TEXT,
    created_by UUID REFERENCES auth.users (id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_client_dev_portal_keys_prefix
    ON auth.client_dev_portal_keys (key_prefix);

CREATE INDEX IF NOT EXISTS idx_client_dev_portal_keys_client_row
    ON auth.client_dev_portal_keys (client_row_id)
    WHERE client_row_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_client_dev_portal_keys_tenant_active
    ON auth.client_dev_portal_keys (tenant_id, revoked_at);
