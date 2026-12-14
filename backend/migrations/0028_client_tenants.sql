-- Allow one OAuth client (row) to authorize users from multiple tenants.

CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE IF NOT EXISTS auth.client_tenants (
    client_row_id UUID NOT NULL REFERENCES auth.clients(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES auth.tenants(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (client_row_id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_client_tenants_tenant_id ON auth.client_tenants (tenant_id);

-- Backfill: home owner tenant is always allowed.
INSERT INTO auth.client_tenants (client_row_id, tenant_id)
SELECT id, tenant_id FROM auth.clients
ON CONFLICT DO NOTHING;
