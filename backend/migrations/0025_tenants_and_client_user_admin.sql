-- Formal tenant groups + tenant managers for client/tenant user admin API.

CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE IF NOT EXISTS auth.tenants (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL
);

-- Backfill one tenant row per distinct tenant_id already in use.
INSERT INTO auth.tenants (id, name)
SELECT DISTINCT tenant_id, 'tenant-' || tenant_id::text
FROM (
    SELECT tenant_id FROM auth.clients
    UNION
    SELECT tenant_id FROM auth.users
    UNION
    SELECT tenant_id FROM auth.roles
) AS existing
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS auth.tenant_managers (
    tenant_id UUID NOT NULL REFERENCES auth.tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_managers_user_id ON auth.tenant_managers (user_id);

ALTER TABLE auth.clients
    DROP CONSTRAINT IF EXISTS fk_clients_tenant;

ALTER TABLE auth.clients
    ADD CONSTRAINT fk_clients_tenant
    FOREIGN KEY (tenant_id) REFERENCES auth.tenants(id)
    NOT VALID;

ALTER TABLE auth.clients VALIDATE CONSTRAINT fk_clients_tenant;
