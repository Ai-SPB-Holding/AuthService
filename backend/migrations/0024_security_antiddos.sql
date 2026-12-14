-- Anti-DDoS / anti-bruteforce: blocked IPs, security audit log, operator whitelist.

CREATE TABLE IF NOT EXISTS auth.blocked_ips (
    id UUID PRIMARY KEY,
    ip TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'manual_unblock')),
    reason TEXT NOT NULL DEFAULT '',
    threat_score INT NOT NULL DEFAULT 0,
    first_detected_at TIMESTAMPTZ NOT NULL,
    blocked_at TIMESTAMPTZ NOT NULL,
    last_activity_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    created_by TEXT NOT NULL DEFAULT 'system',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_blocked_ips_active
    ON auth.blocked_ips (ip) WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_blocked_ips_status_blocked
    ON auth.blocked_ips (status, blocked_at DESC);

CREATE TABLE IF NOT EXISTS auth.security_events (
    id UUID PRIMARY KEY,
    ip TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'critical')),
    description TEXT NOT NULL DEFAULT '',
    endpoint TEXT,
    user_agent TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_ip_created
    ON auth.security_events (ip, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_type_created
    ON auth.security_events (event_type, created_at DESC);

CREATE TABLE IF NOT EXISTS auth.ip_whitelist (
    id UUID PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    comment TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL DEFAULT 'system'
);
