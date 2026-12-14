-- Per-peer HTTP traffic aggregates (client inbound/egress + external outbound).
CREATE TABLE IF NOT EXISTS auth.ip_traffic_stats (
    peer_key TEXT NOT NULL,
    traffic_class TEXT NOT NULL CHECK (traffic_class IN ('client', 'external')),
    inbound_requests BIGINT NOT NULL DEFAULT 0,
    inbound_bytes BIGINT NOT NULL DEFAULT 0,
    egress_bytes BIGINT NOT NULL DEFAULT 0,
    outbound_requests BIGINT NOT NULL DEFAULT 0,
    outbound_bytes BIGINT NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (peer_key, traffic_class)
);

CREATE INDEX IF NOT EXISTS idx_ip_traffic_stats_last
    ON auth.ip_traffic_stats (last_seen_at DESC);

CREATE INDEX IF NOT EXISTS idx_ip_traffic_stats_class
    ON auth.ip_traffic_stats (traffic_class, last_seen_at DESC);

-- Backfill legacy inbound counts from ip_access_stats (client rows only).
INSERT INTO auth.ip_traffic_stats (
    peer_key,
    traffic_class,
    inbound_requests,
    inbound_bytes,
    egress_bytes,
    outbound_requests,
    outbound_bytes,
    first_seen_at,
    last_seen_at
)
SELECT
    host(ip)::text,
    'client',
    total_requests,
    0,
    0,
    0,
    0,
    first_request_at,
    last_request_at
FROM auth.ip_access_stats
ON CONFLICT (peer_key, traffic_class) DO UPDATE SET
    inbound_requests = GREATEST(ip_traffic_stats.inbound_requests, EXCLUDED.inbound_requests),
    first_seen_at = LEAST(ip_traffic_stats.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_at = GREATEST(ip_traffic_stats.last_seen_at, EXCLUDED.last_seen_at);
