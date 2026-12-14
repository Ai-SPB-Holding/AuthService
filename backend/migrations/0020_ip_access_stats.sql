-- Per-client-IP aggregate request statistics (HTTP access middleware).
CREATE TABLE IF NOT EXISTS auth.ip_access_stats (
    ip INET PRIMARY KEY,
    total_requests BIGINT NOT NULL DEFAULT 0,
    first_request_at TIMESTAMPTZ NOT NULL,
    last_request_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ip_access_stats_last
    ON auth.ip_access_stats (last_request_at DESC);
