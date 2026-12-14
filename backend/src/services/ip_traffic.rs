//! Aggregated per-peer HTTP traffic (client inbound/egress + external outbound).

use std::sync::Arc;

use sqlx::PgPool;
use sqlx::Error as SqlxError;

fn is_missing_relation(err: &SqlxError) -> bool {
    if err
        .as_database_error()
        .is_some_and(|e| e.code() == Some(std::borrow::Cow::Borrowed("42P01")))
    {
        return true;
    }
    let s = err.to_string();
    (s.contains("ip_traffic_stats") || s.contains("ip_access_stats")) && s.contains("does not exist")
}

#[derive(Clone)]
pub struct IpTrafficService {
    pool: PgPool,
}

impl IpTrafficService {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn spawn_record_client_inbound(self: &Arc<Self>, ip: String, request_bytes: u64) {
        if ip.is_empty() {
            return;
        }
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            svc.record_client_inbound(&ip, request_bytes).await;
        });
    }

    pub fn spawn_record_client_egress(self: &Arc<Self>, ip: String, response_bytes: u64) {
        if ip.is_empty() || response_bytes == 0 {
            return;
        }
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            svc.record_client_egress(&ip, response_bytes).await;
        });
    }

    pub fn spawn_record_external_outbound(
        self: &Arc<Self>,
        peer: String,
        request_bytes: u64,
        response_bytes: u64,
    ) {
        let peer = peer.trim().to_string();
        if peer.is_empty() {
            return;
        }
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            svc.record_external_outbound(&peer, request_bytes, response_bytes)
                .await;
        });
    }

    async fn record_client_inbound(&self, ip: &str, request_bytes: u64) {
        let rb = request_bytes as i64;
        match sqlx::query(
            r#"INSERT INTO ip_traffic_stats (
                   peer_key, traffic_class, inbound_requests, inbound_bytes,
                   egress_bytes, outbound_requests, outbound_bytes, first_seen_at, last_seen_at
               ) VALUES ($1, 'client', 1, $2, 0, 0, 0, NOW(), NOW())
               ON CONFLICT (peer_key, traffic_class) DO UPDATE SET
                 inbound_requests = ip_traffic_stats.inbound_requests + 1,
                 inbound_bytes = ip_traffic_stats.inbound_bytes + $2,
                 last_seen_at = NOW()"#,
        )
        .bind(ip)
        .bind(rb)
        .execute(&self.pool)
        .await
        {
            Ok(_) => {}
            Err(e) if is_missing_relation(&e) => {
                tracing::info!("ip_traffic_stats missing; apply migration 0023_ip_traffic_stats.sql");
            }
            Err(e) => tracing::warn!(error = %e, "ip_traffic_stats client inbound"),
        }
    }

    async fn record_client_egress(&self, ip: &str, response_bytes: u64) {
        let rb = response_bytes as i64;
        match sqlx::query(
            r#"INSERT INTO ip_traffic_stats (
                   peer_key, traffic_class, inbound_requests, inbound_bytes,
                   egress_bytes, outbound_requests, outbound_bytes, first_seen_at, last_seen_at
               ) VALUES ($1, 'client', 0, 0, $2, 0, 0, NOW(), NOW())
               ON CONFLICT (peer_key, traffic_class) DO UPDATE SET
                 egress_bytes = ip_traffic_stats.egress_bytes + $2,
                 last_seen_at = NOW()"#,
        )
        .bind(ip)
        .bind(rb)
        .execute(&self.pool)
        .await
        {
            Ok(_) => {}
            Err(e) if is_missing_relation(&e) => {
                tracing::info!("ip_traffic_stats missing; apply migration 0023_ip_traffic_stats.sql");
            }
            Err(e) => tracing::warn!(error = %e, "ip_traffic_stats client egress"),
        }
    }

    async fn record_external_outbound(&self, peer: &str, request_bytes: u64, response_bytes: u64) {
        let req_b = request_bytes as i64;
        let resp_b = response_bytes as i64;
        match sqlx::query(
            r#"INSERT INTO ip_traffic_stats (
                   peer_key, traffic_class, inbound_requests, inbound_bytes,
                   egress_bytes, outbound_requests, outbound_bytes, first_seen_at, last_seen_at
               ) VALUES ($1, 'external', 0, 0, 0, 1, $2, NOW(), NOW())
               ON CONFLICT (peer_key, traffic_class) DO UPDATE SET
                 outbound_requests = ip_traffic_stats.outbound_requests + 1,
                 outbound_bytes = ip_traffic_stats.outbound_bytes + $2,
                 last_seen_at = NOW()"#,
        )
        .bind(peer)
        .bind(req_b.saturating_add(resp_b))
        .execute(&self.pool)
        .await
        {
            Ok(_) => {}
            Err(e) if is_missing_relation(&e) => {
                tracing::info!("ip_traffic_stats missing; apply migration 0023_ip_traffic_stats.sql");
            }
            Err(e) => tracing::warn!(error = %e, "ip_traffic_stats external outbound"),
        }
    }
}
