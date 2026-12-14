//! IP whitelist and blocked_ips persistence + Redis cache.

use std::sync::Arc;

use chrono::{Duration, Utc};
use redis::AsyncCommands;
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{RedisConfig, SecurityConfig};
use crate::services::errors::AppError;
use crate::services::security::events::SecurityEventWriter;

pub struct Blocker {
    pool: PgPool,
    redis: redis::aio::ConnectionManager,
    redis_cfg: RedisConfig,
    sec_cfg: SecurityConfig,
    events: Arc<SecurityEventWriter>,
}

impl Blocker {
    pub fn new(
        pool: PgPool,
        redis: redis::aio::ConnectionManager,
        redis_cfg: RedisConfig,
        sec_cfg: SecurityConfig,
        events: Arc<SecurityEventWriter>,
    ) -> Self {
        Self {
            pool,
            redis,
            redis_cfg,
            sec_cfg,
            events,
        }
    }

    fn key(&self, suffix: &str) -> String {
        self.redis_cfg.key(suffix)
    }

    pub async fn is_whitelisted(&self, ip: &str) -> Result<bool, AppError> {
        let cache = self.key(&format!("sec:wl:{ip}"));
        let mut conn = self.redis.clone();
        if let Ok(Some(v)) = conn.get::<_, Option<String>>(&cache).await {
            return Ok(v == "1");
        }
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ip_whitelist WHERE ip = $1)")
            .bind(ip)
            .fetch_one(&self.pool)
            .await?;
        let mark = if exists { "1" } else { "0" };
        let _: () = conn.set_ex(cache, mark, 300).await?;
        Ok(exists)
    }

    pub async fn is_blocked(&self, ip: &str) -> Result<bool, AppError> {
        let cache = self.key(&format!("sec:blocked:active:{ip}"));
        let mut conn = self.redis.clone();
        if conn.exists::<_, bool>(&cache).await.unwrap_or(false) {
            return Ok(true);
        }
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM blocked_ips WHERE ip = $1 AND status = 'active' AND (expires_at IS NULL OR expires_at > NOW()))",
        )
        .bind(ip)
        .fetch_one(&self.pool)
        .await?;
        if active {
            let ttl = self.sec_cfg.block_ttl_hours * 3600;
            let _: () = conn.set_ex(cache, "1", ttl.max(60)).await?;
        }
        Ok(active)
    }

    pub async fn block_ip(
        &self,
        ip: &str,
        threat_score: i32,
        reason: &str,
    ) -> Result<(), AppError> {
        if self.is_whitelisted(ip).await? {
            return Ok(());
        }
        if self.is_blocked(ip).await? {
            return Ok(());
        }

        let now = Utc::now();
        let expires = now + Duration::hours(self.sec_cfg.block_ttl_hours as i64);
        let id = Uuid::new_v4();

        sqlx::query(
            r#"INSERT INTO blocked_ips (id, ip, status, reason, threat_score, first_detected_at, blocked_at, last_activity_at, expires_at, created_by)
               VALUES ($1, $2, 'active', $3, $4, $5, $5, $5, $6, 'system')"#,
        )
        .bind(id)
        .bind(ip)
        .bind(reason)
        .bind(threat_score)
        .bind(now)
        .bind(expires)
        .execute(&self.pool)
        .await?;

        let cache = self.key(&format!("sec:blocked:active:{ip}"));
        let mut conn = self.redis.clone();
        let ttl_secs = self.sec_cfg.block_ttl_hours * 3600;
        let _: () = conn.set_ex(cache, "1", ttl_secs.max(60)).await?;

        self.events.spawn_log(
            ip.to_string(),
            "IP_BLOCKED".to_string(),
            "critical".to_string(),
            reason.to_string(),
            None,
            None,
        );
        Ok(())
    }

    pub async fn expire_stale_blocks(&self) -> Result<u64, AppError> {
        let rows = sqlx::query(
            r#"UPDATE blocked_ips SET status = 'expired'
               WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()"#,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();

        Ok(rows)
    }

    pub async fn manual_unblock(&self, id: Uuid, actor: &str) -> Result<(), AppError> {
        let ip: Option<String> = sqlx::query_scalar(
            "SELECT ip FROM blocked_ips WHERE id = $1 AND status = 'active'",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(ip) = ip else {
            return Err(AppError::NotFound);
        };

        sqlx::query(
            "UPDATE blocked_ips SET status = 'manual_unblock', last_activity_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        let cache = self.key(&format!("sec:blocked:active:{ip}"));
        let mut conn = self.redis.clone();
        let _: () = conn.del(cache).await?;

        self.events.spawn_log(
            ip,
            "IP_UNBLOCKED".to_string(),
            "info".to_string(),
            format!("manual unblock by {actor}"),
            None,
            None,
        );
        Ok(())
    }
}
