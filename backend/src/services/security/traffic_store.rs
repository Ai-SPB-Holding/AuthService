//! Redis sliding-window counters for per-IP traffic analysis.

use chrono::Utc;
use redis::AsyncCommands;

use crate::config::{RedisConfig, SecurityConfig};
use crate::services::security::threat_detector::{
    is_scanner_user_agent, path_is_sensitive, ThreatSignals,
};
use crate::services::errors::AppError;

pub struct TrafficStore {
    redis: redis::aio::ConnectionManager,
    redis_cfg: RedisConfig,
    sec_cfg: SecurityConfig,
}

impl TrafficStore {
    pub fn new(
        redis: redis::aio::ConnectionManager,
        redis_cfg: RedisConfig,
        sec_cfg: SecurityConfig,
    ) -> Self {
        Self {
            redis,
            redis_cfg,
            sec_cfg,
        }
    }

    fn key(&self, suffix: &str) -> String {
        self.redis_cfg.key(suffix)
    }

    async fn zadd_window(&self, key: &str, ttl_secs: u64) -> Result<(), AppError> {
        let mut conn = self.redis.clone();
        let now_ms = Utc::now().timestamp_millis();
        let member = format!("{now_ms}:{}", uuid::Uuid::new_v4());
        let _: () = conn.zadd(key, member, now_ms).await?;
        let cutoff = now_ms - (ttl_secs as i64 * 1000);
        let _: i64 = redis::cmd("ZREMRANGEBYSCORE")
            .arg(key)
            .arg("-inf")
            .arg(cutoff)
            .query_async(&mut conn)
            .await?;
        let _: () = conn.expire(key, ttl_secs.max(60) as i64).await?;
        Ok(())
    }

    async fn zcount_window(&self, key: &str, window_secs: u64) -> Result<u64, AppError> {
        let mut conn = self.redis.clone();
        let now_ms = Utc::now().timestamp_millis();
        let cutoff = now_ms - (window_secs as i64 * 1000);
        let n: u64 = conn.zcount(key, cutoff, now_ms).await?;
        Ok(n)
    }

    pub async fn record_request(
        &self,
        ip: &str,
        path: &str,
        user_agent: &str,
    ) -> Result<(), AppError> {
        let traffic_key = self.key(&format!("sec:traffic:ip:{ip}"));
        self.zadd_window(&traffic_key, 120).await?;

        let prefixes = self.sec_cfg.sensitive_path_prefixes();
        if path_is_sensitive(path, &prefixes) {
            let sk = self.key(&format!("sec:sensitive:ip:{ip}"));
            self.zadd_window(&sk, u64::from(self.sec_cfg.redis_ttl_secs))
                .await?;
        }

        if user_agent.trim().is_empty()
            || is_scanner_user_agent(user_agent, &self.sec_cfg.scanner_user_agent_patterns())
        {
            // counted in collect_signals from UA string on observe
        }
        Ok(())
    }

    pub async fn record_login_failure(&self, ip: &str) -> Result<(), AppError> {
        let key = self.key(&format!("sec:login_failures:ip:{ip}"));
        self.zadd_window(&key, 600).await
    }

    pub async fn record_login_attempt_email(&self, ip: &str, email: &str) -> Result<(), AppError> {
        let key = self.key(&format!("sec:user_enum:ip:{ip}"));
        let mut conn = self.redis.clone();
        let _: () = conn.sadd(&key, email.trim().to_lowercase()).await?;
        let _: () = conn
            .expire(&key, self.sec_cfg.user_enum_window_secs as i64)
            .await?;
        Ok(())
    }

    pub async fn collect_signals(
        &self,
        ip: &str,
        user_agent: &str,
    ) -> Result<ThreatSignals, AppError> {
        let traffic_key = self.key(&format!("sec:traffic:ip:{ip}"));
        let requests_per_minute = self.zcount_window(&traffic_key, 60).await?;

        let lf_key = self.key(&format!("sec:login_failures:ip:{ip}"));
        let login_failures_5m = self.zcount_window(&lf_key, 300).await?;

        let enum_key = self.key(&format!("sec:user_enum:ip:{ip}"));
        let mut conn = self.redis.clone();
        let distinct_users_10m: u64 = conn.scard(&enum_key).await.unwrap_or(0);

        let sk = self.key(&format!("sec:sensitive:ip:{ip}"));
        let sensitive_hits_10m = self.zcount_window(&sk, 600).await?;

        let patterns = self.sec_cfg.scanner_user_agent_patterns();
        Ok(ThreatSignals {
            requests_per_minute,
            login_failures_5m,
            distinct_users_10m,
            sensitive_hits_10m,
            empty_user_agent: user_agent.trim().is_empty(),
            scanner_user_agent: is_scanner_user_agent(user_agent, &patterns),
        })
    }

    pub async fn set_cached_score(&self, ip: &str, score: i32) -> Result<(), AppError> {
        let key = self.key(&format!("sec:threat_score:ip:{ip}"));
        let mut conn = self.redis.clone();
        let _: () = conn
            .set_ex(key, score, self.sec_cfg.redis_ttl_secs as u64)
            .await?;
        Ok(())
    }
}
