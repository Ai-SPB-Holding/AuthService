//! Anti-DDoS / anti-bruteforce subsystem.

mod blocker;
mod events;
mod threat_detector;
mod traffic_store;

pub use blocker::Blocker;
pub use events::SecurityEventWriter;
pub use threat_detector::{compute_threat_score, ThreatSignals};
pub use traffic_store::TrafficStore;

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::{AppConfig, SecurityConfig};
use crate::services::errors::AppError;

pub struct SecurityService {
    cfg: SecurityConfig,
    traffic: TrafficStore,
    blocker: Blocker,
    events: Arc<SecurityEventWriter>,
}

impl SecurityService {
    pub fn new(
        config: &AppConfig,
        pool: PgPool,
        redis: redis::aio::ConnectionManager,
    ) -> Self {
        let events = Arc::new(SecurityEventWriter::new(pool.clone()));
        let traffic = TrafficStore::new(
            redis.clone(),
            config.redis.clone(),
            config.security.clone(),
        );
        let blocker = Blocker::new(
            pool,
            redis,
            config.redis.clone(),
            config.security.clone(),
            Arc::clone(&events),
        );
        Self {
            cfg: config.security.clone(),
            traffic,
            blocker,
            events,
        }
    }

    pub fn config(&self) -> &SecurityConfig {
        &self.cfg
    }

    pub fn events(&self) -> &SecurityEventWriter {
        &self.events
    }

    pub fn blocker(&self) -> &Blocker {
        &self.blocker
    }

    pub async fn check_request_allowed(&self, ip: &str) -> Result<(), AppError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        if self.blocker.is_whitelisted(ip).await? {
            return Ok(());
        }
        if self.blocker.is_blocked(ip).await? {
            self.events.spawn_log(
                ip.to_string(),
                "SECURITY_BLOCK_HIT".to_string(),
                "warn".to_string(),
                "request denied for blocked IP".to_string(),
                None,
                None,
            );
            return Err(AppError::AccessDeniedBlocked);
        }
        Ok(())
    }

    pub async fn observe_request(
        &self,
        ip: &str,
        path: &str,
        user_agent: &str,
    ) -> Result<(), AppError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        if self.blocker.is_whitelisted(ip).await? {
            return Ok(());
        }

        self.traffic
            .record_request(ip, path, user_agent)
            .await?;

        let signals = self.traffic.collect_signals(ip, user_agent).await?;
        let score = compute_threat_score(&signals, &self.cfg);
        let _ = self.traffic.set_cached_score(ip, score).await;

        if score >= self.cfg.block_threshold {
            let reason = format!(
                "threat_score={score} rpm={} login_fail_5m={} users_10m={}",
                signals.requests_per_minute,
                signals.login_failures_5m,
                signals.distinct_users_10m
            );
            self.blocker.block_ip(ip, score, &reason).await?;
        } else if signals.requests_per_minute > self.cfg.requests_per_minute_tier1 {
            self.events.spawn_log(
                ip.to_string(),
                "RATE_LIMIT_EXCEEDED".to_string(),
                "warn".to_string(),
                format!("{} requests/minute", signals.requests_per_minute),
                Some(path.to_string()),
                Some(user_agent.to_string()),
            );
        }

        if signals.scanner_user_agent {
            self.events.spawn_log(
                ip.to_string(),
                "SUSPICIOUS_USER_AGENT".to_string(),
                "warn".to_string(),
                "scanner-like user agent".to_string(),
                Some(path.to_string()),
                Some(user_agent.to_string()),
            );
        }

        if signals.distinct_users_10m > self.cfg.user_enum_threshold {
            self.events.spawn_log(
                ip.to_string(),
                "ACCOUNT_ENUMERATION".to_string(),
                "warn".to_string(),
                format!("{} distinct login emails", signals.distinct_users_10m),
                None,
                None,
            );
        }

        Ok(())
    }

    pub async fn record_login_failure(&self, ip: &str, email: &str) -> Result<(), AppError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let _ = self
            .traffic
            .record_login_attempt_email(ip, email)
            .await;
        self.traffic.record_login_failure(ip).await?;
        self.events.spawn_log(
            ip.to_string(),
            "BRUTE_FORCE_DETECTED".to_string(),
            "warn".to_string(),
            format!("failed login for {email}"),
            Some("/auth/login".to_string()),
            None,
        );

        let signals = self.traffic.collect_signals(ip, "").await?;
        let score = compute_threat_score(&signals, &self.cfg);
        if score >= self.cfg.block_threshold {
            self.blocker
                .block_ip(ip, score, "brute force login failures")
                .await?;
        }
        Ok(())
    }

    pub async fn record_login_attempt(&self, ip: &str, email: &str) -> Result<(), AppError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        self.traffic.record_login_attempt_email(ip, email).await
    }

    pub fn spawn_expire_task(self: Arc<Self>) {
        let interval = self.cfg.expire_task_interval_secs.max(60);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval));
            loop {
                ticker.tick().await;
                if let Err(e) = self.blocker.expire_stale_blocks().await {
                    tracing::warn!(error = %e, "expire_stale_blocks");
                }
            }
        });
    }
}
