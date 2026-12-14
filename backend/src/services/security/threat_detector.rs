//! Pure threat score rules (unit-testable).

use crate::config::SecurityConfig;

#[derive(Debug, Clone, Default)]
pub struct ThreatSignals {
    pub requests_per_minute: u64,
    pub login_failures_5m: u64,
    pub distinct_users_10m: u64,
    pub sensitive_hits_10m: u64,
    pub empty_user_agent: bool,
    pub scanner_user_agent: bool,
}

/// Compute threat score from signals using configured thresholds.
pub fn compute_threat_score(signals: &ThreatSignals, cfg: &SecurityConfig) -> i32 {
    let mut score = 0i32;

    if signals.requests_per_minute > cfg.requests_per_minute_tier3 {
        score += cfg.score_requests_tier3;
    } else if signals.requests_per_minute > cfg.requests_per_minute_tier2 {
        score += cfg.score_requests_tier2;
    } else if signals.requests_per_minute > cfg.requests_per_minute_tier1 {
        score += cfg.score_requests_tier1;
    }

    if signals.login_failures_5m > cfg.login_failures_tier3 {
        score += cfg.score_login_failures_tier3;
    } else if signals.login_failures_5m > cfg.login_failures_tier2 {
        score += cfg.score_login_failures_tier2;
    } else if signals.login_failures_5m > cfg.login_failures_tier1 {
        score += cfg.score_login_failures_tier1;
    }

    if signals.distinct_users_10m > cfg.user_enum_threshold {
        score += cfg.score_user_enumeration;
    }

    if signals.sensitive_hits_10m > 0 {
        score += cfg.score_sensitive_endpoint;
    }

    if signals.empty_user_agent {
        score += cfg.score_empty_user_agent;
    }

    if signals.scanner_user_agent {
        score += cfg.score_scanner_user_agent;
    }

    score
}

pub fn is_scanner_user_agent(ua: &str, patterns: &[String]) -> bool {
    let lower = ua.to_lowercase();
    patterns.iter().any(|p| {
        let p = p.trim().to_lowercase();
        !p.is_empty() && lower.contains(&p)
    })
}

pub fn path_is_sensitive(path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|p| !p.is_empty() && path.starts_with(p.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> SecurityConfig {
        SecurityConfig::default()
    }

    #[test]
    fn high_request_rate_tier3() {
        let cfg = test_cfg();
        let s = ThreatSignals {
            requests_per_minute: 1001,
            ..Default::default()
        };
        assert!(compute_threat_score(&s, &cfg) >= 100);
    }

    #[test]
    fn brute_force_tier2() {
        let cfg = test_cfg();
        let s = ThreatSignals {
            login_failures_5m: 11,
            ..Default::default()
        };
        assert!(compute_threat_score(&s, &cfg) >= 50);
    }

    #[test]
    fn scanner_ua() {
        let cfg = test_cfg();
        let s = ThreatSignals {
            scanner_user_agent: true,
            ..Default::default()
        };
        assert!(compute_threat_score(&s, &cfg) >= 50);
    }
}
