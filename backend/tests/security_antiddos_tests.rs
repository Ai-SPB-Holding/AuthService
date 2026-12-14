//! Anti-DDoS threat scoring and block threshold logic.

use auth_service::config::SecurityConfig;
use auth_service::services::security::{compute_threat_score, ThreatSignals};

#[test]
fn rpm_tier3_reaches_block_threshold() {
    let cfg = SecurityConfig::default();
    let s = ThreatSignals {
        requests_per_minute: 1001,
        ..Default::default()
    };
    assert!(compute_threat_score(&s, &cfg) >= cfg.block_threshold);
}

#[test]
fn login_failures_tier3_reaches_block_threshold() {
    let cfg = SecurityConfig::default();
    let s = ThreatSignals {
        login_failures_5m: 21,
        ..Default::default()
    };
    assert!(compute_threat_score(&s, &cfg) >= cfg.block_threshold);
}

#[test]
fn user_enumeration_plus_sensitive_triggers_block() {
    let cfg = SecurityConfig::default();
    let s = ThreatSignals {
        distinct_users_10m: 11,
        sensitive_hits_10m: 3,
        scanner_user_agent: true,
        ..Default::default()
    };
    assert!(compute_threat_score(&s, &cfg) >= cfg.block_threshold);
}

#[test]
fn whitelist_bypass_is_policy_not_code() {
    // Whitelist is enforced in Blocker::block_ip and check_request_allowed; score alone does not skip block.
    let cfg = SecurityConfig::default();
    let s = ThreatSignals {
        requests_per_minute: 50,
        ..Default::default()
    };
    assert!(compute_threat_score(&s, &cfg) < cfg.block_threshold);
}
