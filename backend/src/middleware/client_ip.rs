//! Resolve the logical client IP behind a trusted reverse proxy.

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::http::{HeaderMap, Request};

use crate::middleware::trusted_proxy::TrustedProxyPeers;

/// When the direct TCP peer is trusted, prefer `X-Forwarded-For` (first valid hop) then `X-Real-IP`.
/// Otherwise use the socket peer address.
pub fn resolve_client_ip(req: &Request<Body>, connect: SocketAddr, trusted: &TrustedProxyPeers) -> String {
    resolve_client_ip_headers(req.headers(), connect, trusted)
}

pub fn resolve_client_ip_headers(
    headers: &HeaderMap,
    connect: SocketAddr,
    trusted: &TrustedProxyPeers,
) -> String {
    let peer_ip = connect.ip();
    if trusted.is_trusted(peer_ip) {
        if let Some(forwarded) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        {
            for part in forwarded.split(',') {
                let s = part.trim();
                if s.is_empty() {
                    continue;
                }
                if let Ok(ip) = parse_ip_maybe_bracketed(s) {
                    return ip.to_string();
                }
            }
        }
        if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let s = real.trim();
            if let Ok(ip) = parse_ip_maybe_bracketed(s) {
                return ip.to_string();
            }
        }
    }
    peer_ip.to_string()
}

fn parse_ip_maybe_bracketed(s: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        inner.parse()
    } else {
        s.parse()
    }
}
