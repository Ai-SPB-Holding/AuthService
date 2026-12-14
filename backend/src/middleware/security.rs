//! Anti-DDoS gate: whitelist/block before handlers; traffic analysis after response.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;

use crate::middleware::client_ip;
use crate::services::app_state::AppState;
use crate::services::errors::AppError;

pub async fn security_middleware(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    if !state.config.security.enabled {
        return Ok(next.run(request).await);
    }

    let path = request.uri().path().to_string();
    if state
        .config
        .security
        .skip_prefixes()
        .iter()
        .any(|p| path.starts_with(p))
    {
        return Ok(next.run(request).await);
    }

    let trusted = state.config.access_log.trusted_proxy_peers();
    let ip = client_ip::resolve_client_ip(&request, addr, &trusted);
    let ua = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();

    state.security.check_request_allowed(&ip).await?;

    let response = next.run(request).await;

    if let Err(e) = state.security.observe_request(&ip, &path, &ua).await {
        if state.config.security.fail_closed_on_redis_error {
            tracing::warn!(error = %e, ip = %ip, "security observe failed (fail_closed)");
            return Err(e);
        }
        tracing::warn!(error = %e, ip = %ip, "security observe failed");
    }

    Ok(response)
}
