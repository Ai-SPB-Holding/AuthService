//! Per-request access logging (`target = auth_access`) and `ip_traffic_stats` upsert.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use async_stream::stream;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::extract::State;
use axum::http::{Request, Response, header};
use axum::middleware::Next;
use futures_util::StreamExt;

use crate::middleware::client_ip;
use crate::services::app_state::AppState;

const ACCESS_TARGET: &str = "auth_access";

fn content_length(headers: &axum::http::HeaderMap) -> u64 {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn wrap_response_egress_count(
    response: Response<Body>,
    client_ip: String,
    traffic: Arc<crate::services::ip_traffic::IpTrafficService>,
) -> Response<Body> {
    let base = content_length(response.headers());
    let acc = Arc::new(AtomicU64::new(base));
    let (parts, body) = response.into_parts();
    let acc2 = acc.clone();
    let ip = client_ip.clone();
    let traffic2 = traffic.clone();
    let counted = stream! {
        let mut data = body.into_data_stream();
        while let Some(item) = data.next().await {
            if let Ok(ref chunk) = item {
                acc2.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            yield item;
        }
        traffic2.spawn_record_client_egress(ip, acc.load(Ordering::Relaxed));
    };
    Response::from_parts(parts, Body::from_stream(counted))
}

pub async fn access_log_middleware(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    if !state.config.access_log.enabled {
        return next.run(request).await;
    }

    let path = request.uri().path().to_string();
    let skip = state
        .config
        .access_log
        .skip_prefixes()
        .iter()
        .any(|p| path.starts_with(p));

    let trusted = state.config.access_log.trusted_proxy_peers();
    let client_ip = client_ip::resolve_client_ip(&request, addr, &trusted);
    let request_bytes = content_length(request.headers());

    let method = request.method().clone();
    let ua = request
        .headers()
        .get(axum::http::header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();

    let started = Instant::now();
    let response = next.run(request).await;

    if skip {
        return response;
    }

    let status = response.status().as_u16();
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;

    tracing::info!(
        target: ACCESS_TARGET,
        ip = %client_ip,
        method = %method,
        path = %path,
        status = status,
        latency_ms = latency_ms,
        user_agent = %ua,
        "http_access"
    );

    state
        .ip_traffic
        .spawn_record_client_inbound(client_ip.clone(), request_bytes);

    let response =
        wrap_response_egress_count(response, client_ip, Arc::clone(&state.ip_traffic));

    response
}
