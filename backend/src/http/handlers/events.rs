//! Server-Sent Events for admin dashboard (ticket-based auth; EventSource cannot send Bearer).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Extension, Json,
    body::Body,
    extract::{Query, State},
    http::{HeaderValue, header},
    response::Response,
};
use bytes::Bytes;
use redis::AsyncCommands;
use serde::Deserialize;
use tokio_stream::{StreamExt as _, wrappers::IntervalStream};
use uuid::Uuid;

use crate::security::jwt::AccessClaims;
use crate::services::{app_state::AppState, errors::AppError};

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub ticket: String,
}

/// Issue a one-time SSE ticket (admin JWT required). Valid 120 seconds.
pub async fn issue_sse_ticket(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ticket = Uuid::new_v4().to_string();
    let key = state.auth.redis_key(&format!("sse:ticket:{ticket}"));
    let sub = claims.sub.clone();
    let mut conn = state.auth.redis.clone();
    let _: () = conn.set_ex(key, sub, 120).await.map_err(|e| {
        AppError::Internal(format!("sse ticket redis: {e}"))
    })?;
    Ok(Json(serde_json::json!({
        "ticket": ticket,
        "expires_in": 120
    })))
}

/// SSE stream; requires `?ticket=` from [`issue_sse_ticket`].
pub async fn events_stream(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventsQuery>,
) -> Result<Response, AppError> {
    let ticket = q.ticket.trim();
    if ticket.is_empty() || ticket.len() > 64 {
        return Err(AppError::Unauthorized);
    }
    let key = state.auth.redis_key(&format!("sse:ticket:{ticket}"));
    let mut conn = state.auth.redis.clone();
    let sub: Option<String> = conn.get_del(&key).await.map_err(|e| {
        AppError::Internal(format!("sse ticket verify: {e}"))
    })?;
    if sub.as_deref().unwrap_or("").is_empty() {
        return Err(AppError::Unauthorized);
    }

    let stream = IntervalStream::new(tokio::time::interval(Duration::from_secs(30))).map(|_| {
        Ok::<Bytes, Infallible>(Bytes::from_static(b": keepalive\n\n"))
    });

    let mut res = Response::new(Body::from_stream(stream));
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    Ok(res)
}
