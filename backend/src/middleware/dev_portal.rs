//! Dev portal session JWT (`AUTH__DEV_PORTAL_AUDIENCE`) + Host header gate.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::header::HOST,
    middleware::Next,
    response::Response,
};
use sqlx::Row;
use uuid::Uuid;

use crate::security::jwt::DevPortalClaims;
use crate::services::app_state::AppState;
use crate::services::errors::AppError;

/// Resolved dev portal session attached to the request.
#[derive(Debug, Clone)]
pub struct DevPortalSession {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub client_row_id: Option<Uuid>,
    pub public_client_id: Option<String>,
}

pub fn dev_portal_host_ok_headers(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    let expected = state.config.auth.dev_portal_host.trim();
    if expected.is_empty() {
        return false;
    }
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    host == expected.to_ascii_lowercase()
}

pub fn dev_portal_host_ok(state: &AppState, request: &Request) -> bool {
    dev_portal_host_ok_headers(state, request.headers())
}

pub fn parse_bearer_dev_portal(
    state: &AppState,
    request: &Request,
) -> Result<DevPortalClaims, AppError> {
    use axum::http::header::AUTHORIZATION;
    let Some(auth_header) = request.headers().get(AUTHORIZATION) else {
        return Err(AppError::Unauthorized);
    };
    let Ok(s) = auth_header.to_str() else {
        return Err(AppError::Unauthorized);
    };
    let Some(token) = s.strip_prefix("Bearer ").map(str::trim) else {
        return Err(AppError::Unauthorized);
    };
    if token.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let expected = state.config.auth.dev_portal_audience.as_str();
    state.auth.jwt.verify_dev_portal(token, expected)
}

pub async fn require_dev_portal_session(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    if !state.config.auth.dev_portal_enabled {
        return Err(AppError::NotFound);
    }
    if !dev_portal_host_ok(&state, &request) {
        return Err(AppError::Forbidden);
    }
    let claims = parse_bearer_dev_portal(&state, &request)?;
    let key_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Unauthorized)?;
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Unauthorized)?;

    let row = sqlx::query(
        "SELECT tenant_id, client_row_id, revoked_at, expires_at
         FROM client_dev_portal_keys WHERE id = $1",
    )
    .bind(key_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    if row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("revoked_at").ok().flatten().is_some() {
        return Err(AppError::Unauthorized);
    }
    if let Some(exp) = row
        .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("expires_at")
        .ok()
        .flatten()
    {
        if exp < chrono::Utc::now() {
            return Err(AppError::Unauthorized);
        }
    }
    let db_tenant: Uuid = row.get("tenant_id");
    if db_tenant != tenant_id {
        return Err(AppError::Unauthorized);
    }

    let client_row_id: Option<Uuid> = row.try_get("client_row_id").ok().flatten();
    let public_client_id = claims.client_id.clone();

    request.extensions_mut().insert(DevPortalSession {
        key_id,
        tenant_id,
        client_row_id,
        public_client_id,
    });
    Ok(next.run(request).await)
}
