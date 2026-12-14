//! `POST /api/service-keys/introspect` — MailService integration endpoint.
//!
//! AuthService does **not** validate opaque `auk_*` keys (they belong to MailService).
//! A confidential OAuth client authenticates; the response carries `tenant_id` and `scopes`
//! from the client record. The `key` field is required for contract compatibility and
//! stable `key_id` tracing (UUIDv5).

use std::sync::Arc;

use axum::Form;
use axum::http::header::AUTHORIZATION;
use axum::{Json, extract::State};
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::services::app_state::AppState;
use crate::services::client_oauth::{self, ClientCredentialsSource};
use crate::services::errors::AppError;

/// Namespace for deterministic `key_id` values derived from universal keys.
const SERVICE_KEY_ID_NAMESPACE: Uuid = uuid::uuid!("f47ac10b-58cc-4372-a567-0e02b2c3d479");

#[derive(Debug, Deserialize)]
pub struct ServiceKeyIntrospectForm {
    pub key: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceKeyIntrospectResponse {
    pub active: bool,
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub scopes: Vec<String>,
    pub status: String,
}

fn parse_basic_client_credentials(headers: &axum::http::HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?.trim();
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let idx = s.find(':')?;
    Some((s[..idx].to_string(), s[idx + 1..].to_string()))
}

fn merge_client_credentials(
    headers: &axum::http::HeaderMap,
    body_client_id: Option<String>,
    body_client_secret: Option<String>,
) -> (Option<String>, Option<String>) {
    if let Some((cid, sec)) = parse_basic_client_credentials(headers) {
        return (Some(cid), Some(sec));
    }
    (body_client_id, body_client_secret)
}

/// Stable trace id for a universal key string (does not reveal the key).
pub fn key_id_from_universal_key(key: &str) -> Uuid {
    Uuid::new_v5(&SERVICE_KEY_ID_NAMESPACE, key.trim().as_bytes())
}

/// POST /api/service-keys/introspect
pub async fn introspect(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Form(form): Form<ServiceKeyIntrospectForm>,
) -> Result<Json<ServiceKeyIntrospectResponse>, AppError> {
    let key = form.key.trim();
    if key.is_empty() {
        return Err(AppError::Validation("key is required".to_string()));
    }

    let (client_id, client_secret) =
        merge_client_credentials(&headers, form.client_id, form.client_secret);
    let client_id = client_id.ok_or(AppError::Unauthorized)?;
    let creds_src = if parse_basic_client_credentials(&headers).is_some() {
        ClientCredentialsSource::BasicHeader
    } else {
        ClientCredentialsSource::PostBody
    };

    let ctx = client_oauth::resolve_service_key_introspect_client(
        &state.pool,
        client_id.as_str(),
        client_secret.as_deref(),
        creds_src,
    )
    .await?;

    Ok(Json(ServiceKeyIntrospectResponse {
        active: true,
        key_id: key_id_from_universal_key(key),
        tenant_id: ctx.tenant_id,
        scopes: ctx.scopes,
        status: "active".into(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_is_stable_for_same_key() {
        let a = key_id_from_universal_key("auk_live_abcd_abcd");
        let b = key_id_from_universal_key("auk_live_abcd_abcd");
        assert_eq!(a, b);
    }

    #[test]
    fn key_id_differs_for_different_keys() {
        let a = key_id_from_universal_key("auk_live_one");
        let b = key_id_from_universal_key("auk_live_two");
        assert_ne!(a, b);
    }
}
