//! Developer portal API (key-based access to configure one OAuth client).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::domain::registration_source::dev_portal_registration_source;
use crate::http::handlers::admin::{
    apply_client_update_from_create_request, export_entry_to_create_request, CreateClientRequest,
    UserSchemaField, insert_client_record, normalize_client_config_for_create,
    normalize_client_config_for_update, replace_user_schema, ExistingClientEmbedded,
};
use crate::http::handlers::admin_dev_portal::lookup_dev_portal_key;
use crate::http::handlers::admin_portal::{
    client_export_from_row, fetch_user_schema_fields, ClientExportBundle, ClientExportEntry,
    CLIENT_SELECT_COLS, client_row_from_row, insert_audit_log,
};
use crate::middleware::dev_portal::{DevPortalSession, dev_portal_host_ok_headers};
use crate::security::password::hash_password;
use crate::services::{app_state::AppState, errors::AppError};

#[derive(Debug, Deserialize)]
pub struct DevPortalSessionRequest {
    pub key: String,
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DevPortalClientUpdateRequest {
    pub redirect_uri: Option<String>,
    pub redirect_urls: Option<Vec<String>>,
    pub allowed_redirect_uris: Option<Vec<String>>,
    pub scopes: Option<String>,
    pub allow_user_registration: Option<bool>,
    pub user_schema: Option<Vec<UserSchemaField>>,
    pub mfa_policy: Option<String>,
    pub allow_client_totp_enrollment: Option<bool>,
    pub embedded_login_enabled: Option<bool>,
    pub embedded_token_audience: Option<String>,
    pub embedded_parent_origins: Option<Vec<String>>,
    pub embedded_protocol_v2: Option<bool>,
    pub embedded_ui_theme: Option<serde_json::Value>,
    pub access_ttl_seconds: Option<i32>,
    pub refresh_ttl_seconds: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct DevPortalCreateClientRequest {
    pub client_id: String,
    pub client_type: Option<String>,
    pub redirect_uri: Option<String>,
    pub redirect_urls: Option<Vec<String>>,
    pub scopes: Option<String>,
    pub allow_user_registration: Option<bool>,
    pub user_schema: Option<Vec<UserSchemaField>>,
    pub mfa_policy: Option<String>,
    pub allow_client_totp_enrollment: Option<bool>,
    pub embedded_login_enabled: Option<bool>,
    pub embedded_token_audience: Option<String>,
    pub embedded_parent_origins: Option<Vec<String>>,
    pub embedded_protocol_v2: Option<bool>,
    pub embedded_ui_theme: Option<serde_json::Value>,
    pub access_ttl_seconds: Option<i32>,
    pub refresh_ttl_seconds: Option<i32>,
}

fn dev_update_to_create(
    current_client_id: &str,
    current: &super::admin_portal::ClientRow,
    patch: DevPortalClientUpdateRequest,
) -> CreateClientRequest {
    let allowed: Vec<String> = serde_json::from_value(current.allowed_redirect_uris.clone())
        .unwrap_or_default();
    let origins: Vec<String> = serde_json::from_value(current.embedded_parent_origins.clone())
        .unwrap_or_default();
    CreateClientRequest {
        tenant_id: None,
        client_id: Some(current_client_id.to_string()),
        client_type: Some(current.client_type.clone()),
        redirect_uri: patch.redirect_uri.or(Some(current.redirect_uri.clone())),
        redirect_urls: patch.redirect_urls.clone(),
        scopes: patch.scopes.or(Some(current.scopes.clone())),
        // When the portal sends redirect_urls, do not also pass stored allowed_redirect_uris
        // (merge_redirect_urls would concatenate both lists and duplicates could persist in UI).
        allowed_redirect_uris: if patch.redirect_urls.is_some() {
            None
        } else {
            patch.allowed_redirect_uris.or(Some(allowed))
        },
        allow_user_registration: patch
            .allow_user_registration
            .or(Some(current.allow_user_registration)),
        user_schema: patch.user_schema,
        mfa_policy: patch.mfa_policy.or(Some(current.mfa_policy.clone())),
        allow_client_totp_enrollment: patch
            .allow_client_totp_enrollment
            .or(Some(current.allow_client_totp_enrollment)),
        embedded_login_enabled: patch
            .embedded_login_enabled
            .or(Some(current.embedded_login_enabled)),
        embedded_token_audience: patch
            .embedded_token_audience
            .or(current.embedded_token_audience.clone()),
        embedded_parent_origins: patch.embedded_parent_origins.or(Some(origins)),
        embedded_protocol_v2: patch
            .embedded_protocol_v2
            .or(Some(current.embedded_protocol_v2)),
        embedded_ui_theme: patch.embedded_ui_theme.or(current.embedded_ui_theme.clone()),
        token_endpoint_auth_method: Some(current.token_endpoint_auth_method.clone()),
        grant_types: Some(current.grant_types.clone()),
        response_types: Some(current.response_types.clone()),
        require_pkce: Some(current.require_pkce),
        pkce_methods: Some(current.pkce_methods.clone()),
        post_logout_redirect_uris: None,
        embedded_flow_mode: Some(current.embedded_flow_mode.clone()),
        client_jwks_uri: current.client_jwks_uri.clone(),
        client_jwks: current.client_jwks.clone(),
        default_max_age_seconds: current.default_max_age_seconds,
        use_v2_endpoints_only: Some(current.use_v2_endpoints_only),
        access_ttl_seconds: patch.access_ttl_seconds.or(current.access_ttl_seconds),
        refresh_ttl_seconds: patch.refresh_ttl_seconds.or(current.refresh_ttl_seconds),
    }
}

async fn client_row_by_public_id(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    public_id: &str,
) -> Result<super::admin_portal::ClientRow, AppError> {
    let row = sqlx::query(&format!(
        "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE tenant_id = $1 AND client_id = $2"
    ))
    .bind(tenant_id)
    .bind(public_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;
    client_row_from_row(pool, &row).await
}

fn session_matches_public_client(session: &DevPortalSession, public_id: &str) -> bool {
    session
        .public_client_id
        .as_deref()
        .is_none_or(|c| c == public_id)
}

pub async fn create_dev_portal_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DevPortalSessionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !state.config.auth.dev_portal_enabled {
        return Err(AppError::NotFound);
    }
    if !dev_portal_host_ok_headers(&state, &headers) {
        return Err(AppError::Forbidden);
    }

    let ip = headers
        .get("x-real-ip")
        .or_else(|| headers.get("x-forwarded-for"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "unknown".to_string());
    state
        .rate_limit_by_ip(
            "rl:dev-portal:session",
            &ip,
            state.config.auth.dev_portal_session_ip_max_attempts,
            state.config.auth.dev_portal_session_ip_window_seconds,
            true,
        )
        .await?;

    let key_row = lookup_dev_portal_key(&state.pool, &req.key).await?;
    let key_id: Uuid = key_row.get("id");
    let tenant_id: Uuid = key_row.get("tenant_id");
    let client_row_id: Option<Uuid> = key_row.try_get("client_row_id").ok().flatten();
    let preset: Option<String> = key_row.try_get("preset_client_id").ok().flatten();

    let url_client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "setup");

    if let Some(ref p) = preset {
        if let Some(url_cid) = url_client_id {
            if url_cid != p {
                return Err(AppError::Validation(
                    "client_id in URL does not match key preset".to_string(),
                ));
            }
        }
    }

    let (resolved_row_id, public_client_id) = if let Some(row_id) = client_row_id {
        let public: String =
            sqlx::query_scalar("SELECT client_id FROM clients WHERE id = $1 AND tenant_id = $2")
                .bind(row_id)
                .bind(tenant_id)
                .fetch_optional(&state.pool)
                .await?
                .ok_or(AppError::NotFound)?;
        if let Some(url_cid) = url_client_id {
            if url_cid != public {
                return Err(AppError::Unauthorized);
            }
        }
        (Some(row_id), Some(public))
    } else if let Some(url_cid) = url_client_id {
        if let Some(ref p) = preset {
            if url_cid != p {
                return Err(AppError::Validation(
                    "client_id does not match key preset".to_string(),
                ));
            }
        }
        (None, Some(url_cid.to_string()))
    } else {
        (None, preset)
    };

    sqlx::query("UPDATE client_dev_portal_keys SET last_used_at = NOW() WHERE id = $1")
        .bind(key_id)
        .execute(&state.pool)
        .await?;

    insert_audit_log(
        &state.pool,
        tenant_id,
        None,
        "dev_portal.key_used",
        Some(&key_id.to_string()),
        public_client_id
            .as_ref()
            .map(|c| serde_json::json!({ "client_id": c })),
    )
    .await;

    let token = state.auth.jwt.mint_dev_portal_token(
        key_id,
        tenant_id,
        state.config.auth.dev_portal_audience.as_str(),
        resolved_row_id,
        public_client_id.as_deref(),
        state.config.auth.dev_portal_session_ttl_seconds,
    )?;

    Ok(Json(serde_json::json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": state.config.auth.dev_portal_session_ttl_seconds,
        "tenant_id": tenant_id,
        "client_row_id": resolved_row_id,
        "client_id": public_client_id,
        "can_create_client": resolved_row_id.is_none(),
    })))
}

pub async fn get_dev_portal_session(
    Extension(session): Extension<DevPortalSession>,
) -> Result<Json<serde_json::Value>, AppError> {
    Ok(Json(serde_json::json!({
        "tenant_id": session.tenant_id,
        "client_row_id": session.client_row_id,
        "client_id": session.public_client_id,
        "can_create_client": session.client_row_id.is_none(),
    })))
}

pub async fn get_dev_portal_client(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
) -> Result<Json<super::admin_portal::ClientRow>, AppError> {
    if !session_matches_public_client(&session, &client_id) {
        return Err(AppError::Forbidden);
    }
    let Some(row_id) = session.client_row_id else {
        return Err(AppError::NotFound);
    };
    let row = sqlx::query(&format!(
        "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1 AND tenant_id = $2 AND client_id = $3"
    ))
    .bind(row_id)
    .bind(session.tenant_id)
    .bind(&client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(Json(client_row_from_row(&state.pool, &row).await?))
}

pub async fn update_dev_portal_client(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
    Json(patch): Json<DevPortalClientUpdateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !session_matches_public_client(&session, &client_id) {
        return Err(AppError::Forbidden);
    }
    let row_id = session.client_row_id.ok_or(AppError::NotFound)?;
    let current = client_row_by_public_id(&state.pool, session.tenant_id, &client_id).await?;
    if current.id != row_id {
        return Err(AppError::Forbidden);
    }

    let cur = sqlx::query(
        "SELECT COALESCE(embedded_login_enabled, false) AS embedded_login_enabled, embedded_token_audience,
                COALESCE(embedded_parent_origins, '[]'::jsonb) AS embedded_parent_origins,
                COALESCE(embedded_protocol_v2, false) AS embedded_protocol_v2,
                embedded_ui_theme
         FROM clients WHERE id = $1 AND tenant_id = $2",
    )
    .bind(row_id)
    .bind(session.tenant_id)
    .fetch_one(&state.pool)
    .await?;
    let cur_origins_val: serde_json::Value = cur
        .try_get("embedded_parent_origins")
        .unwrap_or_else(|_| serde_json::json!([]));
    let cur_origins: Vec<String> = serde_json::from_value(cur_origins_val).unwrap_or_default();
    let existing = ExistingClientEmbedded {
        embedded_login_enabled: cur.try_get("embedded_login_enabled").unwrap_or(false),
        embedded_token_audience: cur.try_get("embedded_token_audience").ok().flatten(),
        embedded_parent_origins: cur_origins,
        embedded_protocol_v2: cur.try_get("embedded_protocol_v2").unwrap_or(false),
        embedded_ui_theme: cur.try_get("embedded_ui_theme").ok().flatten(),
    };

    let req = dev_update_to_create(&client_id, &current, patch);
    let cfg = normalize_client_config_for_update(
        &req,
        &existing,
        state.config.auth.max_client_access_ttl_seconds,
        state.config.auth.max_client_refresh_ttl_seconds,
    )?;

    let n = sqlx::query(
        "UPDATE clients SET redirect_uri = $2, scopes = $3, allowed_redirect_uris = $4,
            allow_user_registration = $5, mfa_policy = $6, allow_client_totp_enrollment = $7,
            embedded_login_enabled = $8, embedded_token_audience = $9, embedded_parent_origins = $10,
            embedded_protocol_v2 = $11, embedded_ui_theme = $12,
            access_ttl_seconds = $13, refresh_ttl_seconds = $14
         WHERE id = $1 AND tenant_id = $15",
    )
    .bind(row_id)
    .bind(&cfg.primary_redirect)
    .bind(&cfg.scopes)
    .bind(&cfg.allowed_redirect)
    .bind(cfg.allow_registration)
    .bind(&cfg.mfa_policy)
    .bind(cfg.allow_ctotp)
    .bind(cfg.emb_en)
    .bind(&cfg.emb_aud)
    .bind(&cfg.emb_origins_json)
    .bind(cfg.emb_v2)
    .bind(&cfg.emb_theme)
    .bind(cfg.access_ttl_seconds)
    .bind(cfg.refresh_ttl_seconds)
    .bind(session.tenant_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    replace_user_schema(&state.pool, row_id, &cfg.user_schema).await?;

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.client_updated",
        Some(&row_id.to_string()),
        Some(serde_json::json!({ "client_id": client_id, "key_id": session.key_id })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn create_dev_portal_client(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Json(req): Json<DevPortalCreateClientRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if session.client_row_id.is_some() {
        return Err(AppError::Validation(
            "client already exists for this dev portal key".to_string(),
        ));
    }
    let client_id = req.client_id.trim();
    if client_id.len() < 6 || client_id.len() > 12 || !client_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::Validation(
            "client_id must be 6..12 base62 chars".to_string(),
        ));
    }
    if let Some(ref expected) = session.public_client_id {
        if expected != client_id {
            return Err(AppError::Validation(
                "client_id does not match key preset".to_string(),
            ));
        }
    }

    let preset: Option<String> = sqlx::query_scalar(
        "SELECT preset_client_id FROM client_dev_portal_keys WHERE id = $1",
    )
    .bind(session.key_id)
    .fetch_one(&state.pool)
    .await?;
    if let Some(ref p) = preset {
        if p != client_id {
            return Err(AppError::Validation(
                "client_id does not match key preset".to_string(),
            ));
        }
    }

    let create_req = CreateClientRequest {
        tenant_id: Some(session.tenant_id),
        client_id: Some(client_id.to_string()),
        client_type: req.client_type,
        redirect_uri: req.redirect_uri,
        redirect_urls: req.redirect_urls,
        scopes: req.scopes,
        allowed_redirect_uris: None,
        allow_user_registration: req.allow_user_registration,
        user_schema: req.user_schema,
        mfa_policy: req.mfa_policy,
        allow_client_totp_enrollment: req.allow_client_totp_enrollment,
        embedded_login_enabled: req.embedded_login_enabled,
        embedded_token_audience: req.embedded_token_audience,
        embedded_parent_origins: req.embedded_parent_origins,
        embedded_protocol_v2: req.embedded_protocol_v2,
        embedded_ui_theme: req.embedded_ui_theme,
        token_endpoint_auth_method: None,
        grant_types: None,
        response_types: None,
        require_pkce: None,
        pkce_methods: None,
        post_logout_redirect_uris: None,
        embedded_flow_mode: None,
        client_jwks_uri: None,
        client_jwks: None,
        default_max_age_seconds: None,
        use_v2_endpoints_only: None,
        access_ttl_seconds: req.access_ttl_seconds,
        refresh_ttl_seconds: req.refresh_ttl_seconds,
    };

    let cfg = normalize_client_config_for_create(
        &create_req,
        state.config.auth.max_client_access_ttl_seconds,
        state.config.auth.max_client_refresh_ttl_seconds,
    )?;
    let row_id = Uuid::new_v4();
    let client_secret_plain = if cfg.client_type == "confidential" {
        Some(Uuid::new_v4().to_string() + &Uuid::new_v4().to_string())
    } else {
        None
    };
    let client_secret_argon2 = if let Some(secret) = client_secret_plain.as_ref() {
        Some(hash_password(secret).map_err(AppError::Internal)?)
    } else {
        None
    };

    insert_client_record(
        &state.pool,
        row_id,
        session.tenant_id,
        client_id,
        client_secret_argon2.as_deref(),
        &cfg,
    )
    .await?;
    replace_user_schema(&state.pool, row_id, &cfg.user_schema).await?;

    sqlx::query(
        "UPDATE client_dev_portal_keys SET client_row_id = $2 WHERE id = $1 AND client_row_id IS NULL",
    )
    .bind(session.key_id)
    .bind(row_id)
    .execute(&state.pool)
    .await?;

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.client_created",
        Some(&row_id.to_string()),
        Some(serde_json::json!({ "client_id": client_id, "key_id": session.key_id })),
    )
    .await;

    let issuer = state.config.server.issuer.trim_end_matches('/');
    Ok(Json(serde_json::json!({
        "id": row_id,
        "ok": true,
        "client_id": client_id,
        "client_type": cfg.client_type,
        "client_secret": client_secret_plain,
        "server_metadata_url": format!("{issuer}/.well-known/openid-configuration"),
    })))
}

pub async fn rotate_dev_portal_client_secret(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !session_matches_public_client(&session, &client_id) {
        return Err(AppError::Forbidden);
    }
    let row_id = session.client_row_id.ok_or(AppError::NotFound)?;
    let client_type: String = sqlx::query_scalar(
        "SELECT client_type FROM clients WHERE id = $1 AND tenant_id = $2 AND client_id = $3",
    )
    .bind(row_id)
    .bind(session.tenant_id)
    .bind(&client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    if client_type != "confidential" {
        return Err(AppError::Validation(
            "only confidential clients have a rotatable secret".to_string(),
        ));
    }
    let secret = Uuid::new_v4().to_string() + &Uuid::new_v4().to_string();
    let hash = hash_password(&secret).map_err(AppError::Internal)?;
    sqlx::query(
        "UPDATE clients SET client_secret_argon2 = $2 WHERE id = $1 AND tenant_id = $3",
    )
    .bind(row_id)
    .bind(&hash)
    .bind(session.tenant_id)
    .execute(&state.pool)
    .await?;

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.client_secret_rotated",
        Some(&row_id.to_string()),
        Some(serde_json::json!({ "client_id": client_id })),
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "client_secret": secret,
        "message": "Store client_secret securely; it is not shown again."
    })))
}

pub fn validate_dev_portal_import_client_id(
    path_client_id: &str,
    entry: &ClientExportEntry,
) -> Result<(), AppError> {
    let path = path_client_id.trim();
    let file_id = entry.client_id.trim();
    if path.is_empty() || file_id.is_empty() {
        return Err(AppError::Validation("client_id is required".to_string()));
    }
    if path != file_id {
        return Err(AppError::Validation(
            "client_id in JSON must match the current dev portal client".to_string(),
        ));
    }
    Ok(())
}

pub async fn export_dev_portal_client(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
) -> Result<Json<ClientExportBundle>, AppError> {
    if !session_matches_public_client(&session, &client_id) {
        return Err(AppError::Forbidden);
    }
    let row_id = session.client_row_id.ok_or(AppError::NotFound)?;
    let row = sqlx::query(&format!(
        "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1 AND tenant_id = $2 AND client_id = $3"
    ))
    .bind(row_id)
    .bind(session.tenant_id)
    .bind(&client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let schema = fetch_user_schema_fields(&state.pool, row_id).await?;
    let entry = client_export_from_row(&row, schema);

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.client_export",
        Some(&row_id.to_string()),
        Some(serde_json::json!({ "client_id": entry.client_id, "key_id": session.key_id })),
    )
    .await;

    Ok(Json(ClientExportBundle {
        version: 1,
        exported_at: chrono::Utc::now(),
        clients: vec![entry],
    }))
}

pub async fn import_dev_portal_client_config(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
    Json(entry): Json<ClientExportEntry>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !session_matches_public_client(&session, &client_id) {
        return Err(AppError::Forbidden);
    }
    let row_id = session.client_row_id.ok_or(AppError::NotFound)?;
    validate_dev_portal_import_client_id(&client_id, &entry)?;

    let create_req = export_entry_to_create_request(&entry);
    apply_client_update_from_create_request(
        &state.pool,
        row_id,
        session.tenant_id,
        &create_req,
        state.config.auth.max_client_access_ttl_seconds,
        state.config.auth.max_client_refresh_ttl_seconds,
    )
    .await?;

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.client_import",
        Some(&row_id.to_string()),
        Some(serde_json::json!({ "client_id": client_id, "key_id": session.key_id })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct DevPortalListUsersQuery {
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DevPortalCreateUserRequest {
    pub email: String,
    pub password: String,
    /// Default true — dev/test accounts can sign in without email verification flow.
    #[serde(default)]
    pub email_verified: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DevPortalUserRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub is_active: bool,
    pub is_locked: bool,
    pub registration_source: String,
    pub created_at: DateTime<Utc>,
}

fn dev_portal_user_from_row(row: &sqlx::postgres::PgRow) -> DevPortalUserRow {
    DevPortalUserRow {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        email: row.get("email"),
        email_verified: row.get("email_verified"),
        is_active: row.get("is_active"),
        is_locked: row.get("is_locked"),
        registration_source: row
            .try_get::<String, _>("registration_source")
            .unwrap_or_else(|_| String::new()),
        created_at: row.get("created_at"),
    }
}

async fn require_bound_client_session(
    session: &DevPortalSession,
    client_id: &str,
) -> Result<Uuid, AppError> {
    if !session_matches_public_client(session, client_id) {
        return Err(AppError::Forbidden);
    }
    session.client_row_id.ok_or(AppError::NotFound)
}

/// Users registered under this OAuth client (`registration_source` = public `client_id`).
pub async fn list_dev_portal_client_users(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
    Query(q): Query<DevPortalListUsersQuery>,
) -> Result<Json<Vec<DevPortalUserRow>>, AppError> {
    let _row_id = require_bound_client_session(&session, &client_id).await?;
    let needle = q
        .q
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let dev_source = dev_portal_registration_source(&client_id);

    let rows = if let Some(needle) = needle {
        let pattern = format!("%{needle}%");
        sqlx::query(
            "SELECT id, tenant_id, email, is_active, is_locked, email_verified, registration_source, created_at
             FROM users
             WHERE tenant_id = $1 AND registration_source IN ($2, $3) AND email ILIKE $4
             ORDER BY created_at DESC
             LIMIT 200",
        )
        .bind(session.tenant_id)
        .bind(&client_id)
        .bind(&dev_source)
        .bind(pattern)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT id, tenant_id, email, is_active, is_locked, email_verified, registration_source, created_at
             FROM users
             WHERE tenant_id = $1 AND registration_source IN ($2, $3)
             ORDER BY created_at DESC
             LIMIT 200",
        )
        .bind(session.tenant_id)
        .bind(&client_id)
        .bind(&dev_source)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(Json(
        rows.iter().map(dev_portal_user_from_row).collect::<Vec<_>>(),
    ))
}

pub async fn create_dev_portal_client_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path(client_id): Path<String>,
    Json(req): Json<DevPortalCreateUserRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let _row_id = require_bound_client_session(&session, &client_id).await?;

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::Validation("invalid email".to_string()));
    }
    if req.password.len() < 10 {
        return Err(AppError::Validation(
            "password must be at least 10 characters".to_string(),
        ));
    }

    let email_verified = req.email_verified.unwrap_or(true);
    let registration_source = dev_portal_registration_source(&client_id);
    let id = Uuid::new_v4();
    let password_hash = hash_password(&req.password).map_err(AppError::Internal)?;

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, is_active, is_locked, email_verified, registration_source)
         VALUES ($1, $2, $3, true, false, $4, $5)",
    )
    .bind(id)
    .bind(session.tenant_id)
    .bind(&email)
    .bind(email_verified)
    .bind(&registration_source)
    .execute(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO credentials (user_id, tenant_id, password_hash) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(session.tenant_id)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.user_create",
        Some(&id.to_string()),
        Some(serde_json::json!({
            "email": email,
            "client_id": client_id,
            "key_id": session.key_id,
        })),
    )
    .await;

    Ok(Json(serde_json::json!({
        "id": id,
        "tenant_id": session.tenant_id,
        "email": email,
        "email_verified": email_verified,
    })))
}

pub async fn delete_dev_portal_client_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<DevPortalSession>,
    Path((client_id, user_id)): Path<(String, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let _row_id = require_bound_client_session(&session, &client_id).await?;
    let dev_source = dev_portal_registration_source(&client_id);

    let n = sqlx::query(
        "DELETE FROM users WHERE id = $1 AND tenant_id = $2 AND registration_source IN ($3, $4)",
    )
    .bind(user_id)
    .bind(session.tenant_id)
    .bind(&client_id)
    .bind(&dev_source)
    .execute(&state.pool)
    .await?
    .rows_affected();

    if n == 0 {
        return Err(AppError::NotFound);
    }

    insert_audit_log(
        &state.pool,
        session.tenant_id,
        None,
        "dev_portal.user_delete",
        Some(&user_id.to_string()),
        Some(serde_json::json!({ "client_id": client_id, "key_id": session.key_id })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}
