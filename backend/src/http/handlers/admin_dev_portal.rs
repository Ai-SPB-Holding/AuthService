//! Admin API for dev portal access keys.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
};
use rand::{Rng, distributions::Alphanumeric};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::http::handlers::admin_portal::insert_audit_log;
use crate::security::jwt::AccessClaims;
use crate::security::password::{hash_password, verify_password};
use crate::services::{app_state::AppState, errors::AppError};

#[derive(Debug, Deserialize)]
pub struct CreateDevPortalKeyRequest {
    pub label: Option<String>,
    /// Link to existing OAuth client by public `client_id`.
    pub client_id: Option<String>,
    /// Expected dashboard URL segment when client does not exist yet.
    pub preset_client_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize)]
pub struct DevPortalKeyRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub key_prefix: String,
    pub label: Option<String>,
    pub client_row_id: Option<Uuid>,
    pub client_id: Option<String>,
    pub preset_client_id: Option<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub status: String,
}

fn generate_dev_portal_key_plaintext() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
}

fn normalize_preset_client_id(v: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() < 6 || s.len() > 12 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::Validation(
            "preset_client_id must be 6..12 base62 chars".to_string(),
        ));
    }
    Ok(Some(s.to_string()))
}

fn dev_portal_dashboard_url(base: &str, segment: &str, key: &str) -> String {
    format!(
        "{}/dashboard/{}?key={}",
        base.trim_end_matches('/'),
        segment,
        key
    )
}

pub(crate) async fn insert_dev_portal_key(
    state: &AppState,
    tenant_id: Uuid,
    created_by: Option<Uuid>,
    label: Option<String>,
    client_row_id: Option<Uuid>,
    preset_client_id: Option<String>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(Uuid, String, String), AppError> {
    let plaintext = generate_dev_portal_key_plaintext();
    let prefix: String = plaintext.chars().take(8).collect();
    let key_hash = hash_password(&plaintext).map_err(AppError::Internal)?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO client_dev_portal_keys
            (id, tenant_id, key_hash, key_prefix, client_row_id, preset_client_id, label, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&key_hash)
    .bind(&prefix)
    .bind(client_row_id)
    .bind(&preset_client_id)
    .bind(label.as_deref())
    .bind(created_by)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;
    Ok((id, plaintext, prefix))
}

async fn resolve_client_row(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    public_client_id: &str,
) -> Result<(Uuid, String), AppError> {
    let row = sqlx::query("SELECT id, client_id FROM clients WHERE tenant_id = $1 AND client_id = $2")
        .bind(tenant_id)
        .bind(public_client_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok((row.get("id"), row.get("client_id")))
}

pub async fn create_dev_portal_key(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Json(req): Json<CreateDevPortalKeyRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !state.config.auth.dev_portal_enabled {
        return Err(AppError::Validation(
            "dev portal is disabled (AUTH__DEV_PORTAL_ENABLED)".to_string(),
        ));
    }
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let tenant_id = req.tenant_id.unwrap_or(actor_tenant);
    if !global && tenant_id != actor_tenant {
        return Err(AppError::Forbidden);
    }
    let preset = normalize_preset_client_id(req.preset_client_id.as_deref())?;
    let actor = Uuid::parse_str(&claims.sub).ok();

    let (client_row_id, url_segment) = if let Some(cid) = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (row_id, public_id) = resolve_client_row(&state.pool, tenant_id, cid).await?;
        (Some(row_id), public_id)
    } else {
        (None, preset.clone().unwrap_or_else(|| "setup".to_string()))
    };

    if let (Some(p), Some(row)) = (&preset, &client_row_id) {
        let public: String =
            sqlx::query_scalar("SELECT client_id FROM clients WHERE id = $1")
                .bind(row)
                .fetch_one(&state.pool)
                .await?;
        if public != *p {
            return Err(AppError::Validation(
                "preset_client_id must match linked client_id".to_string(),
            ));
        }
    }

    let (id, plaintext, prefix) = insert_dev_portal_key(
        &state,
        tenant_id,
        actor,
        req.label.clone(),
        client_row_id,
        preset,
        req.expires_at,
    )
    .await?;

    insert_audit_log(
        &state.pool,
        tenant_id,
        actor,
        "dev_portal.key_create",
        Some(&id.to_string()),
        Some(serde_json::json!({ "key_prefix": prefix, "client_row_id": client_row_id })),
    )
    .await;

    let base = state
        .config
        .auth
        .dev_portal_base_url()
        .unwrap_or_else(|| "https://dauth.ai-spbholding.ru".to_string());
    let dashboard_url = dev_portal_dashboard_url(&base, &url_segment, &plaintext);

    Ok(Json(serde_json::json!({
        "id": id,
        "key_prefix": prefix,
        "key": plaintext,
        "dashboard_url": dashboard_url,
        "message": "Store the key securely; it is not shown again."
    })))
}

pub async fn create_dev_portal_key_for_client(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(client_row_id): Path<Uuid>,
    body: Option<Json<CreateDevPortalKeyRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let req = body.map(|j| j.0).unwrap_or(CreateDevPortalKeyRequest {
        label: None,
        client_id: None,
        preset_client_id: None,
        tenant_id: None,
        expires_at: None,
    });
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let row = if global {
        sqlx::query("SELECT tenant_id, client_id FROM clients WHERE id = $1")
            .bind(client_row_id)
            .fetch_optional(&state.pool)
            .await?
    } else {
        sqlx::query("SELECT tenant_id, client_id FROM clients WHERE id = $1 AND tenant_id = $2")
            .bind(client_row_id)
            .bind(actor_tenant)
            .fetch_optional(&state.pool)
            .await?
    };
    let Some(row) = row else {
        return Err(AppError::NotFound);
    };
    let tenant_id: Uuid = row.get("tenant_id");
    let public_id: String = row.get("client_id");
    let mut inner = req;
    inner.client_id = Some(public_id.clone());
    inner.tenant_id = Some(tenant_id);
    create_dev_portal_key(State(state), Extension(claims), Json(inner)).await
}

pub async fn list_dev_portal_keys(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<Vec<DevPortalKeyRow>>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);

    let rows = if global {
        sqlx::query(
            "SELECT k.id, k.tenant_id, k.key_prefix, k.label, k.client_row_id, k.preset_client_id,
                    k.expires_at, k.revoked_at, k.last_used_at, k.created_at, c.client_id
             FROM client_dev_portal_keys k
             LEFT JOIN clients c ON c.id = k.client_row_id
             ORDER BY k.created_at DESC",
        )
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(
            "SELECT k.id, k.tenant_id, k.key_prefix, k.label, k.client_row_id, k.preset_client_id,
                    k.expires_at, k.revoked_at, k.last_used_at, k.created_at, c.client_id
             FROM client_dev_portal_keys k
             LEFT JOIN clients c ON c.id = k.client_row_id
             WHERE k.tenant_id = $1
             ORDER BY k.created_at DESC",
        )
        .bind(tenant_id)
        .fetch_all(&state.pool)
        .await?
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let revoked = r
            .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("revoked_at")
            .ok()
            .flatten()
            .is_some();
        let expired = r
            .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("expires_at")
            .ok()
            .flatten()
            .is_some_and(|e| e < chrono::Utc::now());
        let status = if revoked {
            "revoked"
        } else if expired {
            "expired"
        } else {
            "active"
        };
        out.push(DevPortalKeyRow {
            id: r.get("id"),
            tenant_id: r.get("tenant_id"),
            key_prefix: r.get("key_prefix"),
            label: r.try_get("label").ok().flatten(),
            client_row_id: r.try_get("client_row_id").ok().flatten(),
            client_id: r.try_get("client_id").ok().flatten(),
            preset_client_id: r.try_get("preset_client_id").ok().flatten(),
            expires_at: r.try_get("expires_at").ok().flatten(),
            revoked_at: r.try_get("revoked_at").ok().flatten(),
            last_used_at: r.try_get("last_used_at").ok().flatten(),
            created_at: r.get("created_at"),
            status: status.to_string(),
        });
    }
    Ok(Json(out))
}

async fn key_in_tenant(
    pool: &sqlx::PgPool,
    key_id: Uuid,
    tenant_id: Uuid,
    global: bool,
) -> Result<bool, AppError> {
    let ok: bool = if global {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM client_dev_portal_keys WHERE id = $1)")
            .bind(key_id)
            .fetch_one(pool)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM client_dev_portal_keys WHERE id = $1 AND tenant_id = $2)",
        )
        .bind(key_id)
        .bind(tenant_id)
        .fetch_one(pool)
        .await?
    };
    Ok(ok)
}

pub async fn revoke_dev_portal_key(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    if !key_in_tenant(&state.pool, id, actor_tenant, global).await? {
        return Err(AppError::NotFound);
    }
    let actor = Uuid::parse_str(&claims.sub).ok();
    let tenant: Uuid = sqlx::query_scalar("SELECT tenant_id FROM client_dev_portal_keys WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
    sqlx::query(
        "UPDATE client_dev_portal_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&state.pool)
    .await?;
    insert_audit_log(
        &state.pool,
        tenant,
        actor,
        "dev_portal.key_revoke",
        Some(&id.to_string()),
        None,
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn delete_dev_portal_key(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    if !key_in_tenant(&state.pool, id, actor_tenant, global).await? {
        return Err(AppError::NotFound);
    }
    let tenant: Uuid = sqlx::query_scalar("SELECT tenant_id FROM client_dev_portal_keys WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
    let actor = Uuid::parse_str(&claims.sub).ok();
    sqlx::query("DELETE FROM client_dev_portal_keys WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    insert_audit_log(
        &state.pool,
        tenant,
        actor,
        "dev_portal.key_delete",
        Some(&id.to_string()),
        None,
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn lookup_dev_portal_key(
    pool: &sqlx::PgPool,
    plaintext: &str,
) -> Result<sqlx::postgres::PgRow, AppError> {
    let trimmed = plaintext.trim();
    if trimmed.len() < 12 {
        return Err(AppError::Unauthorized);
    }
    let prefix: String = trimmed.chars().take(8).collect();
    let candidates = sqlx::query(
        "SELECT id, tenant_id, key_hash, client_row_id, preset_client_id, revoked_at, expires_at
         FROM client_dev_portal_keys
         WHERE key_prefix = $1 AND revoked_at IS NULL",
    )
    .bind(&prefix)
    .fetch_all(pool)
    .await?;
    for row in candidates {
        if let Some(exp) = row
            .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("expires_at")
            .ok()
            .flatten()
        {
            if exp < chrono::Utc::now() {
                continue;
            }
        }
        let hash: String = row.get("key_hash");
        if verify_password(trimmed, &hash) {
            return Ok(row);
        }
    }
    Err(AppError::Unauthorized)
}
