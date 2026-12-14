//! OAuth clients listing, audit log, refresh-token sessions (admin API).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::security::jwt::AccessClaims;
use crate::services::{app_state::AppState, errors::AppError};

use sqlx::Error as SqlxError;

fn is_missing_relation(err: &SqlxError) -> bool {
    if err
        .as_database_error()
        .is_some_and(|e| e.code() == Some(std::borrow::Cow::Borrowed("42P01")))
    {
        return true;
    }
    let s = err.to_string();
    s.contains("does not exist")
}

pub fn mask_client_secret(secret: &str) -> String {
    if secret.len() <= 4 {
        "••••".to_string()
    } else {
        format!("••••••••{}", &secret[secret.len().saturating_sub(4)..])
    }
}

pub async fn insert_audit_log(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    actor_user_id: Option<Uuid>,
    action: &str,
    target: Option<&str>,
    details: Option<serde_json::Value>,
) {
    if let Err(e) = sqlx::query(
        "INSERT INTO audit_log (tenant_id, actor_user_id, action, target, details) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant_id)
    .bind(actor_user_id)
    .bind(action)
    .bind(target)
    .bind(details)
    .execute(pool)
    .await
    {
        tracing::warn!(error = %e, "audit_log insert failed; apply migration 0003");
    }
}

/// Columns shared by list, get, and export queries.
pub const CLIENT_SELECT_COLS: &str = "id, tenant_id, client_id, client_type, client_secret_argon2, redirect_uri,
                COALESCE(allowed_redirect_uris, '[]'::jsonb) AS allowed_redirect_uris,
                COALESCE(scopes, 'openid profile email') AS scopes,
                COALESCE(allow_user_registration, false) AS allow_user_registration,
                COALESCE(mfa_policy, 'off') AS mfa_policy,
                COALESCE(allow_client_totp_enrollment, true) AS allow_client_totp_enrollment,
                COALESCE(embedded_login_enabled, false) AS embedded_login_enabled,
                embedded_token_audience,
                COALESCE(embedded_parent_origins, '[]'::jsonb) AS embedded_parent_origins,
                COALESCE(embedded_protocol_v2, false) AS embedded_protocol_v2,
                embedded_ui_theme,
                COALESCE(token_endpoint_auth_method, 'none') AS token_endpoint_auth_method,
                COALESCE(grant_types, ARRAY['authorization_code','refresh_token','embedded_session']::text[]) AS grant_types,
                COALESCE(response_types, ARRAY['code']::text[]) AS response_types,
                COALESCE(require_pkce, true) AS require_pkce,
                COALESCE(pkce_methods, ARRAY['S256']::text[]) AS pkce_methods,
                COALESCE(post_logout_redirect_uris, '[]'::jsonb) AS post_logout_redirect_uris,
                COALESCE(embedded_flow_mode, 'code_exchange') AS embedded_flow_mode,
                client_jwks_uri,
                client_jwks,
                default_max_age_seconds,
                COALESCE(use_v2_endpoints_only, false) AS use_v2_endpoints_only,
                access_ttl_seconds,
                refresh_ttl_seconds,
                created_at";

#[derive(Debug, Serialize)]
pub struct ClientRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    pub client_type: String,
    pub client_secret_masked: String,
    pub redirect_uri: String,
    pub allowed_redirect_uris: serde_json::Value,
    pub scopes: String,
    pub allow_user_registration: bool,
    pub mfa_policy: String,
    pub allow_client_totp_enrollment: bool,
    pub embedded_login_enabled: bool,
    pub embedded_token_audience: Option<String>,
    pub embedded_parent_origins: serde_json::Value,
    /// When true, v2 `postMessage` envelope (see `docs/EMBEDDED_IFRAME_PROTOCOL.md`).
    pub embedded_protocol_v2: bool,
    pub embedded_ui_theme: Option<serde_json::Value>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub require_pkce: bool,
    pub pkce_methods: Vec<String>,
    pub post_logout_redirect_uris: serde_json::Value,
    pub embedded_flow_mode: String,
    pub client_jwks_uri: Option<String>,
    pub client_jwks: Option<serde_json::Value>,
    pub default_max_age_seconds: Option<i32>,
    pub use_v2_endpoints_only: bool,
    /// Override access JWT TTL (seconds); `None` = server default.
    pub access_ttl_seconds: Option<i32>,
    /// Override refresh token TTL (seconds); `None` = server default.
    pub refresh_ttl_seconds: Option<i32>,
    pub user_schema: Vec<serde_json::Value>,
    /// Tenants allowed to authorize against this client (includes home `tenant_id`).
    pub allowed_tenant_ids: Vec<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Portable OAuth client config for JSON export/import (no internal ids or secrets).
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ClientExportEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    pub client_id: String,
    pub client_type: String,
    #[serde(default)]
    pub redirect_urls: Vec<String>,
    pub scopes: String,
    pub allow_user_registration: bool,
    pub mfa_policy: String,
    pub allow_client_totp_enrollment: bool,
    pub embedded_login_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_token_audience: Option<String>,
    #[serde(default)]
    pub embedded_parent_origins: Vec<String>,
    pub embedded_protocol_v2: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_ui_theme: Option<serde_json::Value>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub require_pkce: bool,
    pub pkce_methods: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    pub embedded_flow_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_jwks: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_age_seconds: Option<i32>,
    pub use_v2_endpoints_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_ttl_seconds: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_ttl_seconds: Option<i32>,
    #[serde(default)]
    pub user_schema: Vec<super::admin::UserSchemaField>,
    /// Import only — never serialized on export.
    #[serde(default, skip_serializing)]
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientExportBundle {
    pub version: u32,
    pub exported_at: chrono::DateTime<chrono::Utc>,
    pub clients: Vec<ClientExportEntry>,
}

pub async fn list_clients(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<Vec<ClientRow>>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);

    let rows = if global {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients ORDER BY tenant_id, client_id"
        ))
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE tenant_id = $1 ORDER BY client_id"
        ))
        .bind(tenant_id)
        .fetch_all(&state.pool)
        .await?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(client_row_from_row(&state.pool, &row).await?);
    }
    Ok(Json(out))
}

/// Same columns as the list and single-client queries (`client_secret_argon2` for confidential masking).
pub(crate) async fn client_row_from_row(pool: &sqlx::PgPool, row: &PgRow) -> Result<ClientRow, AppError> {
    let id: Uuid = row.get("id");
    let secret_argon: Option<String> = row.try_get("client_secret_argon2").ok().flatten();
    let client_type: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    let schema_rows = sqlx::query(
        "SELECT field_name, field_type, is_auth, is_required
         FROM client_user_schema WHERE client_id = $1 ORDER BY field_name",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let mut user_schema = Vec::with_capacity(schema_rows.len());
    for r in schema_rows {
        user_schema.push(serde_json::json!({
            "field_name": r.get::<String, _>("field_name"),
            "field_type": r.get::<String, _>("field_type"),
            "is_auth": r.get::<bool, _>("is_auth"),
            "is_required": r.get::<bool, _>("is_required"),
        }));
    }
    let home_tenant: Uuid = row.get("tenant_id");
    let mut allowed_tenant_ids =
        crate::services::client_oauth::list_client_tenant_ids(pool, id)
            .await
            .unwrap_or_default();
    if !allowed_tenant_ids.contains(&home_tenant) {
        allowed_tenant_ids.insert(0, home_tenant);
    }
    Ok(ClientRow {
        id,
        tenant_id: home_tenant,
        client_id: row.get("client_id"),
        client_type: client_type.clone(),
        client_secret_masked: if client_type == "confidential" {
            match secret_argon.as_deref().filter(|s| !s.is_empty()) {
                Some(s) => mask_client_secret(s),
                None => "••••(stored as hash)".to_string(),
            }
        } else {
            "—".to_string()
        },
        redirect_uri: row.get("redirect_uri"),
        allowed_redirect_uris: row.get::<serde_json::Value, _>("allowed_redirect_uris"),
        scopes: row.get("scopes"),
        allow_user_registration: row.try_get("allow_user_registration").unwrap_or(false),
        mfa_policy: row
            .try_get::<String, _>("mfa_policy")
            .unwrap_or_else(|_| "off".to_string()),
        allow_client_totp_enrollment: row.try_get("allow_client_totp_enrollment").unwrap_or(true),
        embedded_login_enabled: row.try_get("embedded_login_enabled").unwrap_or(false),
        embedded_token_audience: row.try_get("embedded_token_audience").ok().flatten(),
        embedded_parent_origins: row
            .try_get::<serde_json::Value, _>("embedded_parent_origins")
            .unwrap_or_else(|_| serde_json::json!([])),
        embedded_protocol_v2: row.try_get("embedded_protocol_v2").unwrap_or(false),
        embedded_ui_theme: row.try_get("embedded_ui_theme").ok().flatten(),
        token_endpoint_auth_method: row
            .try_get::<String, _>("token_endpoint_auth_method")
            .unwrap_or_else(|_| "none".to_string()),
        grant_types: row
            .try_get::<Vec<String>, _>("grant_types")
            .unwrap_or_default(),
        response_types: row
            .try_get::<Vec<String>, _>("response_types")
            .unwrap_or_else(|_| vec!["code".to_string()]),
        require_pkce: row.try_get("require_pkce").unwrap_or(true),
        pkce_methods: row
            .try_get::<Vec<String>, _>("pkce_methods")
            .unwrap_or_else(|_| vec!["S256".to_string()]),
        post_logout_redirect_uris: row
            .try_get::<serde_json::Value, _>("post_logout_redirect_uris")
            .unwrap_or_else(|_| serde_json::json!([])),
        embedded_flow_mode: row
            .try_get::<String, _>("embedded_flow_mode")
            .unwrap_or_else(|_| "code_exchange".to_string()),
        client_jwks_uri: row.try_get("client_jwks_uri").ok().flatten(),
        client_jwks: row.try_get("client_jwks").ok().flatten(),
        default_max_age_seconds: row.try_get("default_max_age_seconds").ok().flatten(),
        use_v2_endpoints_only: row.try_get("use_v2_endpoints_only").unwrap_or(false),
        access_ttl_seconds: row.try_get("access_ttl_seconds").ok().flatten(),
        refresh_ttl_seconds: row.try_get("refresh_ttl_seconds").ok().flatten(),
        user_schema,
        allowed_tenant_ids,
        created_at: row.get("created_at"),
    })
}

pub async fn fetch_user_schema_fields(
    pool: &sqlx::PgPool,
    client_row_id: Uuid,
) -> Result<Vec<super::admin::UserSchemaField>, AppError> {
    let schema_rows = sqlx::query(
        "SELECT field_name, field_type, is_auth, is_required
         FROM client_user_schema WHERE client_id = $1 ORDER BY field_name",
    )
    .bind(client_row_id)
    .fetch_all(pool)
    .await?;
    Ok(schema_rows
        .into_iter()
        .map(|r| super::admin::UserSchemaField {
            field_name: r.get("field_name"),
            field_type: r.get("field_type"),
            is_auth: r.get("is_auth"),
            is_required: r.get("is_required"),
        })
        .collect())
}

pub fn client_export_from_row(row: &PgRow, user_schema: Vec<super::admin::UserSchemaField>) -> ClientExportEntry {
    let allowed: serde_json::Value = row
        .try_get("allowed_redirect_uris")
        .unwrap_or_else(|_| serde_json::json!([]));
    let redirect_urls: Vec<String> = serde_json::from_value(allowed).unwrap_or_default();
    let emb_origins: serde_json::Value = row
        .try_get("embedded_parent_origins")
        .unwrap_or_else(|_| serde_json::json!([]));
    let embedded_parent_origins: Vec<String> =
        serde_json::from_value(emb_origins).unwrap_or_default();
    let post_logout: serde_json::Value = row
        .try_get("post_logout_redirect_uris")
        .unwrap_or_else(|_| serde_json::json!([]));
    let post_logout_redirect_uris: Vec<String> =
        serde_json::from_value(post_logout).unwrap_or_default();

    ClientExportEntry {
        tenant_id: None,
        client_id: row.get("client_id"),
        client_type: row
            .try_get::<String, _>("client_type")
            .unwrap_or_else(|_| "public".to_string()),
        redirect_urls,
        scopes: row
            .try_get::<String, _>("scopes")
            .unwrap_or_else(|_| "openid profile email".to_string()),
        allow_user_registration: row.try_get("allow_user_registration").unwrap_or(false),
        mfa_policy: row
            .try_get::<String, _>("mfa_policy")
            .unwrap_or_else(|_| "off".to_string()),
        allow_client_totp_enrollment: row.try_get("allow_client_totp_enrollment").unwrap_or(true),
        embedded_login_enabled: row.try_get("embedded_login_enabled").unwrap_or(false),
        embedded_token_audience: row.try_get("embedded_token_audience").ok().flatten(),
        embedded_parent_origins,
        embedded_protocol_v2: row.try_get("embedded_protocol_v2").unwrap_or(false),
        embedded_ui_theme: row.try_get("embedded_ui_theme").ok().flatten(),
        token_endpoint_auth_method: row
            .try_get::<String, _>("token_endpoint_auth_method")
            .unwrap_or_else(|_| "none".to_string()),
        grant_types: row
            .try_get::<Vec<String>, _>("grant_types")
            .unwrap_or_default(),
        response_types: row
            .try_get::<Vec<String>, _>("response_types")
            .unwrap_or_else(|_| vec!["code".to_string()]),
        require_pkce: row.try_get("require_pkce").unwrap_or(true),
        pkce_methods: row
            .try_get::<Vec<String>, _>("pkce_methods")
            .unwrap_or_else(|_| vec!["S256".to_string()]),
        post_logout_redirect_uris,
        embedded_flow_mode: row
            .try_get::<String, _>("embedded_flow_mode")
            .unwrap_or_else(|_| "code_exchange".to_string()),
        client_jwks_uri: row.try_get("client_jwks_uri").ok().flatten(),
        client_jwks: row.try_get("client_jwks").ok().flatten(),
        default_max_age_seconds: row.try_get("default_max_age_seconds").ok().flatten(),
        use_v2_endpoints_only: row.try_get("use_v2_endpoints_only").unwrap_or(false),
        access_ttl_seconds: row.try_get("access_ttl_seconds").ok().flatten(),
        refresh_ttl_seconds: row.try_get("refresh_ttl_seconds").ok().flatten(),
        user_schema,
        client_secret: None,
    }
}

pub async fn get_client(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<ClientRow>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let row = if global {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1 AND tenant_id = $2"
        ))
        .bind(id)
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await?
    };
    let Some(row) = row else {
        return Err(AppError::NotFound);
    };
    Ok(Json(client_row_from_row(&state.pool, &row).await?))
}

#[derive(Debug, Deserialize, Default)]
pub struct ListAuditQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct AuditListItem {
    pub id: String,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub source: String,
    pub action: String,
    pub user_id: Option<Uuid>,
    pub success: Option<bool>,
    pub target: Option<String>,
    pub details: Option<serde_json::Value>,
}

pub async fn list_audit_logs(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Query(q): Query<ListAuditQuery>,
) -> Result<Json<Vec<AuditListItem>>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);

    let mut items: Vec<AuditListItem> = Vec::new();

    let audit_q = if global {
        sqlx::query(
            "SELECT id, actor_user_id, action, target, details, created_at
         FROM audit_log ORDER BY created_at DESC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query(
            "SELECT id, actor_user_id, action, target, details, created_at
         FROM audit_log WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(tenant_id)
        .bind(limit)
        .fetch_all(&state.pool)
        .await
    };

    match audit_q {
        Ok(rows) => {
            for row in rows {
                let id: Uuid = row.get("id");
                items.push(AuditListItem {
                    id: id.to_string(),
                    occurred_at: row.get("created_at"),
                    source: "admin".to_string(),
                    action: row.get::<String, _>("action"),
                    user_id: row.get("actor_user_id"),
                    success: None,
                    target: row.get("target"),
                    details: row.get("details"),
                });
            }
        }
        Err(e) if is_missing_relation(&e) => {}
        Err(e) => return Err(e.into()),
    }

    let ae_limit = (limit * 2).min(200);
    let ae_rows = if global {
        sqlx::query(
            "SELECT id, user_id, success, event_kind, created_at
         FROM auth_events ORDER BY created_at DESC LIMIT $1",
        )
        .bind(ae_limit)
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query(
            "SELECT id, user_id, success, event_kind, created_at
         FROM auth_events WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(tenant_id)
        .bind(ae_limit)
        .fetch_all(&state.pool)
        .await
    };
    match ae_rows {
        Ok(rows) => {
            for row in rows {
                let id: Uuid = row.get("id");
                let success: bool = row.get("success");
                let kind: String = row.get("event_kind");
                items.push(AuditListItem {
                    id: format!("ae-{id}"),
                    occurred_at: row.get("created_at"),
                    source: "auth".to_string(),
                    action: kind,
                    user_id: row.get("user_id"),
                    success: Some(success),
                    target: None,
                    details: None,
                });
            }
        }
        Err(e) if is_missing_relation(&e) => {}
        Err(e) => return Err(e.into()),
    }

    items.sort_by_key(|b| std::cmp::Reverse(b.occurred_at));
    items.truncate(limit as usize);
    Ok(Json(items))
}

#[derive(Debug, Serialize)]
pub struct SessionRow {
    /// Latest refresh row id in the family (used for revoke).
    pub id: Uuid,
    pub token_family_id: Uuid,
    pub user_id: Uuid,
    pub user_email: Option<String>,
    /// First sign-in time in this refresh chain.
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub revoked: bool,
    pub is_active: bool,
    pub rotation_count: i64,
}

const LIST_SESSIONS_BY_FAMILY: &str = r#"SELECT *
FROM (
  SELECT DISTINCT ON (COALESCE(rt.token_family_id, rt.id))
    COALESCE(rt.token_family_id, rt.id) AS token_family_id,
    rt.id,
    rt.user_id,
    rt.expires_at,
    rt.revoked,
    rt.session_status,
    (
      SELECT MIN(r2.created_at)
      FROM refresh_tokens r2
      WHERE r2.tenant_id = rt.tenant_id
        AND COALESCE(r2.token_family_id, r2.id) = COALESCE(rt.token_family_id, rt.id)
    ) AS created_at,
    (
      SELECT COUNT(*)::bigint
      FROM refresh_tokens r2
      WHERE r2.tenant_id = rt.tenant_id
        AND COALESCE(r2.token_family_id, r2.id) = COALESCE(rt.token_family_id, rt.id)
    ) AS rotation_count,
    u.email AS user_email
  FROM refresh_tokens rt
  LEFT JOIN users u ON u.id = rt.user_id AND u.tenant_id = rt.tenant_id
  {tenant_filter}
  ORDER BY COALESCE(rt.token_family_id, rt.id), rt.created_at DESC
) families
ORDER BY created_at DESC
LIMIT 300"#;

pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<Vec<SessionRow>>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);

    let sql = if global {
        LIST_SESSIONS_BY_FAMILY.replace("{tenant_filter}", "")
    } else {
        LIST_SESSIONS_BY_FAMILY.replace("{tenant_filter}", "WHERE rt.tenant_id = $1")
    };

    let rows = if global {
        sqlx::query(&sql).fetch_all(&state.pool).await?
    } else {
        sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(&state.pool)
            .await?
    };

    let now = chrono::Utc::now();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let expires_at: chrono::DateTime<chrono::Utc> = row.get("expires_at");
        let revoked: bool = row.get("revoked");
        let session_status: String = row
            .try_get::<String, _>("session_status")
            .unwrap_or_else(|_| "active".to_string());
        let is_active = !revoked && session_status == "active" && expires_at > now;
        let rotation_count: i64 = row.try_get("rotation_count").unwrap_or(1);
        out.push(SessionRow {
            id: row.get("id"),
            token_family_id: row.get("token_family_id"),
            user_id: row.get("user_id"),
            user_email: row.get("user_email"),
            created_at: row.get("created_at"),
            expires_at,
            revoked,
            is_active,
            rotation_count,
        });
    }
    Ok(Json(out))
}

pub async fn revoke_session(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let actor = Uuid::parse_str(&claims.sub).ok();

    let row = sqlx::query(
        "SELECT tenant_id, COALESCE(token_family_id, id) AS family_id FROM refresh_tokens WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Err(AppError::NotFound);
    };
    let token_tenant: Uuid = row.get("tenant_id");
    let family_id: Uuid = row.get("family_id");
    if !global && token_tenant != actor_tenant {
        return Err(AppError::NotFound);
    }

    state
        .auth
        .revoke_refresh_family_result(token_tenant, family_id)
        .await?;

    insert_audit_log(
        &state.pool,
        token_tenant,
        actor,
        "session.revoke",
        Some(&family_id.to_string()),
        None,
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}
