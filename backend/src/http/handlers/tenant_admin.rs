//! Auth admin endpoints for tenant groups and managers.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::http::handlers::admin::{actor_tenant, actor_user_id};
use crate::http::handlers::admin_portal::insert_audit_log;
use crate::http::handlers::admin_scope;
use crate::security::jwt::AccessClaims;
use crate::services::app_state::AppState;
use crate::services::errors::AppError;
use crate::services::tenant_user_admin;
use crate::services::tenant_user_profile::{default_user_profile_schema_json, validate_schema_update};

#[derive(Debug, Serialize)]
pub struct TenantRow {
    pub id: Uuid,
    pub name: String,
    pub corporate_mail_domain: Option<String>,
    pub user_profile_schema: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub manager_count: i64,
    pub client_count: i64,
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantRequest {
    pub name: String,
    #[serde(default)]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub corporate_mail_domain: Option<String>,
    #[serde(default)]
    pub user_profile_schema: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTenantRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub corporate_mail_domain: Option<String>,
    #[serde(default)]
    pub user_profile_schema: Option<serde_json::Value>,
}

pub async fn list_tenants(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<Vec<TenantRow>>, AppError> {
    let _ = actor_tenant(&claims)?;
    let rows = sqlx::query(
        "SELECT t.id, t.name, t.corporate_mail_domain, t.user_profile_schema, t.created_at,
                (SELECT COUNT(*) FROM tenant_managers tm WHERE tm.tenant_id = t.id) AS manager_count,
                (SELECT COUNT(DISTINCT c.id) FROM clients c
                 WHERE c.tenant_id = t.id
                    OR EXISTS (SELECT 1 FROM client_tenants ct WHERE ct.client_row_id = c.id AND ct.tenant_id = t.id)
                ) AS client_count
         FROM tenants t
         ORDER BY t.created_at DESC
         LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(
        rows.iter()
            .map(|r| TenantRow {
                id: r.get("id"),
                name: r.get("name"),
                corporate_mail_domain: r.get("corporate_mail_domain"),
                user_profile_schema: r.get("user_profile_schema"),
                created_at: r.get("created_at"),
                manager_count: r.get("manager_count"),
                client_count: r.get("client_count"),
            })
            .collect(),
    ))
}

pub async fn create_tenant(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Json(req): Json<CreateTenantRequest>,
) -> Result<Json<TenantRow>, AppError> {
    let actor = actor_user_id(&claims);
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("tenant name is required".to_string()));
    }
    let domain = req
        .corporate_mail_domain
        .as_ref()
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty());
    let schema_json = if let Some(raw) = req.user_profile_schema.as_ref() {
        serde_json::to_value(validate_schema_update(raw)?).map_err(|e| AppError::Internal(e.to_string()))?
    } else {
        default_user_profile_schema_json()
    };

    let id = if let Some(id) = req.id {
        sqlx::query(
            "INSERT INTO tenants (id, name, created_by, corporate_mail_domain, user_profile_schema) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(name)
        .bind(actor)
        .bind(&domain)
        .bind(&schema_json)
        .execute(&state.pool)
        .await?;
        id
    } else {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, name, created_by, corporate_mail_domain, user_profile_schema) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(name)
        .bind(actor)
        .bind(&domain)
        .bind(&schema_json)
        .execute(&state.pool)
        .await?;
        id
    };

    insert_audit_log(
        &state.pool,
        id,
        actor,
        "tenant.create",
        Some(&id.to_string()),
        Some(serde_json::json!({ "name": name })),
    )
    .await;

    let row = sqlx::query(
        "SELECT t.id, t.name, t.corporate_mail_domain, t.user_profile_schema, t.created_at,
                (SELECT COUNT(*) FROM tenant_managers tm WHERE tm.tenant_id = t.id) AS manager_count,
                (SELECT COUNT(DISTINCT c.id) FROM clients c
                 WHERE c.tenant_id = t.id
                    OR EXISTS (SELECT 1 FROM client_tenants ct WHERE ct.client_row_id = c.id AND ct.tenant_id = t.id)
                ) AS client_count
         FROM tenants t WHERE t.id = $1",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(TenantRow {
        id: row.get("id"),
        name: row.get("name"),
        corporate_mail_domain: row.get("corporate_mail_domain"),
        user_profile_schema: row.get("user_profile_schema"),
        created_at: row.get("created_at"),
        manager_count: row.get("manager_count"),
        client_count: row.get("client_count"),
    }))
}

pub async fn update_tenant(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(tenant_id): Path<Uuid>,
    Json(req): Json<UpdateTenantRequest>,
) -> Result<Json<TenantRow>, AppError> {
    let actor = actor_user_id(&claims);
    tenant_user_admin::ensure_tenant_exists(&state.pool, tenant_id).await?;

    if req.name.is_none() && req.corporate_mail_domain.is_none() && req.user_profile_schema.is_none() {
        return Err(AppError::Validation("no fields to update".to_string()));
    }

    if let Some(ref name) = req.name {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Validation("tenant name is required".to_string()));
        }
        sqlx::query("UPDATE tenants SET name = $2 WHERE id = $1")
            .bind(tenant_id)
            .bind(name)
            .execute(&state.pool)
            .await?;
    }

    if let Some(ref domain) = req.corporate_mail_domain {
        let domain = domain.trim().to_lowercase();
        let stored: Option<String> = if domain.is_empty() {
            None
        } else {
            Some(domain)
        };
        sqlx::query("UPDATE tenants SET corporate_mail_domain = $2 WHERE id = $1")
            .bind(tenant_id)
            .bind(stored)
            .execute(&state.pool)
            .await?;
    }

    if let Some(ref raw) = req.user_profile_schema {
        let schema_json =
            serde_json::to_value(validate_schema_update(raw)?).map_err(|e| AppError::Internal(e.to_string()))?;
        sqlx::query("UPDATE tenants SET user_profile_schema = $2 WHERE id = $1")
            .bind(tenant_id)
            .bind(schema_json)
            .execute(&state.pool)
            .await?;
    }

    insert_audit_log(
        &state.pool,
        tenant_id,
        actor,
        "tenant.update",
        Some(&tenant_id.to_string()),
        Some(serde_json::json!({
            "name": req.name,
            "corporate_mail_domain": req.corporate_mail_domain,
            "user_profile_schema": req.user_profile_schema,
        })),
    )
    .await;

    let row = sqlx::query(
        "SELECT t.id, t.name, t.corporate_mail_domain, t.user_profile_schema, t.created_at,
                (SELECT COUNT(*) FROM tenant_managers tm WHERE tm.tenant_id = t.id) AS manager_count,
                (SELECT COUNT(DISTINCT c.id) FROM clients c
                 WHERE c.tenant_id = t.id
                    OR EXISTS (SELECT 1 FROM client_tenants ct WHERE ct.client_row_id = c.id AND ct.tenant_id = t.id)
                ) AS client_count
         FROM tenants t WHERE t.id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(TenantRow {
        id: row.get("id"),
        name: row.get("name"),
        corporate_mail_domain: row.get("corporate_mail_domain"),
        user_profile_schema: row.get("user_profile_schema"),
        created_at: row.get("created_at"),
        manager_count: row.get("manager_count"),
        client_count: row.get("client_count"),
    }))
}

#[derive(Debug, Deserialize)]
pub struct SetTenantManagersRequest {
    pub user_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct TenantManagerRow {
    pub user_id: Uuid,
    pub email: String,
    pub created_at: DateTime<Utc>,
}

pub async fn set_tenant_managers(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(tenant_id): Path<Uuid>,
    Json(req): Json<SetTenantManagersRequest>,
) -> Result<Json<Vec<TenantManagerRow>>, AppError> {
    let actor = actor_user_id(&claims);
    tenant_user_admin::ensure_tenant_exists(&state.pool, tenant_id).await?;

    for user_id in &req.user_ids {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2)",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await?;
        if !ok {
            return Err(AppError::Validation(format!(
                "user {user_id} not found in tenant"
            )));
        }
    }

    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM tenant_managers WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    for user_id in &req.user_ids {
        sqlx::query(
            "INSERT INTO tenant_managers (tenant_id, user_id) VALUES ($1, $2)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    insert_audit_log(
        &state.pool,
        tenant_id,
        actor,
        "tenant.managers_set",
        Some(&tenant_id.to_string()),
        Some(serde_json::json!({ "user_ids": req.user_ids })),
    )
    .await;

    list_tenant_managers_inner(&state, tenant_id).await
}

pub async fn list_tenant_managers(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Vec<TenantManagerRow>>, AppError> {
    let _ = actor_tenant(&claims)?;
    tenant_user_admin::ensure_tenant_exists(&state.pool, tenant_id).await?;
    list_tenant_managers_inner(&state, tenant_id).await
}

async fn list_tenant_managers_inner(
    state: &AppState,
    tenant_id: Uuid,
) -> Result<Json<Vec<TenantManagerRow>>, AppError> {
    let rows = sqlx::query(
        "SELECT tm.user_id, u.email, tm.created_at
         FROM tenant_managers tm
         INNER JOIN users u ON u.id = tm.user_id AND u.tenant_id = tm.tenant_id
         WHERE tm.tenant_id = $1
         ORDER BY u.email",
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(
        rows.iter()
            .map(|r| TenantManagerRow {
                user_id: r.get("user_id"),
                email: r.get("email"),
                created_at: r.get("created_at"),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct AssignUserRolesRequest {
    pub role_ids: Vec<Uuid>,
}

pub async fn assign_user_roles(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<AssignUserRolesRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let actor_tid = actor_tenant(&claims)?;
    let global = admin_scope::is_deployment_global_admin(&state.config, &claims);
    let actor = actor_user_id(&claims);

    let user_tenant: Uuid = if global {
        sqlx::query_scalar("SELECT tenant_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::NotFound)?
    } else {
        actor_tid
    };
    if !global && user_tenant != actor_tid {
        return Err(AppError::Forbidden);
    }

    let tm_actor = tenant_user_admin::TenantUserActor::TenantManager {
        tenant_id: user_tenant,
        user_id: actor.unwrap_or(user_id),
    };
    // Admin assigns roles for any user in tenant (no registration_source filter).
    tenant_user_admin::set_user_roles(
        &state.pool,
        &tm_actor,
        user_id,
        &req.role_ids,
    )
    .await?;

    insert_audit_log(
        &state.pool,
        user_tenant,
        actor,
        "admin.user_roles",
        Some(&user_id.to_string()),
        Some(serde_json::json!({ "role_ids": req.role_ids })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct AssignRolePermissionsRequest {
    pub permission_ids: Vec<Uuid>,
}

pub async fn assign_role_permissions(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(role_id): Path<Uuid>,
    Json(req): Json<AssignRolePermissionsRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let actor_tid = actor_tenant(&claims)?;
    let global = admin_scope::is_deployment_global_admin(&state.config, &claims);
    let actor = actor_user_id(&claims);

    let role_tenant: Uuid = if global {
        sqlx::query_scalar("SELECT tenant_id FROM roles WHERE id = $1")
            .bind(role_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::NotFound)?
    } else {
        let tid: Uuid = sqlx::query_scalar(
            "SELECT tenant_id FROM roles WHERE id = $1 AND tenant_id = $2",
        )
        .bind(role_id)
        .bind(actor_tid)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
        tid
    };

    for perm_id in &req.permission_ids {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM permissions WHERE id = $1 AND tenant_id = $2)",
        )
        .bind(perm_id)
        .bind(role_tenant)
        .fetch_one(&state.pool)
        .await?;
        if !ok {
            return Err(AppError::Validation(format!(
                "permission {perm_id} not found in tenant"
            )));
        }
    }

    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2")
        .bind(role_tenant)
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
    for perm_id in &req.permission_ids {
        sqlx::query(
            "INSERT INTO role_permissions (tenant_id, role_id, permission_id) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(role_tenant)
        .bind(role_id)
        .bind(perm_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    insert_audit_log(
        &state.pool,
        role_tenant,
        actor,
        "admin.role_permissions",
        Some(&role_id.to_string()),
        Some(serde_json::json!({ "permission_ids": req.permission_ids })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub fn tenant_manager_panel_url(state: &AppState) -> Option<String> {
    state.config.auth.tenant_manager_base_url()
}
