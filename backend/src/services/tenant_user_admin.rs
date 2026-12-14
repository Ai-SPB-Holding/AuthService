//! Shared tenant-scoped user CRUD for machine API and tenant manager panel.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::domain::registration_source;
use crate::http::handlers::admin_portal::insert_audit_log;
use crate::security::password::hash_password;
use crate::services::errors::AppError;

#[derive(Debug, Clone)]
pub enum TenantUserActor {
    OAuthClient {
        tenant_id: Uuid,
        public_client_id: String,
        audit_label: String,
    },
    TenantManager {
        tenant_id: Uuid,
        user_id: Uuid,
    },
}

impl TenantUserActor {
    pub fn tenant_id(&self) -> Uuid {
        match self {
            Self::OAuthClient { tenant_id, .. } | Self::TenantManager { tenant_id, .. } => {
                *tenant_id
            }
        }
    }

    fn registration_source_filter(&self) -> Option<&str> {
        match self {
            Self::OAuthClient {
                public_client_id, ..
            } => Some(public_client_id.as_str()),
            Self::TenantManager { .. } => None,
        }
    }

    fn audit_actor_user_id(&self) -> Option<Uuid> {
        match self {
            Self::OAuthClient { .. } => None,
            Self::TenantManager { user_id, .. } => Some(*user_id),
        }
    }

    fn audit_extra(&self) -> serde_json::Value {
        match self {
            Self::OAuthClient {
                public_client_id,
                audit_label,
                ..
            } => serde_json::json!({
                "client_id": public_client_id,
                "actor": audit_label,
            }),
            Self::TenantManager { user_id, .. } => {
                serde_json::json!({ "tenant_manager_user_id": user_id })
            }
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TenantUserRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub profile_data: serde_json::Value,
    pub is_active: bool,
    pub is_locked: bool,
    pub email_verified: bool,
    pub registration_source: String,
    pub created_at: DateTime<Utc>,
}

const USER_SELECT_COLS: &str = "id, tenant_id, email, profile_data, is_active, is_locked, email_verified, registration_source, created_at";

fn row_to_user(row: &sqlx::postgres::PgRow) -> TenantUserRow {
    TenantUserRow {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        email: row.get("email"),
        profile_data: row.get("profile_data"),
        is_active: row.get("is_active"),
        is_locked: row.get("is_locked"),
        email_verified: row.get("email_verified"),
        registration_source: row.get("registration_source"),
        created_at: row.get("created_at"),
    }
}

#[derive(Debug, Deserialize)]
pub struct ListTenantUsersQuery {
    pub q: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    200
}

pub async fn list_users(
    pool: &PgPool,
    actor: &TenantUserActor,
    q: &ListTenantUsersQuery,
) -> Result<Vec<TenantUserRow>, AppError> {
    let tenant_id = actor.tenant_id();
    let limit = q.limit.clamp(1, 500);
    let offset = q.offset.max(0);
    let needle = q
        .q
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let rows = match (actor.registration_source_filter(), needle.as_ref()) {
        (Some(client_id), Some(needle)) => {
            let pattern = format!("%{needle}%");
            sqlx::query(
                &format!(
                    "SELECT {USER_SELECT_COLS}
                 FROM users
                 WHERE tenant_id = $1 AND registration_source = $2 AND email ILIKE $3
                 ORDER BY created_at DESC
                 LIMIT $4 OFFSET $5"
                ),
            )
            .bind(tenant_id)
            .bind(client_id)
            .bind(pattern)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (Some(client_id), None) => {
            sqlx::query(
                &format!(
                    "SELECT {USER_SELECT_COLS}
                 FROM users
                 WHERE tenant_id = $1 AND registration_source = $2
                 ORDER BY created_at DESC
                 LIMIT $3 OFFSET $4"
                ),
            )
            .bind(tenant_id)
            .bind(client_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (None, Some(needle)) => {
            let pattern = format!("%{needle}%");
            sqlx::query(
                &format!(
                    "SELECT {USER_SELECT_COLS}
                 FROM users
                 WHERE tenant_id = $1 AND email ILIKE $2
                 ORDER BY created_at DESC
                 LIMIT $3 OFFSET $4"
                ),
            )
            .bind(tenant_id)
            .bind(pattern)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (None, None) => {
            sqlx::query(
                &format!(
                    "SELECT {USER_SELECT_COLS}
                 FROM users
                 WHERE tenant_id = $1
                 ORDER BY created_at DESC
                 LIMIT $2 OFFSET $3"
                ),
            )
            .bind(tenant_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
    };

    Ok(rows.iter().map(row_to_user).collect())
}

pub async fn get_user(
    pool: &PgPool,
    actor: &TenantUserActor,
    user_id: Uuid,
) -> Result<TenantUserRow, AppError> {
    let row = match actor.registration_source_filter() {
        Some(client_id) => {
            sqlx::query(
                &format!("SELECT {USER_SELECT_COLS} FROM users WHERE id = $1 AND tenant_id = $2 AND registration_source = $3"),
            )
            .bind(user_id)
            .bind(actor.tenant_id())
            .bind(client_id)
            .fetch_optional(pool)
            .await?
        }
        None => {
            sqlx::query(
                &format!("SELECT {USER_SELECT_COLS} FROM users WHERE id = $1 AND tenant_id = $2"),
            )
            .bind(user_id)
            .bind(actor.tenant_id())
            .fetch_optional(pool)
            .await?
        }
    };
    row.map(|r| row_to_user(&r))
        .ok_or(AppError::NotFound)
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantUserRequest {
    pub email: String,
    pub password: Option<String>,
    #[serde(default)]
    pub profile_data: Option<serde_json::Value>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
}

pub async fn create_user(
    pool: &PgPool,
    actor: &TenantUserActor,
    req: CreateTenantUserRequest,
) -> Result<TenantUserRow, AppError> {
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::Validation("invalid email".to_string()));
    }
    let password = req
        .password
        .as_deref()
        .ok_or_else(|| AppError::Validation("password is required".to_string()))?;
    if password.len() < 10 {
        return Err(AppError::Validation(
            "password must be at least 10 characters".to_string(),
        ));
    }

    let tenant_id = actor.tenant_id();
    let registration_source = match actor {
        TenantUserActor::OAuthClient {
            public_client_id, ..
        } => public_client_id.clone(),
        TenantUserActor::TenantManager { .. } => {
            registration_source::DEFAULT_DIRECT.to_string()
        }
    };
    let email_verified = req.email_verified.unwrap_or(true);
    let id = Uuid::new_v4();
    let password_hash = hash_password(password).map_err(AppError::Internal)?;
    let profile_data = req
        .profile_data
        .unwrap_or_else(|| serde_json::json!({}));

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, is_active, is_locked, email_verified, registration_source, profile_data)
         VALUES ($1, $2, $3, true, false, $4, $5, $6)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&email)
    .bind(email_verified)
    .bind(&registration_source)
    .bind(&profile_data)
    .execute(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO credentials (user_id, tenant_id, password_hash) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(tenant_id)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;

    if !req.role_ids.is_empty() {
        replace_user_roles_in_tx(&mut tx, tenant_id, id, &req.role_ids).await?;
    }

    tx.commit().await?;

    let mut audit_meta = actor.audit_extra();
    if let Some(obj) = audit_meta.as_object_mut() {
        obj.insert("email".into(), serde_json::json!(email));
    }
    insert_audit_log(
        pool,
        tenant_id,
        actor.audit_actor_user_id(),
        "service.user_create",
        Some(&id.to_string()),
        Some(audit_meta),
    )
    .await;

    get_user(pool, actor, id).await
}

#[derive(Debug, Deserialize)]
pub struct PatchTenantUserRequest {
    pub email: Option<String>,
    pub is_active: Option<bool>,
    pub is_locked: Option<bool>,
    pub email_verified: Option<bool>,
    pub password: Option<String>,
}

pub async fn patch_user(
    pool: &PgPool,
    actor: &TenantUserActor,
    user_id: Uuid,
    req: PatchTenantUserRequest,
) -> Result<TenantUserRow, AppError> {
    if req.email.is_none()
        && req.is_active.is_none()
        && req.is_locked.is_none()
        && req.email_verified.is_none()
        && req.password.is_none()
    {
        return Err(AppError::Validation("no fields to update".to_string()));
    }

    let _existing = get_user(pool, actor, user_id).await?;
    let tenant_id = actor.tenant_id();

    if let Some(ref email) = req.email {
        let email = email.trim().to_lowercase();
        if email.is_empty() || !email.contains('@') {
            return Err(AppError::Validation("invalid email".to_string()));
        }
        let n = match actor.registration_source_filter() {
            Some(client_id) => {
                sqlx::query(
                    "UPDATE users SET email = $3 WHERE id = $1 AND tenant_id = $2 AND registration_source = $4",
                )
                .bind(user_id)
                .bind(tenant_id)
                .bind(&email)
                .bind(client_id)
                .execute(pool)
                .await?
                .rows_affected()
            }
            None => {
                sqlx::query("UPDATE users SET email = $3 WHERE id = $1 AND tenant_id = $2")
                    .bind(user_id)
                    .bind(tenant_id)
                    .bind(&email)
                    .execute(pool)
                    .await?
                    .rows_affected()
            }
        };
        if n == 0 {
            return Err(AppError::NotFound);
        }
    }

    if req.is_active.is_some() || req.is_locked.is_some() || req.email_verified.is_some() {
        let is_active = req.is_active;
        let is_locked = req.is_locked;
        let email_verified = req.email_verified;
        let n = match actor.registration_source_filter() {
            Some(client_id) => {
                sqlx::query(
                    "UPDATE users SET
                        is_active = COALESCE($3, is_active),
                        is_locked = COALESCE($4, is_locked),
                        email_verified = COALESCE($5, email_verified)
                     WHERE id = $1 AND tenant_id = $2 AND registration_source = $6",
                )
                .bind(user_id)
                .bind(tenant_id)
                .bind(is_active)
                .bind(is_locked)
                .bind(email_verified)
                .bind(client_id)
                .execute(pool)
                .await?
                .rows_affected()
            }
            None => {
                sqlx::query(
                    "UPDATE users SET
                        is_active = COALESCE($3, is_active),
                        is_locked = COALESCE($4, is_locked),
                        email_verified = COALESCE($5, email_verified)
                     WHERE id = $1 AND tenant_id = $2",
                )
                .bind(user_id)
                .bind(tenant_id)
                .bind(is_active)
                .bind(is_locked)
                .bind(email_verified)
                .execute(pool)
                .await?
                .rows_affected()
            }
        };
        if n == 0 {
            return Err(AppError::NotFound);
        }
    }

    if let Some(ref password) = req.password {
        if password.len() < 10 {
            return Err(AppError::Validation(
                "password must be at least 10 characters".to_string(),
            ));
        }
        let password_hash = hash_password(password).map_err(AppError::Internal)?;
        sqlx::query(
            "UPDATE credentials SET password_hash = $3, updated_at = NOW()
             WHERE user_id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(password_hash)
        .execute(pool)
        .await?;
    }

    insert_audit_log(
        pool,
        tenant_id,
        actor.audit_actor_user_id(),
        "service.user_update",
        Some(&user_id.to_string()),
        Some(actor.audit_extra()),
    )
    .await;

    get_user(pool, actor, user_id).await
}

pub async fn delete_user(
    pool: &PgPool,
    actor: &TenantUserActor,
    user_id: Uuid,
) -> Result<(), AppError> {
    let tenant_id = actor.tenant_id();
    let n = match actor.registration_source_filter() {
        Some(client_id) => {
            sqlx::query(
                "DELETE FROM users WHERE id = $1 AND tenant_id = $2 AND registration_source = $3",
            )
            .bind(user_id)
            .bind(tenant_id)
            .bind(client_id)
            .execute(pool)
            .await?
            .rows_affected()
        }
        None => {
            sqlx::query("DELETE FROM users WHERE id = $1 AND tenant_id = $2")
                .bind(user_id)
                .bind(tenant_id)
                .execute(pool)
                .await?
                .rows_affected()
        }
    };
    if n == 0 {
        return Err(AppError::NotFound);
    }

    insert_audit_log(
        pool,
        tenant_id,
        actor.audit_actor_user_id(),
        "service.user_delete",
        Some(&user_id.to_string()),
        Some(actor.audit_extra()),
    )
    .await;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct SetUserRolesRequest {
    pub role_ids: Vec<Uuid>,
}

pub async fn set_user_roles(
    pool: &PgPool,
    actor: &TenantUserActor,
    user_id: Uuid,
    role_ids: &[Uuid],
) -> Result<(), AppError> {
    let _existing = get_user(pool, actor, user_id).await?;
    let tenant_id = actor.tenant_id();
    let mut tx = pool.begin().await?;
    replace_user_roles_in_tx(&mut tx, tenant_id, user_id, role_ids).await?;
    tx.commit().await?;

    let mut audit_meta = actor.audit_extra();
    if let Some(obj) = audit_meta.as_object_mut() {
        obj.insert("role_ids".into(), serde_json::json!(role_ids));
    }
    insert_audit_log(
        pool,
        tenant_id,
        actor.audit_actor_user_id(),
        "service.user_roles",
        Some(&user_id.to_string()),
        Some(audit_meta),
    )
    .await;
    Ok(())
}

async fn replace_user_roles_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_ids: &[Uuid],
) -> Result<(), AppError> {
    for role_id in role_ids {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1 AND tenant_id = $2)",
        )
        .bind(role_id)
        .bind(tenant_id)
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(AppError::Validation(format!(
                "role {role_id} not found in tenant"
            )));
        }
    }

    sqlx::query("DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;

    for role_id in role_ids {
        sqlx::query(
            "INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(role_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub async fn ensure_tenant_exists(pool: &PgPool, tenant_id: Uuid) -> Result<(), AppError> {
    let ok: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1)")
        .bind(tenant_id)
        .fetch_one(pool)
        .await?;
    if ok {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "tenant {tenant_id} does not exist"
        )))
    }
}

pub async fn create_tenant(
    pool: &PgPool,
    name: &str,
    created_by: Option<Uuid>,
) -> Result<Uuid, AppError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("tenant name is required".to_string()));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name, created_by) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(name)
        .bind(created_by)
        .execute(pool)
        .await?;
    Ok(id)
}

pub async fn resolve_or_create_tenant_for_client(
    pool: &PgPool,
    tenant_id: Option<Uuid>,
    default_name: &str,
    created_by: Option<Uuid>,
) -> Result<Uuid, AppError> {
    if let Some(tid) = tenant_id {
        ensure_tenant_exists(pool, tid).await?;
        return Ok(tid);
    }
    create_tenant(pool, default_name, created_by).await
}

pub async fn is_tenant_manager(
    pool: &PgPool,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<bool, AppError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tenant_managers WHERE tenant_id = $1 AND user_id = $2)",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(ok)
}
