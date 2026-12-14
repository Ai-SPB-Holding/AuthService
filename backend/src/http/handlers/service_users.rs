//! Machine API: tenant-scoped user admin for confidential OAuth clients.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use uuid::Uuid;

use crate::domain::user_admin_scopes;
use crate::middleware::service_user_access::{self, ServiceUserAccess};
use crate::services::app_state::AppState;
use crate::services::errors::AppError;
use crate::services::tenant_user_admin::{
    self, CreateTenantUserRequest, ListTenantUsersQuery, PatchTenantUserRequest,
    SetUserRolesRequest, TenantUserRow,
};

pub async fn list_service_users(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Query(q): Query<ListTenantUsersQuery>,
) -> Result<Json<Vec<TenantUserRow>>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_read)?;
    let rows = tenant_user_admin::list_users(&state.pool, &access.actor, &q).await?;
    Ok(Json(rows))
}

pub async fn get_service_user(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<TenantUserRow>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_read)?;
    let row = tenant_user_admin::get_user(&state.pool, &access.actor, user_id).await?;
    Ok(Json(row))
}

pub async fn create_service_user(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Json(req): Json<CreateTenantUserRequest>,
) -> Result<Json<TenantUserRow>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_write)?;
    let row = tenant_user_admin::create_user(&state.pool, &access.actor, req).await?;
    Ok(Json(row))
}

pub async fn patch_service_user(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<PatchTenantUserRequest>,
) -> Result<Json<TenantUserRow>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_write)?;
    let row = tenant_user_admin::patch_user(&state.pool, &access.actor, user_id, req).await?;
    Ok(Json(row))
}

pub async fn delete_service_user(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_delete)?;
    tenant_user_admin::delete_user(&state.pool, &access.actor, user_id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn set_service_user_roles(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<ServiceUserAccess>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<SetUserRolesRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    service_user_access::require_scope(&access, user_admin_scopes::scopes_allow_write)?;
    tenant_user_admin::set_user_roles(&state.pool, &access.actor, user_id, &req.role_ids).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
