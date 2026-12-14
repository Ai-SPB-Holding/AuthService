//! Tenant Manager Panel API (`/api/tenant-manager/v1/*`).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::http::handlers::admin_portal::insert_audit_log;
use crate::middleware::tenant_manager::TenantManagerSession;
use crate::services::app_state::AppState;
use crate::services::auth_service::LoginCommand;
use crate::services::errors::AppError;
use crate::services::tenant_user_admin::{
    self, CreateTenantUserRequest, ListTenantUsersQuery, PatchTenantUserRequest,
    SetUserRolesRequest, TenantUserRow,
};
use crate::services::user_invitations::{
    self, AcceptInviteRequest, CreateInviteRequest, SendInviteEmailCodeRequest,
    VerifyInviteEmailCodeRequest,
};

#[derive(Debug, Deserialize)]
pub struct TenantManagerLoginRequest {
    pub tenant_id: Uuid,
    pub email: String,
    pub password: String,
}

pub async fn create_tenant_manager_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TenantManagerLoginRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }

    let pair = state
        .auth
        .login(LoginCommand {
            tenant_id: req.tenant_id,
            email: req.email,
            password: req.password,
            audience: state.config.auth.tenant_manager_api_audience.clone(),
            oauth_client_id: None,
        })
        .await?;

    let tokens = match pair {
        crate::services::auth_service::LoginResult::Tokens(p) => p,
        _ => return Err(AppError::Forbidden),
    };

    let claims = state.auth.jwt.verify(
        &tokens.access_token,
        state.config.auth.tenant_manager_api_audience.as_str(),
    )?;
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;

    if !tenant_user_admin::is_tenant_manager(&state.pool, req.tenant_id, user_id).await? {
        return Err(AppError::ForbiddenWithReason(
            "user is not a tenant manager for this group".to_string(),
        ));
    }

    // Re-mint with tenant_manager role explicitly for panel API access.
    let mut role_names = state
        .auth
        .load_role_names(req.tenant_id, user_id)
        .await?;
    if !role_names.iter().any(|r| r == "tenant_manager") {
        role_names.push("tenant_manager".to_string());
    }
    let permissions = state
        .auth
        .load_permission_names(req.tenant_id, user_id)
        .await
        .unwrap_or_default();

    let access = state.auth.jwt.mint_access_token(
        user_id,
        req.tenant_id,
        state.config.auth.tenant_manager_api_audience.as_str(),
        role_names,
        permissions,
        claims.email_verified,
        None,
        claims
            .sid
            .as_ref()
            .and_then(|s| Uuid::parse_str(s).ok()),
        None,
    )?;

    insert_audit_log(
        &state.pool,
        req.tenant_id,
        Some(user_id),
        "tenant_manager.login",
        Some(&user_id.to_string()),
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "access_token": access,
        "refresh_token": tokens.refresh_token,
        "token_type": "Bearer",
        "expires_in": state.auth.jwt.access_ttl_seconds(),
        "tenant_id": req.tenant_id,
    })))
}

pub async fn get_tenant_manager_session(
    Extension(session): Extension<TenantManagerSession>,
) -> Result<Json<serde_json::Value>, AppError> {
    Ok(Json(serde_json::json!({
        "tenant_id": session.tenant_id,
        "user_id": session.user_id,
    })))
}

pub async fn list_tenant_manager_users(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Query(q): Query<ListTenantUsersQuery>,
) -> Result<Json<Vec<TenantUserRow>>, AppError> {
    let rows = tenant_user_admin::list_users(&state.pool, &session.actor, &q).await?;
    Ok(Json(rows))
}

pub async fn get_tenant_manager_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<TenantUserRow>, AppError> {
    let row = tenant_user_admin::get_user(&state.pool, &session.actor, user_id).await?;
    Ok(Json(row))
}

pub async fn create_tenant_manager_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Json(req): Json<CreateTenantUserRequest>,
) -> Result<Json<TenantUserRow>, AppError> {
    let row = tenant_user_admin::create_user(&state.pool, &session.actor, req).await?;
    Ok(Json(row))
}

pub async fn patch_tenant_manager_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<PatchTenantUserRequest>,
) -> Result<Json<TenantUserRow>, AppError> {
    let row =
        tenant_user_admin::patch_user(&state.pool, &session.actor, user_id, req).await?;
    Ok(Json(row))
}

pub async fn delete_tenant_manager_user(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    tenant_user_admin::delete_user(&state.pool, &session.actor, user_id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn set_tenant_manager_user_roles(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<SetUserRolesRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    tenant_user_admin::set_user_roles(&state.pool, &session.actor, user_id, &req.role_ids)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn list_tenant_manager_roles(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rows = sqlx::query("SELECT id, name FROM roles WHERE tenant_id = $1 ORDER BY name")
        .bind(session.tenant_id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(serde_json::json!(
        rows.iter()
            .map(|r| serde_json::json!({
                "id": r.get::<Uuid, _>("id"),
                "name": r.get::<String, _>("name"),
            }))
            .collect::<Vec<_>>()
    )))
}

pub async fn get_tenant_manager_settings(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
) -> Result<Json<serde_json::Value>, AppError> {
    let settings =
        user_invitations::get_tenant_settings(&state.pool, session.tenant_id).await?;
    Ok(Json(settings))
}

pub async fn list_tenant_manager_invites(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
) -> Result<Json<Vec<user_invitations::InviteListRow>>, AppError> {
    let rows = user_invitations::list_pending_invites(&state.pool, session.tenant_id).await?;
    Ok(Json(rows))
}

pub async fn create_tenant_manager_invite(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Json(req): Json<CreateInviteRequest>,
) -> Result<Json<user_invitations::CreateInviteResponse>, AppError> {
    let row = user_invitations::create_invite(
        &state,
        session.tenant_id,
        session.user_id,
        req,
    )
    .await?;
    Ok(Json(row))
}

pub async fn cancel_tenant_manager_invite(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
    Path(invite_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    user_invitations::cancel_invite(
        &state.pool,
        session.tenant_id,
        invite_id,
        session.user_id,
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn cancel_all_tenant_manager_invites(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<TenantManagerSession>,
) -> Result<Json<serde_json::Value>, AppError> {
    let deleted = user_invitations::cancel_all_pending_invites(
        &state.pool,
        session.tenant_id,
        session.user_id,
    )
    .await?;
    Ok(Json(serde_json::json!({ "ok": true, "deleted": deleted })))
}

pub async fn get_invite_by_token(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Json<user_invitations::InvitePublicView>, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }
    let view = user_invitations::get_invite_public_view(&state, &token).await?;
    Ok(Json(view))
}

pub async fn send_invite_email_code(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(req): Json<SendInviteEmailCodeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }
    let res = user_invitations::send_invite_email_code(&state, &token, req).await?;
    Ok(Json(res))
}

pub async fn verify_invite_email_code(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(req): Json<VerifyInviteEmailCodeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }
    let res = user_invitations::verify_invite_email_code(&state, &token, req).await?;
    Ok(Json(res))
}

pub async fn accept_invite_by_token(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(req): Json<AcceptInviteRequest>,
) -> Result<Json<user_invitations::AcceptInviteResponse>, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }
    let res = user_invitations::accept_invite(&state, &token, req).await?;
    Ok(Json(res))
}
