//! Tenant manager panel session middleware.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::Response,
};
use uuid::Uuid;

use crate::security::jwt::AccessClaims;
use crate::services::app_state::AppState;
use crate::services::errors::AppError;
use crate::services::tenant_user_admin::{self, TenantUserActor};

#[derive(Debug, Clone)]
pub struct TenantManagerSession {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub actor: TenantUserActor,
}

pub async fn require_tenant_manager_session(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    if !state.config.auth.tenant_manager_enabled {
        return Err(AppError::NotFound);
    }

    let Some(auth_header) = request.headers().get(header::AUTHORIZATION) else {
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

    let expected = state.config.auth.tenant_manager_api_audience.as_str();
    let claims: AccessClaims = state.auth.jwt.verify(token, expected)?;

    if !claims.roles.iter().any(|r| r == "tenant_manager") {
        return Err(AppError::Forbidden);
    }

    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Unauthorized)?;
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;

    if !tenant_user_admin::is_tenant_manager(&state.pool, tenant_id, user_id).await? {
        return Err(AppError::Forbidden);
    }

    let actor = TenantUserActor::TenantManager {
        tenant_id,
        user_id,
    };
    request.extensions_mut().insert(TenantManagerSession {
        tenant_id,
        user_id,
        actor,
    });
    Ok(next.run(request).await)
}
