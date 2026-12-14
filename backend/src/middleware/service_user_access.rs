//! Authenticates machine `/api/service/v1/users*` (Basic client secret or Bearer client_credentials JWT).

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::header::AUTHORIZATION,
    middleware::Next,
    response::Response,
};
use base64::Engine;
use sqlx::Row;
use uuid::Uuid;

use crate::domain::user_admin_scopes;
use crate::security::jwt::AccessClaims;
use crate::services::app_state::AppState;
use crate::services::client_oauth::{self, ClientCredentialsSource};
use crate::services::errors::AppError;
use crate::services::tenant_user_admin::TenantUserActor;

#[derive(Debug, Clone)]
pub struct ServiceUserAccess {
    pub actor: TenantUserActor,
    pub scopes: Vec<String>,
}

fn parse_basic_client_credentials(headers: &axum::http::HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let idx = s.find(':')?;
    Some((s[..idx].to_string(), s[idx + 1..].to_string()))
}

async fn resolve_oauth_client_actor(
    state: &AppState,
    client_id: &str,
    client_secret: Option<&str>,
    source: ClientCredentialsSource,
) -> Result<(TenantUserActor, Vec<String>), AppError> {
    let ctx = client_oauth::resolve_client_credentials_grant(
        &state.pool,
        client_id,
        client_secret,
        source,
    )
    .await?;
    let public_client_id: String = sqlx::query_scalar(
        "SELECT client_id FROM clients WHERE id = $1 AND tenant_id = $2",
    )
    .bind(ctx.client_row_id)
    .bind(ctx.tenant_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;
    let audit_label = format!("client:{public_client_id}");
    Ok((
        TenantUserActor::OAuthClient {
            tenant_id: ctx.tenant_id,
            public_client_id,
            audit_label,
        },
        ctx.scopes,
    ))
}

async fn resolve_bearer_actor(
    state: &AppState,
    token: &str,
) -> Result<(TenantUserActor, Vec<String>), AppError> {
    // Try service client_credentials JWT (audience = any registered OAuth client or admin audience).
    if let Ok(claims) = state.auth.jwt.verify(token, state.config.auth.admin_api_audience.as_str())
    {
        return bearer_from_claims(state, &claims).await;
    }

    // Tenant manager panel JWT uses a dedicated audience when configured.
    let tm_aud = state.config.auth.tenant_manager_api_audience.as_str();
    if tm_aud != state.config.auth.admin_api_audience.as_str()
        && let Ok(claims) = state.auth.jwt.verify(token, tm_aud)
    {
        return bearer_from_claims(state, &claims).await;
    }

    Err(AppError::Unauthorized)
}

async fn bearer_from_claims(
    state: &AppState,
    claims: &AccessClaims,
) -> Result<(TenantUserActor, Vec<String>), AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Unauthorized)?;

    if claims.roles.iter().any(|r| r == "tenant_manager") {
        let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        if !crate::services::tenant_user_admin::is_tenant_manager(&state.pool, tenant_id, user_id)
            .await?
        {
            return Err(AppError::Forbidden);
        }
        return Ok((
            TenantUserActor::TenantManager {
                tenant_id,
                user_id,
            },
            vec![
                user_admin_scopes::USERS_MANAGE.to_string(),
            ],
        ));
    }

    if claims.roles.iter().any(|r| r == "service") {
        let client_row_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        let row = sqlx::query(
            "SELECT client_id, tenant_id, COALESCE(scopes, '') AS scopes FROM clients WHERE id = $1",
        )
        .bind(client_row_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::Unauthorized)?;
        let row_tenant: Uuid = row.get("tenant_id");
        if row_tenant != tenant_id {
            return Err(AppError::Forbidden);
        }
        let public_client_id: String = row.get("client_id");
        let scopes_raw: String = row.get("scopes");
        let scopes = client_oauth::parse_scope_list(&scopes_raw);
        let audit_label = format!("client:{public_client_id}");
        return Ok((
            TenantUserActor::OAuthClient {
                tenant_id,
                public_client_id,
                audit_label,
            },
            scopes,
        ));
    }

    Err(AppError::Forbidden)
}

pub async fn require_service_user_access(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let headers = request.headers().clone();

    let (actor, scopes) = if let Some(auth_header) = headers.get(AUTHORIZATION)
        && let Ok(s) = auth_header.to_str()
        && let Some(token) = s.strip_prefix("Bearer ").map(str::trim)
        && !token.is_empty()
    {
        resolve_bearer_actor(&state, token).await?
    } else if let Some((client_id, client_secret)) = parse_basic_client_credentials(&headers) {
        let source = ClientCredentialsSource::BasicHeader;
        resolve_oauth_client_actor(&state, &client_id, Some(&client_secret), source).await?
    } else {
        return Err(AppError::Unauthorized);
    };

    request.extensions_mut().insert(ServiceUserAccess { actor, scopes });
    Ok(next.run(request).await)
}

pub fn require_scope(access: &ServiceUserAccess, check: fn(&[String]) -> bool) -> Result<(), AppError> {
    if access.actor.tenant_id().is_nil() {
        return Err(AppError::Forbidden);
    }
    if check(&access.scopes) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}
