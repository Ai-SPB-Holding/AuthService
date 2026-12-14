use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{Method, header},
    middleware::Next,
    response::Response,
};

use crate::middleware::admin_audience;
use crate::services::app_state::AppState;
use crate::services::errors::AppError;

const ADMIN_ROLE: &str = "admin";

/// Requires `Authorization: Bearer <access_jwt>` with `admin` in token roles. Inserts `AccessClaims` for downstream handlers.
pub async fn require_admin(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let claims = admin_audience::parse_bearer_admin_audience(&state, &request)?;
    if !claims.roles.iter().any(|r| r == ADMIN_ROLE) {
        return Err(AppError::Forbidden);
    }

    if state.config.auth.admin_require_step_up_mfa && request.method() != Method::GET {
        let step_ok = request
            .headers()
            .get("X-Step-Up-Token")
            .or_else(|| request.headers().get(header::AUTHORIZATION))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").map(str::trim))
            .filter(|t| !t.is_empty())
            .and_then(|t| state.auth.jwt.verify_mfa_stepup(t).ok())
            .is_some_and(|c| c.sub == claims.sub);
        if !step_ok {
            return Err(AppError::ForbiddenWithReason(
                "admin step-up MFA required: send X-Step-Up-Token with a fresh mfa-stepup bearer from login"
                    .to_string(),
            ));
        }
    }

    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}
