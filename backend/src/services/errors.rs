use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("redis error")]
    Redis(#[from] redis::RedisError),
    #[error("unauthorized")]
    Unauthorized,
    /// Unauthorized with a stable machine-readable reason in `{"error": ...}` (e.g. MFA step-up).
    #[error("unauthorized: {0}")]
    UnauthorizedWithReason(String),
    #[error("forbidden")]
    Forbidden,
    /// Forbidden with a public-facing reason (e.g. policy), returned as `{"error": ...}`.
    #[error("forbidden: {0}")]
    ForbiddenWithReason(String),
    #[error("not found")]
    NotFound,
    #[error("validation error: {0}")]
    Validation(String),
    #[error("too many requests")]
    TooManyRequests,
    #[error("access denied: IP blocked")]
    AccessDeniedBlocked,
    /// OIDC discovery document could not be loaded from the configured upstream (operator misconfiguration).
    #[error("oidc discovery unavailable")]
    OidcDiscoveryUnavailable,
    /// Transient dependency failure with a stable `{"error": ...}` code for clients.
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if matches!(self, Self::AccessDeniedBlocked) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "access_denied",
                    "message": "IP address blocked"
                })),
            )
                .into_response();
        }

        let (status, msg) = match &self {
            Self::AccessDeniedBlocked => unreachable!("handled above"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_string()),
            Self::UnauthorizedWithReason(s) => (StatusCode::UNAUTHORIZED, s.clone()),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_string()),
            Self::ForbiddenWithReason(s) => (StatusCode::FORBIDDEN, s.clone()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            Self::Validation(v) => (StatusCode::BAD_REQUEST, v.clone()),
            Self::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests".to_string(),
            ),
            Self::OidcDiscoveryUnavailable => (
                StatusCode::BAD_GATEWAY,
                "oidc discovery unavailable".to_string(),
            ),
            Self::ServiceUnavailable(s) => (StatusCode::SERVICE_UNAVAILABLE, s.clone()),
            Self::Database(e) => {
                tracing::error!(error = %e, "database");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
            Self::Redis(e) => {
                tracing::error!(error = %e, "redis");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
            Self::Config(v) | Self::Internal(v) => {
                tracing::error!(error = %v, "internal");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
        };

        (status, Json(json!({"error": msg}))).into_response()
    }
}
