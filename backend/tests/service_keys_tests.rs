//! Service-key introspect helpers (no DB — safe for CI without Postgres).

use axum::response::IntoResponse;
use auth_service::http::handlers::service_keys::key_id_from_universal_key;
use auth_service::services::client_oauth::{parse_scope_list, scopes_allow_mail_send, MAIL_SEND_SCOPE};
use auth_service::services::errors::AppError;
use uuid::Uuid;

#[test]
fn parse_scope_list_splits_whitespace() {
    let scopes = parse_scope_list("openid profile email mail.send");
    assert_eq!(
        scopes,
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
            MAIL_SEND_SCOPE.to_string(),
        ]
    );
}

#[test]
fn scopes_allow_mail_send_requires_mail_send() {
    assert!(scopes_allow_mail_send(&["mail.send".into()]));
    assert!(scopes_allow_mail_send(&[
        "openid".into(),
        "mail.send".into(),
    ]));
    assert!(!scopes_allow_mail_send(&["openid".into(), "profile".into()]));
}

#[test]
fn key_id_from_universal_key_is_uuid_v5() {
    let id = key_id_from_universal_key("auk_live_test_key");
    assert_ne!(id, Uuid::nil());
    assert_eq!(id, key_id_from_universal_key("auk_live_test_key"));
}

#[test]
fn empty_key_validation_is_400_class() {
    let err = AppError::Validation("key is required".to_string());
    let response = err.into_response();
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
}

#[test]
fn unauthorized_maps_to_401() {
    let response = AppError::Unauthorized.into_response();
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
}

#[test]
fn forbidden_maps_to_403() {
    let response = AppError::Forbidden.into_response();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
}
