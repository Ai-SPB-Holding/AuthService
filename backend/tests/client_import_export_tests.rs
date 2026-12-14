//! OAuth client import/export JSON contract tests (no DB).

use auth_service::http::handlers::admin::UserSchemaField;
use auth_service::http::handlers::admin::export_entry_to_create_request;
use auth_service::http::handlers::admin_portal::{ClientExportBundle, ClientExportEntry};

#[test]
fn export_bundle_roundtrip_serde() {
    let bundle = ClientExportBundle {
        version: 1,
        exported_at: chrono::Utc::now(),
        clients: vec![ClientExportEntry {
            tenant_id: None,
            client_id: "iframe7010".to_string(),
            client_type: "public".to_string(),
            redirect_urls: vec!["http://localhost:7010/cb".to_string()],
            scopes: "openid profile email".to_string(),
            allow_user_registration: false,
            mfa_policy: "off".to_string(),
            allow_client_totp_enrollment: true,
            embedded_login_enabled: true,
            embedded_token_audience: None,
            embedded_parent_origins: vec!["http://localhost:7010".to_string()],
            embedded_protocol_v2: true,
            embedded_ui_theme: None,
            token_endpoint_auth_method: "none".to_string(),
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            response_types: vec!["code".to_string()],
            require_pkce: true,
            pkce_methods: vec!["S256".to_string()],
            post_logout_redirect_uris: vec![],
            embedded_flow_mode: "code_exchange".to_string(),
            client_jwks_uri: None,
            client_jwks: None,
            default_max_age_seconds: None,
            use_v2_endpoints_only: false,
            access_ttl_seconds: None,
            refresh_ttl_seconds: None,
            user_schema: vec![],
            client_secret: None,
        }],
    };
    let json = serde_json::to_string(&bundle).expect("serialize");
    let parsed: ClientExportBundle = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.clients.len(), 1);
    assert_eq!(parsed.clients[0].client_id, "iframe7010");
    assert!(parsed.clients[0].client_secret.is_none());
}

#[test]
fn export_entry_to_create_request_maps_all_oauth_fields() {
    let entry = ClientExportEntry {
        tenant_id: None,
        client_id: "testclient".to_string(),
        client_type: "confidential".to_string(),
        redirect_urls: vec!["https://app.example/cb".to_string()],
        scopes: "openid".to_string(),
        allow_user_registration: true,
        mfa_policy: "required".to_string(),
        allow_client_totp_enrollment: false,
        embedded_login_enabled: false,
        embedded_token_audience: None,
        embedded_parent_origins: vec![],
        embedded_protocol_v2: false,
        embedded_ui_theme: None,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        grant_types: vec!["authorization_code".to_string()],
        response_types: vec!["code".to_string()],
        require_pkce: true,
        pkce_methods: vec!["S256".to_string()],
        post_logout_redirect_uris: vec!["https://app.example/logout".to_string()],
        embedded_flow_mode: "bff_cookie".to_string(),
        client_jwks_uri: Some("https://app.example/jwks".to_string()),
        client_jwks: None,
        default_max_age_seconds: Some(3600),
        use_v2_endpoints_only: true,
        access_ttl_seconds: Some(900),
        refresh_ttl_seconds: Some(86400),
        user_schema: vec![UserSchemaField {
            field_name: "email".to_string(),
            field_type: "string".to_string(),
            is_auth: true,
            is_required: true,
        }],
        client_secret: Some("secret123".to_string()),
    };
    let req = export_entry_to_create_request(&entry);
    assert_eq!(req.client_id.as_deref(), Some("testclient"));
    assert_eq!(req.client_type.as_deref(), Some("confidential"));
    assert_eq!(req.mfa_policy.as_deref(), Some("required"));
    assert_eq!(req.default_max_age_seconds, Some(3600));
    assert_eq!(req.embedded_flow_mode.as_deref(), Some("bff_cookie"));
    assert_eq!(
        req.post_logout_redirect_uris.as_ref().map(|v| v.len()),
        Some(1)
    );
}

#[test]
fn import_request_accepts_bundle_or_clients_array() {
    let body = serde_json::json!({
        "clients": [{
            "client_id": "iframe7010",
            "client_type": "public",
            "redirect_urls": ["http://localhost:7010/cb"],
            "scopes": "openid profile email",
            "allow_user_registration": false,
            "mfa_policy": "off",
            "allow_client_totp_enrollment": true,
            "embedded_login_enabled": true,
            "embedded_parent_origins": [],
            "embedded_protocol_v2": false,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "require_pkce": true,
            "pkce_methods": ["S256"],
            "embedded_flow_mode": "code_exchange",
            "use_v2_endpoints_only": false,
            "user_schema": []
        }]
    });
    let clients: Vec<ClientExportEntry> =
        serde_json::from_value(body["clients"].clone()).expect("parse clients");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].client_id, "iframe7010");
}

#[test]
fn export_entry_never_serializes_client_secret() {
    let entry = ClientExportEntry {
        tenant_id: None,
        client_id: "secretcli".to_string(),
        client_type: "confidential".to_string(),
        redirect_urls: vec!["https://app.example/cb".to_string()],
        scopes: "openid".to_string(),
        allow_user_registration: false,
        mfa_policy: "off".to_string(),
        allow_client_totp_enrollment: true,
        embedded_login_enabled: false,
        embedded_token_audience: None,
        embedded_parent_origins: vec![],
        embedded_protocol_v2: false,
        embedded_ui_theme: None,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        grant_types: vec!["authorization_code".to_string()],
        response_types: vec!["code".to_string()],
        require_pkce: true,
        pkce_methods: vec!["S256".to_string()],
        post_logout_redirect_uris: vec![],
        embedded_flow_mode: "code_exchange".to_string(),
        client_jwks_uri: None,
        client_jwks: None,
        default_max_age_seconds: None,
        use_v2_endpoints_only: false,
        access_ttl_seconds: None,
        refresh_ttl_seconds: None,
        user_schema: vec![],
        client_secret: Some("must-not-export".to_string()),
    };
    let json = serde_json::to_string(&entry).expect("serialize");
    assert!(!json.contains("must-not-export"));
    assert!(!json.contains("\"client_secret\""));
}

#[test]
fn dev_portal_import_rejects_client_id_mismatch() {
    use auth_service::http::handlers::dev_portal;
    use auth_service::services::errors::AppError;

    let entry = ClientExportEntry {
        tenant_id: None,
        client_id: "othercli".to_string(),
        client_type: "public".to_string(),
        redirect_urls: vec!["http://localhost:7013/cb".to_string()],
        scopes: "openid".to_string(),
        allow_user_registration: false,
        mfa_policy: "off".to_string(),
        allow_client_totp_enrollment: true,
        embedded_login_enabled: true,
        embedded_token_audience: None,
        embedded_parent_origins: vec![],
        embedded_protocol_v2: true,
        embedded_ui_theme: None,
        token_endpoint_auth_method: "none".to_string(),
        grant_types: vec!["authorization_code".to_string()],
        response_types: vec!["code".to_string()],
        require_pkce: true,
        pkce_methods: vec!["S256".to_string()],
        post_logout_redirect_uris: vec![],
        embedded_flow_mode: "code_exchange".to_string(),
        client_jwks_uri: None,
        client_jwks: None,
        default_max_age_seconds: None,
        use_v2_endpoints_only: false,
        access_ttl_seconds: None,
        refresh_ttl_seconds: None,
        user_schema: vec![],
        client_secret: None,
    };
    let err = dev_portal::validate_dev_portal_import_client_id("OQCNj4ge", &entry)
        .expect_err("mismatch");
    assert!(matches!(err, AppError::Validation(_)));
}
