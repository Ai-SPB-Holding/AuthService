pub mod config;
pub mod domain;
pub mod email;
pub mod http;
pub mod middleware;
pub mod oidc;
pub mod repositories;
pub mod security;
pub mod services;

use std::sync::Arc;

use axum::http::Method;
use axum::middleware::from_fn_with_state;
use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};
use config::AppConfig;
use http::handlers::{
    auth, bootstrap, email_verification_http, embedded_login, events, health, metrics, oauth2,
    oidc as oidc_handlers, oidc_login, service_keys, service_users, tenant_admin, tenant_manager,
    two_factor,
};
use services::app_state::AppState;
use tower_http::cors::{Any, CorsLayer};

pub async fn build_router(config: AppConfig) -> Result<Router, crate::services::errors::AppError> {
    let state = Arc::new(AppState::build(config).await?);

    let auth_public_routes = Router::new()
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/auth/login/mfa", post(auth::login_mfa))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/captcha", get(auth::get_login_captcha))
        .route(
            "/auth/password-reset/request",
            post(auth::password_reset_request),
        )
        .route(
            "/auth/password-reset/confirm",
            post(auth::password_reset_confirm),
        )
        .route(
            "/auth/verify-client-totp-enroll-email",
            post(auth::verify_client_totp_enroll_email),
        )
        .route(
            "/auth/client-totp-enroll/setup",
            post(auth::client_totp_enroll_setup),
        )
        .route(
            "/auth/client-totp-enroll/verify",
            post(auth::client_totp_enroll_verify),
        );

    let auth_user_routes = Router::new()
        .route("/auth/sessions", get(auth::list_user_sessions))
        .route(
            "/auth/sessions/:id",
            delete(auth::revoke_user_session),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::user::require_bearer_user,
        ));

    let auth_routes = auth_public_routes.merge(auth_user_routes);

    let mfa_setup_verify = Router::new()
        .route("/2fa/setup", post(two_factor::setup_2fa))
        .route("/2fa/verify", post(two_factor::verify_2fa))
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::user::require_bearer_user_or_totp_enroll,
        ));

    let mfa_user_only = Router::new()
        .route("/2fa/disable", post(two_factor::disable_2fa))
        .route("/2fa/client/setup", post(two_factor::client_setup_2fa))
        .route("/2fa/client/verify", post(two_factor::client_verify_2fa))
        .route("/2fa/client/disable", post(two_factor::client_disable_2fa))
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::user::require_bearer_user,
        ));

    let mfa_enroll = mfa_setup_verify.merge(mfa_user_only);

    let email_routes = Router::new()
        .route("/email/send-code", post(email_verification_http::send_code))
        .route(
            "/email/verify-code",
            post(email_verification_http::verify_code),
        );

    let oauth_rate_limit = axum::middleware::from_fn_with_state(
        state.clone(),
        crate::middleware::rate_limit::oauth_and_embedded_rate_limit,
    );

    let oidc_routes = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(oidc_handlers::metadata),
        )
        .route("/.well-known/jwks.json", get(oidc_handlers::jwks))
        .route("/authorize", get(oidc_handlers::authorize))
        .route("/token", post(oidc_handlers::token))
        .route("/userinfo", get(oidc_handlers::userinfo))
        .route("/jwks.json", get(oidc_handlers::jwks))
        .route("/revoke", post(oidc_handlers::revoke))
        .route("/introspect", post(oidc_handlers::introspect))
        .layer(oauth_rate_limit.clone());

    let oauth2_routes = Router::new()
        .route("/oauth2/authorize", get(oauth2::authorize))
        .route("/oauth2/token", post(oauth2::token))
        .route("/oauth2/userinfo", get(oauth2::userinfo))
        .route("/oauth2/introspect", post(oauth2::introspect))
        .route("/oauth2/revoke", post(oauth2::revoke))
        .layer(oauth_rate_limit.clone());

    let embedded_api_routes = Router::new()
        .route(
            "/api/embedded/csrf-check",
            get(embedded_login::embedded_csrf_check).post(embedded_login::embedded_csrf_check),
        )
        .route("/api/login", post(embedded_login::embedded_login_api))
        .route(
            "/api/session-code",
            post(embedded_login::embedded_session_code_api),
        )
        .route("/api/register", post(embedded_login::embedded_register_api))
        .route(
            "/api/register/verify-email",
            post(embedded_login::embedded_register_verify_email),
        )
        .route(
            "/api/register/resend-code",
            post(embedded_login::embedded_register_resend_code),
        )
        .route(
            "/api/register/client-totp/setup",
            post(embedded_login::embedded_register_client_totp_setup),
        )
        .route(
            "/api/register/client-totp/verify",
            post(embedded_login::embedded_register_client_totp_verify),
        )
        .route(
            "/api/login/verify-client-totp-enroll-email",
            post(embedded_login::embedded_login_verify_cte_email),
        )
        .route(
            "/api/login/resend-client-totp-enroll-email",
            post(embedded_login::embedded_login_resend_cte_email),
        )
        .route(
            "/api/login/client-totp-enroll/setup",
            post(embedded_login::embedded_login_client_totp_enroll_setup),
        )
        .route(
            "/api/login/client-totp-enroll/verify",
            post(embedded_login::embedded_login_client_totp_enroll_verify),
        )
        .route(
            "/api/service-keys/introspect",
            post(service_keys::introspect),
        )
        .layer(oauth_rate_limit);

    let service_user_routes = Router::new()
        .route(
            "/api/service/v1/users",
            get(service_users::list_service_users).post(service_users::create_service_user),
        )
        .route(
            "/api/service/v1/users/:id",
            get(service_users::get_service_user)
                .patch(service_users::patch_service_user)
                .delete(service_users::delete_service_user),
        )
        .route(
            "/api/service/v1/users/:id/roles",
            put(service_users::set_service_user_roles),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::service_user_access::require_service_user_access,
        ));

    let tenant_manager_public = if state.config.auth.tenant_manager_enabled {
        Router::new()
            .route(
                "/tenant-manager/v1/session",
                post(tenant_manager::create_tenant_manager_session),
            )
            .route(
                "/tenant-manager/v1/invites/by-token/:token",
                get(tenant_manager::get_invite_by_token)
                    .post(tenant_manager::accept_invite_by_token),
            )
            .route(
                "/tenant-manager/v1/invites/by-token/:token/send-email-code",
                post(tenant_manager::send_invite_email_code),
            )
            .route(
                "/tenant-manager/v1/invites/by-token/:token/verify-email-code",
                post(tenant_manager::verify_invite_email_code),
            )
    } else {
        Router::new()
    };

    let tenant_manager_protected = if state.config.auth.tenant_manager_enabled {
        Router::new()
            .route(
                "/tenant-manager/v1/session",
                get(tenant_manager::get_tenant_manager_session),
            )
            .route(
                "/tenant-manager/v1/users",
                get(tenant_manager::list_tenant_manager_users)
                    .post(tenant_manager::create_tenant_manager_user),
            )
            .route(
                "/tenant-manager/v1/users/:id",
                get(tenant_manager::get_tenant_manager_user)
                    .patch(tenant_manager::patch_tenant_manager_user)
                    .delete(tenant_manager::delete_tenant_manager_user),
            )
            .route(
                "/tenant-manager/v1/users/:id/roles",
                put(tenant_manager::set_tenant_manager_user_roles),
            )
            .route(
                "/tenant-manager/v1/roles",
                get(tenant_manager::list_tenant_manager_roles),
            )
            .route(
                "/tenant-manager/v1/settings",
                get(tenant_manager::get_tenant_manager_settings),
            )
            .route(
                "/tenant-manager/v1/invites",
                get(tenant_manager::list_tenant_manager_invites)
                    .post(tenant_manager::create_tenant_manager_invite)
                    .delete(tenant_manager::cancel_all_tenant_manager_invites),
            )
            .route(
                "/tenant-manager/v1/invites/:id",
                delete(tenant_manager::cancel_tenant_manager_invite),
            )
            .route_layer(from_fn_with_state(
                state.clone(),
                crate::middleware::tenant_manager::require_tenant_manager_session,
            ))
    } else {
        Router::new()
    };

    let admin_routes = Router::new()
        .route(
            "/admin/self/2fa/setup",
            post(crate::http::handlers::two_factor::admin_self_setup_2fa),
        )
        .route(
            "/admin/self/2fa/verify",
            post(crate::http::handlers::two_factor::admin_self_verify_2fa),
        )
        .route(
            "/admin/self/2fa/disable",
            post(crate::http::handlers::two_factor::admin_self_disable_2fa),
        )
        .route(
            "/admin/dashboard/stats",
            get(crate::http::handlers::admin::get_dashboard_stats),
        )
        .route(
            "/admin/ip-access/stats",
            get(crate::http::handlers::ip_access_admin::list_ip_access_stats),
        )
        .route(
            "/admin/security/blocked",
            get(crate::http::handlers::admin_security::list_blocked),
        )
        .route(
            "/admin/security/blocked/:id/unblock",
            post(crate::http::handlers::admin_security::unblock_blocked),
        )
        .route(
            "/admin/security/events",
            get(crate::http::handlers::admin_security::list_events),
        )
        .route(
            "/admin/security/whitelist",
            get(crate::http::handlers::admin_security::list_whitelist)
                .post(crate::http::handlers::admin_security::add_whitelist),
        )
        .route(
            "/admin/security/whitelist/:id",
            delete(crate::http::handlers::admin_security::delete_whitelist),
        )
        .route(
            "/admin/security/metrics",
            get(crate::http::handlers::admin_security::get_metrics),
        )
        .route("/admin/rbac", get(crate::http::handlers::admin::get_rbac))
        .route(
            "/admin/clients",
            get(crate::http::handlers::admin_portal::list_clients)
                .post(crate::http::handlers::admin::create_client),
        )
        .route(
            "/admin/clients/generate-id",
            post(crate::http::handlers::admin::generate_client_id),
        )
        .route(
            "/admin/clients/export",
            get(crate::http::handlers::admin_clients_import_export::export_clients),
        )
        .route(
            "/admin/clients/import",
            post(crate::http::handlers::admin_clients_import_export::import_clients),
        )
        .route(
            "/admin/clients/:id/export",
            get(crate::http::handlers::admin_clients_import_export::export_client),
        )
        .route(
            "/admin/clients/:client_row_id/users/:user_id/2fa",
            get(crate::http::handlers::admin::admin_client_user_2fa_status),
        )
        .route(
            "/admin/clients/:client_row_id/users/:user_id/2fa/setup",
            post(crate::http::handlers::admin::admin_client_user_2fa_setup),
        )
        .route(
            "/admin/clients/:client_row_id/users/:user_id/2fa/verify",
            post(crate::http::handlers::admin::admin_client_user_2fa_verify),
        )
        .route(
            "/admin/clients/:client_row_id/users/:user_id/2fa/disable",
            post(crate::http::handlers::admin::admin_client_user_2fa_disable),
        )
        .route(
            "/admin/clients/:id",
            get(crate::http::handlers::admin_portal::get_client)
                .put(crate::http::handlers::admin::update_client)
                .delete(crate::http::handlers::admin::delete_client),
        )
        .route(
            "/admin/clients/:id/tenants",
            get(crate::http::handlers::admin::list_client_tenants)
                .put(crate::http::handlers::admin::set_client_tenants),
        )
        .route(
            "/admin/clients/:id/rotate-secret",
            post(crate::http::handlers::admin::rotate_client_secret),
        )
        .route(
            "/admin/clients/:id/dev-portal-key",
            post(crate::http::handlers::admin_dev_portal::create_dev_portal_key_for_client),
        )
        .route(
            "/admin/dev-portal-keys",
            get(crate::http::handlers::admin_dev_portal::list_dev_portal_keys)
                .post(crate::http::handlers::admin_dev_portal::create_dev_portal_key),
        )
        .route(
            "/admin/dev-portal-keys/:id/revoke",
            post(crate::http::handlers::admin_dev_portal::revoke_dev_portal_key),
        )
        .route(
            "/admin/dev-portal-keys/:id",
            delete(crate::http::handlers::admin_dev_portal::delete_dev_portal_key),
        )
        .route(
            "/oauth/clients",
            get(crate::http::handlers::admin_portal::list_clients)
                .post(crate::http::handlers::admin::create_client),
        )
        .route(
            "/oauth/clients/:id",
            get(crate::http::handlers::admin_portal::get_client)
                .put(crate::http::handlers::admin::update_client),
        )
        .route(
            "/admin/audit-logs",
            get(crate::http::handlers::admin_portal::list_audit_logs),
        )
        .route(
            "/admin/sessions/:id/revoke",
            post(crate::http::handlers::admin_portal::revoke_session),
        )
        .route(
            "/admin/sessions",
            get(crate::http::handlers::admin_portal::list_sessions),
        )
        .route(
            "/admin/tenant-ids/generate",
            get(crate::http::handlers::admin::generate_tenant_id),
        )
        .route(
            "/admin/tenants",
            get(tenant_admin::list_tenants).post(tenant_admin::create_tenant),
        )
        .route(
            "/admin/tenants/:id",
            patch(tenant_admin::update_tenant),
        )
        .route(
            "/admin/tenants/:id/managers",
            get(tenant_admin::list_tenant_managers).put(tenant_admin::set_tenant_managers),
        )
        .route(
            "/admin/users/:id/roles",
            put(tenant_admin::assign_user_roles),
        )
        .route(
            "/admin/roles/:id/permissions",
            put(tenant_admin::assign_role_permissions),
        )
        .route(
            "/admin/users",
            get(crate::http::handlers::admin::list_users)
                .post(crate::http::handlers::admin::create_user),
        )
        .route(
            "/admin/users/:id/send-verification-email",
            post(crate::http::handlers::admin::admin_send_verification_email),
        )
        .route(
            "/admin/users/:id/verify-email",
            post(crate::http::handlers::admin::admin_verify_email),
        )
        .route(
            "/admin/users/:id/reset-email-verification",
            post(crate::http::handlers::admin::admin_reset_email_verification),
        )
        .route(
            "/admin/users/:id",
            get(crate::http::handlers::admin::get_user)
                .patch(crate::http::handlers::admin::patch_user)
                .put(crate::http::handlers::admin::update_user)
                .delete(crate::http::handlers::admin::delete_user),
        )
        .route(
            "/admin/roles",
            post(crate::http::handlers::admin::create_role),
        )
        .route(
            "/admin/roles/:id",
            get(crate::http::handlers::admin::get_role)
                .put(crate::http::handlers::admin::update_role)
                .delete(crate::http::handlers::admin::delete_role),
        )
        .route(
            "/admin/permissions",
            post(crate::http::handlers::admin::create_permission),
        )
        .route(
            "/admin/permissions/:id",
            get(crate::http::handlers::admin::get_permission)
                .put(crate::http::handlers::admin::update_permission)
                .delete(crate::http::handlers::admin::delete_permission),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::admin::require_admin,
        ));

    let admin_sse_route = Router::new()
        .route("/admin/sse-ticket", post(events::issue_sse_ticket))
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::admin::require_admin,
        ));

    let admin_session_route = Router::new()
        .route(
            "/admin/session",
            get(crate::http::handlers::admin_settings::get_admin_session),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::admin_audience::require_admin_audience,
        ));

    let admin_settings_route = Router::new()
        .route(
            "/admin/settings",
            get(crate::http::handlers::admin_settings::get_settings)
                .put(crate::http::handlers::admin_settings::put_settings),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::middleware::settings_access::require_settings_access,
        ));

    let origins: Vec<axum::http::HeaderValue> = state
        .config
        .cors_origin_list()
        .into_iter()
        .filter_map(|s| s.parse().ok())
        .collect();

    let cors = if origins.is_empty() {
        // No browser cross-origin access unless origins are explicitly configured.
        None
    } else {
        use tower_http::cors::AllowOrigin;
        Some(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers(Any),
        )
    };

    let access_state = state.clone();
    let access_log_cfg = state.config.access_log.clone();
    if !access_log_cfg.dir.trim().is_empty()
        && (access_log_cfg.gzip_rotated_files || access_log_cfg.retention_days > 0)
    {
        crate::services::access_log_maintenance::spawn(access_log_cfg);
    }

    let dev_portal_public = if state.config.auth.dev_portal_enabled {
        Router::new().route(
            "/dev-portal/session",
            post(crate::http::handlers::dev_portal::create_dev_portal_session),
        )
    } else {
        Router::new()
    };

    let dev_portal_protected = if state.config.auth.dev_portal_enabled {
        Router::new()
            .route(
                "/dev-portal/session",
                get(crate::http::handlers::dev_portal::get_dev_portal_session),
            )
            .route(
                "/dev-portal/clients",
                post(crate::http::handlers::dev_portal::create_dev_portal_client),
            )
            .route(
                "/dev-portal/clients/:client_id",
                get(crate::http::handlers::dev_portal::get_dev_portal_client)
                    .put(crate::http::handlers::dev_portal::update_dev_portal_client),
            )
            .route(
                "/dev-portal/clients/:client_id/export",
                get(crate::http::handlers::dev_portal::export_dev_portal_client),
            )
            .route(
                "/dev-portal/clients/:client_id/import-config",
                post(crate::http::handlers::dev_portal::import_dev_portal_client_config),
            )
            .route(
                "/dev-portal/clients/:client_id/rotate-secret",
                post(crate::http::handlers::dev_portal::rotate_dev_portal_client_secret),
            )
            .route(
                "/dev-portal/clients/:client_id/users",
                get(crate::http::handlers::dev_portal::list_dev_portal_client_users)
                    .post(crate::http::handlers::dev_portal::create_dev_portal_client_user),
            )
            .route(
                "/dev-portal/clients/:client_id/users/:user_id",
                delete(crate::http::handlers::dev_portal::delete_dev_portal_client_user),
            )
            .route_layer(from_fn_with_state(
                state.clone(),
                crate::middleware::dev_portal::require_dev_portal_session,
            ))
    } else {
        Router::new()
    };

    let mut router = Router::new()
        .route("/health", get(health::healthcheck))
        .route("/bootstrap/admin", post(bootstrap::bootstrap_admin))
        .route("/metrics", get(metrics::metrics))
        .route("/events", get(events::events_stream))
        .route("/embedded-login", get(embedded_login::embedded_login_page))
        .route("/oidc-login", get(oidc_login::oidc_login_page))
        .route("/oidc-logout", get(oidc_login::oidc_logout))
        .merge(embedded_api_routes)
        .merge(oauth2_routes)
        .merge(auth_routes)
        .merge(mfa_enroll)
        .merge(email_routes)
        .merge(oidc_routes)
        .merge(admin_sse_route)
        .merge(admin_session_route)
        .merge(admin_settings_route)
        .merge(admin_routes)
        .merge(dev_portal_public)
        .merge(dev_portal_protected)
        .merge(service_user_routes)
        .merge(tenant_manager_public)
        .merge(tenant_manager_protected)
        .with_state(state.clone())
        .layer(from_fn_with_state(
            state.clone(),
            crate::middleware::security::security_middleware,
        ))
        .layer(from_fn_with_state(
            access_state,
            crate::middleware::access_log::access_log_middleware,
        ))
        .layer(from_fn_with_state(
            state,
            crate::middleware::http_security::security_response_headers,
        ));

    if let Some(cors) = cors {
        router = router.layer(cors);
    }
    Ok(router)
}
