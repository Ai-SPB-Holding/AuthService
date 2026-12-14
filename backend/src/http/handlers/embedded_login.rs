//! Embedded iframe login: `GET /embedded-login`, `POST /api/login`,
//! `POST /api/register`, `POST /api/register/verify-email`, `POST /api/register/resend-code`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::header::{CACHE_CONTROL, EXPIRES, HOST, ORIGIN, PRAGMA, REFERER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use redis::AsyncCommands;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::security::password;
use crate::services::app_state::AppState;
use crate::services::auth_service::{LoginCommand, LoginResult, RegisterCommand};
use crate::services::errors::AppError;

use super::embedded_i18n::{
    all_messages, locale_labels, messages_for_locale, resolve_embedded_locale, LOCALES,
};
use super::qr_svg::otpauth_url_qr_svg_base64;

const CSRF_COOKIE: &str = "embedded_csrf";
const CSRF_TTL_SECS: i64 = 1800;

#[derive(Debug, Deserialize)]
pub struct EmbeddedLoginQuery {
    pub client_id: String,
    /// SPA URL to return after sign-in in a standalone tab (`#embedded_session_code=` is appended).
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional locale override when language switcher is enabled (`en`, `ru`, `th`, `ar`, `zh`).
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedLoginBody {
    pub email: String,
    pub password: String,
    pub client_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedSessionCodeBody {
    /// Short-lived `access_token` from `POST /api/login` (iframe-only).
    pub access_token: String,
    pub client_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedRegisterBody {
    pub email: String,
    pub password: String,
    pub client_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedRegisterVerifyBody {
    pub client_id: String,
    pub csrf_token: String,
    pub code: String,
    pub email_verification_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedRegisterResendBody {
    pub client_id: String,
    pub csrf_token: String,
    pub email_verification_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedRegisterTotpSetupBody {
    pub client_id: String,
    pub csrf_token: String,
    pub enrollment_token: String,
}

#[derive(Debug, Deserialize)]
pub struct EmbeddedRegisterTotpVerifyBody {
    pub client_id: String,
    pub csrf_token: String,
    pub enrollment_token: String,
    pub code: String,
}

#[derive(Debug, Clone)]
struct EmbeddedClient {
    client_row_id: Uuid,
    tenant_id: Uuid,
    client_id: String,
    token_audience: String,
    parent_origins: Vec<String>,
    allow_user_registration: bool,
    mfa_policy: String,
    allow_client_totp_enrollment: bool,
    /// When true, use v1 envelope + INIT/EMBED_READY; legacy flat AUTH_* otherwise.
    protocol_v2: bool,
    /// Validated design tokens; may be `None`.
    ui_theme: Option<serde_json::Value>,
}

enum EmbeddedResolve {
    /// No row with this public `client_id`.
    UnknownClient,
    /// Client exists but `embedded_login_enabled` is false.
    Disabled,
    Ok(EmbeddedClient),
}

fn parse_site_origin(url_str: &str) -> Option<String> {
    let u = url::Url::parse(url_str.trim()).ok()?;
    let scheme = u.scheme();
    let host = u.host_str()?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let def_port: u16 = if scheme == "https" { 443 } else { 80 };
    let port = u.port().unwrap_or(def_port);
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        Some(format!("{scheme}://{host}"))
    } else {
        Some(format!("{scheme}://{host}:{port}"))
    }
}

fn request_parent_origin(headers: &HeaderMap) -> Option<String> {
    if let Some(o) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let t = o.trim();
        if !t.is_empty() && t != "null" {
            return parse_site_origin(t).or_else(|| Some(t.to_string()));
        }
    }
    if let Some(r) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
        return parse_site_origin(r);
    }
    None
}

/// Exact match, or `https://*.example.com` style suffix for one subdomain level.
fn origin_allowed(site: &str, pattern: &str) -> bool {
    let site = site.trim_end_matches('/');
    let pattern = pattern.trim_end_matches('/');
    if site == pattern {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("https://*.") {
        let rest = suffix.trim_start_matches('.');
        if let Some(host_part) = site.strip_prefix("https://") {
            let host = host_part.split('/').next().unwrap_or(host_part);
            let host = host.split(':').next().unwrap_or(host);
            if host == rest || host.ends_with(&format!(".{rest}")) {
                return true;
            }
        }
    }
    if let Some(suffix) = pattern.strip_prefix("http://*.") {
        let rest = suffix.trim_start_matches('.');
        if let Some(host_part) = site.strip_prefix("http://") {
            let host = host_part.split('/').next().unwrap_or(host_part);
            let host = host.split(':').next().unwrap_or(host);
            if host == rest || host.ends_with(&format!(".{rest}")) {
                return true;
            }
        }
    }
    false
}

fn parent_origin_ok(site: Option<&str>, allowed: &[String], relax: bool) -> bool {
    if relax {
        return true;
    }
    if allowed.is_empty() {
        return false;
    }
    let Some(site) = site.filter(|s| !s.is_empty()) else {
        return false;
    };
    allowed.iter().any(|p| origin_allowed(site, p))
}

/// Absolute `return_to` URL for post-login redirect; origin must match embedded parent allowlist.
fn validate_embedded_return_to_url(
    raw: Option<&str>,
    allowed: &[String],
    relax: bool,
) -> Option<String> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let u = url::Url::parse(raw).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let site = parse_site_origin(raw)?;
    if !parent_origin_ok(Some(site.as_str()), allowed, relax) {
        return None;
    }
    let mut out = u;
    out.set_fragment(None);
    Some(out.into())
}

/// `fetch()` from JS inside the iframe sends `Origin: <auth service>` (the frame URL), not the parent app.
/// Parent origins list the embedding app (e.g. `http://127.0.0.1:9999`), so API POSTs would fail without this.
fn origin_same_as_request_host(site: &str, host_header: Option<&str>) -> bool {
    let Some(hh) = host_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(origin_u) = url::Url::parse(site) else {
        return false;
    };
    let Ok(host_u) = url::Url::parse(&format!("{}://{}/", origin_u.scheme(), hh)) else {
        return false;
    };
    origin_u.scheme() == host_u.scheme()
        && origin_u.host() == host_u.host()
        && origin_u.port_or_known_default() == host_u.port_or_known_default()
}

fn origin_matches_issuer(site: &str, issuer: &str) -> bool {
    let Some(iss_norm) = parse_site_origin(issuer.trim()) else {
        return false;
    };
    let site = site.trim_end_matches('/');
    let iss_norm = iss_norm.trim_end_matches('/');
    site == iss_norm || origin_allowed(site, issuer.trim())
}

fn request_scheme_from_headers(headers: &HeaderMap) -> &'static str {
    if let Some(p) = headers
        .get(axum::http::HeaderName::from_static("x-forwarded-proto"))
        .and_then(|v| v.to_str().ok())
    {
        let p = p.trim().to_ascii_lowercase();
        if p == "https" || p.starts_with("https,") {
            return "https";
        }
    }
    "http"
}

/// Docker Compose service name for Auth backend (`http://backend:8080` from demo proxies).
fn is_docker_auth_upstream_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "backend" || h.starts_with("backend:")
}

/// Host header value (`host:port`) from a site origin URL.
fn site_origin_to_host_header(origin: &str) -> Option<String> {
    let u = url::Url::parse(origin.trim()).ok()?;
    let hostname = u.host_str()?;
    match u.port() {
        Some(port) => Some(format!("{hostname}:{port}")),
        None => Some(hostname.to_string()),
    }
}

/// Browser-visible `Host` for embedded requests (forwarded header, docker proxy infer, or upstream).
fn embedded_browser_host(headers: &HeaderMap, parent_origins: &[String]) -> Option<String> {
    if let Some(h) = headers
        .get(axum::http::HeaderName::from_static("x-forwarded-host"))
        .and_then(|v| v.to_str().ok())
    {
        let h = h.split(',').next()?.trim();
        if !h.is_empty() {
            return Some(h.to_string());
        }
    }
    let upstream = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if is_docker_auth_upstream_host(upstream) {
        if let Some(reported) = request_parent_origin(headers) {
            if parent_origin_ok(Some(reported.as_str()), parent_origins, false)
                && !origin_same_as_request_host(&reported, Some(upstream))
                && let Some(h) = site_origin_to_host_header(&reported)
            {
                return Some(h);
            }
        }
    }
    Some(upstream.to_string())
}

/// Site origin for the incoming request's host (e.g. `http://localhost:7010`).
fn host_site_origin(headers: &HeaderMap, parent_origins: &[String]) -> Option<String> {
    let host = embedded_browser_host(headers, parent_origins)?;
    let scheme = request_scheme_from_headers(headers);
    parse_site_origin(&format!("{scheme}://{host}/"))
}

/// True when Referer/Origin is the same site as the browser-visible host (demo `/_auth` proxy).
fn embedded_request_is_same_site_as_host(
    headers: &HeaderMap,
    parent_origins: &[String],
) -> bool {
    let Some(reported) = request_parent_origin(headers) else {
        return false;
    };
    let host = embedded_browser_host(headers, parent_origins);
    origin_same_as_request_host(&reported, host.as_deref())
}

/// Pick CSRF cookie attributes for this request context.
///
/// Same-site / proxied embeds (`http://localhost:7010/_auth/...`) use `SameSite=Lax` without
/// `Partitioned`. Cross-site embeds (`http://localhost:8080` inside `http://localhost:7010`)
/// keep `SameSite=None; Secure; Partitioned` (CHIPS).
fn embedded_csrf_cookie_attrs_for_request(
    config: &crate::config::AppConfig,
    headers: &HeaderMap,
    parent_origins: &[String],
    relax: bool,
) -> (bool, &'static str, bool) {
    if embedded_request_is_same_site_as_host(headers, parent_origins) {
        let secure = config.embedded_csrf_cookie_secure();
        return (secure, "Lax", false);
    }
    if let Some(host_origin) = host_site_origin(headers, parent_origins)
        && parent_origin_ok(Some(host_origin.as_str()), parent_origins, relax)
    {
        let secure = config.embedded_csrf_cookie_secure();
        return (secure, "Lax", false);
    }
    config.embedded_csrf_cookie_attrs()
}

/// Parent allowlist **or** request from the auth service document (`Origin` matches `Host`), **or** `SERVER__ISSUER`.
fn embedded_origin_allowed(
    headers: &HeaderMap,
    reported: Option<&str>,
    parent_origins: &[String],
    relax: bool,
    issuer: &str,
) -> bool {
    if relax {
        return true;
    }
    if parent_origin_ok(reported, parent_origins, false) {
        return true;
    }
    if reported.map(str::trim).filter(|s| !s.is_empty()).is_none() {
        if let Some(host_origin) = host_site_origin(headers, parent_origins)
            && parent_origin_ok(Some(host_origin.as_str()), parent_origins, false)
        {
            return true;
        }
    }
    let Some(site) = reported.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let host = embedded_browser_host(headers, parent_origins);
    if origin_same_as_request_host(site, host.as_deref()) {
        return true;
    }
    origin_matches_issuer(site, issuer)
}

fn escape_html_text(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

fn build_frame_ancestors_csp(include_self: bool, origins: &[String]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if include_self {
        parts.push("'self'");
    }
    for o in origins {
        let t = o.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    if parts.is_empty() {
        parts.push("'none'");
    }
    format!("frame-ancestors {}", parts.join(" "))
}

fn csrf_redis_key(state: &AppState, token: &str) -> String {
    state.config.redis.key(&format!("embedded_csrf:{token}"))
}

fn ip_limit_redis_key(state: &AppState, ip: &str) -> String {
    state.config.redis.key(&format!("embedded_login:ip:{ip}"))
}

fn client_ip(headers: &HeaderMap, conn: Option<SocketAddr>, trust_x_forwarded_for: bool) -> String {
    if trust_x_forwarded_for
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next()
    {
        let t = first.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    conn.map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn resolve_embedded_client(
    pool: &sqlx::PgPool,
    public_client_id: &str,
) -> Result<EmbeddedResolve, AppError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, client_id,
                COALESCE(embedded_login_enabled, false) AS embedded_login_enabled,
                COALESCE(allow_user_registration, false) AS allow_user_registration,
                COALESCE(mfa_policy, 'off') AS mfa_policy,
                COALESCE(allow_client_totp_enrollment, true) AS allow_client_totp_enrollment,
                embedded_token_audience,
                COALESCE(embedded_parent_origins, '[]'::jsonb) AS embedded_parent_origins,
                COALESCE(embedded_protocol_v2, false) AS embedded_protocol_v2,
                embedded_ui_theme
         FROM clients WHERE client_id = $1",
    )
    .bind(public_client_id)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(EmbeddedResolve::UnknownClient);
    };

    let enabled: bool = row.try_get("embedded_login_enabled").unwrap_or(false);
    if !enabled {
        return Ok(EmbeddedResolve::Disabled);
    }

    let client_row_id: Uuid = row.get("id");
    let tenant_id: Uuid = row.get("tenant_id");
    let client_id: String = row.get("client_id");
    let aud_override: Option<String> = row.try_get("embedded_token_audience").ok().flatten();
    let token_audience = aud_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| client_id.clone());

    let origins_json: serde_json::Value = row
        .try_get("embedded_parent_origins")
        .unwrap_or_else(|_| json!([]));
    let parent_origins: Vec<String> = serde_json::from_value(origins_json).unwrap_or_default();
    let allow_user_registration: bool = row.try_get("allow_user_registration").unwrap_or(false);
    let mfa_policy: String = row
        .try_get::<String, _>("mfa_policy")
        .unwrap_or_else(|_| "off".to_string());
    let allow_client_totp_enrollment: bool =
        row.try_get("allow_client_totp_enrollment").unwrap_or(true);
    let protocol_v2: bool = row.try_get("embedded_protocol_v2").unwrap_or(false);
    let ui_theme: Option<serde_json::Value> = row
        .try_get::<serde_json::Value, _>("embedded_ui_theme")
        .ok()
        .and_then(|v| if v.is_null() { None } else { Some(v) });

    Ok(EmbeddedResolve::Ok(EmbeddedClient {
        client_row_id,
        tenant_id,
        client_id,
        token_audience,
        parent_origins,
        allow_user_registration,
        mfa_policy,
        allow_client_totp_enrollment,
        protocol_v2,
        ui_theme,
    }))
}

fn json_err(code: &str, status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

fn map_app_error(e: AppError) -> Response {
    match e {
        AppError::Unauthorized => json_err(
            "INVALID_CREDENTIALS",
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ),
        AppError::Forbidden => json_err("FORBIDDEN", StatusCode::FORBIDDEN, "forbidden"),
        AppError::ForbiddenWithReason(msg) => json_err("FORBIDDEN", StatusCode::FORBIDDEN, &msg),
        AppError::NotFound => json_err("NOT_FOUND", StatusCode::NOT_FOUND, "not found"),
        AppError::Validation(msg) => json_err("VALIDATION_ERROR", StatusCode::BAD_REQUEST, &msg),
        _ => json_err(
            "INTERNAL_ERROR",
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error",
        ),
    }
}

#[derive(Debug)]
struct EmbeddedValidated {
    ec: EmbeddedClient,
}

async fn delete_embedded_csrf_redis(state: &Arc<AppState>, csrf_token: &str) {
    let t = normalize_embedded_csrf_value(csrf_token);
    if t.is_empty() {
        return;
    }
    let key = csrf_redis_key(state.as_ref(), &t);
    let mut r = state.auth.redis.clone();
    let _: Result<(), _> = r.del::<_, ()>(&key).await;
}

/// Normalize a CSRF token from cookie or JSON body: trim and strip RFC6265-style surrounding quotes.
fn normalize_embedded_csrf_value(raw: &str) -> String {
    let t = raw.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(t)
        .trim();
    t.to_string()
}

/// Collect all `embedded_csrf` cookie values from the request.
///
/// Safari / ITP may send multiple cookies with the same name (stale + new) and the order can be
/// unstable across contexts. For embedded POSTs we validate by matching the **body** `csrf_token`
/// against any cookie value rather than picking an arbitrary "last one".
fn cookie_csrf_tokens(headers: &HeaderMap) -> Vec<String> {
    let raw = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(';') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix(CSRF_COOKIE)
            && let Some(v) = rest.strip_prefix('=')
        {
            let t = normalize_embedded_csrf_value(v);
            if !t.is_empty() {
                out.push(t);
            }
        }
    }
    out
}

fn embedded_csrf_cookie_pair_headers(
    csrf: &str,
    secure: bool,
    same_site: &str,
    partitioned: bool,
    ttl_secs: i64,
) -> Result<(Vec<HeaderValue>, HeaderValue), AppError> {
    let secure_flag = if secure { "; Secure" } else { "" };
    let partitioned_flag = if partitioned { "; Partitioned" } else { "" };
    let flags = format!("{secure_flag}{partitioned_flag}");
    // Clear legacy + alternate attribute variants (Safari may keep stale cookies if flags differ).
    let mut clears = Vec::new();
    for ss in ["Lax", "None"] {
        for sec in [false, true] {
            for part in ["", "; Partitioned"] {
                let sec_flag = if sec { "; Secure" } else { "" };
                let clear = format!(
                    "{CSRF_COOKIE}=; Path=/; HttpOnly; SameSite={ss}; Max-Age=0{sec_flag}{part}"
                );
                clears.push(
                    HeaderValue::from_str(&clear)
                        .map_err(|_| AppError::Internal("invalid Set-Cookie".to_string()))?,
                );
            }
        }
    }
    let set = format!(
        "{CSRF_COOKIE}={csrf}; Path=/; HttpOnly; SameSite={same_site}; Max-Age={ttl_secs}{flags}"
    );
    Ok((
        clears,
        HeaderValue::from_str(&set)
            .map_err(|_| AppError::Internal("invalid Set-Cookie".to_string()))?,
    ))
}

fn apply_embedded_no_store_headers(res: &mut Response) {
    res.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    res.headers_mut().insert(PRAGMA, HeaderValue::from_static("no-cache"));
    res.headers_mut().insert(EXPIRES, HeaderValue::from_static("0"));
}

/// `GET|POST /api/embedded/csrf-check` — whether the browser sent a matching `embedded_csrf` cookie.
///
/// POST body `{ "csrf_token": "..." }` verifies the HttpOnly cookie matches the page token (recommended).
pub async fn embedded_csrf_check(
    headers: HeaderMap,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    let ok = if let Some(Json(v)) = body {
        let token = v
            .get("csrf_token")
            .and_then(|x| x.as_str())
            .map(normalize_embedded_csrf_value)
            .unwrap_or_default();
        if token.is_empty() {
            false
        } else {
            cookie_csrf_tokens(&headers).iter().any(|t| t == &token)
        }
    } else {
        cookie_csrf_tokens(&headers)
            .iter()
            .any(|t| !t.trim().is_empty())
    };
    let mut res = if ok {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "code": "CSRF_MISSING" })),
        )
            .into_response()
    };
    apply_embedded_no_store_headers(&mut res);
    res
}

fn map_embedded_register_error(e: AppError) -> Response {
    match e {
        AppError::Validation(msg) => json_err("VALIDATION_ERROR", StatusCode::BAD_REQUEST, &msg),
        AppError::Unauthorized => json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid or expired verification token",
        ),
        AppError::Database(ref err) => {
            if let Some(db) = err.as_database_error()
                && db.code().as_deref() == Some("23505")
            {
                return json_err(
                    "EMAIL_EXISTS",
                    StatusCode::CONFLICT,
                    "email already registered",
                );
            }
            map_app_error(e)
        }
        _ => map_app_error(e),
    }
}

async fn check_ip_limit(state: &AppState, ip: &str) -> Result<(), Response> {
    let max = state.config.auth.embedded_login_ip_max_attempts;
    if max == 0 {
        return Ok(());
    }
    let win = state.config.auth.embedded_login_ip_window_seconds.max(1);
    let key = ip_limit_redis_key(state, ip);
    let mut r = state.auth.redis.clone();
    let n: i64 = r.incr(&key, 1).await.map_err(|_| {
        json_err(
            "INTERNAL_ERROR",
            StatusCode::INTERNAL_SERVER_ERROR,
            "redis error",
        )
    })?;
    if n == 1 {
        let _: Result<(), _> = r.expire(&key, win as i64).await;
    }
    if n > max as i64 {
        return Err(json_err(
            "RATE_LIMITED",
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
        ));
    }
    Ok(())
}

/// Shared checks for embedded JSON POSTs: IP limit, CSRF cookie+body, Redis binding, client resolve, parent origin.
/// When `consume_csrf` is `true`, the CSRF Redis key is deleted (one-shot, e.g. login or verify complete).
async fn validate_embedded_csrf_and_origin(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    conn: Option<SocketAddr>,
    client_id: &str,
    csrf_body: &str,
    consume_csrf: bool,
) -> Result<EmbeddedValidated, Response> {
    let ip = client_ip(headers, conn, state.config.auth.trust_x_forwarded_for);
    check_ip_limit(state, &ip).await?;

    let client_id = client_id.trim();
    let csrf_body = normalize_embedded_csrf_value(csrf_body);
    if client_id.is_empty() || csrf_body.is_empty() {
        return Err(json_err(
            "VALIDATION_ERROR",
            StatusCode::BAD_REQUEST,
            "client_id and csrf_token are required",
        ));
    }

    let cookie_tokens = cookie_csrf_tokens(headers);
    if cookie_tokens.is_empty() {
        return Err(json_err(
            "CSRF_INVALID",
            StatusCode::FORBIDDEN,
            "missing csrf cookie",
        ));
    };

    if !cookie_tokens.iter().any(|t| t == &csrf_body) {
        tracing::debug!(
            cookie_value_count = cookie_tokens.len(),
            body_token_len = csrf_body.len(),
            "embedded csrf: cookie values do not match body csrf_token"
        );
        return Err(json_err(
            "CSRF_INVALID",
            StatusCode::FORBIDDEN,
            "csrf mismatch",
        ));
    }

    let mut rconn = state.auth.redis.clone();
    let key = csrf_redis_key(state.as_ref(), &csrf_body);
    let bound: Option<String> = rconn.get(&key).await.map_err(|_| {
        json_err(
            "INTERNAL_ERROR",
            StatusCode::INTERNAL_SERVER_ERROR,
            "redis error",
        )
    })?;

    let Some(bound_cid) = bound.filter(|s| !s.is_empty()) else {
        return Err(json_err(
            "CSRF_INVALID",
            StatusCode::FORBIDDEN,
            "invalid or expired csrf",
        ));
    };

    if bound_cid != client_id {
        return Err(json_err(
            "CSRF_INVALID",
            StatusCode::FORBIDDEN,
            "csrf client mismatch",
        ));
    }

    let ec = match resolve_embedded_client(&state.pool, client_id)
        .await
        .map_err(|_| {
            json_err(
                "INTERNAL_ERROR",
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
            )
        })? {
        EmbeddedResolve::UnknownClient => {
            return Err(json_err(
                "UNKNOWN_CLIENT",
                StatusCode::NOT_FOUND,
                "unknown OAuth client_id",
            ));
        }
        EmbeddedResolve::Disabled => {
            return Err(json_err(
                "EMBEDDED_DISABLED",
                StatusCode::FORBIDDEN,
                "embedded iframe login is disabled for this client; enable it in admin",
            ));
        }
        EmbeddedResolve::Ok(ec) => ec,
    };

    let reported = request_parent_origin(headers);
    let relax = state.config.auth.embedded_relax_parent_origin_check;
    if !embedded_origin_allowed(
        headers,
        reported.as_deref(),
        &ec.parent_origins,
        relax,
        state.config.server.issuer.as_str(),
    ) {
        return Err(json_err(
            "ORIGIN_FORBIDDEN",
            StatusCode::FORBIDDEN,
            "origin not allowed",
        ));
    }

    if consume_csrf {
        let _: Result<(), _> = rconn.del::<_, ()>(&key).await;
    }

    Ok(EmbeddedValidated { ec })
}

/// `GET /embedded-login?client_id=...`
pub async fn embedded_login_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<EmbeddedLoginQuery>,
) -> Result<Response, AppError> {
    let client_id = q.client_id.trim();
    if client_id.is_empty() {
        return Ok(json_err(
            "VALIDATION_ERROR",
            StatusCode::BAD_REQUEST,
            "client_id is required",
        ));
    }

    let ec = match resolve_embedded_client(&state.pool, client_id).await? {
        EmbeddedResolve::UnknownClient => {
            let safe = escape_html_text(client_id);
            let body = format!(
                r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Embedded login</title></head><body>
<p><strong>Unknown OAuth client_id.</strong></p>
<p>Received <code>client_id</code>: <code>{safe}</code> (length {} UTF-8 bytes).</p>
<p>Typical causes: this Auth Service process uses a <strong>different Postgres</strong> than the admin UI / <code>DATABASE__URL</code> where the client was created; typo; or invisible characters when pasting the id.</p>
<p>Verify in SQL on the <strong>same</strong> database as this server: <code>SELECT client_id FROM clients WHERE client_id = '{safe}';</code></p>
</body></html>"#,
                client_id.len(),
            );
            return Ok((StatusCode::NOT_FOUND, Html(body)).into_response());
        }
        EmbeddedResolve::Disabled => {
            let body = r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Embedded login</title></head><body>
<p><strong>Embedded iframe login is disabled</strong> for this OAuth client.</p>
<p>In the admin dashboard, open the client, enable <strong>Embedded iframe login</strong>, add <strong>Parent origins</strong>
(including your app’s origin and the Auth UI origin, e.g. <code>http://localhost:8080</code>), then save.</p>
</body></html>"#;
            return Ok((StatusCode::FORBIDDEN, Html(body)).into_response());
        }
        EmbeddedResolve::Ok(ec) => ec,
    };

    let reported = request_parent_origin(&headers);
    let relax = state.config.auth.embedded_relax_parent_origin_check;
    if !embedded_origin_allowed(
        &headers,
        reported.as_deref(),
        &ec.parent_origins,
        relax,
        state.config.server.issuer.as_str(),
    ) {
        let reported_dbg = reported
            .as_deref()
            .map(escape_html_text)
            .unwrap_or_else(|| {
                "(none — open the auth page only inside your app’s iframe, not in a new tab)"
                    .to_string()
            });
        let origins_list = ec
            .parent_origins
            .iter()
            .map(|s| format!("<li><code>{}</code></li>", escape_html_text(s)))
            .collect::<String>();
        let body = format!(
            r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Embedded login</title></head><body>
<p><strong>Referer/Origin check failed.</strong></p>
<p>This request’s parent context was parsed as: <code>{reported_dbg}</code></p>
<p>The check uses the <strong>embedding page</strong> (e.g. <code>http://localhost:9999</code>), <em>not</em> the Auth Service URL (<code>http://localhost:8080</code>).
Add your demo app’s exact origin(s) under OAuth client <strong>Parent origins</strong> in the admin UI, for example:</p>
<ul>
<li><code>http://localhost:9999</code> and <code>http://127.0.0.1:9999</code> (both if you switch hostnames)</li>
<li><code>http://localhost:8080</code> (for CSP / framing — keep this too)</li>
</ul>
<p>Configured allowlist for this client:</p>
<ul>{origins_list}</ul>
<p>Local dev only: set <code>AUTH__EMBEDDED_RELAX_PARENT_ORIGIN_CHECK=true</code> on Auth Service to skip this check.</p>
</body></html>"#
        );
        return Ok((StatusCode::FORBIDDEN, Html(body)).into_response());
    }

    let csp = build_frame_ancestors_csp(
        state.config.auth.embedded_csp_include_self,
        &ec.parent_origins,
    );
    let csp_h =
        HeaderValue::from_str(&csp).map_err(|_| AppError::Internal("invalid CSP".to_string()))?;

    let csrf = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut rconn = state.auth.redis.clone();
    let key = csrf_redis_key(state.as_ref(), &csrf);
    let _: () = rconn
        .set_ex(&key, ec.client_id.as_str(), CSRF_TTL_SECS as u64)
        .await?;

    let (secure, same_site, partitioned) = embedded_csrf_cookie_attrs_for_request(
        &state.config,
        &headers,
        &ec.parent_origins,
        relax,
    );
    let (cookie_clear_hs, cookie_set_h) = embedded_csrf_cookie_pair_headers(
        &csrf,
        secure,
        same_site,
        partitioned,
        CSRF_TTL_SECS,
    )?;

    let post_targets: Vec<String> = ec.parent_origins.clone();
    let target_origin = reported
        .clone()
        .or_else(|| ec.parent_origins.first().cloned());

    let return_to = validate_embedded_return_to_url(
        q.return_to.as_deref(),
        &ec.parent_origins,
        relax,
    );

    let (locale, show_locale_switcher, dir) = resolve_embedded_locale(
        q.lang.as_deref(),
        ec.ui_theme.as_ref(),
        &state.config.auth.embedded_default_locale,
        state.config.auth.embedded_show_locale_switcher,
    );
    let messages = messages_for_locale(&locale);

    let cfg = json!({
        "client_id": ec.client_id,
        "csrf_token": csrf,
        "registration_enabled": ec.allow_user_registration,
        "client_mfa_required": ec.mfa_policy == "required",
        "allowed_parent_origins": ec.parent_origins,
        "post_message_targets": post_targets,
        "referrer_origin": reported,
        "target_origin": target_origin,
        "protocol_v2": ec.protocol_v2,
        "initial_theme": ec.ui_theme.clone().unwrap_or(serde_json::Value::Null),
        "return_to": return_to,
        "locale": locale,
        "dir": dir,
        "show_locale_switcher": show_locale_switcher,
        "locales": LOCALES,
        "locale_labels": locale_labels(),
        "messages": messages,
        "all_messages": all_messages(),
    });
    let cfg_json = serde_json::to_string(&cfg).map_err(|e| AppError::Internal(e.to_string()))?;

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="{locale}" dir="{dir}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Account</title>
  <style>
    :root {{
      --idp-color-primary: #2563eb;
      --idp-color-primary-hover: #1d4ed8;
      --idp-color-on-primary: #ffffff;
      --idp-color-bg: #f1f5f9;
      --idp-color-surface: #ffffff;
      --idp-color-text: #0f172a;
      --idp-color-muted: #64748b;
      --idp-color-border: #e2e8f0;
      --idp-color-input-bg: #ffffff;
      --idp-color-error: #dc2626;
      --idp-color-error-bg: #fef2f2;
      --idp-radius-sm: 8px;
      --idp-radius-md: 12px;
      --idp-radius-lg: 16px;
      --idp-space-sm: 8px;
      --idp-space-md: 16px;
      --idp-space-lg: 24px;
      --idp-font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      --idp-shadow: 0 4px 24px rgba(15, 23, 42, 0.08);
    }}
    html.idp-scheme-dark {{
      --idp-color-primary: #3b82f6;
      --idp-color-primary-hover: #60a5fa;
      --idp-color-bg: #0f172a;
      --idp-color-surface: #1e293b;
      --idp-color-text: #f1f5f9;
      --idp-color-muted: #94a3b8;
      --idp-color-border: #334155;
      --idp-color-input-bg: #0f172a;
      --idp-color-error: #f87171;
      --idp-color-error-bg: #450a0a;
      --idp-shadow: 0 4px 24px rgba(0, 0, 0, 0.35);
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    html, body {{
      height: 100%;
      margin: 0;
    }}
    body {{
      font-family: var(--idp-font);
      background: var(--idp-color-bg);
      color: var(--idp-color-text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }}
    .idp-root {{
      min-height: 100%;
      display: flex;
      align-items: flex-start;
      justify-content: center;
      padding: var(--idp-space-lg) var(--idp-space-md);
    }}
    .idp-card {{
      width: 100%;
      max-width: 400px;
      background: var(--idp-color-surface);
      border: 1px solid var(--idp-color-border);
      border-radius: var(--idp-radius-lg);
      box-shadow: var(--idp-shadow);
      padding: var(--idp-space-lg);
    }}
    .idp-header {{ margin-bottom: var(--idp-space-md); }}
    .idp-title {{
      margin: 0 0 0.25rem;
      font-size: 1.375rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: var(--idp-color-text);
    }}
    .idp-subtitle {{
      margin: 0;
      font-size: 0.875rem;
      color: var(--idp-color-muted);
    }}
    .tabs {{
      display: flex;
      gap: 4px;
      padding: 4px;
      margin: 0 0 var(--idp-space-md);
      background: var(--idp-color-bg);
      border-radius: var(--idp-radius-md);
      border: 1px solid var(--idp-color-border);
    }}
    .tab {{
      flex: 1;
      padding: 0.625rem 0.75rem;
      border: none;
      background: transparent;
      color: var(--idp-color-muted);
      cursor: pointer;
      font-size: 0.875rem;
      font-weight: 500;
      font-family: inherit;
      border-radius: calc(var(--idp-radius-md) - 4px);
      transition: background 0.15s, color 0.15s, box-shadow 0.15s;
    }}
    .tab:hover:not(.active) {{
      color: var(--idp-color-text);
      background: rgba(255, 255, 255, 0.5);
    }}
    html.idp-scheme-dark .tab:hover:not(.active) {{
      background: rgba(255, 255, 255, 0.06);
    }}
    .tab.active {{
      background: var(--idp-color-surface);
      color: var(--idp-color-primary);
      font-weight: 600;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.1);
    }}
    .field {{
      display: block;
      margin-bottom: var(--idp-space-md);
    }}
    .field-label {{
      display: block;
      margin-bottom: 0.375rem;
      font-size: 0.8125rem;
      font-weight: 500;
      color: var(--idp-color-text);
    }}
    .field input {{
      width: 100%;
      padding: 0.6875rem 0.875rem;
      font-size: 0.9375rem;
      font-family: inherit;
      color: var(--idp-color-text);
      background: var(--idp-color-input-bg);
      border: 1px solid var(--idp-color-border);
      border-radius: var(--idp-radius-sm);
      transition: border-color 0.15s, box-shadow 0.15s;
    }}
    .field select {{
      width: 100%;
      padding: 0.6875rem 0.875rem;
      font-size: 0.9375rem;
      font-family: inherit;
      color: var(--idp-color-text);
      background: var(--idp-color-input-bg);
      border: 1px solid var(--idp-color-border);
      border-radius: var(--idp-radius-sm);
    }}
    .field input:focus {{
      outline: none;
      border-color: var(--idp-color-primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.2);
    }}
    html.idp-scheme-dark .field input:focus {{
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.25);
    }}
    .btn {{
      display: block;
      width: 100%;
      margin-top: var(--idp-space-sm);
      padding: 0.75rem 1rem;
      font-size: 0.9375rem;
      font-weight: 600;
      font-family: inherit;
      cursor: pointer;
      border: none;
      border-radius: var(--idp-radius-sm);
      transition: background 0.15s, transform 0.1s;
    }}
    .btn:active {{ transform: scale(0.98); }}
    .btn-primary {{
      background: var(--idp-color-primary);
      color: var(--idp-color-on-primary);
    }}
    .btn-primary:hover {{ background: var(--idp-color-primary-hover); }}
    .btn-secondary {{
      background: transparent;
      color: var(--idp-color-primary);
      border: 1px solid var(--idp-color-border);
      font-weight: 500;
    }}
    .btn-secondary:hover {{
      background: var(--idp-color-bg);
      border-color: var(--idp-color-primary);
    }}
    .err {{
      color: var(--idp-color-error);
      background: var(--idp-color-error-bg);
      font-size: 0.8125rem;
      margin: 0 0 var(--idp-space-md);
      padding: 0.625rem 0.75rem;
      border-radius: var(--idp-radius-sm);
      border: 1px solid rgba(220, 38, 38, 0.2);
    }}
    .err:empty {{ display: none; }}
    #mfa {{ display: none; margin-top: var(--idp-space-md); padding-top: var(--idp-space-md); border-top: 1px solid var(--idp-color-border); }}
    .panel {{ display: none; }}
    .panel.active {{ display: block; }}
    .hint {{
      font-size: 0.8125rem;
      color: var(--idp-color-muted);
      margin: 0 0 var(--idp-space-md);
      line-height: 1.45;
    }}
    .hint a {{ color: var(--idp-color-primary); }}
    #totpRegQr {{
      display: none;
      max-width: 100%;
      height: auto;
      image-rendering: pixelated;
      border: 1px solid var(--idp-color-border);
      border-radius: var(--idp-radius-sm);
      margin: var(--idp-space-sm) 0;
    }}
    #totpRegSecret {{
      font-size: 0.72rem;
      white-space: pre-wrap;
      word-break: break-all;
      margin: var(--idp-space-sm) 0;
      padding: 0.5rem;
      background: var(--idp-color-bg);
      border-radius: var(--idp-radius-sm);
      color: var(--idp-color-muted);
    }}
    #cookieChecking {{
      text-align: center;
      padding: 2rem;
      color: var(--idp-color-muted);
    }}
  </style>
</head>
<body>
  <div class="idp-root">
  <div class="idp-card">
  <div id="cookieChecking" class="hint" data-i18n="checkingSession">Checking session…</div>

  <div id="cookieGate" style="display:none">
    <div class="idp-header">
      <h1 class="idp-title" data-i18n="cookiesRequired">Cookies required</h1>
      <p class="idp-subtitle" data-i18n="cookiesBlocked">Your browser blocked cookies for embedded sign-in.</p>
    </div>
    <p class="hint" data-i18n="cookiesHint">Click below to allow cookies (Safari / strict tracking prevention), or open sign-in in a new tab.</p>
    <div id="cookieGateErr" class="err" role="alert"></div>
    <button type="button" id="cookieGateBtn" class="btn btn-primary" data-i18n="allowCookies">Allow cookies</button>
    <p class="hint" style="margin-top:1rem;text-align:center"><a id="cookieGateOpenTab" href='#' target="_blank" rel="noopener" data-i18n="openNewTab">Open sign-in in a new tab</a></p>
  </div>

  <div id="mainUi" style="display:none">
  <div id="localeRow" style="display:none;margin-bottom:var(--idp-space-md);">
    <label class="field" style="margin-bottom:0">
      <span class="field-label" data-i18n="language">Language</span>
      <select id="localeSelect" aria-label="Language"></select>
    </label>
  </div>
  <div class="idp-header">
    <h1 class="idp-title" data-i18n="account">Account</h1>
    <p class="idp-subtitle" data-i18n="subtitle">Sign in or create an account</p>
  </div>
  <div id="tabs" class="tabs" style="display:none">
    <button type="button" class="tab active" id="tabLogin" data-i18n="signIn">Sign in</button>
    <button type="button" class="tab" id="tabRegister" style="display:none" data-i18n="register">Register</button>
  </div>
  <div id="err" class="err" role="alert"></div>

  <div id="loginPanel" class="panel active">
    <form id="f">
      <label class="field"><span class="field-label" data-i18n="email">Email</span><input type="email" name="email" autocomplete="username" required></label>
      <label class="field"><span class="field-label" data-i18n="password">Password</span><input type="password" name="password" autocomplete="current-password" required></label>
      <button type="submit" class="btn btn-primary" data-i18n="continue">Continue</button>
    </form>
    <div id="mfa">
      <label class="field"><span class="field-label" data-i18n="authenticatorCode">Authenticator code</span><input type="text" name="totp" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code"></label>
      <button type="button" id="mfaBtn" class="btn btn-primary" data-i18n="verify">Verify</button>
    </div>
  </div>

  <div id="registerPanel" class="panel">
    <form id="rf">
      <label class="field"><span class="field-label" data-i18n="email">Email</span><input type="email" name="email" autocomplete="email" required></label>
      <label class="field"><span class="field-label" data-i18n="password">Password</span><input type="password" name="password" autocomplete="new-password" required minlength="10"></label>
      <p class="hint" data-i18n="passwordHint">Minimum 10 characters. We will email a 6-digit code.</p>
      <button type="submit" class="btn btn-primary" data-i18n="createAccount">Create account</button>
    </form>
  </div>

  <div id="verifyPanel" class="panel">
    <p class="hint" data-i18n="verifyHint">Enter the code sent to your email.</p>
    <form id="vf">
      <label class="field"><span class="field-label" data-i18n="verificationCode">Verification code</span><input type="text" name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required></label>
      <button type="submit" class="btn btn-primary" data-i18n="verifySignIn">Verify &amp; sign in</button>
    </form>
    <button type="button" id="resendBtn" class="btn btn-secondary" data-i18n="resendCode">Resend code</button>
  </div>

  <div id="loginCtePanel" class="panel">
    <p class="hint" id="loginCteTitle" data-i18n="loginCteTitle">2FA is required. We sent a 6-digit code to your email. Enter it to set up the Authenticator.</p>
    <form id="lcef">
      <label class="field"><span class="field-label" data-i18n="emailCode">Email code</span><input type="text" name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required></label>
      <button type="submit" class="btn btn-primary" data-i18n="continue">Continue</button>
    </form>
    <button type="button" id="loginCteResendBtn" class="btn btn-secondary" data-i18n="resendCode">Resend code</button>
  </div>

  <div id="totpRegPanel" class="panel">
    <p class="hint" id="totpRegTitle" data-i18n="totpRegTitle">Authenticator is required for this client. Scan the QR or use the secret, then enter a 6-digit code.</p>
    <p id="totpRegHint" class="hint"></p>
    <img id="totpRegQr" alt="Scan this QR code with your authenticator app" width="200" height="200" />
    <pre id="totpRegSecret"></pre>
    <form id="tf">
      <label class="field"><span class="field-label" data-i18n="authenticatorCode">Authenticator code</span><input type="text" name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required></label>
      <button type="submit" class="btn btn-primary" data-i18n="completeRegistration">Complete registration</button>
    </form>
  </div>
  </div>
  </div>
  </div>

  <script>
(function() {{
  const CFG = {cfg_json};
  const LOCALE_STORAGE_KEY = 'embedded.locale';
  let currentLocale = CFG.locale || 'en';
  let currentMessages = CFG.messages || {{}};

  function localeDir(loc) {{
    return loc === 'ar' ? 'rtl' : 'ltr';
  }}

  function t(key) {{
    if (currentMessages && currentMessages[key]) return currentMessages[key];
    if (CFG.messages && CFG.messages[key]) return CFG.messages[key];
    return key;
  }}

  function applyI18n() {{
    document.querySelectorAll('[data-i18n]').forEach(function(el) {{
      var k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    }});
  }}

  function setLocale(loc) {{
    if (!CFG.all_messages || !CFG.all_messages[loc]) return;
    currentLocale = loc;
    currentMessages = CFG.all_messages[loc];
    document.documentElement.lang = loc;
    document.documentElement.dir = localeDir(loc);
    if (CFG.show_locale_switcher) {{
      try {{ sessionStorage.setItem(LOCALE_STORAGE_KEY, loc); }} catch (e) {{}}
    }}
    applyI18n();
    var sel = document.getElementById('localeSelect');
    if (sel && sel.value !== loc) sel.value = loc;
  }}

  function initLocaleSwitcher() {{
    if (CFG.show_locale_switcher) {{
      var stored = null;
      try {{ stored = sessionStorage.getItem(LOCALE_STORAGE_KEY); }} catch (e) {{}}
      if (stored && CFG.all_messages && CFG.all_messages[stored]) {{
        setLocale(stored);
      }}
      var row = document.getElementById('localeRow');
      var sel = document.getElementById('localeSelect');
      if (row && sel) {{
        row.style.display = '';
        var locs = CFG.locales || ['en', 'ru', 'th', 'ar', 'zh'];
        var labels = CFG.locale_labels || {{}};
        locs.forEach(function(loc) {{
          var opt = document.createElement('option');
          opt.value = loc;
          opt.textContent = labels[loc] || loc;
          if (loc === currentLocale) opt.selected = true;
          sel.appendChild(opt);
        }});
        sel.addEventListener('change', function() {{
          setLocale(sel.value);
        }});
      }}
    }}
    applyI18n();
  }}

  initLocaleSwitcher();

  let stepUpToken = null;
  let regEvToken = null;
  let regEnrollToken = null;
  var isLoginCte = false;
  var loginCteEmailToken = null;

  function parentTarget() {{
    if (CFG.target_origin) return CFG.target_origin;
    try {{
      if (document.referrer) return new URL(document.referrer).origin;
    }} catch (e) {{}}
    return CFG.post_message_targets[0] || '*';
  }}
  function sendToParent(payload) {{
    const t = parentTarget();
    if (window.parent) window.parent.postMessage(payload, t);
  }}
  function v2Envelope(type, extra) {{
    const o = {{
      v: 1,
      type: type,
      ts: Math.floor(Date.now() / 1000),
      source: 'auth_iframe',
      nonce: (window.crypto && window.crypto.randomUUID) ? window.crypto.randomUUID() : (String(Math.random()) + String(Date.now()))
    }};
    if (extra) {{
      for (const k in extra) {{
        if (Object.prototype.hasOwnProperty.call(extra, k)) o[k] = extra[k];
      }}
    }}
    return o;
  }}
  function postOk(data) {{
    if (CFG.protocol_v2) {{
      const typ = data.type;
      const rest = {{}};
      for (const k in data) {{ if (k !== 'type') rest[k] = data[k]; }}
      sendToParent(v2Envelope(typ, rest));
    }} else {{
      sendToParent(data);
    }}
  }}
  function postErr(code, msg) {{
    if (CFG.protocol_v2) sendToParent(v2Envelope('AUTH_ERROR', {{ error: code, message: msg || '' }}));
    else sendToParent({{ type: 'AUTH_ERROR', error: code, message: msg || '' }});
  }}
  function showErr(m) {{
    document.getElementById('err').textContent = m || '';
  }}

  /** Prefix when page is served under a reverse proxy (e.g. /_auth/embedded-login on demo apps). */
  function embeddedApiPrefix() {{
    var p = window.location.pathname || '';
    var marker = '/embedded-login';
    var i = p.indexOf(marker);
    if (i > 0) return p.slice(0, i);
    return '';
  }}
  function apiUrl(path) {{
    var prefix = embeddedApiPrefix();
    if (!path || path.charAt(0) !== '/') path = '/' + (path || '');
    return prefix + path;
  }}

  /** Mint one-time BFF code (never send short-lived access_token to parent). */
  async function postAuthSuccessBff(accessToken) {{
    try {{
      const res = await fetch(apiUrl('/api/session-code'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          access_token: accessToken,
          client_id: CFG.client_id,
          csrf_token: CFG.csrf_token
        }})
      }});
      const d = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && d.code) {{
        postOk({{
          type: 'AUTH_SUCCESS',
          code: d.code,
          expires_in: d.expires_in,
          token_type: d.token_type || 'embedded_session'
        }});
        if (window.opener && !window.opener.closed) {{
          try {{
            var om = (CFG.allowed_parent_origins && CFG.allowed_parent_origins[0]) ? String(CFG.allowed_parent_origins[0]) : '*';
            if (CFG.return_to) {{
              try {{ om = new URL(CFG.return_to).origin; }} catch (e0) {{}}
            }}
            if (CFG.protocol_v2) {{
              window.opener.postMessage(v2Envelope('AUTH_SUCCESS', {{ code: d.code, expires_in: d.expires_in, token_type: d.token_type || 'embedded_session' }}), om);
            }} else {{
              window.opener.postMessage({{ type: 'AUTH_SUCCESS', code: d.code, expires_in: d.expires_in, token_type: d.token_type || 'embedded_session' }}, om);
            }}
          }} catch (eOp) {{}}
        }}
        if (CFG.return_to) {{
          try {{
            var ru = new URL(CFG.return_to);
            ru.hash = 'embedded_session_code=' + encodeURIComponent(d.code);
            window.location.replace(ru.toString());
            setTimeout(function() {{ try {{ window.close(); }} catch (eC) {{}} }}, 400);
          }} catch (eR) {{
            showErr(t('signedInClose'));
          }}
          return true;
        }}
        return true;
      }}
      const errCode = d.code || 'SESSION_CODE_FAILED';
      postErr(errCode, d.error || String(d.code || 'session code failed'));
      showErr(d.error || errCode);
      return false;
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
      return false;
    }}
  }}

  const tabsEl = document.getElementById('tabs');
  const tabLogin = document.getElementById('tabLogin');
  const tabRegister = document.getElementById('tabRegister');
  const loginPanel = document.getElementById('loginPanel');
  const registerPanel = document.getElementById('registerPanel');
  const verifyPanel = document.getElementById('verifyPanel');
  const loginCtePanel = document.getElementById('loginCtePanel');
  const totpRegPanel = document.getElementById('totpRegPanel');

  function showPanel(name) {{
    loginPanel.classList.toggle('active', name === 'login');
    registerPanel.classList.toggle('active', name === 'register');
    verifyPanel.classList.toggle('active', name === 'verify');
    loginCtePanel.classList.toggle('active', name === 'loginCte');
    totpRegPanel.classList.toggle('active', name === 'totpReg');
    tabLogin.classList.toggle('active', name === 'login');
    tabRegister.classList.toggle('active', name === 'register');
  }}

  async function runTotpSetup() {{
    if (!regEnrollToken) return;
    showErr('');
    document.getElementById('totpRegHint').textContent = '';
    document.getElementById('totpRegSecret').textContent = '';
    const totpRegQr = document.getElementById('totpRegQr');
    totpRegQr.removeAttribute('src');
    totpRegQr.style.display = 'none';
    const totpPath = isLoginCte ? apiUrl('/api/login/client-totp-enroll/setup') : apiUrl('/api/register/client-totp/setup');
    try {{
      const res = await fetch(totpPath, {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          client_id: CFG.client_id,
          csrf_token: CFG.csrf_token,
          enrollment_token: regEnrollToken
        }})
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.otpauth_url) {{
        const hint = document.getElementById('totpRegHint');
        hint.innerHTML = 'Open your authenticator app: <a href=\"' + data.otpauth_url + '\" target=\"_blank\" rel=\"noopener\">add account (opens app)</a>';
        if (data.qr_svg_base64) {{
          totpRegQr.src = 'data:image/svg+xml;base64,' + data.qr_svg_base64;
          totpRegQr.style.display = 'block';
        }}
        if (data.secret_base32) {{
          document.getElementById('totpRegSecret').textContent = 'Secret (base32): ' + data.secret_base32;
        }}
        return;
      }}
      const code = data.code || 'SETUP_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }}

  if (CFG.registration_enabled) {{
    tabsEl.style.display = 'flex';
    tabRegister.style.display = 'block';
  }}

  tabLogin.addEventListener('click', function() {{
    showErr('');
    isLoginCte = false;
    loginCteEmailToken = null;
    showPanel('login');
  }});
  tabRegister.addEventListener('click', function() {{
    if (!CFG.registration_enabled) return;
    showErr('');
    isLoginCte = false;
    loginCteEmailToken = null;
    regEvToken = null;
    regEnrollToken = null;
    showPanel('register');
  }});

  const f = document.getElementById('f');
  const mfa = document.getElementById('mfa');
  f.addEventListener('submit', async function(ev) {{
    ev.preventDefault();
    showErr('');
    const fd = new FormData(f);
    const body = {{
      email: (fd.get('email') || '').toString().trim(),
      password: (fd.get('password') || '').toString(),
      client_id: CFG.client_id,
      csrf_token: CFG.csrf_token
    }};
    try {{
      const res = await fetch(apiUrl('/api/login'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.access_token) {{
        const ok = await postAuthSuccessBff(data.access_token);
        if (ok && !CFG.return_to && window.self === window.top && !window.frameElement) showErr(t('signedInClose'));
        return;
      }}
      if (data.client_totp_enrollment_required && data.enrollment_token) {{
        isLoginCte = true;
        loginCteEmailToken = null;
        regEnrollToken = data.enrollment_token;
        f.style.display = 'none';
        mfa.style.display = 'none';
        document.getElementById('totpRegTitle').textContent = t('totpRegTitle');
        showPanel('totpReg');
        showErr('');
        await runTotpSetup();
        return;
      }}
      if (data.client_totp_enroll_email_required && data.email_verification_token) {{
        isLoginCte = true;
        loginCteEmailToken = data.email_verification_token;
        f.style.display = 'none';
        mfa.style.display = 'none';
        showPanel('loginCte');
        showErr(t('loginCteTitle'));
        return;
      }}
      if (data.mfa_required && data.step_up_token) {{
        stepUpToken = data.step_up_token;
        f.style.display = 'none';
        mfa.style.display = 'block';
        return;
      }}
      if (data.totp_enrollment_required) {{
        postErr('TOTP_ENROLLMENT_REQUIRED', 'Complete two-factor enrollment in the admin app.');
        showErr('Enrollment required.');
        return;
      }}
      const code = data.code || 'AUTH_ERROR';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});
  document.getElementById('mfaBtn').addEventListener('click', async function() {{
    const totp = (document.querySelector('#mfa input[name=totp]') || {{ value: '' }}).value || '';
    if (!stepUpToken) return;
    showErr('');
    try {{
      const res = await fetch(apiUrl('/auth/login/mfa'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ step_up_token: stepUpToken, totp: totp.trim() }})
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.access_token) {{
        const ok = await postAuthSuccessBff(data.access_token);
        if (ok && !CFG.return_to && window.self === window.top && !window.frameElement) showErr(t('signedIn'));
        return;
      }}
      postErr(data.code || 'MFA_FAILED', data.error || '');
      showErr(data.error || 'MFA failed');
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
    }}
  }});

  const lcef = document.getElementById('lcef');
  lcef.addEventListener('submit', async function(ev) {{
    ev.preventDefault();
    if (!loginCteEmailToken) {{
      showErr('Start sign-in again from Login.');
      return;
    }}
    showErr('');
    const fd = new FormData(lcef);
    const body = {{
      client_id: CFG.client_id,
      csrf_token: CFG.csrf_token,
      code: (fd.get('code') || '').toString().trim(),
      email_verification_token: loginCteEmailToken
    }};
    try {{
      const res = await fetch(apiUrl('/api/login/verify-client-totp-enroll-email'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.client_totp_enroll_setup_token) {{
        regEnrollToken = data.client_totp_enroll_setup_token;
        loginCteEmailToken = null;
        document.getElementById('totpRegTitle').textContent = t('totpRegTitle');
        showPanel('totpReg');
        showErr('Add this account in your app, then enter a code below.');
        await runTotpSetup();
        return;
      }}
      const code = data.code || 'VERIFY_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  document.getElementById('loginCteResendBtn').addEventListener('click', async function() {{
    if (!loginCteEmailToken) {{
      showErr('Start sign-in again from Login.');
      return;
    }}
    showErr('');
    try {{
      const res = await fetch(apiUrl('/api/login/resend-client-totp-enroll-email'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          client_id: CFG.client_id,
          csrf_token: CFG.csrf_token,
          email_verification_token: loginCteEmailToken
        }})
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.email_verification_token) {{
        loginCteEmailToken = data.email_verification_token;
        showErr('New code sent.');
        return;
      }}
      const code = data.code || 'RESEND_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  const rf = document.getElementById('rf');
  rf.addEventListener('submit', async function(ev) {{
    ev.preventDefault();
    if (!CFG.registration_enabled) {{
      postErr('REGISTRATION_DISABLED', 'Registration is not enabled for this client.');
      return;
    }}
    showErr('');
    const fd = new FormData(rf);
    const body = {{
      email: (fd.get('email') || '').toString().trim(),
      password: (fd.get('password') || '').toString(),
      client_id: CFG.client_id,
      csrf_token: CFG.csrf_token
    }};
    try {{
      const res = await fetch(apiUrl('/api/register'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.email_verification_token) {{
        regEvToken = data.email_verification_token;
        showPanel('verify');
        showErr('Check your email for the code.');
        return;
      }}
      const code = data.code || 'REGISTRATION_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  const vf = document.getElementById('vf');
  vf.addEventListener('submit', async function(ev) {{
    ev.preventDefault();
    if (!regEvToken) {{
      showErr('Start registration again.');
      return;
    }}
    showErr('');
    const fd = new FormData(vf);
    const body = {{
      client_id: CFG.client_id,
      csrf_token: CFG.csrf_token,
      code: (fd.get('code') || '').toString().trim(),
      email_verification_token: regEvToken
    }};
    try {{
      const res = await fetch(apiUrl('/api/register/verify-email'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.client_totp_enrollment_required && data.enrollment_token) {{
        isLoginCte = false;
        regEnrollToken = data.enrollment_token;
        regEvToken = null;
        document.getElementById('totpRegTitle').textContent = t('totpRegTitle');
        showPanel('totpReg');
        showErr('Set up Authenticator to finish registration.');
        await runTotpSetup();
        return;
      }}
      if (res.ok && data.access_token) {{
        const ok = await postAuthSuccessBff(data.access_token);
        if (ok && !CFG.return_to && window.self === window.top && !window.frameElement) showErr(t('accountVerified'));
        return;
      }}
      const code = data.code || 'VERIFY_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  document.getElementById('tf').addEventListener('submit', async function(ev) {{
    ev.preventDefault();
    if (!regEnrollToken) {{
      showErr('Start registration or sign-in again.');
      return;
    }}
    showErr('');
    const fd = new FormData(document.getElementById('tf'));
    const body = {{
      client_id: CFG.client_id,
      csrf_token: CFG.csrf_token,
      enrollment_token: regEnrollToken,
      code: (fd.get('code') || '').toString().trim()
    }};
    const totpVPath = isLoginCte ? apiUrl('/api/login/client-totp-enroll/verify') : apiUrl('/api/register/client-totp/verify');
    try {{
      const res = await fetch(totpVPath, {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.access_token) {{
        const ok = await postAuthSuccessBff(data.access_token);
        if (ok) {{
          if (!CFG.return_to && window.self === window.top && !window.frameElement) {{
            showErr(isLoginCte ? t('signedIn') : t('registeredSignedIn'));
          }}
          regEnrollToken = null;
          isLoginCte = false;
        }}
        return;
      }}
      const code = data.code || 'CLIENT_TOTP_VERIFY_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  document.getElementById('resendBtn').addEventListener('click', async function() {{
    if (!regEvToken) {{
      showErr('Start registration again.');
      return;
    }}
    showErr('');
    try {{
      const res = await fetch(apiUrl('/api/register/resend-code'), {{
        method: 'POST',
        credentials: 'include',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          client_id: CFG.client_id,
          csrf_token: CFG.csrf_token,
          email_verification_token: regEvToken
        }})
      }});
      const data = await res.json().catch(function() {{ return {{}}; }});
      if (res.ok && data.email_verification_token) {{
        regEvToken = data.email_verification_token;
        showErr('New code sent.');
        return;
      }}
      const code = data.code || 'RESEND_FAILED';
      postErr(code, data.error || '');
      showErr(data.error || code);
    }} catch (e) {{
      postErr('NETWORK_ERROR', String(e));
      showErr('Network error');
    }}
  }});

  let mergedTheme = {{ v: 1 }};
  function normParentOrigin(og) {{
    return String(og || '').replace(/\/+$/, '');
  }}
  function allowParentOrigin(og) {{
    const site = normParentOrigin(og);
    if (!site) return false;
    const a = CFG.allowed_parent_origins || [];
    for (let i = 0; i < a.length; i++) {{
      if (normParentOrigin(a[i]) === site) return true;
    }}
    return false;
  }}
  function applyTheme(t) {{
    if (!t || t.v !== 1) return;
    const h = document.documentElement;
    if (t.colorScheme === 'dark') h.classList.add('idp-scheme-dark');
    else if (t.colorScheme === 'light') h.classList.remove('idp-scheme-dark');
    if (t.colors) {{
      const c = t.colors;
      if (c.primary) h.style.setProperty('--idp-color-primary', c.primary);
      if (c.onPrimary) h.style.setProperty('--idp-color-on-primary', c.onPrimary);
      if (c.background) h.style.setProperty('--idp-color-bg', c.background);
      if (c.surface) h.style.setProperty('--idp-color-surface', c.surface);
      if (c.error) h.style.setProperty('--idp-color-error', c.error);
    }}
    if (t.radius && t.radius.md != null) h.style.setProperty('--idp-radius-md', t.radius.md + 'px');
    if (t.spacing && t.spacing.md != null) h.style.setProperty('--idp-space-md', t.spacing.md + 'px');
    if (t.font && t.font.family) {{
      const m = {{ system: 'system-ui, sans-serif', serif: 'Georgia, serif', mono: 'ui-monospace, monospace' }};
      h.style.setProperty('--idp-font', m[t.font.family] || m.system);
    }}
  }}
  function mergeTheme(base, patch) {{
    if (!patch || patch.v !== 1) return base;
    const o = (base && base.v === 1) ? JSON.parse(JSON.stringify(base)) : {{ v: 1 }};
    if (patch.colorScheme) o.colorScheme = patch.colorScheme;
    if (patch.colors) {{
      o.colors = o.colors || {{}};
      for (const k of ['primary', 'onPrimary', 'background', 'surface', 'error']) {{
        if (patch.colors[k]) o.colors[k] = patch.colors[k];
      }}
    }}
    if (patch.radius) {{
      o.radius = o.radius || {{}};
      if (patch.radius.md != null) o.radius.md = patch.radius.md;
    }}
    if (patch.spacing) {{
      o.spacing = o.spacing || {{}};
      if (patch.spacing.md != null) o.spacing.md = patch.spacing.md;
    }}
    if (patch.font) o.font = Object.assign({{}}, o.font, patch.font);
    return o;
  }}
  if (CFG.initial_theme && CFG.initial_theme.v === 1) {{
    mergedTheme = mergeTheme(mergedTheme, CFG.initial_theme);
    applyTheme(mergedTheme);
  }}

  var embedReadySent = false;
  function emitEmbedReadyOnce() {{
    if (!CFG.protocol_v2 || embedReadySent) return;
    embedReadySent = true;
    sendToParent(v2Envelope('EMBED_READY', {{}}));
  }}

  if (CFG.protocol_v2) {{
    window.addEventListener('message', function(ev) {{
      if (ev.source !== window.parent) return;
      if (!allowParentOrigin(ev.origin)) return;
      let d = ev.data;
      if (typeof d === 'string') {{ try {{ d = JSON.parse(d); }} catch (e) {{ return; }} }}
      if (!d || d.v !== 1) return;
      if (d.source !== 'parent_sdk') return;
      if (d.type === 'INIT') {{
        const ok = allowParentOrigin(ev.origin);
        sendToParent(v2Envelope('INIT_ACK', {{ allowed: ok, client_id: CFG.client_id, protocol_version: 1 }}));
      }} else if (d.type === 'THEME_UPDATE' && d.theme && d.theme.v === 1) {{
        mergedTheme = mergeTheme(mergedTheme, d.theme);
        applyTheme(mergedTheme);
      }} else if (d.type === 'LOGOUT') {{
        showErr('');
        isLoginCte = false;
        loginCteEmailToken = null;
        showPanel('login');
        sendToParent(v2Envelope('SESSION_ENDED', {{ reason: 'logout' }}));
      }}
    }});
  }}

  async function runCsrfProbe() {{
    try {{
      var res = await fetch(apiUrl('/api/embedded/csrf-check'), {{
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ csrf_token: CFG.csrf_token }})
      }});
      return res.status === 204;
    }} catch (e) {{
      return false;
    }}
  }}

  function showMainUi() {{
    document.getElementById('cookieChecking').style.display = 'none';
    document.getElementById('cookieGate').style.display = 'none';
    document.getElementById('mainUi').style.display = '';
    emitEmbedReadyOnce();
  }}

  function cookiesLikelyFirstParty() {{
    try {{
      if (window.top === window.self) return true;
      return window.location.origin === window.parent.location.origin;
    }} catch (e) {{
      return false;
    }}
  }}

  async function bootEmbedded() {{
    var checkingEl = document.getElementById('cookieChecking');
    var gateEl = document.getElementById('cookieGate');
    var gateErr = document.getElementById('cookieGateErr');
    document.getElementById('cookieGateOpenTab').href = window.location.href;

    var ok = await runCsrfProbe();
    if (ok || cookiesLikelyFirstParty()) {{
      showMainUi();
      return;
    }}
    checkingEl.style.display = 'none';
    gateEl.style.display = 'block';
    var retried = false;
    try {{
      retried = !!new URL(window.location.href).searchParams.get('_emb');
    }} catch (e) {{}}
    gateErr.textContent = retried
      ? 'Cookies are still blocked. Use the same hostname as the demo (localhost vs 127.0.0.1), clear site data for this host, or allow cross-site cookies in browser settings.'
      : '';
  }}

  document.getElementById('cookieGateBtn').addEventListener('click', async function() {{
    var gateErr = document.getElementById('cookieGateErr');
    gateErr.textContent = '';
    try {{
      if (document.requestStorageAccess) {{
        await document.requestStorageAccess();
      }}
    }} catch (e) {{
      /* Safari may deny; reload below still picks up SameSite=Lax cookies on same-site proxy. */
    }}
    try {{
      var u = new URL(window.location.href);
      u.searchParams.set('_emb', String(Date.now()));
      window.location.replace(u.toString());
    }} catch (e) {{
      window.location.reload();
    }}
  }});

  bootEmbedded();
}})();
  </script>
</body>
</html>"#
    );

    let mut res = (StatusCode::OK, Html(html)).into_response();
    res.headers_mut().insert(
        axum::http::HeaderName::from_static("content-security-policy"),
        csp_h,
    );
    res.headers_mut().insert(
        axum::http::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    res.headers_mut().insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        ),
    );
    for clear_h in cookie_clear_hs {
        res.headers_mut().append(SET_COOKIE, clear_h);
    }
    res.headers_mut().append(SET_COOKIE, cookie_set_h);
    apply_embedded_no_store_headers(&mut res);
    Ok(res)
}

/// `POST /api/login` — iframe credential flow (JSON + CSRF cookie).
pub async fn embedded_login_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedLoginBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    let cmd = LoginCommand {
        tenant_id: ec.tenant_id,
        email: body.email.trim().to_string(),
        password: body.password,
        audience: ec.token_audience.clone(),
        oauth_client_id: Some(ec.client_id.clone()),
    };

    let login_result = state.auth.login(cmd).await;
    let r = match login_result {
        Ok(v) => v,
        Err(e) => return Ok(map_app_error(e)),
    };

    let resp = match r {
        LoginResult::Tokens(p) => {
            // Never return long-lived refresh tokens to the iframe document (parent uses BFF or `/oauth2/token`).
            let mut v = serde_json::to_value(&p).map_err(|e| AppError::Internal(e.to_string()))?;
            if let Some(obj) = v.as_object_mut() {
                obj.remove("refresh_token");
            }
            (Json(v).into_response(), true)
        }
        LoginResult::MfaRequired {
            mfa_required,
            step_up_token,
            token_type,
            expires_in,
        } => (
            Json(json!({
                "mfa_required": mfa_required,
                "step_up_token": step_up_token,
                "token_type": token_type,
                "expires_in": expires_in,
            }))
            .into_response(),
            false,
        ),
        LoginResult::TotpEnrollmentRequired {
            totp_enrollment_required,
            enrollment_token,
            token_type,
            expires_in,
        } => (
            Json(json!({
                "totp_enrollment_required": totp_enrollment_required,
                "enrollment_token": enrollment_token,
                "token_type": token_type,
                "expires_in": expires_in,
            }))
            .into_response(),
            false,
        ),
        LoginResult::ClientTotpEnrollmentRequired {
            client_totp_enrollment_required,
            enrollment_token,
            token_type,
            expires_in,
            oauth_client_id,
        } => (
            Json(json!({
                "client_totp_enrollment_required": client_totp_enrollment_required,
                "enrollment_token": enrollment_token,
                "token_type": token_type,
                "expires_in": expires_in,
                "oauth_client_id": oauth_client_id,
            }))
            .into_response(),
            false,
        ),
    };

    // Do not delete CSRF here: the iframe calls `POST /api/session-code` next (BFF one-time code),
    // which re-validates the same CSRF+cookie. CSRF is consumed in `embedded_session_code_api`.
    Ok(resp.0)
}

/// `POST /api/session-code` — mint a one-time code from a short-lived iframe `access_token` for BFF exchange (`grant_type=embedded_session` on `/oauth2/token`).
pub async fn embedded_session_code_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedSessionCodeBody>,
) -> Result<Response, AppError> {
    let _ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let (code, exp) = state
        .auth
        .create_embedded_exchange_code(body.access_token.trim(), body.client_id.trim())
        .await?;
    delete_embedded_csrf_redis(&state, &body.csrf_token).await;
    Ok(Json(json!({
        "code": code,
        "expires_in": exp,
        "token_type": "embedded_session"
    }))
    .into_response())
}

/// `POST /api/register` — embedded-only registration (returns email verification JWT; CSRF is not consumed).
pub async fn embedded_register_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if !ec.allow_user_registration {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "user registration is disabled for this OAuth client",
        ));
    }

    let email = body.email.trim().to_string();
    if ec.mfa_policy == "required" {
        if !ec.allow_client_totp_enrollment {
            return Ok(json_err(
                "MFA_ENROLLMENT_DISABLED",
                StatusCode::FORBIDDEN,
                "client MFA is required but Authenticator enrollment is disabled for this OAuth client",
            ));
        }
        let hash = match password::hash_password(&body.password).map_err(AppError::Validation) {
            Ok(h) => h,
            Err(e) => return Ok(map_embedded_register_error(e)),
        };
        let (_pid, jwt, exp) = match state
            .ev
            .start_embedded_pending_registration(
                ec.tenant_id,
                &ec.client_id,
                ec.client_row_id,
                &email,
                &hash,
                &ec.client_id,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Ok(map_embedded_register_error(e)),
        };
        return Ok(Json(json!({
            "email_verification_token": jwt,
            "expires_in": exp,
            "token_type": "email_verification",
            "registration_mode": "pending_mfa_required",
        }))
        .into_response());
    }

    let out = match state
        .auth
        .register(RegisterCommand {
            tenant_id: ec.tenant_id,
            email,
            password: body.password,
            registration_source: Some(ec.client_id.clone()),
        })
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(map_embedded_register_error(e)),
    };

    Ok(Json(json!({
        "email_verification_token": out.email_verification_token,
        "expires_in": out.expires_in,
        "token_type": out.token_type,
    }))
    .into_response())
}

fn map_verify_complete_error(e: AppError) -> Response {
    match e {
        AppError::Validation(_) | AppError::Unauthorized => json_err(
            "VERIFY_CODE_INVALID",
            StatusCode::BAD_REQUEST,
            "invalid or expired verification code",
        ),
        AppError::Forbidden => json_err(
            "VERIFY_LOCKED",
            StatusCode::FORBIDDEN,
            "verification failed too many times",
        ),
        AppError::ForbiddenWithReason(msg) => json_err("FORBIDDEN", StatusCode::FORBIDDEN, &msg),
        _ => map_app_error(e),
    }
}

/// `POST /api/register/verify-email` — existing user: tokens (CSRF consumed later on `POST /api/session-code`); pending required-MFA: enrollment JWT (keeps CSRF).
pub async fn embedded_register_verify_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterVerifyBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if !ec.allow_user_registration {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "user registration is disabled for this OAuth client",
        ));
    }

    let tok = body.email_verification_token.trim();

    if let Ok(pclaims) = state.auth.jwt.verify_pending_email_verification(tok) {
        if ec.mfa_policy != "required" {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::BAD_REQUEST,
                "email token does not match client registration mode",
            ));
        }
        let Ok(pending_id) = Uuid::parse_str(&pclaims.sub) else {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid verification token",
            ));
        };
        let Ok(tenant_id) = Uuid::parse_str(&pclaims.tenant_id) else {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid verification token",
            ));
        };
        let Ok(verification_id) = Uuid::parse_str(&pclaims.jti) else {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid verification token",
            ));
        };

        if tenant_id != ec.tenant_id {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::FORBIDDEN,
                "verification token does not match this client",
            ));
        }

        if let Err(e) = state
            .ev
            .complete_embedded_pending_email(
                pending_id,
                tenant_id,
                verification_id,
                body.code.trim(),
            )
            .await
        {
            return Ok(map_verify_complete_error(e));
        }

        let (enroll_jwt, exp) = state
            .auth
            .jwt
            .mint_embedded_pending_client_totp_enrollment(
                pending_id,
                tenant_id,
                &ec.token_audience,
                ec.client_row_id,
                &ec.client_id,
            )?;

        return Ok(Json(json!({
            "client_totp_enrollment_required": true,
            "enrollment_token": enroll_jwt,
            "expires_in": exp,
            "token_type": "embedded_pending_client_totp",
        }))
        .into_response());
    }

    let claims = match state.auth.jwt.verify_email_verification(tok) {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired email verification token",
            ));
        }
    };
    let Ok(user_id) = Uuid::parse_str(&claims.sub) else {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid verification token",
        ));
    };
    let Ok(tenant_id) = Uuid::parse_str(&claims.tenant_id) else {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid verification token",
        ));
    };
    let Ok(verification_id) = Uuid::parse_str(&claims.jti) else {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid verification token",
        ));
    };

    if tenant_id != ec.tenant_id {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "verification token does not match this client",
        ));
    }

    let pair = match state
        .auth
        .complete_email_verification(
            user_id,
            tenant_id,
            verification_id,
            body.code.trim(),
            &ec.token_audience,
        )
        .await
    {
        Ok(p) => p,
        Err(e) => return Ok(map_verify_complete_error(e)),
    };

    let v = serde_json::to_value(&pair).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(v).into_response())
}

/// `POST /api/register/resend-code` — issue a new email verification JWT (CSRF not consumed).
pub async fn embedded_register_resend_code(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterResendBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if !ec.allow_user_registration {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "user registration is disabled for this OAuth client",
        ));
    }

    let tok = body.email_verification_token.trim();

    if let Ok(pc) = state.auth.jwt.verify_pending_email_verification(tok) {
        let Ok(pending_id) = Uuid::parse_str(&pc.sub) else {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid verification token",
            ));
        };
        let Ok(tenant_id) = Uuid::parse_str(&pc.tenant_id) else {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid verification token",
            ));
        };
        if tenant_id != ec.tenant_id {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::FORBIDDEN,
                "verification token does not match this client",
            ));
        }
        let email: Option<String> = sqlx::query_scalar(
            "SELECT email FROM embedded_pending_registrations WHERE id = $1 AND tenant_id = $2 AND email_verified_at IS NULL AND expires_at > NOW()",
        )
        .bind(pending_id)
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
        let Some(email) = email else {
            return Ok(json_err(
                "NOT_FOUND",
                StatusCode::NOT_FOUND,
                "pending registration not found",
            ));
        };
        let (jwt, exp) = state
            .ev
            .resend_embedded_pending_registration(pending_id, tenant_id, &email)
            .await?;
        return Ok(Json(json!({
            "email_verification_token": jwt,
            "expires_in": exp,
            "token_type": "email_verification"
        }))
        .into_response());
    }

    let claims = match state.auth.jwt.verify_email_verification(tok) {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "VERIFY_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired email verification token",
            ));
        }
    };
    let Ok(user_id) = Uuid::parse_str(&claims.sub) else {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid verification token",
        ));
    };
    let Ok(tenant_id) = Uuid::parse_str(&claims.tenant_id) else {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid verification token",
        ));
    };

    if tenant_id != ec.tenant_id {
        return Ok(json_err(
            "VERIFY_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "verification token does not match this client",
        ));
    }

    let email: Option<String> =
        sqlx::query_scalar("SELECT email FROM users WHERE id = $1 AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;

    let Some(email) = email else {
        return Ok(json_err(
            "NOT_FOUND",
            StatusCode::NOT_FOUND,
            "user not found",
        ));
    };

    let (jwt, exp) = state
        .ev
        .resend_registration(user_id, tenant_id, &email)
        .await?;

    Ok(Json(json!({
        "email_verification_token": jwt,
        "expires_in": exp,
        "token_type": "email_verification"
    }))
    .into_response())
}

/// `POST /api/register/client-totp/setup` — pending registration only; returns otpauth URL, base32 secret, and SVG QR as base64.
pub async fn embedded_register_client_totp_setup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterTotpSetupBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if !ec.allow_user_registration || ec.mfa_policy != "required" {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "client TOTP setup is not available for this OAuth client",
        ));
    }

    let c = match state
        .auth
        .jwt
        .verify_embedded_pending_client_totp_enrollment(body.enrollment_token.trim())
    {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "ENROLLMENT_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired enrollment token",
            ));
        }
    };

    let Ok(pending_id) = Uuid::parse_str(&c.sub) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };
    let Ok(tenant_id) = Uuid::parse_str(&c.tenant_id) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };
    if tenant_id != ec.tenant_id
        || c.public_oauth_client_id != ec.client_id
        || c.oauth_client_row_id != ec.client_row_id.to_string()
    {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "enrollment token does not match this client",
        ));
    }

    let (url, b32) = match state
        .totp
        .begin_pending_client_totp_setup(pending_id, tenant_id, &ec.client_id)
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(map_app_error(e)),
    };

    let qr_svg_base64 = match otpauth_url_qr_svg_base64(&url) {
        Ok(s) => s,
        Err(e) => return Ok(map_app_error(e)),
    };

    Ok(Json(json!({
        "otpauth_url": url,
        "secret_base32": b32,
        "qr_svg_base64": qr_svg_base64,
    }))
    .into_response())
}

/// `POST /api/register/client-totp/verify` — confirm Authenticator code, create user, return tokens (consumes CSRF).
pub async fn embedded_register_client_totp_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterTotpVerifyBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if !ec.allow_user_registration || ec.mfa_policy != "required" {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "client TOTP verify is not available for this OAuth client",
        ));
    }

    let c = match state
        .auth
        .jwt
        .verify_embedded_pending_client_totp_enrollment(body.enrollment_token.trim())
    {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "ENROLLMENT_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired enrollment token",
            ));
        }
    };

    let Ok(pending_id) = Uuid::parse_str(&c.sub) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };
    let Ok(tenant_id) = Uuid::parse_str(&c.tenant_id) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };
    let Ok(oauth_row) = Uuid::parse_str(&c.oauth_client_row_id) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };

    if tenant_id != ec.tenant_id
        || c.public_oauth_client_id != ec.client_id
        || oauth_row != ec.client_row_id
    {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "enrollment token does not match this client",
        ));
    }

    if let Err(e) = state
        .totp
        .complete_pending_client_totp_setup(pending_id, tenant_id, &ec.client_id, body.code.trim())
        .await
    {
        return Ok(match e {
            AppError::Unauthorized => json_err(
                "CLIENT_TOTP_VERIFY_FAILED",
                StatusCode::BAD_REQUEST,
                "invalid authenticator code",
            ),
            _ => map_app_error(e),
        });
    }

    let pair = match state
        .auth
        .finalize_embedded_pending_registration(
            pending_id,
            tenant_id,
            &ec.token_audience,
            oauth_row,
        )
        .await
    {
        Ok(p) => p,
        Err(e) => return Ok(map_embedded_register_error(e)),
    };

    let v = serde_json::to_value(&pair).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(v).into_response())
}

// --- Login: client MFA required but not enrolled — email first, then client TOTP (no access token) ---

/// `POST /api/login/verify-client-totp-enroll-email` — legacy email gate (login now returns setup token directly).
pub async fn embedded_login_verify_cte_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterVerifyBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    let (tok, exp) = match state
        .auth
        .verify_client_totp_enroll_email_and_mint_setup(
            &body.email_verification_token,
            body.code.trim(),
            &ec.client_id,
            &ec.token_audience,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(map_app_error(e)),
    };

    Ok(Json(json!({
        "client_totp_enroll_setup_token": tok,
        "token_type": "client_totp_enroll_setup",
        "expires_in": exp,
    }))
    .into_response())
}

/// `POST /api/login/resend-client-totp-enroll-email` — new code + JWT (CSRF not consumed).
pub async fn embedded_login_resend_cte_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterResendBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    let c = match state
        .auth
        .jwt
        .verify_email_verification(body.email_verification_token.trim())
    {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "EMAIL_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired email verification token",
            ));
        }
    };
    let user_id = match Uuid::parse_str(&c.sub) {
        Ok(v) => v,
        Err(_) => {
            return Ok(json_err(
                "EMAIL_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid email verification token",
            ));
        }
    };
    let tenant_id = match Uuid::parse_str(&c.tenant_id) {
        Ok(v) => v,
        Err(_) => {
            return Ok(json_err(
                "EMAIL_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid email verification token",
            ));
        }
    };
    if tenant_id != ec.tenant_id {
        return Ok(json_err(
            "EMAIL_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "email token does not match this client",
        ));
    }
    let email: String =
        match sqlx::query_scalar("SELECT email FROM users WHERE id = $1 AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await?
        {
            Some(e) => e,
            None => {
                return Ok(json_err(
                    "NOT_FOUND",
                    StatusCode::NOT_FOUND,
                    "user not found",
                ));
            }
        };
    if !ec.allow_client_totp_enrollment || ec.mfa_policy != "required" {
        return Ok(json_err(
            "REGISTRATION_DISABLED",
            StatusCode::FORBIDDEN,
            "client 2FA enrollment is not available",
        ));
    }
    let (jwt, ex) = match state
        .ev
        .resend_client_totp_enroll_email(user_id, tenant_id, &email, &ec.client_id)
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(map_app_error(e)),
    };
    Ok(Json(json!({
        "email_verification_token": jwt,
        "expires_in": ex,
        "token_type": "email_verification"
    }))
    .into_response())
}

/// `POST /api/login/client-totp-enroll/setup` — setup JWT as `enrollment_token`.
pub async fn embedded_login_client_totp_enroll_setup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterTotpSetupBody>,
) -> Result<Response, AppError> {
    let ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        false,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    let c = match state
        .auth
        .jwt
        .verify_client_totp_enroll_after_email(body.enrollment_token.trim())
    {
        Ok(c) => c,
        Err(_) => {
            return Ok(json_err(
                "ENROLLMENT_TOKEN_INVALID",
                StatusCode::UNAUTHORIZED,
                "invalid or expired client TOTP setup token; verify email first",
            ));
        }
    };
    let tenant_id = Uuid::parse_str(&c.tenant_id).map_err(|_| AppError::Unauthorized)?;
    let Ok(oauth_row) = Uuid::parse_str(&c.oauth_client_row_id) else {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid enrollment token",
        ));
    };

    if tenant_id != ec.tenant_id
        || c.public_oauth_client_id != ec.client_id
        || oauth_row != ec.client_row_id
    {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::FORBIDDEN,
            "enrollment token does not match this client",
        ));
    }

    let (url, b32) = match state
        .auth
        .client_totp_enroll_setup_after_email_bearer(body.enrollment_token.trim())
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(map_app_error(e)),
    };
    let qr = match otpauth_url_qr_svg_base64(&url) {
        Ok(s) => s,
        Err(e) => return Ok(map_app_error(e)),
    };
    Ok(Json(json!({
        "otpauth_url": url,
        "secret_base32": b32,
        "qr_svg_base64": qr,
    }))
    .into_response())
}

/// `POST /api/login/client-totp-enroll/verify` — TOTP + setup JWT; access/refresh; consumes CSRF.
pub async fn embedded_login_client_totp_enroll_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(conn): ConnectInfo<SocketAddr>,
    Json(body): Json<EmbeddedRegisterTotpVerifyBody>,
) -> Result<Response, AppError> {
    let _ec = match validate_embedded_csrf_and_origin(
        &state,
        &headers,
        Some(conn),
        &body.client_id,
        &body.csrf_token,
        true,
    )
    .await
    {
        Ok(v) => v.ec,
        Err(resp) => return Ok(resp),
    };

    if state
        .auth
        .jwt
        .verify_client_totp_enroll_after_email(body.enrollment_token.trim())
        .is_err()
    {
        return Ok(json_err(
            "ENROLLMENT_TOKEN_INVALID",
            StatusCode::UNAUTHORIZED,
            "invalid or expired client TOTP setup token",
        ));
    }

    let pair = match state
        .auth
        .client_totp_enroll_verify_after_email_bearer(
            body.enrollment_token.trim(),
            body.code.trim(),
        )
        .await
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(match e {
                AppError::Unauthorized => json_err(
                    "CLIENT_TOTP_VERIFY_FAILED",
                    StatusCode::BAD_REQUEST,
                    "invalid authenticator code",
                ),
                _ => map_app_error(e),
            });
        }
    };

    let v = serde_json::to_value(&pair).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(v).into_response())
}

#[cfg(test)]
mod client_ip_unit_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use axum::http::HeaderName;

    use super::*;

    #[test]
    fn client_ip_ignores_xff_when_untrusted() {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("9.9.9.9"),
        );
        let conn = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 1234));
        let ip = client_ip(&h, conn, false);
        assert_eq!(ip, "1.2.3.4");
    }

    #[test]
    fn client_ip_uses_xff_when_trusted() {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("9.9.9.9"),
        );
        let conn = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 1234));
        let ip = client_ip(&h, conn, true);
        assert_eq!(ip, "9.9.9.9");
    }
}

#[cfg(test)]
mod embedded_cookie_unit_tests {
    use axum::http::HeaderValue;

    use super::*;

    fn hdrs(referer: Option<&str>, host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_str(host).unwrap());
        if let Some(r) = referer {
            h.insert(REFERER, HeaderValue::from_str(r).unwrap());
        }
        h
    }

    fn parents7010() -> Vec<String> {
        vec![
            "http://localhost:7010".to_string(),
            "http://127.0.0.1:7010".to_string(),
        ]
    }

    fn parents7011() -> Vec<String> {
        vec![
            "http://localhost:7011".to_string(),
            "http://127.0.0.1:7011".to_string(),
        ]
    }

    #[test]
    fn same_site_proxy_detected_from_referer() {
        let h = hdrs(Some("http://localhost:7010/"), "localhost:7010");
        assert!(embedded_request_is_same_site_as_host(&h, &parents7010()));
    }

    #[test]
    fn cross_site_embed_not_same_host() {
        let h = hdrs(Some("http://localhost:7010/"), "localhost:8080");
        assert!(!embedded_request_is_same_site_as_host(&h, &parents7010()));
    }

    #[test]
    fn host_site_origin_includes_port() {
        let h = hdrs(None, "localhost:7010");
        assert_eq!(
            host_site_origin(&h, &parents7010()).as_deref(),
            Some("http://localhost:7010")
        );
    }

    #[test]
    fn same_site_proxy_with_forwarded_host() {
        let mut h = hdrs(Some("http://localhost:7010/"), "backend:8080");
        h.insert(
            axum::http::HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("localhost:7010"),
        );
        assert!(embedded_request_is_same_site_as_host(&h, &parents7010()));
    }

    #[test]
    fn docker_proxy_infers_browser_host_from_referer() {
        let h = hdrs(Some("http://localhost:7011/"), "backend:8080");
        assert_eq!(
            embedded_browser_host(&h, &parents7011()).as_deref(),
            Some("localhost:7011")
        );
        assert!(embedded_request_is_same_site_as_host(&h, &parents7011()));
    }

    #[test]
    fn top_level_on_parent_host_allowed_without_referer() {
        let mut h = hdrs(None, "backend:8080");
        h.insert(
            axum::http::HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("localhost:7010"),
        );
        let parents = parents7010();
        assert!(embedded_origin_allowed(
            &h,
            None,
            &parents,
            false,
            "http://localhost:8080",
        ));
    }
}
