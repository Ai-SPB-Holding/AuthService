//! Tenant Manager user invitation links.

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::email::ExmailMailer;
use crate::http::handlers::admin_portal::insert_audit_log;
use crate::security::password::{hash_password, PasswordPolicy};
use crate::services::app_state::AppState;
use crate::services::errors::AppError;
use crate::services::tenant_user_profile::{
    load_tenant_profile_schema, merge_profile_data, profile_display_name, public_profile_fields,
    user_fill_fields, validate_manager_profile_data, validate_user_profile_data,
    UserProfileFieldDef,
};

pub fn invite_token_hash(token: &str) -> String {
    let d = Sha256::digest(token.trim().as_bytes());
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

fn generate_invite_token() -> String {
    format!("{}{}", Uuid::new_v4(), Uuid::new_v4()).replace('-', "")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteEmailMode {
    Corporate,
    Explicit,
    UserProvided,
}

impl InviteEmailMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Corporate => "corporate",
            Self::Explicit => "explicit",
            Self::UserProvided => "user_provided",
        }
    }

    fn from_str(s: &str) -> Result<Self, AppError> {
        match s {
            "corporate" => Ok(Self::Corporate),
            "explicit" => Ok(Self::Explicit),
            "user_provided" => Ok(Self::UserProvided),
            _ => Err(AppError::Validation("invalid email_mode".to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitePasswordMode {
    ManagerSet,
    UserProvided,
}

impl InvitePasswordMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::ManagerSet => "manager_set",
            Self::UserProvided => "user_provided",
        }
    }

    fn from_str(s: &str) -> Result<Self, AppError> {
        match s {
            "manager_set" => Ok(Self::ManagerSet),
            "user_provided" => Ok(Self::UserProvided),
            _ => Err(AppError::Validation("invalid password_mode".to_string())),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteRequest {
    pub profile_data: serde_json::Value,
    pub email_mode: InviteEmailMode,
    #[serde(default)]
    pub email_local: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub password_mode: InvitePasswordMode,
    #[serde(default)]
    pub password: Option<String>,
    /// Complexity rules when `password_mode` is `user_provided`.
    #[serde(default)]
    pub password_policy: Option<PasswordPolicy>,
    pub target_client_id: String,
}

#[derive(Debug, Serialize)]
pub struct CreateInviteResponse {
    pub id: Uuid,
    pub invite_url: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct InviteListRow {
    pub id: Uuid,
    pub profile_data: serde_json::Value,
    pub profile_display: String,
    pub email_mode: String,
    pub email: Option<String>,
    pub password_mode: String,
    pub target_client_id: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct InvitePublicView {
    pub profile_data: serde_json::Value,
    pub profile_fields: Vec<UserProfileFieldDef>,
    /// Visible fields the invitee must fill on the accept page (`manager_fills = false`).
    pub user_fill_fields: Vec<UserProfileFieldDef>,
    pub profile_display: String,
    pub email_mode: String,
    pub email: Option<String>,
    pub email_masked: Option<String>,
    pub corporate_mail_domain: Option<String>,
    pub password_mode: String,
    pub target_client_id: String,
    pub requires_email_input: bool,
    pub requires_email_verification: bool,
    pub requires_password_input: bool,
    pub password_policy: PasswordPolicy,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct AcceptInviteRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Invitee-provided profile values for fields with `manager_fills = false`.
    #[serde(default)]
    pub profile_data: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct AcceptInviteResponse {
    pub redirect_to: String,
    pub user_id: Uuid,
}

struct InviteRow {
    id: Uuid,
    tenant_id: Uuid,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    profile_data: serde_json::Value,
    email_mode: String,
    email_local: Option<String>,
    email: Option<String>,
    email_verified_on_accept: bool,
    password_mode: String,
    password_hash: Option<String>,
    password_policy: PasswordPolicy,
    target_client_id: String,
    pending_email: Option<String>,
    email_code_hash: Option<String>,
    email_code_verified_at: Option<DateTime<Utc>>,
    email_code_sent_at: Option<DateTime<Utc>>,
}

fn parse_password_policy(value: Option<serde_json::Value>) -> PasswordPolicy {
    value
        .and_then(|v| serde_json::from_value::<PasswordPolicy>(v).ok())
        .unwrap_or_default()
}

fn row_to_invite(r: &sqlx::postgres::PgRow) -> InviteRow {
    InviteRow {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        expires_at: r.get("expires_at"),
        used_at: r.get("used_at"),
        profile_data: r.get("profile_data"),
        email_mode: r.get("email_mode"),
        email_local: r.get("email_local"),
        email: r.get("email"),
        email_verified_on_accept: r.get("email_verified_on_accept"),
        password_mode: r.get("password_mode"),
        password_hash: r.get("password_hash"),
        password_policy: parse_password_policy(r.try_get("password_policy").ok()),
        target_client_id: r.get("target_client_id"),
        pending_email: r.get("pending_email"),
        email_code_hash: r.get("email_code_hash"),
        email_code_verified_at: r.get("email_code_verified_at"),
        email_code_sent_at: r.get("email_code_sent_at"),
    }
}

fn mask_email(email: &str) -> String {
    let (local, domain) = email.split_once('@').unwrap_or((email, ""));
    if local.len() <= 2 {
        return format!("*@{domain}");
    }
    format!("{}***@{domain}", &local[..2])
}

fn hash_email_code(code: &str, pepper: Option<&str>) -> Result<String, AppError> {
    let input = match pepper {
        Some(p) => format!("{code}{p}"),
        None => code.to_string(),
    };
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let argon2 = Argon2::default();
    let h = argon2
        .hash_password(input.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(h.to_string())
}

fn verify_email_code(code: &str, stored: &str, pepper: Option<&str>) -> bool {
    let input = match pepper {
        Some(p) => format!("{code}{p}"),
        None => code.to_string(),
    };
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default()
        .verify_password(input.as_bytes(), &parsed)
        .is_ok()
}

async fn load_invite_by_token(pool: &PgPool, token: &str) -> Result<InviteRow, AppError> {
    let th = invite_token_hash(token);
    let row = sqlx::query(
        "SELECT id, tenant_id, expires_at, used_at, profile_data,
                email_mode, email_local, email, email_verified_on_accept, password_mode,
                password_hash, password_policy, target_client_id, pending_email, email_code_hash,
                email_code_verified_at, email_code_sent_at
         FROM user_invitations WHERE token_hash = $1",
    )
    .bind(th)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(row_to_invite(&row))
}

fn ensure_invite_active(inv: &InviteRow) -> Result<(), AppError> {
    if inv.used_at.is_some() {
        return Err(AppError::Validation("invitation already used".to_string()));
    }
    if inv.expires_at < Utc::now() {
        return Err(AppError::Validation("invitation expired".to_string()));
    }
    Ok(())
}

async fn tenant_corporate_domain(pool: &PgPool, tenant_id: Uuid) -> Result<Option<String>, AppError> {
    let domain: Option<String> =
        sqlx::query_scalar("SELECT corporate_mail_domain FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_one(pool)
            .await?;
    Ok(domain
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty()))
}

async fn ensure_client_in_tenant(
    pool: &PgPool,
    tenant_id: Uuid,
    client_id: &str,
) -> Result<(), AppError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM clients c
            WHERE c.client_id = $2
              AND (
                c.tenant_id = $1
                OR EXISTS (
                    SELECT 1 FROM client_tenants ct
                    WHERE ct.client_row_id = c.id AND ct.tenant_id = $1
                )
              )
        )",
    )
    .bind(tenant_id)
    .bind(client_id.trim())
    .fetch_one(pool)
    .await?;
    if ok {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "client {} not found in tenant",
            client_id.trim()
        )))
    }
}

pub async fn create_invite(
    state: &AppState,
    tenant_id: Uuid,
    created_by: Uuid,
    req: CreateInviteRequest,
) -> Result<CreateInviteResponse, AppError> {
    let schema = load_tenant_profile_schema(&state.pool, tenant_id).await?;
    let profile_data = validate_manager_profile_data(&schema, &req.profile_data)?;
    let target_client_id = req.target_client_id.trim().to_string();
    if target_client_id.is_empty() {
        return Err(AppError::Validation(
            "target_client_id is required".to_string(),
        ));
    }
    ensure_client_in_tenant(&state.pool, tenant_id, &target_client_id).await?;

    let (email, email_verified_on_accept) = match req.email_mode {
        InviteEmailMode::Corporate => {
            let domain = tenant_corporate_domain(&state.pool, tenant_id)
                .await?
                .ok_or_else(|| {
                    AppError::Validation(
                        "corporate mail domain is not configured for this tenant".to_string(),
                    )
                })?;
            let local = req
                .email_local
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::Validation("email_local is required for corporate email".to_string())
                })?
                .to_lowercase();
            if local.contains('@') || local.is_empty() {
                return Err(AppError::Validation(
                    "email_local must not contain @".to_string(),
                ));
            }
            (Some(format!("{local}@{domain}")), true)
        }
        InviteEmailMode::Explicit => {
            let email = req
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::Validation("email is required for explicit mode".to_string())
                })?
                .to_lowercase();
            if !email.contains('@') {
                return Err(AppError::Validation("invalid email".to_string()));
            }
            (Some(email), true)
        }
        InviteEmailMode::UserProvided => (None, false),
    };

    let password_hash = match req.password_mode {
        InvitePasswordMode::ManagerSet => {
            let password = req
                .password
                .as_deref()
                .ok_or_else(|| {
                    AppError::Validation("password is required for manager_set mode".to_string())
                })?;
            if password.len() < 10 {
                return Err(AppError::Validation(
                    "password must be at least 10 characters".to_string(),
                ));
            }
            Some(hash_password(password).map_err(AppError::Internal)?)
        }
        InvitePasswordMode::UserProvided => None,
    };

    let password_policy = match req.password_mode {
        InvitePasswordMode::UserProvided => req
            .password_policy
            .unwrap_or_default()
            .normalize()
            .map_err(AppError::Validation)?,
        InvitePasswordMode::ManagerSet => PasswordPolicy::default(),
    };
    let password_policy_json =
        serde_json::to_value(&password_policy).map_err(|e| AppError::Internal(e.to_string()))?;

    let ttl = state.config.auth.user_invite_ttl_seconds.max(3600);
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl as i64);
    let id = Uuid::new_v4();
    let raw_token = generate_invite_token();
    let token_hash = invite_token_hash(&raw_token);

    sqlx::query(
        "INSERT INTO user_invitations
         (id, tenant_id, token_hash, expires_at, profile_data,
          email_mode, email_local, email, email_verified_on_accept, password_mode,
          password_hash, password_policy, target_client_id, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&token_hash)
    .bind(expires_at)
    .bind(&profile_data)
    .bind(req.email_mode.as_str())
    .bind(req.email_local.as_deref().map(str::trim))
    .bind(email.as_deref())
    .bind(email_verified_on_accept)
    .bind(req.password_mode.as_str())
    .bind(password_hash.as_deref())
    .bind(&password_policy_json)
    .bind(&target_client_id)
    .bind(created_by)
    .execute(&state.pool)
    .await?;

    let base = state
        .config
        .auth
        .tenant_manager_base_url()
        .unwrap_or_else(|| "/tenant-manager/".to_string());
    let invite_url = format!("{}/invite/{}", base.trim_end_matches('/'), raw_token);

    insert_audit_log(
        &state.pool,
        tenant_id,
        Some(created_by),
        "tenant_manager.invite_create",
        Some(&id.to_string()),
        Some(serde_json::json!({
            "target_client_id": target_client_id,
            "email_mode": req.email_mode.as_str(),
        })),
    )
    .await;

    Ok(CreateInviteResponse {
        id,
        invite_url,
        expires_at,
    })
}

pub async fn list_pending_invites(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Vec<InviteListRow>, AppError> {
    let schema = load_tenant_profile_schema(pool, tenant_id).await?;
    let rows = sqlx::query(
        "SELECT id, profile_data, email_mode, email, password_mode,
                target_client_id, expires_at, created_at
         FROM user_invitations
         WHERE tenant_id = $1 AND used_at IS NULL AND expires_at > NOW()
         ORDER BY created_at DESC
         LIMIT 200",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .iter()
        .map(|r| {
            let profile_data: serde_json::Value = r.get("profile_data");
            InviteListRow {
                id: r.get("id"),
                profile_data: profile_data.clone(),
                profile_display: profile_display_name(&schema, &profile_data),
                email_mode: r.get("email_mode"),
                email: r.get("email"),
                password_mode: r.get("password_mode"),
                target_client_id: r.get("target_client_id"),
                expires_at: r.get("expires_at"),
                created_at: r.get("created_at"),
            }
        })
        .collect())
}

pub async fn cancel_invite(
    pool: &PgPool,
    tenant_id: Uuid,
    invite_id: Uuid,
    actor_user_id: Uuid,
) -> Result<(), AppError> {
    let n = sqlx::query(
        "DELETE FROM user_invitations
         WHERE id = $1 AND tenant_id = $2 AND used_at IS NULL",
    )
    .bind(invite_id)
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    insert_audit_log(
        pool,
        tenant_id,
        Some(actor_user_id),
        "tenant_manager.invite_cancel",
        Some(&invite_id.to_string()),
        None,
    )
    .await;
    Ok(())
}

pub async fn cancel_all_pending_invites(
    pool: &PgPool,
    tenant_id: Uuid,
    actor_user_id: Uuid,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        "DELETE FROM user_invitations
         WHERE tenant_id = $1 AND used_at IS NULL AND expires_at > NOW()",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    let deleted = result.rows_affected();
    if deleted > 0 {
        insert_audit_log(
            pool,
            tenant_id,
            Some(actor_user_id),
            "tenant_manager.invite_cancel_all",
            None,
            Some(serde_json::json!({ "deleted": deleted })),
        )
        .await;
    }
    Ok(deleted)
}

pub async fn get_invite_public_view(
    state: &AppState,
    token: &str,
) -> Result<InvitePublicView, AppError> {
    let inv = load_invite_by_token(&state.pool, token).await?;
    ensure_invite_active(&inv)?;
    let email_mode = InviteEmailMode::from_str(&inv.email_mode)?;
    let password_mode = InvitePasswordMode::from_str(&inv.password_mode)?;
    let domain = tenant_corporate_domain(&state.pool, inv.tenant_id).await?;
    let schema = load_tenant_profile_schema(&state.pool, inv.tenant_id).await?;
    let profile_fields = public_profile_fields(&schema);
    let invitee_fields = user_fill_fields(&schema);

    Ok(InvitePublicView {
        profile_data: inv.profile_data.clone(),
        profile_fields,
        user_fill_fields: invitee_fields,
        profile_display: profile_display_name(&schema, &inv.profile_data),
        email_mode: inv.email_mode.clone(),
        email: inv.email.clone(),
        email_masked: inv.email.as_deref().map(mask_email),
        corporate_mail_domain: domain,
        password_mode: inv.password_mode.clone(),
        target_client_id: inv.target_client_id.clone(),
        requires_email_input: email_mode == InviteEmailMode::UserProvided,
        requires_email_verification: email_mode == InviteEmailMode::UserProvided,
        requires_password_input: password_mode == InvitePasswordMode::UserProvided,
        password_policy: inv.password_policy.clone(),
        expires_at: inv.expires_at,
    })
}

#[derive(Debug, Deserialize)]
pub struct SendInviteEmailCodeRequest {
    pub email: String,
}

pub async fn send_invite_email_code(
    state: &AppState,
    token: &str,
    req: SendInviteEmailCodeRequest,
) -> Result<serde_json::Value, AppError> {
    let inv = load_invite_by_token(&state.pool, token).await?;
    ensure_invite_active(&inv)?;
    if InviteEmailMode::from_str(&inv.email_mode)? != InviteEmailMode::UserProvided {
        return Err(AppError::Validation(
            "email verification not required for this invitation".to_string(),
        ));
    }

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::Validation("invalid email".to_string()));
    }

    let dup: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2))",
    )
    .bind(inv.tenant_id)
    .bind(&email)
    .fetch_one(&state.pool)
    .await?;
    if dup {
        return Err(AppError::Validation("email already registered".to_string()));
    }

    if let Some(sent_at) = inv.email_code_sent_at {
        let elapsed = Utc::now().signed_duration_since(sent_at);
        if elapsed.num_seconds() < 60 {
            return Err(AppError::Validation(format!(
                "resend available in {} seconds",
                60 - elapsed.num_seconds()
            )));
        }
    }

    let code: u32 = rand::thread_rng().gen_range(0..1_000_000);
    let code_s = format!("{code:06}");
    let pepper = state.config.email.code_pepper.as_deref();
    let hash = hash_email_code(&code_s, pepper)?;

    sqlx::query(
        "UPDATE user_invitations SET pending_email = $2, email_code_hash = $3,
         email_code_verified_at = NULL, email_code_sent_at = NOW()
         WHERE id = $1",
    )
    .bind(inv.id)
    .bind(&email)
    .bind(&hash)
    .execute(&state.pool)
    .await?;

    let mail = ExmailMailer::from_config(&state.config)?;
    mail.send_email_confirmation(&email, &code_s).await?;

    Ok(serde_json::json!({ "ok": true, "resend_after_seconds": 60 }))
}

#[derive(Debug, Deserialize)]
pub struct VerifyInviteEmailCodeRequest {
    pub email: String,
    pub code: String,
}

pub async fn verify_invite_email_code(
    state: &AppState,
    token: &str,
    req: VerifyInviteEmailCodeRequest,
) -> Result<serde_json::Value, AppError> {
    let inv = load_invite_by_token(&state.pool, token).await?;
    ensure_invite_active(&inv)?;

    let email = req.email.trim().to_lowercase();
    let code = req.code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::Validation("invalid verification code".to_string()));
    }

    let pending = inv
        .pending_email
        .as_deref()
        .ok_or_else(|| AppError::Validation("send verification code first".to_string()))?;
    if pending.to_lowercase() != email {
        return Err(AppError::Validation("email mismatch".to_string()));
    }

    let hash = inv
        .email_code_hash
        .as_deref()
        .ok_or_else(|| AppError::Validation("send verification code first".to_string()))?;
    let pepper = state.config.email.code_pepper.as_deref();
    if !verify_email_code(code, hash, pepper) {
        return Err(AppError::Validation("invalid verification code".to_string()));
    }

    sqlx::query(
        "UPDATE user_invitations SET email_code_verified_at = NOW(), email = $2 WHERE id = $1",
    )
    .bind(inv.id)
    .bind(&email)
    .execute(&state.pool)
    .await?;

    Ok(serde_json::json!({ "ok": true }))
}

async fn build_redirect_url(state: &AppState, tenant_id: Uuid, client_id: &str) -> Result<String, AppError> {
    let row = crate::services::client_oauth::resolve_client_for_tenant(
        &state.pool,
        client_id,
        tenant_id,
    )
    .await?;

    let embedded: bool = row.try_get("embedded_login_enabled").unwrap_or(false);
    let issuer = state.config.server.issuer.trim_end_matches('/');

    if embedded {
        return Ok(format!(
            "{issuer}/embedded-login?client_id={}",
            urlencoding::encode(client_id)
        ));
    }

    if let Some(login) = state.config.oidc.login_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let redirect_uri: String = row
            .try_get::<Option<serde_json::Value>, _>("allowed_redirect_uris")
            .ok()
            .flatten()
            .and_then(|v| v.as_array()?.first()?.as_str().map(String::from))
            .or_else(|| row.try_get("redirect_uri").ok())
            .unwrap_or_default();
        let scope: String = row.try_get("scopes").unwrap_or_else(|_| "openid profile email".to_string());
        let return_to = format!(
            "{issuer}/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}",
            urlencoding::encode(client_id),
            urlencoding::encode(&redirect_uri),
            urlencoding::encode(&scope),
        );
        return Ok(format!(
            "{}{}{}return_to={}",
            login,
            if login.contains('?') { "&" } else { "?" },
            "",
            urlencoding::encode(&return_to),
        ));
    }

    Ok(format!(
        "{issuer}/embedded-login?client_id={}",
        urlencoding::encode(client_id)
    ))
}

pub async fn accept_invite(
    state: &AppState,
    token: &str,
    req: AcceptInviteRequest,
) -> Result<AcceptInviteResponse, AppError> {
    let inv = load_invite_by_token(&state.pool, token).await?;
    ensure_invite_active(&inv)?;

    let email_mode = InviteEmailMode::from_str(&inv.email_mode)?;
    let password_mode = InvitePasswordMode::from_str(&inv.password_mode)?;

    let email = match email_mode {
        InviteEmailMode::UserProvided => {
            let email = req
                .email
                .as_deref()
                .or(inv.email.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::Validation("email is required".to_string()))?
                .to_lowercase();
            if inv.email_code_verified_at.is_none() {
                return Err(AppError::Validation(
                    "email must be verified before accepting invitation".to_string(),
                ));
            }
            email
        }
        _ => inv
            .email
            .clone()
            .ok_or_else(|| AppError::Internal("invite missing email".to_string()))?,
    };

    let password_hash = match password_mode {
        InvitePasswordMode::ManagerSet => inv
            .password_hash
            .clone()
            .ok_or_else(|| AppError::Internal("invite missing password hash".to_string()))?,
        InvitePasswordMode::UserProvided => {
            let password = req
                .password
                .as_deref()
                .ok_or_else(|| AppError::Validation("password is required".to_string()))?;
            inv.password_policy
                .validate_password(password)
                .map_err(AppError::Validation)?;
            hash_password(password).map_err(AppError::Internal)?
        }
    };

    let dup: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2))",
    )
    .bind(inv.tenant_id)
    .bind(&email)
    .fetch_one(&state.pool)
    .await?;
    if dup {
        return Err(AppError::Validation("email already registered".to_string()));
    }

    let schema = load_tenant_profile_schema(&state.pool, inv.tenant_id).await?;
    let user_profile = validate_user_profile_data(
        &schema,
        req.profile_data
            .as_ref()
            .unwrap_or(&serde_json::json!({})),
    )?;
    let profile_data = merge_profile_data(&inv.profile_data, &user_profile);

    let user_id = Uuid::new_v4();
    let email_verified = inv.email_verified_on_accept || inv.email_code_verified_at.is_some();

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, is_active, is_locked, email_verified,
         registration_source, profile_data)
         VALUES ($1,$2,$3,true,false,$4,$5,$6)",
    )
    .bind(user_id)
    .bind(inv.tenant_id)
    .bind(&email)
    .bind(email_verified)
    .bind(&inv.target_client_id)
    .bind(&profile_data)
    .execute(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO credentials (user_id, tenant_id, password_hash) VALUES ($1,$2,$3)")
        .bind(user_id)
        .bind(inv.tenant_id)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE user_invitations SET used_at = NOW() WHERE id = $1 AND used_at IS NULL")
        .bind(inv.id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    let redirect_to = build_redirect_url(state, inv.tenant_id, &inv.target_client_id).await?;

    insert_audit_log(
        &state.pool,
        inv.tenant_id,
        None,
        "tenant_manager.invite_accept",
        Some(&user_id.to_string()),
        Some(serde_json::json!({
            "invite_id": inv.id,
            "email": email,
            "target_client_id": inv.target_client_id,
        })),
    )
    .await;

    Ok(AcceptInviteResponse {
        redirect_to,
        user_id,
    })
}

pub async fn get_tenant_settings(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<serde_json::Value, AppError> {
    let domain = tenant_corporate_domain(pool, tenant_id).await?;
    let schema = load_tenant_profile_schema(pool, tenant_id).await?;
    let clients = sqlx::query(
        "SELECT DISTINCT c.client_id
         FROM clients c
         WHERE c.tenant_id = $1
            OR EXISTS (
                SELECT 1 FROM client_tenants ct
                WHERE ct.client_row_id = c.id AND ct.tenant_id = $1
            )
         ORDER BY c.client_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(serde_json::json!({
        "corporate_mail_domain": domain,
        "user_profile_schema": schema,
        "clients": clients.iter().map(|r| {
            serde_json::json!({ "client_id": r.get::<String, _>("client_id") })
        }).collect::<Vec<_>>(),
    }))
}
