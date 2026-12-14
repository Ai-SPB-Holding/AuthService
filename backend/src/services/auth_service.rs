use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row};
use uuid::Uuid;

use crate::{
    domain::auth::TokenPair,
    domain::registration_source::{self, parse_registration_source},
    repositories::user_repository::UserRepository,
    security::jwt::JwtService,
    security::password,
    services::client_oauth::{self, ClientCredentialsSource},
    services::email_verification_service::EmailVerificationService,
    services::errors::AppError,
    services::totp_service::TotpService,
};

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterCommand {
    pub tenant_id: Uuid,
    pub email: String,
    pub password: String,
    /// Label for `users.registration_source` (e.g. `make-auth-service`, OAuth `client_id`).
    #[serde(default)]
    pub registration_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPendingEmail {
    pub user_id: Uuid,
    pub email_verification_token: String,
    pub expires_in: u64,
    pub token_type: &'static str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginCommand {
    pub tenant_id: Uuid,
    pub email: String,
    pub password: String,
    pub audience: String,
    /// Public OAuth `client_id` (string) when this login is scoped to a specific client; enables per-client MFA.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
}

/// Password login: tokens, MFA step-up, or forced TOTP enrollment (admin + `AUTH__REQUIRE_LOGIN_2FA` without TOTP).
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum LoginResult {
    Tokens(TokenPair),
    MfaRequired {
        mfa_required: bool,
        step_up_token: String,
        token_type: &'static str,
        expires_in: u64,
    },
    TotpEnrollmentRequired {
        totp_enrollment_required: bool,
        enrollment_token: String,
        token_type: &'static str,
        expires_in: u64,
    },
    /// Client MFA required and user has no Authenticator yet — show QR/secret enrollment.
    ClientTotpEnrollmentRequired {
        client_totp_enrollment_required: bool,
        enrollment_token: String,
        token_type: &'static str,
        expires_in: u64,
        oauth_client_id: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct UserInfo {
    pub sub: String,
    pub tenant_id: String,
    pub email: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub email_verified: bool,
}

#[derive(Clone)]
pub struct AuthService<R: UserRepository> {
    pub users: Arc<R>,
    pub jwt: JwtService,
    pub redis: redis::aio::ConnectionManager,
    pub redis_prefix: String,
    pub _pool: PgPool,
    pub ev: Arc<EmailVerificationService>,
    pub totp: Arc<TotpService>,
    /// From `OIDC__CLIENT_MFA_ENFORCE` (default true).
    pub client_mfa_enforce: bool,
    /// From `AUTH__REQUIRE_LOGIN_2FA` (default false).
    pub require_login_2fa: bool,
    /// Cap for per-client `access_ttl_seconds` (`AUTH__MAX_CLIENT_ACCESS_TTL_SECONDS`).
    pub max_client_access_ttl_seconds: u64,
    /// Cap for per-client `refresh_ttl_seconds` (`AUTH__MAX_CLIENT_REFRESH_TTL_SECONDS`).
    pub max_client_refresh_ttl_seconds: u64,
    pub password_reset_ttl_seconds: u64,
    pub login_captcha_after_failures: u32,
}

impl<R: UserRepository> AuthService<R> {
    pub fn redis_key(&self, raw: &str) -> String {
        let p = self.redis_prefix.trim();
        if p.is_empty() {
            return raw.trim().to_string();
        }
        let mut pref = p.to_string();
        if !pref.ends_with(':') {
            pref.push(':');
        }
        let raw = raw.trim().trim_start_matches(':');
        format!("{pref}{raw}")
    }

    fn mfa_redis_unavailable(e: redis::RedisError) -> AppError {
        tracing::error!(error = %e, "mfa step-up redis");
        AppError::ServiceUnavailable("mfa_step_up_unavailable".to_string())
    }

    /// One-time Redis binding for MFA step-up (consumed in [`Self::login_mfa`]).
    async fn bind_mfa_stepup_once(&self, jti: &str) -> Result<(), AppError> {
        let mfa_key = self.redis_key(&format!("mfa_su:{jti}"));
        let mut r = self.redis.clone();
        r.set_ex::<_, _, ()>(&mfa_key, "1", self.jwt.mfa_stepup_ttl() as u64)
            .await
            .map_err(Self::mfa_redis_unavailable)?;
        Ok(())
    }

    /// Returns `true` if the step-up slot existed and was consumed (GETDEL or GET+DEL fallback).
    async fn consume_mfa_stepup_once(&self, jti: &str) -> Result<bool, AppError> {
        let mfa_key = self.redis_key(&format!("mfa_su:{jti}"));
        let mut r = self.redis.clone();
        match r.get_del::<_, Option<String>>(&mfa_key).await {
            Ok(v) => return Ok(v.is_some()),
            Err(e) => {
                tracing::warn!(error = %e, jti = %jti, "GETDEL failed; falling back to GET+DEL");
            }
        }
        let present: Option<String> = r
            .get(&mfa_key)
            .await
            .map_err(Self::mfa_redis_unavailable)?;
        if present.is_none() {
            return Ok(false);
        }
        let _: () = r
            .del(&mfa_key)
            .await
            .map_err(Self::mfa_redis_unavailable)?;
        Ok(true)
    }

    /// Combine DB overrides with JWT defaults and operator caps (`AUTH__MAX_CLIENT_*`).
    pub fn resolve_effective_token_ttls_from_db_columns(
        &self,
        access_db: Option<i32>,
        refresh_db: Option<i32>,
    ) -> (i64, i64) {
        let da = self.jwt.access_ttl_seconds();
        let dr = self.jwt.refresh_ttl_seconds();
        let cap_a = (self.max_client_access_ttl_seconds as i64).clamp(60, 86_400);
        let cap_r = (self.max_client_refresh_ttl_seconds as i64).clamp(300, 7_776_000);
        let mut ea = access_db.map(|x| x as i64).unwrap_or(da);
        let mut er = refresh_db.map(|x| x as i64).unwrap_or(dr);
        ea = ea.clamp(60, cap_a);
        er = er.clamp(300, cap_r);
        if er < ea {
            er = ea;
        }
        (ea, er)
    }

    /// Per-OAuth-client JWT lifetimes; third value is `clients.id` when the client row exists.
    pub async fn effective_oauth_token_ttls(
        &self,
        tenant_id: Uuid,
        oauth_client_public_id: Option<&str>,
    ) -> Result<(i64, i64, Option<Uuid>), AppError> {
        let Some(pid) = oauth_client_public_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let (a, r) = self.resolve_effective_token_ttls_from_db_columns(None, None);
            return Ok((a, r, None));
        };
        let row = sqlx::query(
            "SELECT id, access_ttl_seconds, refresh_ttl_seconds FROM clients WHERE tenant_id = $1 AND client_id = $2",
        )
        .bind(tenant_id)
        .bind(pid)
        .fetch_optional(&self._pool)
        .await?;
        let Some(row) = row else {
            let (a, r) = self.resolve_effective_token_ttls_from_db_columns(None, None);
            return Ok((a, r, None));
        };
        let row_id: Uuid = row.get("id");
        let a: Option<i32> = row.try_get("access_ttl_seconds").ok().flatten();
        let b: Option<i32> = row.try_get("refresh_ttl_seconds").ok().flatten();
        let (ea, er) = self.resolve_effective_token_ttls_from_db_columns(a, b);
        Ok((ea, er, Some(row_id)))
    }

    pub async fn register(&self, cmd: RegisterCommand) -> Result<RegisterPendingEmail, AppError> {
        if cmd.password.len() < 10 {
            return Err(AppError::Validation("password is too short".to_string()));
        }

        let email = cmd.email.trim().to_lowercase();
        let hash = password::hash_password(&cmd.password).map_err(AppError::Validation)?;
        let reg = parse_registration_source(
            cmd.registration_source.as_deref(),
            registration_source::DEFAULT_DIRECT,
        )
        .map_err(AppError::Validation)?;
        let user = self
            .users
            .create_user(cmd.tenant_id, &email, &hash, &reg)
            .await?;
        let (_vid, ev_jwt, exp) = self
            .ev
            .start_registration(user.id, user.tenant_id, &user.email)
            .await?;
        Ok(RegisterPendingEmail {
            user_id: user.id,
            email_verification_token: ev_jwt,
            expires_in: exp,
            token_type: "email_verification",
        })
    }

    pub async fn login(&self, cmd: LoginCommand) -> Result<LoginResult, AppError> {
        let email = cmd.email.trim().to_lowercase();
        self.rate_limit_login(cmd.tenant_id, &email).await?;
        let found = self
            .users
            .find_with_credential(cmd.tenant_id, &email)
            .await?;
        let found = match found {
            Some(v) => v,
            None => {
                let _ = self
                    .record_auth_event(cmd.tenant_id, None, false, "password_login")
                    .await;
                return Err(AppError::Unauthorized);
            }
        };

        if !password::verify_password(&cmd.password, &found.password_hash) {
            self.register_failed_login(cmd.tenant_id, &email).await?;
            let _ = self
                .record_auth_event(cmd.tenant_id, Some(found.user.id), false, "password_login")
                .await;
            return Err(AppError::Unauthorized);
        }

        if found.user.is_locked {
            return Err(AppError::Forbidden);
        }

        self.clear_failed_logins(cmd.tenant_id, &email).await?;

        if self.require_login_2fa && !found.totp_enabled {
            let roles = self
                .load_role_names(found.user.tenant_id, found.user.id)
                .await?;
            if roles.iter().any(|r| r == "admin") {
                let (enrollment_token, _jti) = self.jwt.mint_totp_enrollment_token(
                    found.user.id,
                    found.user.tenant_id,
                    &cmd.audience,
                )?;
                return Ok(LoginResult::TotpEnrollmentRequired {
                    totp_enrollment_required: true,
                    enrollment_token,
                    token_type: "totp_enrollment",
                    expires_in: self.jwt.mfa_stepup_ttl() as u64,
                });
            }
            return Err(AppError::Validation(
                "AUTH__REQUIRE_LOGIN_2FA is enabled: enroll user TOTP (2FA) before login"
                    .to_string(),
            ));
        }

        // Per-OAuth-client MFA (Authenticator) when `oauth_client_id` is set
        if self.client_mfa_enforce
            && let Some(ref oc) = cmd.oauth_client_id
        {
            let oc = oc.trim();
            if !oc.is_empty() {
                if let Some(row) = sqlx::query(
                    "SELECT id, mfa_policy, allow_client_totp_enrollment, client_id
                         FROM clients WHERE client_id = $1 AND tenant_id = $2",
                )
                .bind(oc)
                .bind(cmd.tenant_id)
                .fetch_optional(&self._pool)
                .await?
                {
                    let client_row_id: Uuid = row.get("id");
                    let mfa_policy: String = row
                        .try_get::<String, _>("mfa_policy")
                        .unwrap_or_else(|_| "off".to_string());
                    if mfa_policy != "off" {
                        let is_enrolled = self
                            .totp
                            .is_client_totp_enabled(
                                found.user.id,
                                found.user.tenant_id,
                                client_row_id,
                            )
                            .await?;
                        if mfa_policy == "required" && !is_enrolled {
                            let allow_enroll: bool =
                                row.try_get("allow_client_totp_enrollment").unwrap_or(true);
                            if !allow_enroll {
                                return Err(AppError::Validation(
                                        "2FA is required for this OAuth client; enable \"Allow users to enroll Authenticator for this client\" in client settings, or use another login method"
                                            .to_string(),
                                    ));
                            }
                            // Direct Authenticator enrollment (QR + secret) — no email gate.
                            let (enrollment_token, exp) = self.jwt.mint_client_totp_enroll_after_email(
                                found.user.id,
                                found.user.tenant_id,
                                &cmd.audience,
                                client_row_id,
                                oc,
                            )?;
                            return Ok(LoginResult::ClientTotpEnrollmentRequired {
                                client_totp_enrollment_required: true,
                                enrollment_token,
                                token_type: "client_totp_enroll_setup",
                                expires_in: exp,
                                oauth_client_id: oc.to_string(),
                            });
                        }
                        let use_client =
                            (mfa_policy == "optional" || mfa_policy == "required") && is_enrolled;
                        if use_client {
                            let (step, jti) = self.jwt.mint_mfa_stepup_token_ex(
                                found.user.id,
                                found.user.tenant_id,
                                &cmd.audience,
                                "client",
                                Some(client_row_id),
                            )?;
                            self.bind_mfa_stepup_once(&jti).await?;
                            return Ok(LoginResult::MfaRequired {
                                mfa_required: true,
                                step_up_token: step,
                                token_type: "mfa_step_up",
                                expires_in: self.jwt.mfa_stepup_ttl() as u64,
                            });
                        }
                    }
                } else {
                    return Err(AppError::Validation(
                        "unknown oauth_client_id for tenant".to_string(),
                    ));
                }
            }
        }

        if found.totp_enabled {
            if found.totp_secret_enc.is_none() {
                tracing::error!(user_id = %found.user.id, "totp_enabled but no secret");
                return Err(AppError::Internal("totp misconfigured".to_string()));
            }
            let (step, jti) = self.jwt.mint_mfa_stepup_token(
                found.user.id,
                found.user.tenant_id,
                &cmd.audience,
            )?;
            self.bind_mfa_stepup_once(&jti).await?;
            return Ok(LoginResult::MfaRequired {
                mfa_required: true,
                step_up_token: step,
                token_type: "mfa_step_up",
                expires_in: self.jwt.mfa_stepup_ttl() as u64,
            });
        }

        let roles = self
            .load_role_names(found.user.tenant_id, found.user.id)
            .await?;
        let permissions = self
            .load_permission_names(found.user.tenant_id, found.user.id)
            .await
            .unwrap_or_default();
        let oauth_binding = cmd
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let pair = self
            .issue_tokens(
                found.user.id,
                found.user.tenant_id,
                &cmd.audience,
                roles,
                permissions,
                None,
                oauth_binding,
            )
            .await?;
        self.record_auth_event(
            found.user.tenant_id,
            Some(found.user.id),
            true,
            "password_login",
        )
        .await;
        Ok(LoginResult::Tokens(pair))
    }

    /// Complete TOTP after password step (`step_up_token` from [`LoginResult::MfaRequired`]).
    pub async fn login_mfa(&self, step_up_token: &str, code: &str) -> Result<TokenPair, AppError> {
        let c = self
            .jwt
            .verify_mfa_stepup(step_up_token)
            .map_err(|_| AppError::UnauthorizedWithReason("mfa_step_up_invalid".to_string()))?;
        if !self.consume_mfa_stepup_once(&c.jti).await? {
            tracing::warn!(jti = %c.jti, "mfa step-up redis key missing or already consumed");
            return Err(AppError::UnauthorizedWithReason(
                "mfa_step_up_expired_or_used".to_string(),
            ));
        }
        let user_id = Uuid::parse_str(&c.sub)
            .map_err(|_| AppError::UnauthorizedWithReason("mfa_step_up_invalid".to_string()))?;
        let tenant_id = Uuid::parse_str(&c.tenant_id)
            .map_err(|_| AppError::UnauthorizedWithReason("mfa_step_up_invalid".to_string()))?;
        let oauth_client_for_refresh = if c.mfa_ctx == "client" {
            let row_id = c
                .oauth_client_row_id
                .as_ref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    AppError::UnauthorizedWithReason("mfa_step_up_invalid".to_string())
                })?;
            let pub_cid: String = sqlx::query_scalar(
                "SELECT client_id::text FROM clients WHERE id = $1 AND tenant_id = $2",
            )
            .bind(row_id)
            .bind(tenant_id)
            .fetch_optional(&self._pool)
            .await?
            .ok_or_else(|| {
                AppError::UnauthorizedWithReason("mfa_step_up_invalid".to_string())
            })?;
            if let Err(e) = self
                .totp
                .verify_client_login_totp(user_id, tenant_id, row_id, &pub_cid, code)
                .await
            {
                if matches!(e, AppError::Unauthorized) {
                    tracing::warn!(user_id = %user_id, jti = %c.jti, "client mfa totp verification failed");
                    return Err(AppError::UnauthorizedWithReason("mfa_totp_invalid".to_string()));
                }
                return Err(e);
            }
            Some(pub_cid)
        } else {
            if let Err(e) = self.totp.verify_login_totp(user_id, tenant_id, code).await {
                if matches!(e, AppError::Unauthorized) {
                    tracing::warn!(user_id = %user_id, jti = %c.jti, "mfa login totp verification failed");
                    return Err(AppError::UnauthorizedWithReason("mfa_totp_invalid".to_string()));
                }
                return Err(e);
            }
            None
        };
        let roles = self.load_role_names(tenant_id, user_id).await?;
        let permissions = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        let oauth_binding = oauth_client_for_refresh.as_deref();
        let pair = self
            .issue_tokens(
                user_id,
                tenant_id,
                &c.login_audience,
                roles,
                permissions,
                None,
                oauth_binding,
            )
            .await?;
        self.record_auth_event(tenant_id, Some(user_id), true, "totp_mfa")
            .await;
        Ok(pair)
    }

    /// Full session after TOTP enrollment completed via [`crate::security::jwt::AUD_TOTP_ENROLL`] token on `/2fa/verify`.
    pub async fn issue_session_after_totp_enrollment(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        login_audience: &str,
    ) -> Result<TokenPair, AppError> {
        let roles = self.load_role_names(tenant_id, user_id).await?;
        let permissions = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        let pair = self
            .issue_tokens(
                user_id,
                tenant_id,
                login_audience,
                roles,
                permissions,
                None,
                None,
            )
            .await?;
        self.record_auth_event(tenant_id, Some(user_id), true, "totp_enrollment_login")
            .await;
        Ok(pair)
    }

    /// Rotate session from a valid refresh token. The access/refresh audience is taken from the token's `aud`.
    /// When the refresh row is bound to an OAuth `client_id`, callers must pass matching `client_id`;
    /// confidential clients must also pass `client_secret`.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<TokenPair, AppError> {
        let claims = self.jwt.verify_refresh_issuer(refresh_token)?;
        let audience = claims.aud.clone();
        let th = refresh_token_hash(refresh_token);
        let rkey = self.redis_key(&format!("rrev:{th}"));
        let mut conn = self.redis.clone();
        if conn.get::<_, Option<String>>(&rkey).await?.is_some() {
            return Err(AppError::Unauthorized);
        }

        let row_id = Uuid::parse_str(&claims.jti).map_err(|_| AppError::Unauthorized)?;
        let family_id = Uuid::parse_str(&claims.family).map_err(|_| AppError::Unauthorized)?;
        let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&claims.tenant_id).map_err(|_| AppError::Unauthorized)?;

        let row = sqlx::query(
            "SELECT rt.id, rt.revoked, rt.token_hash, rt.token_family_id, rt.oauth_client_public_id, rt.oauth_client_row_id,
                    rt.session_status, c.client_id AS bound_client_public
             FROM refresh_tokens rt
             LEFT JOIN clients c ON c.id = rt.oauth_client_row_id
             WHERE rt.id = $1 AND rt.tenant_id = $2 AND rt.user_id = $3",
        )
        .bind(row_id)
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(&self._pool)
        .await?;

        let Some(row) = row else {
            return Err(AppError::Unauthorized);
        };
        let revoked: bool = row.get("revoked");
        let session_status: String = row
            .try_get::<String, _>("session_status")
            .unwrap_or_else(|_| "active".to_string());
        let stored_hash: String = row.get("token_hash");
        if stored_hash != th {
            return Err(AppError::Unauthorized);
        }
        if revoked || session_status != "active" {
            self.revoke_refresh_family(tenant_id, family_id).await;
            return Err(AppError::Unauthorized);
        }

        let oauth_row_id: Option<Uuid> = row.try_get("oauth_client_row_id").ok().flatten();
        let oauth_bound_public: Option<String> =
            row.try_get("oauth_client_public_id").ok().flatten();
        let bound_public: Option<String> = row.try_get("bound_client_public").ok().flatten();
        let expected_public = bound_public
            .clone()
            .or(oauth_bound_public.clone())
            .filter(|s| !s.trim().is_empty());

        if oauth_row_id.is_some() || expected_public.is_some() {
            let provided = client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::Validation("client_id is required for this refresh token".to_string())
                })?;
            let exp = expected_public.as_deref().ok_or_else(|| {
                AppError::Internal("refresh token missing bound client".to_string())
            })?;
            if provided != exp {
                return Err(AppError::Unauthorized);
            }
            client_oauth::assert_grant_allowed(&self._pool, tenant_id, exp, "refresh_token")
                .await?;
            let c_row = if let Some(cid) = oauth_row_id {
                sqlx::query(
                    "SELECT client_type, client_secret_argon2, token_endpoint_auth_method FROM clients WHERE id = $1 AND tenant_id = $2",
                )
                .bind(cid)
                .bind(tenant_id)
                .fetch_optional(&self._pool)
                .await?
                .ok_or(AppError::Unauthorized)?
            } else {
                sqlx::query(
                    "SELECT client_type, client_secret_argon2, token_endpoint_auth_method FROM clients WHERE client_id = $1 AND tenant_id = $2",
                )
                .bind(exp)
                .bind(tenant_id)
                .fetch_optional(&self._pool)
                .await?
                .ok_or(AppError::Unauthorized)?
            };
            let ctype: String = c_row
                .try_get::<String, _>("client_type")
                .unwrap_or_else(|_| "public".to_string());
            if ctype == "confidential" {
                let provided_sec = client_secret
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::Validation(
                            "client_secret is required for confidential clients".to_string(),
                        )
                    })?;
                if !client_oauth::verify_confidential_client_secret(&c_row, provided_sec) {
                    return Err(AppError::Unauthorized);
                }
            } else if client_secret.is_some_and(|s| !s.trim().is_empty()) {
                return Err(AppError::Validation(
                    "client_secret must not be sent for public OAuth clients".to_string(),
                ));
            }
        }

        let bound_for_ttl = oauth_bound_public.as_deref().or(bound_public.as_deref());
        let (access_ttl, refresh_ttl, oauth_row_opt) = self
            .effective_oauth_token_ttls(tenant_id, bound_for_ttl)
            .await?;

        let roles = self.load_role_names(tenant_id, user_id).await?;
        let permissions = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();

        // Atomic rotation: only one concurrent refresh may revoke this row; mint + insert in the
        // same transaction so we never leave the session revoked without a replacement row.
        let mut tx = self._pool.begin().await?;
        let upd = sqlx::query(
            r#"UPDATE refresh_tokens SET revoked = true, session_status = 'revoked', revoked_at = NOW()
               WHERE id = $1 AND tenant_id = $2 AND user_id = $3
                 AND revoked = false
                 AND COALESCE(session_status, 'active') = 'active'
                 AND token_hash = $4"#,
        )
        .bind(row_id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(&th)
        .execute(&mut *tx)
        .await?;

        if upd.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(AppError::Unauthorized);
        }

        let oauth_client_pub = oauth_bound_public
            .as_deref()
            .or(bound_public.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let oauth_row_insert: Option<Uuid> = if let Some(r) = oauth_row_opt {
            Some(r)
        } else if let Some(pid) = oauth_client_pub {
            sqlx::query_scalar("SELECT id FROM clients WHERE tenant_id = $1 AND client_id = $2")
                .bind(tenant_id)
                .bind(pid)
                .fetch_optional(&mut *tx)
                .await?
        } else {
            None
        };

        let ev = self.user_email_verified(user_id).await;
        let new_row_id = Uuid::new_v4();
        let access = self.jwt.mint_access_token(
            user_id,
            tenant_id,
            &audience,
            roles.clone(),
            permissions.clone(),
            ev,
            None,
            Some(new_row_id),
            Some(access_ttl),
        )?;
        let refresh_new = self.jwt.mint_refresh_token(
            user_id,
            tenant_id,
            &audience,
            ev,
            new_row_id,
            family_id,
            Some(refresh_ttl),
        )?;
        let th_new = refresh_token_hash(&refresh_new);
        let expires_at = Utc::now() + Duration::seconds(refresh_ttl);

        sqlx::query(
            "INSERT INTO refresh_tokens (id, tenant_id, user_id, token_hash, expires_at, revoked, token_family_id, rotated_from_id, jti_in_token, oauth_client_public_id, oauth_client_row_id)
             VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8, $9, $10)",
        )
        .bind(new_row_id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(&th_new)
        .bind(expires_at)
        .bind(family_id)
        .bind(row_id)
        .bind(new_row_id.to_string())
        .bind(oauth_client_pub)
        .bind(oauth_row_insert)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "refresh_tokens insert failed during refresh rotation");
            AppError::Internal("session persistence failed".to_string())
        })?;

        tx.commit().await?;

        let _: () = conn
            .set_ex(rkey, "1", (refresh_ttl.max(1)) as u64)
            .await
            .unwrap_or(());

        Ok(TokenPair {
            access_token: access,
            refresh_token: refresh_new,
            token_type: "Bearer".to_string(),
            expires_in: access_ttl as u64,
            id_token: None,
        })
    }

    /// Verify OAuth client credentials for introspection / revocation. `client_id` is required.
    pub async fn verify_oauth_client_introspect_or_revoke(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        creds_source: ClientCredentialsSource,
    ) -> Result<(), AppError> {
        client_oauth::resolve_introspect_client(&self._pool, client_id, client_secret, creds_source)
            .await
    }

    /// OAuth2 `client_credentials` grant for machine clients (e.g. Mail Sync workers).
    pub async fn client_credentials_grant(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        creds_source: ClientCredentialsSource,
        audience: &str,
    ) -> Result<TokenPair, AppError> {
        let ctx = client_oauth::resolve_client_credentials_grant(
            &self._pool,
            client_id,
            client_secret,
            creds_source,
        )
        .await?;
        let permissions = ctx.scopes.clone();
        let access = self.jwt.mint_access_token(
            ctx.client_row_id,
            ctx.tenant_id,
            audience,
            vec!["service".to_string()],
            permissions,
            true,
            Some(ctx.scopes.join(" ")),
            None,
            None,
        )?;
        Ok(TokenPair {
            access_token: access,
            refresh_token: String::new(),
            token_type: "Bearer".to_string(),
            expires_in: self.jwt.access_ttl_seconds() as u64,
            id_token: None,
        })
    }

    /// Access token for OIDC userinfo: issuer/signature OK and `aud` is admin API audience or a registered OAuth client.
    pub async fn verify_access_token_for_userinfo(
        &self,
        token: &str,
        admin_api_audience: &str,
    ) -> Result<crate::security::jwt::AccessClaims, AppError> {
        let claims = self.verify_access_with_revocation(token).await?;
        let aud = claims.aud.trim();
        if aud.is_empty() {
            return Err(AppError::Unauthorized);
        }
        if aud == admin_api_audience.trim() {
            return Ok(claims);
        }
        let ok: bool = sqlx::query_scalar(
            r#"SELECT EXISTS(
                SELECT 1 FROM clients
                WHERE client_id = $1
                   OR (embedded_token_audience IS NOT NULL AND embedded_token_audience = $1)
            )"#,
        )
        .bind(aud)
        .fetch_one(&self._pool)
        .await
        .unwrap_or(false);
        if !ok {
            return Err(AppError::Unauthorized);
        }
        Ok(claims)
    }

    /// When the access JWT carries `sid` (session / refresh row id), require that row to be active server-side.
    pub async fn ensure_access_session_active(
        &self,
        claims: &crate::security::jwt::AccessClaims,
    ) -> Result<(), AppError> {
        let Some(ref sid) = claims.sid else {
            return Ok(());
        };
        let session_id = Uuid::parse_str(sid).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&claims.tenant_id).map_err(|_| AppError::Unauthorized)?;
        let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM refresh_tokens WHERE id = $1 AND tenant_id = $2 AND user_id = $3
             AND NOT revoked AND session_status = 'active' AND expires_at > NOW())",
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(&self._pool)
        .await
        .unwrap_or(false);
        if !ok {
            return Err(AppError::Unauthorized);
        }
        Ok(())
    }

    /// Redis denylist for stolen access JWTs (`atrej:{jti}`) and revoked sessions (`asessrev:{sid}`).
    pub async fn is_access_revoked(&self, claims: &crate::security::jwt::AccessClaims) -> bool {
        let mut conn = self.redis.clone();
        if let Some(ref jti) = claims.jti {
            let key = self.redis_key(&format!("atrej:{jti}"));
            if conn.exists::<_, bool>(&key).await.unwrap_or(false) {
                return true;
            }
        }
        if let Some(ref sid) = claims.sid {
            let key = self.redis_key(&format!("asessrev:{sid}"));
            if conn.exists::<_, bool>(&key).await.unwrap_or(false) {
                return true;
            }
        }
        false
    }

    pub async fn reject_access_jti(&self, jti: &str, exp_unix: usize) {
        let now = Utc::now().timestamp() as usize;
        let ttl = exp_unix.saturating_sub(now).max(1) as u64;
        let mut conn = self.redis.clone();
        let key = self.redis_key(&format!("atrej:{jti}"));
        let _: () = conn.set_ex(key, "1", ttl).await.unwrap_or(());
    }

    pub async fn mark_session_access_revoked(&self, session_id: Uuid) {
        let ttl = self.jwt.access_ttl_seconds().max(1) as u64;
        let mut conn = self.redis.clone();
        let key = self.redis_key(&format!("asessrev:{session_id}"));
        let _: () = conn.set_ex(key, "1", ttl).await.unwrap_or(());
    }

    /// Decode access JWT, check revocation denylist and bound refresh session.
    pub async fn verify_access_with_revocation(
        &self,
        token: &str,
    ) -> Result<crate::security::jwt::AccessClaims, AppError> {
        let claims = self.jwt.verify_access_any_audience(token)?;
        if self.is_access_revoked(&claims).await {
            return Err(AppError::Unauthorized);
        }
        self.ensure_access_session_active(&claims).await?;
        Ok(claims)
    }

    /// User-facing Bearer routes must not accept admin-dashboard audience tokens.
    pub async fn verify_access_for_user_routes(
        &self,
        token: &str,
        admin_audience: &str,
    ) -> Result<crate::security::jwt::AccessClaims, AppError> {
        let claims = self.verify_access_with_revocation(token).await?;
        if claims.aud == admin_audience {
            return Err(AppError::Unauthorized);
        }
        Ok(claims)
    }

    async fn revoke_refresh_family(&self, tenant_id: Uuid, family_id: Uuid) {
        if let Err(e) = self
            .revoke_refresh_family_result(tenant_id, family_id)
            .await
        {
            tracing::warn!(error = %e, "revoke_refresh_family");
        }
    }

    /// Revoke every refresh row in a logical session (token family).
    pub async fn revoke_refresh_family_result(
        &self,
        tenant_id: Uuid,
        family_id: Uuid,
    ) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, session_status = 'revoked', revoked_at = NOW()
             WHERE tenant_id = $1 AND COALESCE(token_family_id, id) = $2",
        )
        .bind(tenant_id)
        .bind(family_id)
        .execute(&self._pool)
        .await?;

        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM refresh_tokens
             WHERE tenant_id = $1 AND COALESCE(token_family_id, id) = $2",
        )
        .bind(tenant_id)
        .bind(family_id)
        .fetch_all(&self._pool)
        .await?;

        for id in ids {
            self.mark_session_access_revoked(id).await;
        }
        Ok(())
    }

    /// Resolve a refresh row id to its family and revoke the whole chain.
    pub async fn revoke_session_family_by_row_id(
        &self,
        row_id: Uuid,
        tenant_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<(), AppError> {
        let row = sqlx::query(
            "SELECT tenant_id, user_id, COALESCE(token_family_id, id) AS family_id
             FROM refresh_tokens WHERE id = $1",
        )
        .bind(row_id)
        .fetch_optional(&self._pool)
        .await?;

        let Some(row) = row else {
            return Err(AppError::NotFound);
        };
        let token_tenant: Uuid = row.get("tenant_id");
        let token_user: Uuid = row.get("user_id");
        let family_id: Uuid = row.get("family_id");

        if token_tenant != tenant_id {
            return Err(AppError::NotFound);
        }
        if user_id.is_some_and(|u| u != token_user) {
            return Err(AppError::NotFound);
        }

        self.revoke_refresh_family_result(tenant_id, family_id)
            .await
    }

    pub async fn logout(&self, refresh_token: &str) -> Result<(), AppError> {
        if let Ok(refresh_claims) = self.jwt.verify_refresh_issuer(refresh_token) {
            if let Ok(session_id) = Uuid::parse_str(&refresh_claims.jti) {
                self.mark_session_access_revoked(session_id).await;
            }
        }

        let th = refresh_token_hash(refresh_token);
        let mut conn = self.redis.clone();
        let rkey = self.redis_key(&format!("rrev:{th}"));
        let _: () = conn
            .set_ex(rkey, "1", 60 * 60 * 24 * 14)
            .await
            .unwrap_or(());

        if let Err(e) = sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, session_status = 'revoked', revoked_at = NOW() WHERE token_hash = $1",
        )
        .bind(&th)
        .execute(&self._pool)
        .await
        {
            tracing::warn!(error = %e, "refresh_tokens revoke on logout");
        }
        Ok(())
    }

    pub(crate) async fn load_role_names(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<String>, AppError> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT r.name FROM roles r
             INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.tenant_id = r.tenant_id
             WHERE ur.user_id = $1 AND ur.tenant_id = $2
             ORDER BY r.name",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_all(&self._pool)
        .await?;

        if names.is_empty() {
            Ok(vec!["user".to_string()])
        } else {
            Ok(names)
        }
    }

    pub(crate) async fn load_permission_names(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<String>, AppError> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.name FROM permissions p
             INNER JOIN role_permissions rp ON rp.permission_id = p.id AND rp.tenant_id = p.tenant_id
             INNER JOIN user_roles ur ON ur.role_id = rp.role_id AND ur.tenant_id = rp.tenant_id
             WHERE ur.user_id = $1 AND ur.tenant_id = $2
             ORDER BY p.name",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_all(&self._pool)
        .await
        .unwrap_or_default();
        Ok(names)
    }

    async fn record_auth_event(
        &self,
        tenant_id: Uuid,
        user_id: Option<Uuid>,
        success: bool,
        event_kind: &str,
    ) {
        if let Err(e) = sqlx::query(
            "INSERT INTO auth_events (tenant_id, user_id, success, event_kind) VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(success)
        .bind(event_kind)
        .execute(&self._pool)
        .await
        {
            tracing::warn!(error = %e, "auth_events insert failed; apply migration 0002 for login metrics");
        }
    }

    async fn user_email_verified(&self, user_id: Uuid) -> bool {
        sqlx::query_scalar::<Postgres, bool>("SELECT email_verified FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self._pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    /// Standard token pair (new refresh family).
    #[allow(clippy::too_many_arguments)]
    async fn issue_tokens(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        audience: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        scope: Option<String>,
        oauth_client_public_id: Option<&str>,
    ) -> Result<TokenPair, AppError> {
        let fam = Uuid::new_v4();
        self.issue_tokens_with_family(
            user_id,
            tenant_id,
            audience,
            roles,
            permissions,
            scope,
            fam,
            None,
            oauth_client_public_id,
            None,
        )
        .await
    }

    /// Issue access + refresh; `family_id` is stable across rotations; `rotated_from` for audit.
    /// `ttl_precomputed`: from [`Self::effective_oauth_token_ttls`] or authorization-code path to avoid an extra query.
    #[allow(clippy::too_many_arguments)]
    async fn issue_tokens_with_family(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        audience: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        scope: Option<String>,
        family_id: Uuid,
        rotated_from: Option<Uuid>,
        oauth_client_public_id: Option<&str>,
        ttl_precomputed: Option<(i64, i64, Option<Uuid>)>,
    ) -> Result<TokenPair, AppError> {
        let (access_ttl, refresh_ttl, oauth_row) = match ttl_precomputed {
            Some((a, r, row)) => (a, r, row),
            None => {
                let (a, r, row) = self
                    .effective_oauth_token_ttls(tenant_id, oauth_client_public_id)
                    .await?;
                (a, r, row)
            }
        };
        let ev = self.user_email_verified(user_id).await;
        let row_id = Uuid::new_v4();
        let access = self.jwt.mint_access_token(
            user_id,
            tenant_id,
            audience,
            roles.clone(),
            permissions,
            ev,
            scope.clone(),
            Some(row_id),
            Some(access_ttl),
        )?;
        let refresh = self.jwt.mint_refresh_token(
            user_id,
            tenant_id,
            audience,
            ev,
            row_id,
            family_id,
            Some(refresh_ttl),
        )?;
        let th = refresh_token_hash(&refresh);
        let expires_at = Utc::now() + Duration::seconds(refresh_ttl);

        let oauth_row: Option<Uuid> = if let Some(r) = oauth_row {
            Some(r)
        } else if let Some(pid) = oauth_client_public_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sqlx::query_scalar("SELECT id FROM clients WHERE tenant_id = $1 AND client_id = $2")
                .bind(tenant_id)
                .bind(pid)
                .fetch_optional(&self._pool)
                .await?
        } else {
            None
        };

        sqlx::query(
            "INSERT INTO refresh_tokens (id, tenant_id, user_id, token_hash, expires_at, revoked, token_family_id, rotated_from_id, jti_in_token, oauth_client_public_id, oauth_client_row_id)
             VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8, $9, $10)",
        )
        .bind(row_id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(&th)
        .bind(expires_at)
        .bind(family_id)
        .bind(rotated_from)
        .bind(row_id.to_string())
        .bind(oauth_client_public_id)
        .bind(oauth_row)
        .execute(&self._pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "refresh_tokens insert failed");
            AppError::Internal("session persistence failed".to_string())
        })?;

        Ok(TokenPair {
            access_token: access,
            refresh_token: refresh,
            token_type: "Bearer".to_string(),
            expires_in: access_ttl as u64,
            id_token: None,
        })
    }

    async fn rate_limit_login(&self, tenant_id: Uuid, email: &str) -> Result<(), AppError> {
        let key = self.redis_key(&format!("login:attempt:{tenant_id}:{email}"));
        let mut conn = self.redis.clone();
        let attempts: i64 = conn.incr(&key, 1).await?;
        if attempts == 1 {
            let _: () = conn.expire(&key, 120).await?;
        }

        if attempts > 10 {
            return Err(AppError::Forbidden);
        }

        Ok(())
    }

    async fn register_failed_login(&self, tenant_id: Uuid, email: &str) -> Result<(), AppError> {
        let key = self.redis_key(&format!("login:failed:{tenant_id}:{email}"));
        let mut conn = self.redis.clone();
        let failures: i64 = conn.incr(&key, 1).await?;
        if failures == 1 {
            let _: () = conn.expire(&key, 1800).await?;
        }
        Ok(())
    }

    async fn clear_failed_logins(&self, tenant_id: Uuid, email: &str) -> Result<(), AppError> {
        let key = self.redis_key(&format!("login:failed:{tenant_id}:{email}"));
        let mut conn = self.redis.clone();
        let _: () = conn.del(key).await?;
        Ok(())
    }

    pub async fn userinfo_from_token(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<UserInfo, AppError> {
        let claims = self.jwt.verify(token, audience)?;
        self.userinfo_from_access_claims(&claims).await
    }

    pub async fn userinfo_from_access_claims(
        &self,
        claims: &crate::security::jwt::AccessClaims,
    ) -> Result<UserInfo, AppError> {
        let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self._pool)
            .await?;
        let email = email.unwrap_or_default();

        Ok(UserInfo {
            sub: claims.sub.clone(),
            tenant_id: claims.tenant_id.clone(),
            email,
            roles: claims.roles.clone(),
            permissions: claims.permissions.clone(),
            email_verified: claims.email_verified,
        })
    }

    /// After `POST /auth/verify-client-totp-enroll-email` (or embedded equivalent): mint setup bearer for TOTP.
    pub async fn verify_client_totp_enroll_email_and_mint_setup(
        &self,
        email_jwt: &str,
        code: &str,
        oauth_client_public: &str,
        login_audience: &str,
    ) -> Result<(String, u64), AppError> {
        let c = self.jwt.verify_email_verification(email_jwt.trim())?;
        let user_id = Uuid::parse_str(&c.sub).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&c.tenant_id).map_err(|_| AppError::Unauthorized)?;
        let ver_id = Uuid::parse_str(&c.jti).map_err(|_| AppError::Unauthorized)?;
        self.ev
            .complete_client_totp_enroll_email_code(
                user_id,
                tenant_id,
                ver_id,
                code.trim(),
                oauth_client_public.trim(),
            )
            .await?;
        let row = sqlx::query(
            "SELECT id, COALESCE(mfa_policy, 'off') AS mfa_policy, COALESCE(allow_client_totp_enrollment, true) AS allow_en
             FROM clients WHERE client_id = $1 AND tenant_id = $2",
        )
        .bind(oauth_client_public.trim())
        .bind(tenant_id)
        .fetch_optional(&self._pool)
        .await?
        .ok_or_else(|| AppError::Validation("unknown oauth client".to_string()))?;
        let client_row_id: Uuid = row.get("id");
        let mfa_policy: String = row.get("mfa_policy");
        let allow: bool = row.get("allow_en");
        if mfa_policy != "required" {
            return Err(AppError::Validation(
                "client 2FA is not required; sign in with password".to_string(),
            ));
        }
        if !allow {
            return Err(AppError::Forbidden);
        }
        if self
            .totp
            .is_client_totp_enabled(user_id, tenant_id, client_row_id)
            .await?
        {
            return Err(AppError::Validation(
                "Authenticator is already set up for this app; use password and 2FA to sign in"
                    .to_string(),
            ));
        }
        self.jwt.mint_client_totp_enroll_after_email(
            user_id,
            tenant_id,
            login_audience,
            client_row_id,
            oauth_client_public.trim(),
        )
    }

    /// `POST /auth/client-totp-enroll/setup` with Bearer [`crate::security::jwt::AUD_CLIENT_TOTP_ENROLL_SETUP`].
    pub async fn client_totp_enroll_setup_after_email_bearer(
        &self,
        setup_bearer: &str,
    ) -> Result<(String, String), AppError> {
        let c = self
            .jwt
            .verify_client_totp_enroll_after_email(setup_bearer.trim())?;
        let user_id = Uuid::parse_str(&c.sub).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&c.tenant_id).map_err(|_| AppError::Unauthorized)?;
        let client_row =
            Uuid::parse_str(&c.oauth_client_row_id).map_err(|_| AppError::Unauthorized)?;
        self.totp
            .begin_client_setup(
                user_id,
                tenant_id,
                client_row,
                c.public_oauth_client_id.as_str(),
            )
            .await
    }

    /// `POST /auth/client-totp-enroll/verify` with Bearer; issues full access/refresh after app TOTP is confirmed.
    pub async fn client_totp_enroll_verify_after_email_bearer(
        &self,
        setup_bearer: &str,
        code: &str,
    ) -> Result<TokenPair, AppError> {
        let c = self
            .jwt
            .verify_client_totp_enroll_after_email(setup_bearer.trim())?;
        let user_id = Uuid::parse_str(&c.sub).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&c.tenant_id).map_err(|_| AppError::Unauthorized)?;
        let client_row =
            Uuid::parse_str(&c.oauth_client_row_id).map_err(|_| AppError::Unauthorized)?;
        self.totp
            .complete_client_setup(
                user_id,
                tenant_id,
                client_row,
                c.public_oauth_client_id.as_str(),
                code.trim(),
            )
            .await?;
        let aud = c.login_audience.as_str();
        let roles = self.load_role_names(tenant_id, user_id).await?;
        let perms = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        let pair = self
            .issue_tokens(
                user_id,
                tenant_id,
                aud,
                roles,
                perms,
                None,
                Some(c.public_oauth_client_id.as_str()),
            )
            .await?;
        self.record_auth_event(tenant_id, Some(user_id), true, "client_totp_enroll")
            .await;
        Ok(pair)
    }

    /// After successful email code verification, mint normal tokens (e.g. first login post-register).
    pub async fn complete_email_verification(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        verification_id: Uuid,
        code: &str,
        audience: &str,
    ) -> Result<TokenPair, AppError> {
        self.ev
            .complete_registration(user_id, tenant_id, verification_id, code)
            .await?;
        let roles = self.load_role_names(tenant_id, user_id).await?;
        let perms = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        self.issue_tokens(user_id, tenant_id, audience, roles, perms, None, None)
            .await
    }

    /// Finalize embedded pending registration: insert `users`, `credentials`, `client_user_mfa`, delete pending.
    pub async fn finalize_embedded_pending_registration(
        &self,
        pending_id: Uuid,
        tenant_id: Uuid,
        audience: &str,
        oauth_client_row_id: Uuid,
    ) -> Result<TokenPair, AppError> {
        let mut tx = self._pool.begin().await?;
        let row = sqlx::query(
            "SELECT email, password_hash, registration_source, client_totp_secret_enc
             FROM embedded_pending_registrations
             WHERE id = $1 AND tenant_id = $2
               AND email_verified_at IS NOT NULL
               AND client_totp_verified_at IS NOT NULL
               AND expires_at > NOW()",
        )
        .bind(pending_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::Unauthorized)?;

        let email: String = {
            let raw: String = row.get("email");
            raw.trim().to_lowercase()
        };
        let password_hash: String = row.get("password_hash");
        let registration_source: String = row.get("registration_source");
        let totp_enc: Option<Vec<u8>> = row.get("client_totp_secret_enc");
        let totp_enc = totp_enc
            .ok_or_else(|| AppError::Internal("pending totp secret missing".to_string()))?;

        let user_id = Uuid::new_v4();
        let ins_user = sqlx::query(
            "INSERT INTO users (id, tenant_id, email, is_active, is_locked, email_verified, registration_source)
             VALUES ($1, $2, $3, true, false, true, $4)",
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(&email)
        .bind(&registration_source)
        .execute(&mut *tx)
        .await;

        match ins_user {
            Ok(_) => {}
            Err(e) => {
                if let sqlx::Error::Database(ref db) = e
                    && db.code().as_deref() == Some("23505")
                {
                    return Err(AppError::Validation("email already registered".to_string()));
                }
                return Err(AppError::Internal(e.to_string()));
            }
        }

        sqlx::query(
            "INSERT INTO credentials (user_id, tenant_id, password_hash) VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await?;

        let mfa_row_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO client_user_mfa (id, oauth_client_row_id, user_id, tenant_id, totp_secret_enc, totp_enabled, totp_enabled_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, true, NOW(), NOW())",
        )
        .bind(mfa_row_id)
        .bind(oauth_client_row_id)
        .bind(user_id)
        .bind(tenant_id)
        .bind(&totp_enc)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM embedded_pending_registrations WHERE id = $1")
            .bind(pending_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        let pub_cid: String = sqlx::query_scalar(
            "SELECT client_id::text FROM clients WHERE id = $1 AND tenant_id = $2",
        )
        .bind(oauth_client_row_id)
        .bind(tenant_id)
        .fetch_optional(&self._pool)
        .await?
        .ok_or_else(|| {
            AppError::Internal("oauth client row missing after registration".to_string())
        })?;

        let roles = self.load_role_names(tenant_id, user_id).await?;
        let perms = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        let pair = self
            .issue_tokens(
                user_id,
                tenant_id,
                audience,
                roles,
                perms,
                None,
                Some(pub_cid.as_str()),
            )
            .await?;
        let _ = self
            .record_auth_event(tenant_id, Some(user_id), true, "embedded_register")
            .await;
        Ok(pair)
    }

    /// RFC 7636: `BASE64URL(S256(code_verifier)) == code_challenge`
    pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
        let d = Sha256::digest(verifier.as_bytes());
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d);
        b64 == challenge
    }

    /// Insert a one-time authorization code (OIDC authorization code + PKCE).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_authorization_code(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        client_id: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        redirect_uri: &str,
        nonce: Option<&str>,
        scope: &str,
        ttl: chrono::Duration,
    ) -> Result<String, AppError> {
        let client_row_id: Uuid =
            sqlx::query_scalar("SELECT id FROM clients WHERE tenant_id = $1 AND client_id = $2")
                .bind(tenant_id)
                .bind(client_id)
                .fetch_optional(&self._pool)
                .await?
                .ok_or_else(|| AppError::Validation("unknown oauth client".to_string()))?;

        let code = Uuid::new_v4().to_string().replace('-', "")
            + &Uuid::new_v4().to_string().replace('-', "");
        let exp = Utc::now() + ttl;
        sqlx::query(
            "INSERT INTO auth_codes (code, tenant_id, user_id, client_id, client_row_id, code_challenge, code_challenge_method, redirect_uri, expires_at, nonce, scope, consumed)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false)",
        )
        .bind(&code)
        .bind(tenant_id)
        .bind(user_id)
        .bind(client_id)
        .bind(client_row_id)
        .bind(code_challenge)
        .bind(code_challenge_method)
        .bind(redirect_uri)
        .bind(exp)
        .bind(nonce)
        .bind(scope)
        .execute(&self._pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "auth_codes insert");
            AppError::Internal("auth code store failed".to_string())
        })?;
        Ok(code)
    }

    /// Exchanges an authorization code for tokens (access, refresh, optional id_token for `openid`).
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        code_verifier: &str,
        client_id: &str,
        redirect_uri: &str,
        access_audience: &str,
        client_secret: Option<&str>,
        creds_source: ClientCredentialsSource,
    ) -> Result<TokenPair, AppError> {
        let mut tx = self._pool.begin().await?;
        let row = sqlx::query(
            "SELECT code, tenant_id, user_id, client_id, code_challenge, code_challenge_method, redirect_uri, expires_at, nonce, scope, consumed
             FROM auth_codes WHERE code = $1 FOR UPDATE",
        )
        .bind(code)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Err(AppError::Unauthorized);
        };
        let consumed: bool = row.get("consumed");
        if consumed {
            return Err(AppError::Unauthorized);
        }
        let exp: chrono::DateTime<Utc> = row.get("expires_at");
        if Utc::now() > exp {
            return Err(AppError::Validation("code expired".to_string()));
        }
        let row_client: String = row.get("client_id");
        if row_client != client_id {
            return Err(AppError::Validation("client_id mismatch".to_string()));
        }
        let row_redirect: String = row.get("redirect_uri");
        if row_redirect != redirect_uri {
            return Err(AppError::Validation("redirect_uri mismatch".to_string()));
        }
        let challenge: String = row.get("code_challenge");
        let challenge_method: String = row
            .try_get::<String, _>("code_challenge_method")
            .unwrap_or_else(|_| "S256".to_string());
        if challenge_method == "none" {
            if !code_verifier.is_empty() {
                return Err(AppError::Validation(
                    "code_verifier must be empty for PKCE method none".to_string(),
                ));
            }
        } else if !Self::verify_pkce_s256(code_verifier, &challenge) {
            return Err(AppError::Validation("invalid code_verifier".to_string()));
        }
        let tenant_id: Uuid = row.get("tenant_id");
        let user_id: Uuid = row.get("user_id");
        let nonce: Option<String> = row.get("nonce");
        let scope_s: String = row.get("scope");

        client_oauth::assert_grant_allowed(&self._pool, tenant_id, client_id, "authorization_code")
            .await?;

        // Verify OAuth client and optional secret
        let c_row = sqlx::query(
            "SELECT id, client_type, client_secret_argon2, scopes, token_endpoint_auth_method,
                    access_ttl_seconds, refresh_ttl_seconds
             FROM clients WHERE client_id = $1 AND tenant_id = $2",
        )
        .bind(client_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::Validation("unknown client".to_string()))?;
        let ctype: String = c_row
            .try_get::<String, _>("client_type")
            .unwrap_or_else(|_| "public".to_string());
        let token_method: String = c_row
            .try_get::<String, _>("token_endpoint_auth_method")
            .unwrap_or_else(|_| "client_secret_basic".to_string());
        client_oauth::enforce_token_endpoint_auth_method(
            token_method.as_str(),
            ctype == "confidential",
            creds_source,
        )?;
        if ctype == "confidential" {
            let provided = client_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::Validation("client_secret required".to_string()))?;
            if !client_oauth::verify_confidential_client_secret(&c_row, provided) {
                return Err(AppError::Unauthorized);
            }
        } else if client_secret.is_some_and(|s| !s.trim().is_empty()) {
            return Err(AppError::Validation(
                "client_secret must not be sent for public OAuth clients".to_string(),
            ));
        }

        let _ = sqlx::query("UPDATE auth_codes SET consumed = true WHERE code = $1")
            .bind(code)
            .execute(&mut *tx)
            .await;
        tx.commit().await?;

        let roles = self.load_role_names(tenant_id, user_id).await?;
        let perms = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        let scope_for_access = if scope_s.trim().is_empty() {
            None
        } else {
            Some(scope_s.clone())
        };
        let fam = Uuid::new_v4();
        let client_row_id: Uuid = c_row.get("id");
        let a_db: Option<i32> = c_row.try_get("access_ttl_seconds").ok().flatten();
        let r_db: Option<i32> = c_row.try_get("refresh_ttl_seconds").ok().flatten();
        let (ea, er) = self.resolve_effective_token_ttls_from_db_columns(a_db, r_db);
        let mut pair = self
            .issue_tokens_with_family(
                user_id,
                tenant_id,
                access_audience,
                roles,
                perms,
                scope_for_access.clone(),
                fam,
                None,
                Some(client_id),
                Some((ea, er, Some(client_row_id))),
            )
            .await?;
        if scope_s.split_whitespace().any(|s| s == "openid") {
            let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self._pool)
                .await?;
            let ev = self.user_email_verified(user_id).await;
            let idt = self.jwt.mint_id_token(
                user_id,
                client_id,
                nonce,
                email.clone(),
                ev,
                &pair.access_token,
                Some(ea),
            )?;
            pair.id_token = Some(idt);
        }
        Ok(pair)
    }

    /// After embedded iframe login (`access_token` only), mint a one-time code for the BFF to exchange at `/oauth2/token`.
    pub async fn create_embedded_exchange_code(
        &self,
        access_token: &str,
        oauth_client_public_id: &str,
    ) -> Result<(String, u64), AppError> {
        let claims = self.jwt.verify_access_any_audience(access_token)?;
        let user_id = Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized)?;
        let tenant_id = Uuid::parse_str(&claims.tenant_id).map_err(|_| AppError::Unauthorized)?;
        let oc = oauth_client_public_id.trim();
        if oc.is_empty() {
            return Err(AppError::Validation("client_id required".to_string()));
        }
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clients WHERE client_id = $1 AND tenant_id = $2
               AND COALESCE(embedded_flow_mode, 'code_exchange') <> 'legacy_postmessage')",
        )
        .bind(oc)
        .bind(tenant_id)
        .fetch_one(&self._pool)
        .await
        .unwrap_or(false);
        if !ok {
            return Err(AppError::Validation(
                "unknown client or session exchange not allowed for this embedded_flow_mode"
                    .to_string(),
            ));
        }
        let client_row_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM clients WHERE client_id = $1 AND tenant_id = $2
               AND COALESCE(embedded_flow_mode, 'code_exchange') <> 'legacy_postmessage'",
        )
        .bind(oc)
        .bind(tenant_id)
        .fetch_optional(&self._pool)
        .await?
        .ok_or_else(|| AppError::Validation("unknown client".to_string()))?;
        let code = Uuid::new_v4().to_string().replace('-', "")
            + &Uuid::new_v4().to_string().replace('-', "");
        let exp = Utc::now() + Duration::seconds(120);
        sqlx::query(
            "INSERT INTO embedded_exchange_codes (code, tenant_id, user_id, oauth_client_public_id, client_row_id, expires_at, consumed)
             VALUES ($1, $2, $3, $4, $5, $6, false)",
        )
        .bind(&code)
        .bind(tenant_id)
        .bind(user_id)
        .bind(oc)
        .bind(client_row_id)
        .bind(exp)
        .execute(&self._pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "embedded_exchange_codes insert");
            AppError::Internal("session code store failed".to_string())
        })?;
        Ok((code, 120))
    }

    /// `grant_type=embedded_session` on `/oauth2/token` — exchange one-time iframe code for tokens (BFF only).
    pub async fn exchange_embedded_session_code(
        &self,
        code: &str,
        oauth_client_public_id: &str,
        access_audience: &str,
        client_secret: Option<&str>,
        creds_source: ClientCredentialsSource,
    ) -> Result<TokenPair, AppError> {
        let mut tx = self._pool.begin().await?;
        let row = sqlx::query(
            "SELECT code, tenant_id, user_id, oauth_client_public_id, expires_at, consumed
             FROM embedded_exchange_codes WHERE code = $1 FOR UPDATE",
        )
        .bind(code)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(AppError::Unauthorized);
        };
        let consumed: bool = row.get("consumed");
        if consumed {
            return Err(AppError::Unauthorized);
        }
        let exp: chrono::DateTime<Utc> = row.get("expires_at");
        if Utc::now() > exp {
            return Err(AppError::Validation("code expired".to_string()));
        }
        let bound: String = row.get("oauth_client_public_id");
        if bound != oauth_client_public_id {
            return Err(AppError::Validation("client_id mismatch".to_string()));
        }
        let tenant_id: Uuid = row.get("tenant_id");
        let user_id: Uuid = row.get("user_id");

        client_oauth::assert_grant_allowed(
            &self._pool,
            tenant_id,
            oauth_client_public_id,
            "embedded_session",
        )
        .await?;

        let c_row = sqlx::query(
            "SELECT id, client_type, client_secret_argon2, token_endpoint_auth_method, embedded_token_audience
             FROM clients WHERE client_id = $1 AND tenant_id = $2",
        )
        .bind(oauth_client_public_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::Validation("unknown client".to_string()))?;
        let aud_override: Option<String> = c_row.try_get("embedded_token_audience").ok().flatten();
        let embedded_access_audience = aud_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(oauth_client_public_id);
        let ctype: String = c_row
            .try_get::<String, _>("client_type")
            .unwrap_or_else(|_| "public".to_string());
        let token_method: String = c_row
            .try_get::<String, _>("token_endpoint_auth_method")
            .unwrap_or_else(|_| "client_secret_basic".to_string());
        client_oauth::enforce_token_endpoint_auth_method(
            token_method.as_str(),
            ctype == "confidential",
            creds_source,
        )?;
        if ctype == "confidential" {
            let provided = client_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::Validation("client_secret required".to_string()))?;
            if !client_oauth::verify_confidential_client_secret(&c_row, provided) {
                return Err(AppError::Unauthorized);
            }
        } else if client_secret.is_some_and(|s| !s.trim().is_empty()) {
            return Err(AppError::Validation(
                "client_secret must not be sent for public OAuth clients".to_string(),
            ));
        }

        sqlx::query("UPDATE embedded_exchange_codes SET consumed = true WHERE code = $1")
            .bind(code)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let roles = self.load_role_names(tenant_id, user_id).await?;
        let perms = self
            .load_permission_names(tenant_id, user_id)
            .await
            .unwrap_or_default();
        // For embedded iframe session exchange, the access token audience must match the embedded
        // client's configured audience (`embedded_token_audience` or public `client_id`), not the
        // server's global default. Keep `access_audience` param for backward compatibility, but
        // ignore it here.
        let _ = access_audience;
        self.issue_tokens(
            user_id,
            tenant_id,
            embedded_access_audience,
            roles,
            perms,
            None,
            Some(oauth_client_public_id),
        )
        .await
    }

    pub async fn login_failure_count(&self, tenant_id: Uuid, email: &str) -> u32 {
        let key = self.redis_key(&format!("login:failed:{tenant_id}:{email}"));
        let mut conn = self.redis.clone();
        conn.get::<_, Option<i64>>(&key)
            .await
            .ok()
            .flatten()
            .map(|n| n.max(0) as u32)
            .unwrap_or(0)
    }

    pub async fn issue_login_captcha(&self) -> Result<(String, String), AppError> {
        let a = (rand::random::<u8>() % 9) + 1;
        let b = (rand::random::<u8>() % 9) + 1;
        let answer = (a as i32 + b as i32).to_string();
        let id = Uuid::new_v4().to_string();
        let key = self.redis_key(&format!("captcha:{id}"));
        let mut conn = self.redis.clone();
        let _: () = conn
            .set_ex(&key, &answer, 300)
            .await
            .map_err(|e| AppError::Internal(format!("captcha redis: {e}")))?;
        Ok((id, format!("{a} + {b}")))
    }

    pub async fn verify_login_captcha(&self, captcha_id: &str, answer: &str) -> Result<(), AppError> {
        let id = captcha_id.trim();
        if id.is_empty() || id.len() > 64 {
            return Err(AppError::Validation("invalid captcha_id".to_string()));
        }
        let key = self.redis_key(&format!("captcha:{id}"));
        let mut conn = self.redis.clone();
        let stored: Option<String> = conn
            .get(&key)
            .await
            .map_err(|e| AppError::Internal(format!("captcha redis: {e}")))?;
        if stored.as_deref() != Some(answer.trim()) {
            return Err(AppError::Validation("incorrect captcha".to_string()));
        }
        let _: () = conn.del(&key).await.unwrap_or(());
        Ok(())
    }

    /// Create a one-time reset token. Returns raw token when user exists (for outbound email); caller must not leak existence.
    pub async fn request_password_reset(
        &self,
        tenant_id: Uuid,
        email: &str,
    ) -> Result<Option<String>, AppError> {
        let email_norm = email.trim().to_lowercase();
        let user_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE tenant_id = $1 AND email_norm = $2",
        )
        .bind(tenant_id)
        .bind(&email_norm)
        .fetch_optional(&self._pool)
        .await?;
        let Some(user_id) = user_id else {
            return Ok(None);
        };

        let raw = format!("{}-{}", Uuid::new_v4(), Uuid::new_v4());
        let th = refresh_token_hash(&raw);
        let ttl = self.password_reset_ttl_seconds.max(60);
        let expires = Utc::now() + Duration::seconds(ttl as i64);
        sqlx::query(
            "INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(&th)
        .bind(expires)
        .execute(&self._pool)
        .await?;

        Ok(Some(raw))
    }

    pub async fn confirm_password_reset(
        &self,
        raw_token: &str,
        new_password: &str,
    ) -> Result<(), AppError> {
        if new_password.len() < 8 {
            return Err(AppError::Validation(
                "password must be at least 8 characters".to_string(),
            ));
        }
        let th = refresh_token_hash(raw_token.trim());
        let row = sqlx::query(
            "SELECT id, tenant_id, user_id, expires_at FROM password_reset_tokens
             WHERE token_hash = $1 AND used_at IS NULL",
        )
        .bind(&th)
        .fetch_optional(&self._pool)
        .await?;
        let Some(row) = row else {
            return Err(AppError::Validation("invalid or expired reset token".to_string()));
        };
        let id: Uuid = row.get("id");
        let tenant_id: Uuid = row.get("tenant_id");
        let user_id: Uuid = row.get("user_id");
        let expires_at: chrono::DateTime<Utc> = row.get("expires_at");
        if expires_at < Utc::now() {
            return Err(AppError::Validation("invalid or expired reset token".to_string()));
        }

        let hash = password::hash_password(new_password)
            .map_err(|e| AppError::Internal(e))?;
        let mut tx = self._pool.begin().await?;
        sqlx::query(
            "UPDATE credentials SET password_hash = $1 WHERE user_id = $2 AND tenant_id = $3",
        )
        .bind(&hash)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE refresh_tokens SET revoked = true, session_status = 'revoked', revoked_at = NOW()
             WHERE user_id = $1 AND tenant_id = $2 AND NOT revoked",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        crate::http::handlers::admin_portal::insert_audit_log(
            &self._pool,
            tenant_id,
            Some(user_id),
            "password.reset",
            Some(&user_id.to_string()),
            None,
        )
        .await;

        Ok(())
    }

    pub async fn list_user_sessions(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<Vec<serde_json::Value>, AppError> {
        let rows = sqlx::query(
            r#"SELECT *
               FROM (
                 SELECT DISTINCT ON (COALESCE(rt.token_family_id, rt.id))
                   COALESCE(rt.token_family_id, rt.id) AS token_family_id,
                   rt.id,
                   rt.expires_at,
                   rt.revoked,
                   rt.session_status,
                   (
                     SELECT MIN(r2.created_at)
                     FROM refresh_tokens r2
                     WHERE r2.tenant_id = rt.tenant_id
                       AND r2.user_id = rt.user_id
                       AND COALESCE(r2.token_family_id, r2.id) = COALESCE(rt.token_family_id, rt.id)
                   ) AS created_at,
                   (
                     SELECT COUNT(*)::bigint
                     FROM refresh_tokens r2
                     WHERE r2.tenant_id = rt.tenant_id
                       AND r2.user_id = rt.user_id
                       AND COALESCE(r2.token_family_id, r2.id) = COALESCE(rt.token_family_id, rt.id)
                   ) AS rotation_count
                 FROM refresh_tokens rt
                 WHERE rt.user_id = $1 AND rt.tenant_id = $2
                 ORDER BY COALESCE(rt.token_family_id, rt.id), rt.created_at DESC
               ) families
               ORDER BY created_at DESC
               LIMIT 50"#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_all(&self._pool)
        .await?;
        let now = Utc::now();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let expires_at: chrono::DateTime<Utc> = row.get("expires_at");
            let revoked: bool = row.get("revoked");
            let session_status: String = row
                .try_get::<String, _>("session_status")
                .unwrap_or_else(|_| "active".to_string());
            let rotation_count: i64 = row.try_get("rotation_count").unwrap_or(1);
            out.push(serde_json::json!({
                "id": row.get::<Uuid, _>("id"),
                "token_family_id": row.get::<Uuid, _>("token_family_id"),
                "created_at": row.get::<chrono::DateTime<Utc>, _>("created_at"),
                "expires_at": expires_at,
                "revoked": revoked,
                "session_status": session_status,
                "rotation_count": rotation_count,
                "is_active": !revoked && session_status == "active" && expires_at > now,
            }));
        }
        Ok(out)
    }

    pub async fn revoke_user_session(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> Result<(), AppError> {
        self.revoke_session_family_by_row_id(session_id, tenant_id, Some(user_id))
            .await
    }
}

fn refresh_token_hash(token: &str) -> String {
    let d = Sha256::digest(token.as_bytes());
    d.iter().map(|b| format!("{:02x}", b)).collect()
}
