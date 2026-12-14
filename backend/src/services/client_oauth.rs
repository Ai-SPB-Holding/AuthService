//! OAuth client resolution and confidential-client secret verification (multi-tenant safe).

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::security::password;
use crate::services::errors::AppError;

/// How client credentials were supplied at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientCredentialsSource {
    None,
    BasicHeader,
    PostBody,
}

/// Verify Argon2 `client_secret_argon2` only (plaintext column removed in migration 0017).
pub fn verify_confidential_client_secret(row: &sqlx::postgres::PgRow, provided: &str) -> bool {
    let h: Option<String> = row.try_get("client_secret_argon2").ok().flatten();
    h.as_ref()
        .is_some_and(|h| !h.is_empty() && password::verify_password(provided, h))
}

/// True if this client row may be used by users of `tenant_id` (home owner or `client_tenants`).
pub async fn client_allows_tenant(
    pool: &PgPool,
    client_row_id: Uuid,
    tenant_id: Uuid,
) -> Result<bool, AppError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM clients c
            WHERE c.id = $1 AND (
                c.tenant_id = $2
                OR EXISTS (
                    SELECT 1 FROM client_tenants ct
                    WHERE ct.client_row_id = c.id AND ct.tenant_id = $2
                )
            )
        )",
    )
    .bind(client_row_id)
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    Ok(ok)
}

/// Resolve OAuth client by public `client_id` that is allowed for `tenant_id`.
/// Prefers a home-owned row (`clients.tenant_id = tenant`) when multiple matches exist.
pub async fn resolve_client_for_tenant(
    pool: &PgPool,
    public_client_id: &str,
    tenant_id: Uuid,
) -> Result<sqlx::postgres::PgRow, AppError> {
    let row = sqlx::query(
        "SELECT c.*
         FROM clients c
         WHERE c.client_id = $1
           AND (
             c.tenant_id = $2
             OR EXISTS (
                 SELECT 1 FROM client_tenants ct
                 WHERE ct.client_row_id = c.id AND ct.tenant_id = $2
             )
           )
         ORDER BY (c.tenant_id = $2) DESC
         LIMIT 1",
    )
    .bind(public_client_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::Validation("unknown client_id".to_string()))?;
    Ok(row)
}

pub async fn ensure_client_tenants_link(
    pool: &PgPool,
    client_row_id: Uuid,
    tenant_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO client_tenants (client_row_id, tenant_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(client_row_id)
    .bind(tenant_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_client_tenant_ids(
    pool: &PgPool,
    client_row_id: Uuid,
) -> Result<Vec<Uuid>, AppError> {
    let rows = sqlx::query_scalar::<_, Uuid>(
        "SELECT tenant_id FROM client_tenants WHERE client_row_id = $1 ORDER BY tenant_id",
    )
    .bind(client_row_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn set_client_tenants(
    pool: &PgPool,
    client_row_id: Uuid,
    home_tenant_id: Uuid,
    tenant_ids: &[Uuid],
) -> Result<Vec<Uuid>, AppError> {
    let mut set: std::collections::BTreeSet<Uuid> = tenant_ids.iter().copied().collect();
    set.insert(home_tenant_id);

    for tid in &set {
        crate::services::tenant_user_admin::ensure_tenant_exists(pool, *tid).await?;
    }

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM client_tenants WHERE client_row_id = $1")
        .bind(client_row_id)
        .execute(&mut *tx)
        .await?;
    for tid in &set {
        sqlx::query(
            "INSERT INTO client_tenants (client_row_id, tenant_id) VALUES ($1, $2)",
        )
        .bind(client_row_id)
        .bind(tid)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(set.into_iter().collect())
}

/// Enforce `token_endpoint_auth_method` vs how credentials were sent.
pub fn enforce_token_endpoint_auth_method(
    method: &str,
    confidential: bool,
    source: ClientCredentialsSource,
) -> Result<(), AppError> {
    if !confidential {
        if method != "none" {
            return Err(AppError::Validation(
                "public clients must use token_endpoint_auth_method=none".to_string(),
            ));
        }
        return Ok(());
    }
    match method {
        "client_secret_basic" => {
            if source != ClientCredentialsSource::BasicHeader {
                return Err(AppError::Validation(
                    "client credentials must be sent using HTTP Basic authentication for this client"
                        .to_string(),
                ));
            }
        }
        "client_secret_post" => {
            if source != ClientCredentialsSource::PostBody {
                return Err(AppError::Validation(
                    "client_id and client_secret must be sent in the POST body for this client"
                        .to_string(),
                ));
            }
        }
        "none" => {
            return Err(AppError::Validation(
                "confidential clients cannot use token_endpoint_auth_method=none".to_string(),
            ));
        }
        "private_key_jwt" | "tls_client_auth" => {
            return Err(AppError::Validation(format!(
                "token_endpoint_auth_method `{method}` is not implemented yet"
            )));
        }
        _ => {
            return Err(AppError::Validation(
                "unsupported token_endpoint_auth_method".to_string(),
            ));
        }
    }
    Ok(())
}

/// Rows with the same public `client_id` across tenants; authenticate with optional secret.
pub async fn clients_by_public_id(
    pool: &PgPool,
    client_id: &str,
) -> Result<Vec<sqlx::postgres::PgRow>, AppError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, client_id, client_type, token_endpoint_auth_method, client_secret_argon2,
                COALESCE(require_pkce, true) AS require_pkce, pkce_methods,
                COALESCE(scopes, '') AS scopes
         FROM clients WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Pick the tenant row whose confidential secret matches, or the single public row when no secret is sent.
pub fn pick_client_row_authenticated<'a>(
    rows: &'a [sqlx::postgres::PgRow],
    client_secret: Option<&str>,
) -> Result<&'a sqlx::postgres::PgRow, AppError> {
    let sec = client_secret.map(str::trim).filter(|s| !s.is_empty());
    let public_no_secret: Vec<&sqlx::postgres::PgRow> = rows
        .iter()
        .filter(|r| {
            r.try_get::<String, _>("client_type")
                .unwrap_or_else(|_| "public".to_string())
                == "public"
        })
        .collect();
    if sec.is_none() && public_no_secret.len() > 1 {
        return Err(AppError::Validation(
            "multiple OAuth clients share this client_id; use a unique client_id per tenant"
                .to_string(),
        ));
    }
    for row in rows {
        let ctype: String = row
            .try_get::<String, _>("client_type")
            .unwrap_or_else(|_| "public".to_string());
        if ctype == "confidential" {
            let Some(p) = sec else {
                continue;
            };
            if verify_confidential_client_secret(row, p) {
                return Ok(row);
            }
        } else if sec.is_none() {
            return Ok(row);
        }
    }
    Err(AppError::Unauthorized)
}

pub const MAIL_SEND_SCOPE: &str = "mail.send";

/// Parsed OAuth client scopes (space-separated in DB).
pub fn parse_scope_list(scopes: &str) -> Vec<String> {
    scopes
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn scopes_allow_mail_send(scopes: &[String]) -> bool {
    scopes.iter().any(|s| s == MAIL_SEND_SCOPE)
}

/// Context returned for MailService `POST /api/service-keys/introspect`.
pub struct ServiceKeyIntrospectContext {
    pub tenant_id: Uuid,
    pub scopes: Vec<String>,
}

/// Context for OAuth2 `client_credentials` grant (machine/service clients).
pub struct ClientCredentialsContext {
    pub tenant_id: Uuid,
    pub client_row_id: Uuid,
    pub scopes: Vec<String>,
}

/// Authenticate confidential client for `client_credentials` grant.
pub async fn resolve_client_credentials_grant(
    pool: &PgPool,
    client_id: &str,
    client_secret: Option<&str>,
    source: ClientCredentialsSource,
) -> Result<ClientCredentialsContext, AppError> {
    let rows = clients_by_public_id(pool, client_id).await?;
    if rows.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let row = pick_client_row_authenticated(&rows, client_secret)?;
    let ctype: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    if ctype != "confidential" {
        return Err(AppError::Unauthorized);
    }
    let method: String = row
        .try_get::<String, _>("token_endpoint_auth_method")
        .unwrap_or_else(|_| "none".to_string());
    enforce_token_endpoint_auth_method(method.as_str(), true, source)?;

    let tenant_id: Uuid = row.try_get("tenant_id").map_err(|_| {
        AppError::Internal("client credentials: tenant_id missing".to_string())
    })?;
    let client_row_id: Uuid = row.try_get("id").map_err(|_| {
        AppError::Internal("client credentials: id missing".to_string())
    })?;
    let scopes_raw: String = row.try_get("scopes").unwrap_or_default();
    Ok(ClientCredentialsContext {
        tenant_id,
        client_row_id,
        scopes: parse_scope_list(&scopes_raw),
    })
}

/// Authenticate a confidential OAuth client and resolve tenant + scopes for service-key introspect.
pub async fn resolve_service_key_introspect_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: Option<&str>,
    source: ClientCredentialsSource,
) -> Result<ServiceKeyIntrospectContext, AppError> {
    let rows = clients_by_public_id(pool, client_id).await?;
    if rows.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let row = pick_client_row_authenticated(&rows, client_secret)?;
    let ctype: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    if ctype != "confidential" {
        return Err(AppError::Unauthorized);
    }
    let method: String = row
        .try_get::<String, _>("token_endpoint_auth_method")
        .unwrap_or_else(|_| "none".to_string());
    enforce_token_endpoint_auth_method(method.as_str(), true, source)?;

    let tenant_id: Uuid = row.try_get("tenant_id").map_err(|_| {
        AppError::Internal("service key introspect: tenant_id missing".to_string())
    })?;
    let scopes_raw: String = row.try_get("scopes").unwrap_or_default();
    let scopes = parse_scope_list(&scopes_raw);
    if !scopes_allow_mail_send(&scopes) {
        return Err(AppError::Forbidden);
    }
    Ok(ServiceKeyIntrospectContext { tenant_id, scopes })
}

/// Introspection / revocation: authenticate client credentials.
pub async fn resolve_introspect_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: Option<&str>,
    source: ClientCredentialsSource,
) -> Result<(), AppError> {
    let rows = clients_by_public_id(pool, client_id).await?;
    if rows.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let row = pick_client_row_authenticated(&rows, client_secret)?;
    let ctype: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    let method: String = row
        .try_get::<String, _>("token_endpoint_auth_method")
        .unwrap_or_else(|_| "none".to_string());
    enforce_token_endpoint_auth_method(method.as_str(), ctype == "confidential", source)?;
    Ok(())
}

pub async fn assert_grant_allowed(
    pool: &PgPool,
    tenant_id: Uuid,
    client_public_id: &str,
    grant: &str,
) -> Result<(), AppError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM clients c
            WHERE c.client_id = $2
              AND $3 = ANY(c.grant_types)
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
    .bind(client_public_id)
    .bind(grant)
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    if !ok {
        return Err(AppError::Validation(format!(
            "grant_type `{grant}` is not allowed for this client"
        )));
    }
    Ok(())
}

/// PKCE policy at `/authorize`: public clients always require PKCE S256.
pub fn authorize_pkce_ok(
    row: &sqlx::postgres::PgRow,
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
) -> Result<(), AppError> {
    let ctype: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    let require_pkce: bool = row.try_get("require_pkce").unwrap_or(true);
    let pkce_methods: Vec<String> = row
        .try_get::<Vec<String>, _>("pkce_methods")
        .unwrap_or_else(|_| vec!["S256".to_string()]);

    let need_pkce = ctype == "public" || require_pkce;
    if !need_pkce {
        return Ok(());
    }
    if code_challenge_method != Some("S256") {
        return Err(AppError::Validation(
            "pkce S256 is required for this client".to_string(),
        ));
    }
    let ch = code_challenge
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Validation("code_challenge required".to_string()))?;
    if !pkce_methods.iter().any(|m| m == "S256") {
        return Err(AppError::Validation(
            "S256 is not enabled in client pkce_methods".to_string(),
        ));
    }
    if ch.is_empty() {
        return Err(AppError::Validation("code_challenge required".to_string()));
    }
    Ok(())
}

pub fn pkce_challenge_for_storage(
    row: &sqlx::postgres::PgRow,
    code_challenge: Option<&str>,
) -> Result<(String, String), AppError> {
    let ctype: String = row
        .try_get::<String, _>("client_type")
        .unwrap_or_else(|_| "public".to_string());
    let require_pkce: bool = row.try_get("require_pkce").unwrap_or(true);
    let need_pkce = ctype == "public" || require_pkce;
    if need_pkce {
        let ch = code_challenge
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Validation("code_challenge required".to_string()))?;
        return Ok((ch.to_string(), "S256".to_string()));
    }
    Ok((String::new(), "none".to_string()))
}
