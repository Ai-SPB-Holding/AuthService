//! OAuth client JSON export/import (admin API).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::security::jwt::AccessClaims;
use crate::security::password::hash_password;
use crate::services::{app_state::AppState, errors::AppError};

use super::admin::{
    export_entry_to_create_request, insert_client_record, normalize_client_config_for_create,
    replace_user_schema,
};
use super::admin_portal::{
    CLIENT_SELECT_COLS, ClientExportBundle, ClientExportEntry, client_export_from_row,
    fetch_user_schema_fields, insert_audit_log,
};

#[derive(Debug, Deserialize)]
pub struct ImportClientsRequest {
    pub clients: Vec<ClientExportEntry>,
}

#[derive(Debug, Serialize)]
pub struct ImportClientCreated {
    pub client_id: String,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ImportClientError {
    pub client_id: String,
    pub error: String,
}

#[derive(Debug, Serialize)]
pub struct ImportClientsResponse {
    pub ok: bool,
    pub created: Vec<ImportClientCreated>,
    pub errors: Vec<ImportClientError>,
}

pub async fn export_clients(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<ClientExportBundle>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);

    let rows = if global {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients ORDER BY tenant_id, client_id"
        ))
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE tenant_id = $1 ORDER BY client_id"
        ))
        .bind(tenant_id)
        .fetch_all(&state.pool)
        .await?
    };

    let mut clients = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.get("id");
        let schema = fetch_user_schema_fields(&state.pool, id).await?;
        clients.push(client_export_from_row(&row, schema));
    }

    let actor = Uuid::parse_str(&claims.sub).ok();
    insert_audit_log(
        &state.pool,
        tenant_id,
        actor,
        "client.export",
        None,
        Some(serde_json::json!({ "count": clients.len() })),
    )
    .await;

    Ok(Json(ClientExportBundle {
        version: 1,
        exported_at: chrono::Utc::now(),
        clients,
    }))
}

pub async fn export_client(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<ClientExportBundle>, AppError> {
    let tenant_id = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);

    let row = if global {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query(&format!(
            "SELECT {CLIENT_SELECT_COLS} FROM clients WHERE id = $1 AND tenant_id = $2"
        ))
        .bind(id)
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await?
    };
    let Some(row) = row else {
        return Err(AppError::NotFound);
    };

    let schema = fetch_user_schema_fields(&state.pool, id).await?;
    let entry = client_export_from_row(&row, schema);
    let row_tenant: Uuid = row.get("tenant_id");

    let actor = Uuid::parse_str(&claims.sub).ok();
    insert_audit_log(
        &state.pool,
        row_tenant,
        actor,
        "client.export",
        Some(&id.to_string()),
        Some(serde_json::json!({ "client_id": entry.client_id })),
    )
    .await;

    Ok(Json(ClientExportBundle {
        version: 1,
        exported_at: chrono::Utc::now(),
        clients: vec![entry],
    }))
}

fn resolve_client_secret(
    client_type: &str,
    provided: Option<&str>,
) -> Result<(Option<String>, Option<String>), AppError> {
    if client_type != "confidential" {
        return Ok((None, None));
    }
    let plain = provided
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string() + &Uuid::new_v4().to_string());
    let hash = hash_password(&plain).map_err(AppError::Internal)?;
    Ok((Some(plain), Some(hash)))
}

pub async fn import_clients(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Json(body): Json<ImportClientsRequest>,
) -> Result<Json<ImportClientsResponse>, AppError> {
    let actor_tenant = Uuid::parse_str(&claims.tenant_id)
        .map_err(|_| AppError::Validation("invalid tenant in token".to_string()))?;
    let global =
        crate::http::handlers::admin_scope::is_deployment_global_admin(&state.config, &claims);
    let actor = Uuid::parse_str(&claims.sub).ok();

    let mut created = Vec::new();
    let mut errors = Vec::new();

    for mut entry in body.clients {
        let client_id_label = entry.client_id.trim().to_string();
        if client_id_label.is_empty() {
            errors.push(ImportClientError {
                client_id: String::new(),
                error: "client_id is required".to_string(),
            });
            continue;
        }
        entry.client_id = client_id_label.clone();

        let target_tenant = entry.tenant_id.unwrap_or(actor_tenant);
        if !global && target_tenant != actor_tenant {
            errors.push(ImportClientError {
                client_id: client_id_label,
                error: "forbidden tenant".to_string(),
            });
            continue;
        }

        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM clients WHERE tenant_id = $1 AND client_id = $2",
        )
        .bind(target_tenant)
        .bind(&entry.client_id)
        .fetch_optional(&state.pool)
        .await?;
        if exists.is_some() {
            errors.push(ImportClientError {
                client_id: client_id_label,
                error: "client_id already exists".to_string(),
            });
            continue;
        }

        let create_req = export_entry_to_create_request(&entry);
        let cfg = match normalize_client_config_for_create(
            &create_req,
            state.config.auth.max_client_access_ttl_seconds,
            state.config.auth.max_client_refresh_ttl_seconds,
        ) {
            Ok(c) => c,
            Err(e) => {
                errors.push(ImportClientError {
                    client_id: client_id_label,
                    error: e.to_string(),
                });
                continue;
            }
        };

        if entry.client_id.len() < 6
            || entry.client_id.len() > 12
            || !entry.client_id.chars().all(|c| c.is_ascii_alphanumeric())
        {
            errors.push(ImportClientError {
                client_id: client_id_label,
                error: "client_id must be 6..12 base62 chars".to_string(),
            });
            continue;
        }

        let (client_secret_plain, client_secret_argon2) = match resolve_client_secret(
            &cfg.client_type,
            entry.client_secret.as_deref(),
        ) {
            Ok(v) => v,
            Err(e) => {
                errors.push(ImportClientError {
                    client_id: client_id_label,
                    error: e.to_string(),
                });
                continue;
            }
        };

        let id = Uuid::new_v4();
        if let Err(e) = insert_client_record(
            &state.pool,
            id,
            target_tenant,
            &entry.client_id,
            client_secret_argon2.as_deref(),
            &cfg,
        )
        .await
        {
            errors.push(ImportClientError {
                client_id: client_id_label,
                error: e.to_string(),
            });
            continue;
        }
        if let Err(e) = replace_user_schema(&state.pool, id, &cfg.user_schema).await {
            let _ = sqlx::query("DELETE FROM clients WHERE id = $1")
                .bind(id)
                .execute(&state.pool)
                .await;
            errors.push(ImportClientError {
                client_id: client_id_label,
                error: e.to_string(),
            });
            continue;
        }

        created.push(ImportClientCreated {
            client_id: entry.client_id.clone(),
            id,
            client_secret: client_secret_plain,
        });
    }

    insert_audit_log(
        &state.pool,
        actor_tenant,
        actor,
        "client.import",
        None,
        Some(serde_json::json!({
            "created_count": created.len(),
            "error_count": errors.len(),
        })),
    )
    .await;

    Ok(Json(ImportClientsResponse {
        ok: errors.is_empty(),
        created,
        errors,
    }))
}
