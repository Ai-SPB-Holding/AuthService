//! Configurable tenant user profile fields (JSON schema + values).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::services::errors::AppError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfileFieldDef {
    pub key: String,
    pub label: String,
    #[serde(default = "default_field_type")]
    pub field_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default = "default_true")]
    pub visible: bool,
    #[serde(default = "default_true")]
    pub manager_fills: bool,
}

fn default_field_type() -> String {
    "string".to_string()
}

fn default_true() -> bool {
    true
}

pub fn default_user_profile_schema() -> Vec<UserProfileFieldDef> {
    vec![
        UserProfileFieldDef {
            key: "last_name".to_string(),
            label: "Фамилия".to_string(),
            field_type: "string".to_string(),
            required: true,
            visible: true,
            manager_fills: true,
        },
        UserProfileFieldDef {
            key: "first_name".to_string(),
            label: "Имя".to_string(),
            field_type: "string".to_string(),
            required: true,
            visible: true,
            manager_fills: true,
        },
        UserProfileFieldDef {
            key: "middle_name".to_string(),
            label: "Отчество".to_string(),
            field_type: "string".to_string(),
            required: false,
            visible: true,
            manager_fills: true,
        },
    ]
}

pub fn default_user_profile_schema_json() -> Value {
    serde_json::to_value(default_user_profile_schema()).unwrap_or(Value::Array(vec![]))
}

pub fn parse_schema(raw: Value) -> Result<Vec<UserProfileFieldDef>, AppError> {
    let fields: Vec<UserProfileFieldDef> = serde_json::from_value(raw).map_err(|e| {
        AppError::Validation(format!("invalid user_profile_schema: {e}"))
    })?;
    if fields.is_empty() {
        return Err(AppError::Validation(
            "user_profile_schema must contain at least one field".to_string(),
        ));
    }
    let mut keys = std::collections::HashSet::new();
    for f in &fields {
        let key = f.key.trim();
        if key.is_empty() {
            return Err(AppError::Validation("profile field key is required".to_string()));
        }
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(AppError::Validation(format!(
                "invalid profile field key: {key}"
            )));
        }
        if !keys.insert(key.to_string()) {
            return Err(AppError::Validation(format!(
                "duplicate profile field key: {key}"
            )));
        }
        if f.field_type != "string" {
            return Err(AppError::Validation(format!(
                "unsupported field_type for {key}: only string is supported"
            )));
        }
    }
    Ok(fields)
}

pub async fn load_tenant_profile_schema(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Vec<UserProfileFieldDef>, AppError> {
    let raw: Value = sqlx::query_scalar(
        "SELECT COALESCE(user_profile_schema, $2::jsonb) FROM tenants WHERE id = $1",
    )
    .bind(tenant_id)
    .bind(default_user_profile_schema_json())
    .fetch_one(pool)
    .await?;
    parse_schema(raw)
}

pub fn normalize_profile_input(raw: &Value) -> Result<Map<String, Value>, AppError> {
    match raw {
        Value::Object(map) => Ok(map.clone()),
        _ => Err(AppError::Validation(
            "profile_data must be a JSON object".to_string(),
        )),
    }
}

/// Validate manager-provided profile values against tenant schema.
pub fn validate_manager_profile_data(
    schema: &[UserProfileFieldDef],
    raw: &Value,
) -> Result<Value, AppError> {
    let input = normalize_profile_input(raw)?;
    let mut out = Map::new();

    for field in schema {
        if !field.visible || !field.manager_fills {
            continue;
        }
        let val = input.get(&field.key).and_then(|v| v.as_str()).map(str::trim);
        match val {
            Some(s) if !s.is_empty() => {
                out.insert(field.key.clone(), Value::String(s.to_string()));
            }
            _ if field.required => {
                return Err(AppError::Validation(format!(
                    "{} is required",
                    field.label
                )));
            }
            _ => {}
        }
    }

    for key in input.keys() {
        if !schema.iter().any(|f| f.key == *key) {
            return Err(AppError::Validation(format!(
                "unknown profile field: {key}"
            )));
        }
    }

    Ok(Value::Object(out))
}

pub fn profile_display_name(schema: &[UserProfileFieldDef], data: &Value) -> String {
    let map = data.as_object();
    let mut parts = Vec::new();
    for field in schema {
        if field.field_type != "string" {
            continue;
        }
        if let Some(map) = map {
            if let Some(v) = map.get(&field.key).and_then(|x| x.as_str()) {
                let t = v.trim();
                if !t.is_empty() {
                    parts.push(t);
                }
            }
        }
    }
    parts.join(" ")
}

/// Validate invitee-provided profile values (fields with manager_fills = false).
pub fn validate_user_profile_data(
    schema: &[UserProfileFieldDef],
    raw: &Value,
) -> Result<Value, AppError> {
    let input = normalize_profile_input(raw)?;
    let mut out = Map::new();

    for field in schema {
        if !field.visible || field.manager_fills {
            continue;
        }
        let val = input.get(&field.key).and_then(|v| v.as_str()).map(str::trim);
        match val {
            Some(s) if !s.is_empty() => {
                out.insert(field.key.clone(), Value::String(s.to_string()));
            }
            _ if field.required => {
                return Err(AppError::Validation(format!(
                    "{} is required",
                    field.label
                )));
            }
            _ => {}
        }
    }

    for key in input.keys() {
        let Some(field) = schema.iter().find(|f| f.key == *key) else {
            return Err(AppError::Validation(format!(
                "unknown profile field: {key}"
            )));
        };
        if field.manager_fills {
            return Err(AppError::Validation(format!(
                "profile field is filled by manager: {key}"
            )));
        }
    }

    Ok(Value::Object(out))
}

/// Merge manager snapshot with invitee-provided profile values.
pub fn merge_profile_data(manager: &Value, user: &Value) -> Value {
    let mut out = Map::new();
    if let Some(map) = manager.as_object() {
        for (k, v) in map {
            out.insert(k.clone(), v.clone());
        }
    }
    if let Some(map) = user.as_object() {
        for (k, v) in map {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

pub fn user_fill_fields(schema: &[UserProfileFieldDef]) -> Vec<UserProfileFieldDef> {
    schema
        .iter()
        .filter(|f| f.visible && !f.manager_fills)
        .cloned()
        .collect()
}

pub fn public_profile_fields(schema: &[UserProfileFieldDef]) -> Vec<UserProfileFieldDef> {
    schema
        .iter()
        .filter(|f| f.visible)
        .cloned()
        .collect()
}

pub fn validate_schema_update(raw: &Value) -> Result<Vec<UserProfileFieldDef>, AppError> {
    parse_schema(raw.clone())
}
