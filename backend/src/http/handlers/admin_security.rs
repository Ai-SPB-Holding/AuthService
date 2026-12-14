//! Deployment global admin: blocked IPs, security events, whitelist, metrics.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::http::handlers::admin_scope::is_deployment_global_admin;
use crate::security::jwt::AccessClaims;
use crate::services::{app_state::AppState, errors::AppError};

#[derive(Debug, Deserialize)]
pub struct BlockedListQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub order: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BlockedIpRow {
    pub id: Uuid,
    pub ip: String,
    pub status: String,
    pub reason: String,
    pub threat_score: i32,
    pub blocked_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_activity_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ListMeta {
    pub page: i64,
    pub limit: i64,
    pub total: i64,
}

#[derive(Debug, Serialize)]
pub struct BlockedListResponse {
    pub data: Vec<BlockedIpRow>,
    pub meta: ListMeta,
}

fn blocked_order(sort: Option<&str>, order: Option<&str>) -> (&'static str, &'static str) {
    let col = match sort {
        Some("ip") => "ip",
        Some("threat_score") => "threat_score",
        Some("status") => "status",
        Some("expires_at") => "expires_at",
        _ => "blocked_at",
    };
    let dir = match order {
        Some(s) if s.eq_ignore_ascii_case("asc") => "ASC",
        _ => "DESC",
    };
    (col, dir)
}

pub async fn list_blocked(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Query(q): Query<BlockedListQuery>,
) -> Result<Json<BlockedListResponse>, AppError> {
    require_global_admin(&state, &claims)?;

    let page = q.page.unwrap_or(1).max(1);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * limit;
    let (ord_col, ord_dir) = blocked_order(q.sort.as_deref(), q.order.as_deref());

    let status = q
        .status
        .as_ref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| matches!(s.as_str(), "active" | "expired" | "manual_unblock"));
    let pattern = q
        .q
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|n| format!("%{n}%"));

    let mut where_parts = Vec::<String>::new();
    let mut bind_idx = 1u32;
    if status.is_some() {
        where_parts.push(format!("status = ${bind_idx}"));
        bind_idx += 1;
    }
    if pattern.is_some() {
        where_parts.push(format!("ip ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_parts.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*)::bigint FROM blocked_ips{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(ref st) = status {
        count_q = count_q.bind(st);
    }
    if let Some(ref p) = pattern {
        count_q = count_q.bind(p);
    }
    let total = count_q.fetch_one(&state.pool).await?;

    let limit_param = bind_idx;
    let offset_param = bind_idx + 1;
    let list_sql = format!(
        r#"SELECT id, ip, status, reason, threat_score, blocked_at, expires_at, last_activity_at
           FROM blocked_ips{where_sql}
           ORDER BY {ord_col} {ord_dir}
           LIMIT ${limit_param} OFFSET ${offset_param}"#
    );
    let mut list_q = sqlx::query(&list_sql);
    if let Some(ref st) = status {
        list_q = list_q.bind(st);
    }
    if let Some(ref p) = pattern {
        list_q = list_q.bind(p);
    }
    list_q = list_q.bind(limit).bind(offset);
    let rows = list_q.fetch_all(&state.pool).await?;

    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        data.push(BlockedIpRow {
            id: row.try_get("id")?,
            ip: row.try_get("ip")?,
            status: row.try_get("status")?,
            reason: row.try_get("reason")?,
            threat_score: row.try_get("threat_score")?,
            blocked_at: row.try_get("blocked_at")?,
            expires_at: row.try_get("expires_at")?,
            last_activity_at: row.try_get("last_activity_at")?,
        });
    }

    Ok(Json(BlockedListResponse {
        data,
        meta: ListMeta {
            page,
            limit,
            total,
        },
    }))
}

pub async fn unblock_blocked(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_global_admin(&state, &claims)?;
    let actor = format!("admin:{}", claims.sub);
    state.security.blocker().manual_unblock(id, &actor).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct EventsListQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
    pub ip: Option<String>,
    pub event_type: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct SecurityEventRow {
    pub id: Uuid,
    pub ip: String,
    pub event_type: String,
    pub severity: String,
    pub description: String,
    pub endpoint: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct EventsListResponse {
    pub data: Vec<SecurityEventRow>,
    pub meta: ListMeta,
}

pub async fn list_events(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Query(q): Query<EventsListQuery>,
) -> Result<Json<EventsListResponse>, AppError> {
    require_global_admin(&state, &claims)?;

    let page = q.page.unwrap_or(1).max(1);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * limit;

    let ip = q.ip.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty());
    let event_type = q
        .event_type
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let mut where_parts = Vec::<String>::new();
    let mut bind_idx = 1u32;
    if ip.is_some() {
        where_parts.push(format!("ip = ${bind_idx}"));
        bind_idx += 1;
    }
    if event_type.is_some() {
        where_parts.push(format!("event_type = ${bind_idx}"));
        bind_idx += 1;
    }
    if q.since.is_some() {
        where_parts.push(format!("created_at >= ${bind_idx}"));
        bind_idx += 1;
    }
    if q.until.is_some() {
        where_parts.push(format!("created_at <= ${bind_idx}"));
        bind_idx += 1;
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_parts.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*)::bigint FROM security_events{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(i) = ip {
        count_q = count_q.bind(i);
    }
    if let Some(t) = event_type {
        count_q = count_q.bind(t);
    }
    if let Some(since) = q.since {
        count_q = count_q.bind(since);
    }
    if let Some(until) = q.until {
        count_q = count_q.bind(until);
    }
    let total = count_q.fetch_one(&state.pool).await?;

    let limit_param = bind_idx;
    let offset_param = bind_idx + 1;
    let list_sql = format!(
        r#"SELECT id, ip, event_type, severity, description, endpoint, user_agent, created_at
           FROM security_events{where_sql}
           ORDER BY created_at DESC
           LIMIT ${limit_param} OFFSET ${offset_param}"#
    );
    let mut list_q = sqlx::query(&list_sql);
    if let Some(i) = ip {
        list_q = list_q.bind(i);
    }
    if let Some(t) = event_type {
        list_q = list_q.bind(t);
    }
    if let Some(since) = q.since {
        list_q = list_q.bind(since);
    }
    if let Some(until) = q.until {
        list_q = list_q.bind(until);
    }
    list_q = list_q.bind(limit).bind(offset);
    let rows = list_q.fetch_all(&state.pool).await?;

    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        data.push(SecurityEventRow {
            id: row.try_get("id")?,
            ip: row.try_get("ip")?,
            event_type: row.try_get("event_type")?,
            severity: row.try_get("severity")?,
            description: row.try_get("description")?,
            endpoint: row.try_get("endpoint")?,
            user_agent: row.try_get("user_agent")?,
            created_at: row.try_get("created_at")?,
        });
    }

    Ok(Json(EventsListResponse {
        data,
        meta: ListMeta {
            page,
            limit,
            total,
        },
    }))
}

#[derive(Debug, Serialize)]
pub struct WhitelistRow {
    pub id: Uuid,
    pub ip: String,
    pub comment: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

#[derive(Debug, Serialize)]
pub struct WhitelistListResponse {
    pub data: Vec<WhitelistRow>,
}

pub async fn list_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
) -> Result<Json<WhitelistListResponse>, AppError> {
    require_global_admin(&state, &claims)?;
    let rows = sqlx::query(
        "SELECT id, ip, comment, created_at, created_by FROM ip_whitelist ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        data.push(WhitelistRow {
            id: row.try_get("id")?,
            ip: row.try_get("ip")?,
            comment: row.try_get("comment")?,
            created_at: row.try_get("created_at")?,
            created_by: row.try_get("created_by")?,
        });
    }
    Ok(Json(WhitelistListResponse { data }))
}

#[derive(Debug, Deserialize)]
pub struct AddWhitelistBody {
    pub ip: String,
    pub comment: Option<String>,
}

pub async fn add_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Json(body): Json<AddWhitelistBody>,
) -> Result<Json<WhitelistRow>, AppError> {
    require_global_admin(&state, &claims)?;
    let ip = body.ip.trim();
    if ip.is_empty() {
        return Err(AppError::Validation("ip required".into()));
    }
    let id = Uuid::new_v4();
    let created_by = format!("admin:{}", claims.sub);
    let comment = body.comment.unwrap_or_default();
    sqlx::query(
        "INSERT INTO ip_whitelist (id, ip, comment, created_by) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(ip)
    .bind(&comment)
    .bind(&created_by)
    .execute(&state.pool)
    .await?;
    Ok(Json(WhitelistRow {
        id,
        ip: ip.to_string(),
        comment,
        created_at: Utc::now(),
        created_by,
    }))
}

pub async fn delete_whitelist(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_global_admin(&state, &claims)?;
    let r = sqlx::query("DELETE FROM ip_whitelist WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    if r.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct MetricsQuery {
    pub days: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct HourlyEventBucket {
    pub hour: DateTime<Utc>,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct NamedCount {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct SecurityMetricsResponse {
    pub events_by_hour: Vec<HourlyEventBucket>,
    pub top_event_types: Vec<NamedCount>,
    pub top_blocked_ips: Vec<NamedCount>,
}

pub async fn get_metrics(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<SecurityMetricsResponse>, AppError> {
    require_global_admin(&state, &claims)?;
    let days = q.days.unwrap_or(7).clamp(1, 90);

    let hourly = sqlx::query(
        r#"SELECT date_trunc('hour', created_at) AS hour, COUNT(*)::bigint AS count
           FROM security_events
           WHERE created_at >= NOW() - ($1::int * INTERVAL '1 day')
           GROUP BY 1 ORDER BY 1"#,
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await?;

    let mut events_by_hour = Vec::with_capacity(hourly.len());
    for row in hourly {
        events_by_hour.push(HourlyEventBucket {
            hour: row.try_get("hour")?,
            count: row.try_get("count")?,
        });
    }

    let top_types = sqlx::query(
        r#"SELECT event_type AS name, COUNT(*)::bigint AS count
           FROM security_events
           WHERE created_at >= NOW() - ($1::int * INTERVAL '1 day')
           GROUP BY event_type ORDER BY count DESC LIMIT 10"#,
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await?;

    let mut top_event_types = Vec::with_capacity(top_types.len());
    for row in top_types {
        top_event_types.push(NamedCount {
            name: row.try_get("name")?,
            count: row.try_get("count")?,
        });
    }

    let top_ips = sqlx::query(
        r#"SELECT ip AS name, COUNT(*)::bigint AS count
           FROM blocked_ips
           WHERE blocked_at >= NOW() - ($1::int * INTERVAL '1 day')
           GROUP BY ip ORDER BY count DESC LIMIT 10"#,
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await?;

    let mut top_blocked_ips = Vec::with_capacity(top_ips.len());
    for row in top_ips {
        top_blocked_ips.push(NamedCount {
            name: row.try_get("name")?,
            count: row.try_get("count")?,
        });
    }

    Ok(Json(SecurityMetricsResponse {
        events_by_hour,
        top_event_types,
        top_blocked_ips,
    }))
}

fn require_global_admin(state: &AppState, claims: &AccessClaims) -> Result<(), AppError> {
    if !is_deployment_global_admin(&state.config, claims) {
        return Err(AppError::ForbiddenWithReason(
            "Security administration is available only to deployment global admins".into(),
        ));
    }
    Ok(())
}
