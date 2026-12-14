//! Global per-peer HTTP traffic aggregates (`ip_traffic_stats`).

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Error as SqlxError;
use sqlx::Row;

use crate::http::handlers::admin_scope::is_deployment_global_admin;
use crate::security::jwt::AccessClaims;
use crate::services::{app_state::AppState, errors::AppError};

#[derive(Debug, Deserialize)]
pub struct IpStatsQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
    /// Search peer_key (IP or host).
    pub q: Option<String>,
    /// `client`, `external`, or omit for all.
    pub traffic_class: Option<String>,
    /// `peer_key`, `inbound_requests`, `inbound_bytes`, `egress_bytes`, `outbound_requests`,
    /// `outbound_bytes`, `first_seen_at`, `last_seen_at`, `avg_per_day`
    pub sort: Option<String>,
    /// `asc` or `desc`
    pub order: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct IpTrafficRow {
    pub peer_key: String,
    pub traffic_class: String,
    pub inbound_requests: i64,
    pub inbound_bytes: i64,
    pub egress_bytes: i64,
    pub outbound_requests: i64,
    pub outbound_bytes: i64,
    pub first_seen_at: chrono::DateTime<chrono::Utc>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
    pub avg_requests_per_day: f64,
}

#[derive(Debug, Serialize)]
pub struct IpStatsMeta {
    pub page: i64,
    pub limit: i64,
    pub total: i64,
}

#[derive(Debug, Serialize)]
pub struct IpStatsResponse {
    pub data: Vec<IpTrafficRow>,
    pub meta: IpStatsMeta,
}

fn is_missing_ip_stats(err: &SqlxError) -> bool {
    if err
        .as_database_error()
        .is_some_and(|e| e.code() == Some(std::borrow::Cow::Borrowed("42P01")))
    {
        return true;
    }
    let s = err.to_string();
    (s.contains("ip_traffic_stats") || s.contains("ip_access_stats")) && s.contains("does not exist")
}

fn traffic_order_clause(sort: Option<&str>, order: Option<&str>) -> (&'static str, &'static str) {
    let col = match sort {
        Some("peer_key") => "peer_key",
        Some("inbound_requests") => "inbound_requests",
        Some("inbound_bytes") => "inbound_bytes",
        Some("egress_bytes") => "egress_bytes",
        Some("outbound_requests") => "outbound_requests",
        Some("outbound_bytes") => "outbound_bytes",
        Some("first_seen_at") => "first_seen_at",
        Some("avg_per_day") => "avg_per_day",
        _ => "last_seen_at",
    };
    let dir = match order {
        Some(s) if s.eq_ignore_ascii_case("asc") => "ASC",
        Some(s) if s.eq_ignore_ascii_case("desc") => "DESC",
        _ if col == "last_seen_at" || col == "avg_per_day" => "DESC",
        _ => "ASC",
    };
    (col, dir)
}

pub async fn list_ip_access_stats(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<AccessClaims>,
    Query(q): Query<IpStatsQuery>,
) -> Result<Json<IpStatsResponse>, AppError> {
    if !is_deployment_global_admin(&state.config, &claims) {
        return Err(AppError::ForbiddenWithReason(
            "IP access statistics are available only to deployment global admins".into(),
        ));
    }

    let page = q.page.unwrap_or(1).max(1);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * limit;

    let (ord_col, ord_dir) = traffic_order_clause(q.sort.as_deref(), q.order.as_deref());

    let needle = q
        .q
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let pattern = needle.as_ref().map(|n| format!("%{n}%"));

    let class_filter = q.traffic_class.as_deref().and_then(|s| {
        let t = s.trim().to_lowercase();
        if t == "client" || t == "external" {
            Some(t)
        } else {
            None
        }
    });

    let mut where_parts = Vec::<String>::new();
    let mut bind_idx = 1u32;
    if pattern.is_some() {
        where_parts.push(format!("peer_key ILIKE ${bind_idx}"));
        bind_idx += 1;
    }
    if class_filter.is_some() {
        where_parts.push(format!("traffic_class = ${bind_idx}"));
        bind_idx += 1;
    }
    if q.since.is_some() {
        where_parts.push(format!("last_seen_at >= ${bind_idx}"));
        bind_idx += 1;
    }
    if q.until.is_some() {
        where_parts.push(format!("last_seen_at <= ${bind_idx}"));
        bind_idx += 1;
    }

    let limit_param = bind_idx;
    let offset_param = bind_idx + 1;

    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_parts.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*)::bigint FROM ip_traffic_stats{where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(ref p) = pattern {
        count_q = count_q.bind(p);
    }
    if let Some(ref c) = class_filter {
        count_q = count_q.bind(c);
    }
    if let Some(since) = q.since {
        count_q = count_q.bind(since);
    }
    if let Some(until) = q.until {
        count_q = count_q.bind(until);
    }

    let total: Result<i64, SqlxError> = count_q.fetch_one(&state.pool).await;

    let total = match total {
        Ok(n) => n,
        Err(e) if is_missing_ip_stats(&e) => {
            return Ok(Json(IpStatsResponse {
                data: vec![],
                meta: IpStatsMeta {
                    page,
                    limit,
                    total: 0,
                },
            }));
        }
        Err(e) => return Err(e.into()),
    };

    let list_sql = format!(
        r#"SELECT peer_key, traffic_class, inbound_requests, inbound_bytes, egress_bytes,
                  outbound_requests, outbound_bytes, first_seen_at, last_seen_at,
                  (inbound_requests::float8 / GREATEST(EXTRACT(EPOCH FROM (NOW() - first_seen_at)) / 86400.0, 1.0 / 86400.0)) AS avg_per_day
           FROM ip_traffic_stats{where_sql}
           ORDER BY {ord_col} {ord_dir}
           LIMIT ${limit_param} OFFSET ${offset_param}"#
    );

    let mut list_q = sqlx::query(&list_sql);
    if let Some(ref p) = pattern {
        list_q = list_q.bind(p);
    }
    if let Some(ref c) = class_filter {
        list_q = list_q.bind(c);
    }
    if let Some(since) = q.since {
        list_q = list_q.bind(since);
    }
    if let Some(until) = q.until {
        list_q = list_q.bind(until);
    }
    list_q = list_q.bind(limit).bind(offset);

    let rows = match list_q.fetch_all(&state.pool).await {
        Ok(r) => r,
        Err(e) if is_missing_ip_stats(&e) => {
            return Ok(Json(IpStatsResponse {
                data: vec![],
                meta: IpStatsMeta {
                    page,
                    limit,
                    total: 0,
                },
            }));
        }
        Err(e) => return Err(e.into()),
    };

    let mut data = Vec::with_capacity(rows.len());
    for row in rows {
        data.push(IpTrafficRow {
            peer_key: row.try_get("peer_key")?,
            traffic_class: row.try_get("traffic_class")?,
            inbound_requests: row.try_get("inbound_requests")?,
            inbound_bytes: row.try_get("inbound_bytes")?,
            egress_bytes: row.try_get("egress_bytes")?,
            outbound_requests: row.try_get("outbound_requests")?,
            outbound_bytes: row.try_get("outbound_bytes")?,
            first_seen_at: row.try_get("first_seen_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            avg_requests_per_day: row.try_get::<f64, _>("avg_per_day")?,
        });
    }

    Ok(Json(IpStatsResponse {
        data,
        meta: IpStatsMeta {
            page,
            limit,
            total,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::traffic_order_clause;

    #[test]
    fn sort_whitelist_defaults_last_seen_desc() {
        let (c, d) = traffic_order_clause(None, None);
        assert_eq!(c, "last_seen_at");
        assert_eq!(d, "DESC");
    }

    #[test]
    fn sort_peer_key_asc() {
        let (c, d) = traffic_order_clause(Some("peer_key"), Some("asc"));
        assert_eq!(c, "peer_key");
        assert_eq!(d, "ASC");
    }
}
