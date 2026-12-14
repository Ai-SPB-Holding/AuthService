//! Persist security events to PostgreSQL.

use sqlx::PgPool;
use uuid::Uuid;

pub struct SecurityEventWriter {
    pool: PgPool,
}

impl SecurityEventWriter {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn spawn_log(
        &self,
        ip: String,
        event_type: String,
        severity: String,
        description: String,
        endpoint: Option<String>,
        user_agent: Option<String>,
    ) {
        let pool = self.pool.clone();
        tokio::spawn(async move {
            if let Err(e) = sqlx::query(
                r#"INSERT INTO security_events (id, ip, event_type, severity, description, endpoint, user_agent)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
            )
            .bind(Uuid::new_v4())
            .bind(&ip)
            .bind(&event_type)
            .bind(&severity)
            .bind(&description)
            .bind(endpoint.as_deref())
            .bind(user_agent.as_deref())
            .execute(&pool)
            .await
            {
                tracing::warn!(error = %e, "security_events insert failed");
            }
        });
    }
}
