use tracing_subscriber::{
    filter::FilterFn,
    layer::SubscriberExt,
    util::SubscriberInitExt,
    EnvFilter, Layer,
};

const AUTH_ACCESS_TARGET: &str = "auth_access";

/// Initialize tracing. When `ACCESS_LOG__DIR` is set, rolling daily files receive `target=auth_access` events only.
/// Returns a guard that must be held for the process lifetime so buffered access logs flush on shutdown.
pub fn init_tracing(
    config: &crate::config::AppConfig,
) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>, std::io::Error> {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));

    let stdout_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(std::io::stdout)
        .with_filter(FilterFn::new(|m: &tracing::Metadata<'_>| {
            m.target() != AUTH_ACCESS_TARGET
        }));

    let dir = config.access_log.dir.trim();
    if !dir.is_empty() {
        std::fs::create_dir_all(dir)?;
        let rolling = tracing_appender::rolling::RollingFileAppender::new(
            tracing_appender::rolling::Rotation::DAILY,
            dir,
            "access",
        );
        let (non_blocking, guard) = tracing_appender::non_blocking(rolling);
        let access_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_writer(non_blocking)
            .with_filter(FilterFn::new(|m: &tracing::Metadata<'_>| {
                m.target() == AUTH_ACCESS_TARGET
            }));

        let env_filter2 = env_filter.clone();
        tracing_subscriber::registry()
            .with(env_filter2)
            .with(stdout_layer)
            .with(access_layer)
            .init();
        return Ok(Some(guard));
    }

    tracing_subscriber::registry()
        .with(env_filter)
        .with(stdout_layer)
        .init();
    Ok(None)
}
