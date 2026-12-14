//! Best-effort gzip of rotated access logs and retention under `ACCESS_LOG__DIR`.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use flate2::write::GzEncoder;
use flate2::Compression;

use crate::config::AccessLogConfig;

fn looks_like_rotated_access_file(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("access.") else {
        return false;
    };
    if rest.ends_with(".gz") {
        return false;
    }
    // `tracing-appender` daily: `access.YYYY-MM-DD` (no extra suffix) or similar
    let date_part = rest.split('.').next().unwrap_or(rest);
    if date_part.len() != 10 {
        return false;
    }
    let mut parts = date_part.split('-');
    let (Some(y), Some(m), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    y.len() == 4 && m.len() == 2 && d.len() == 2 && y.chars().all(|c| c.is_ascii_digit())
}

fn gzip_file(src: &Path) -> std::io::Result<()> {
    let dst = PathBuf::from(format!("{}.gz", src.display()));
    if dst.exists() {
        let _ = fs::remove_file(src);
        return Ok(());
    }
    let mut inp = File::open(src)?;
    let out = File::create(&dst)?;
    let mut enc = GzEncoder::new(out, Compression::default());
    std::io::copy(&mut inp, &mut enc)?;
    enc.finish()?;
    fs::remove_file(src)?;
    Ok(())
}

fn apply_retention(dir: &Path, retention_days: u32) -> std::io::Result<()> {
    if retention_days == 0 {
        return Ok(());
    }
    let max_age = Duration::from_secs(u64::from(retention_days).saturating_mul(86400));
    let now = SystemTime::now();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("access") {
            continue;
        }
        let path = entry.path();
        let meta = path.metadata()?;
        let modified = meta.modified().unwrap_or(now);
        if now.duration_since(modified).unwrap_or_default() > max_age {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

pub fn run_maintenance_once(cfg: &AccessLogConfig) -> std::io::Result<()> {
    let dir = cfg.dir.trim();
    if dir.is_empty() {
        return Ok(());
    }
    let path = Path::new(dir);
    if !path.is_dir() {
        return Ok(());
    }

    if cfg.gzip_rotated_files {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if looks_like_rotated_access_file(&name) {
                let p = entry.path();
                if let Err(e) = gzip_file(&p) {
                    tracing::warn!(path = %p.display(), error = %e, "access log gzip");
                }
            }
        }
    }

    apply_retention(path, cfg.retention_days)?;
    Ok(())
}

pub fn spawn(cfg: AccessLogConfig) {
    if cfg.dir.trim().is_empty() {
        return;
    }
    if !cfg.gzip_rotated_files && cfg.retention_days == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let cfg = cfg.clone();
            let res = tokio::task::spawn_blocking(move || run_maintenance_once(&cfg)).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "access_log_maintenance"),
                Err(e) => tracing::warn!(error = %e, "access_log_maintenance join"),
            }
        }
    });
}
