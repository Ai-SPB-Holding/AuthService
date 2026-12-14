/// Default `registration_source` when `POST /auth/register` omits it (admin API only).
pub const DEFAULT_DIRECT: &str = "direct";
/// Default for `POST /admin/users` (dashboard form).
pub const DEFAULT_DASHBOARD: &str = "dashboard";
/// Prefix for users created via dev portal (`POST /dev-portal/clients/:id/users`).
pub const DEV_PORTAL_PREFIX: &str = "devportal:";

pub fn dev_portal_registration_source(client_id: &str) -> String {
    format!("{DEV_PORTAL_PREFIX}{client_id}")
}

/// Dev portal test users skip forced Authenticator enrollment email on login.
pub fn is_dev_portal_provisioned_user(
    registration_source: &str,
    oauth_client_id: &str,
    email_verified: bool,
) -> bool {
    if registration_source == dev_portal_registration_source(oauth_client_id) {
        return true;
    }
    // Legacy dev portal rows (registration_source = client_id only) + explicit email_verified.
    email_verified && registration_source == oauth_client_id
}

/// Trims, length cap, rejects control characters.
pub fn parse_registration_source(input: Option<&str>, default: &str) -> Result<String, String> {
    let s = input
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default);
    if s.is_empty() {
        return Ok(default.to_string());
    }
    if s.len() > 128 {
        return Err("registration_source must be at most 128 characters".to_string());
    }
    if s.chars().any(|c| c.is_control()) {
        return Err("registration_source must not contain control characters".to_string());
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        is_dev_portal_provisioned_user, parse_registration_source,
    };

    #[test]
    fn default_when_none() {
        assert_eq!(parse_registration_source(None, "x").unwrap(), "x");
    }

    #[test]
    fn make_auth() {
        assert_eq!(
            parse_registration_source(Some("  make-auth-service  "), "direct").unwrap(),
            "make-auth-service"
        );
    }

    #[test]
    fn dev_portal_provisioned_user() {
        assert!(is_dev_portal_provisioned_user(
            "devportal:gJJf0FE6nF",
            "gJJf0FE6nF",
            false,
        ));
        assert!(is_dev_portal_provisioned_user(
            "gJJf0FE6nF",
            "gJJf0FE6nF",
            true,
        ));
        assert!(!is_dev_portal_provisioned_user(
            "gJJf0FE6nF",
            "gJJf0FE6nF",
            false,
        ));
    }
}
