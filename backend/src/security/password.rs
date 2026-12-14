use argon2::password_hash::{SaltString, rand_core::OsRng};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use serde::{Deserialize, Serialize};

/// Password complexity rules (tenant-manager invite / user-chosen password).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordPolicy {
    #[serde(default = "default_min_length")]
    pub min_length: u32,
    #[serde(default)]
    pub require_uppercase: bool,
    #[serde(default)]
    pub require_lowercase: bool,
    #[serde(default)]
    pub require_digit: bool,
    #[serde(default)]
    pub require_symbol: bool,
}

fn default_min_length() -> u32 {
    10
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 10,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
        }
    }
}

impl PasswordPolicy {
    pub fn normalize(self) -> Result<Self, String> {
        if self.min_length < 8 {
            return Err("password min_length must be at least 8".to_string());
        }
        if self.min_length > 128 {
            return Err("password min_length must be at most 128".to_string());
        }
        Ok(self)
    }

    pub fn validate_password(&self, password: &str) -> Result<(), String> {
        let chars: Vec<char> = password.chars().collect();
        let len = chars.len();
        if len < self.min_length as usize {
            return Err(format!(
                "password must be at least {} characters",
                self.min_length
            ));
        }
        if len > 256 {
            return Err("password must be at most 256 characters".to_string());
        }
        if self.require_uppercase && !chars.iter().any(|c| c.is_ascii_uppercase()) {
            return Err("password must include an uppercase letter".to_string());
        }
        if self.require_lowercase && !chars.iter().any(|c| c.is_ascii_lowercase()) {
            return Err("password must include a lowercase letter".to_string());
        }
        if self.require_digit && !chars.iter().any(|c| c.is_ascii_digit()) {
            return Err("password must include a digit".to_string());
        }
        if self.require_symbol
            && !chars
                .iter()
                .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace())
        {
            return Err("password must include a symbol".to_string());
        }
        Ok(())
    }
}

/// Pinned Argon2id parameters (memory 19 MiB, 2 iterations, 1 lane) for passwords and client secrets.
fn argon2_engine() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, None).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2_engine()
        .hash_password(password.as_bytes(), &salt)
        .map(|v| v.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(v) => v,
        Err(_) => return false,
    };

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
        || argon2_engine()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_password() {
        let hash = hash_password("P@ssword123").expect("hash");
        assert!(verify_password("P@ssword123", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn password_policy_enforces_classes() {
        let policy = PasswordPolicy {
            min_length: 10,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_symbol: true,
        };
        assert!(policy.validate_password("short").is_err());
        assert!(policy.validate_password("alllowercase1!").is_err());
        assert!(policy.validate_password("ALLUPPERCASE1!").is_err());
        assert!(policy.validate_password("NoDigitsHere!").is_err());
        assert!(policy.validate_password("NoSymbolHere1").is_err());
        assert!(policy.validate_password("GoodPass1!").is_ok());
    }
}
