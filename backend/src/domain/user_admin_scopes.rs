//! OAuth client scopes for tenant user admin machine API.

pub const USERS_READ: &str = "users.read";
pub const USERS_WRITE: &str = "users.write";
pub const USERS_DELETE: &str = "users.delete";
pub const USERS_MANAGE: &str = "users.manage";

pub fn scopes_allow_read(scopes: &[String]) -> bool {
    scopes.iter().any(|s| {
        s == USERS_READ || s == USERS_MANAGE
    })
}

pub fn scopes_allow_write(scopes: &[String]) -> bool {
    scopes.iter().any(|s| {
        s == USERS_WRITE || s == USERS_MANAGE
    })
}

pub fn scopes_allow_delete(scopes: &[String]) -> bool {
    scopes.iter().any(|s| {
        s == USERS_DELETE || s == USERS_MANAGE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manage_implies_all() {
        let scopes = vec![USERS_MANAGE.to_string()];
        assert!(scopes_allow_read(&scopes));
        assert!(scopes_allow_write(&scopes));
        assert!(scopes_allow_delete(&scopes));
    }

    #[test]
    fn granular_scopes() {
        assert!(scopes_allow_read(&["users.read".into()]));
        assert!(!scopes_allow_write(&["users.read".into()]));
        assert!(scopes_allow_delete(&["users.delete".into()]));
    }
}
