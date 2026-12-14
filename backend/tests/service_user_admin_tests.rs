//! Unit tests for tenant user admin scope helpers.

use auth_service::domain::user_admin_scopes::{
    scopes_allow_delete, scopes_allow_read, scopes_allow_write, USERS_MANAGE, USERS_READ,
    USERS_WRITE,
};

#[test]
fn users_manage_grants_all_operations() {
    let scopes = vec![USERS_MANAGE.to_string()];
    assert!(scopes_allow_read(&scopes));
    assert!(scopes_allow_write(&scopes));
    assert!(scopes_allow_delete(&scopes));
}

#[test]
fn granular_user_admin_scopes() {
    assert!(scopes_allow_read(&[USERS_READ.into()]));
    assert!(!scopes_allow_write(&[USERS_READ.into()]));
    assert!(scopes_allow_write(&[USERS_WRITE.into()]));
    assert!(!scopes_allow_delete(&[USERS_WRITE.into()]));
}
