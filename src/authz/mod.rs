//! Authorization services (`org.keycloak.authorization`): the resource server rows of a client
//! ([`resource_server`]), the fine-grained admin permissions v2 setup ([`admin_permissions`]) and their evaluation
//! ([`evaluation`]), the v1 management setup ([`admin_permissions_v1`]) and its evaluation ([`evaluation_v1`]); the
//! policy engine of other resource servers is milestone M6.

pub mod admin_permissions;
pub mod admin_permissions_v1;
pub mod entitlement;
pub mod evaluation;
pub mod evaluation_v1;
pub mod path_matcher;
pub mod resource_server;
pub mod stored;
pub mod tickets;
pub mod uma_permission;

/// `Profile.isFeatureEnabled(AUTHORIZATION)`: on by default.
pub fn enabled() -> bool {
    crate::realm::features::default_enabled("authorization")
}

/// Column reads that tolerate a column the store never wrote (an in-memory table holds the columns its inserts gave).
pub trait RowExt {
    fn s(&self, column: &str) -> &str;
    fn o(&self, column: &str) -> Option<&str>;
}

impl RowExt for crate::realm::Row<'_> {
    fn s(&self, column: &str) -> &str {
        self.value(column).as_str().unwrap_or_default()
    }

    fn o(&self, column: &str) -> Option<&str> {
        self.value(column).as_str()
    }
}
