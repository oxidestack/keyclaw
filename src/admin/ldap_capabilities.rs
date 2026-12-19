//! `POST /admin/realms/{realm}/ldap-server-capabilities`: `LdapServerCapabilitiesResource` (the `ldap` federation
//! module), whose request is the `testLDAPConnection` one; the directory query is `crate::ldap::test_connection`'s.

use super::auth::AdminAuth;
use super::{FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::ldap::test_connection::{parsed, query_capabilities};
use crate::realm::Realm;

pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    if request.method != "POST" {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    let Ok(test) = parsed(request) else {
        return error(
            Some(target),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        );
    };
    // `auth.realm().requireManageRealm()`.
    if !auth.can_manage_realm(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    match query_capabilities(&test, target).await {
        Ok(list) => entity(Some(target), list),
        // `throw ErrorResponse.error("ldapServerCapabilities error", BAD_REQUEST)`.
        Err(()) => error_message_in(Some(target), 400, "ldapServerCapabilities error"),
    }
}
