//! `KeyResource` (`/admin/realms/{realm}/keys`): the realm's keys as the key manager holds them.

use super::auth::AdminAuth;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error};
use crate::crypto;
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::{KeyStatus, Realm};

/// `KeyResource.getKeyMetadata`.
pub fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    entity(Some(target), metadata(target))
}

/// `KeysMetadataRepresentation`: `active` (the first active key's kid per algorithm; a `HashMap`, its order is not
/// contract) and every key in key manager order.
fn metadata(target: &Realm) -> String {
    let mut active: Vec<(&str, &str)> = Vec::new();
    let mut keys = Vec::new();
    for key in &target.keys {
        let status = key.status();
        if status == KeyStatus::Active && !active.iter().any(|(a, _)| *a == key.algorithm) {
            active.push((&key.algorithm, &key.kid));
        }
        let mut fields = vec![
            format!("\"providerId\":{}", json_string(&key.provider_id)),
            format!("\"providerPriority\":{}", key.priority),
            format!("\"kid\":{}", json_string(&key.kid)),
            format!("\"status\":{}", json_string(status_name(status))),
            format!("\"type\":{}", json_string(key.key_type)),
            format!("\"algorithm\":{}", json_string(&key.algorithm)),
        ];
        let okp = crate::realm::keys::okp_public(key);
        if let Some(public) = key
            .public_key_der()
            .or_else(|| okp.as_ref().map(|o| o.spki.clone()))
        {
            fields.push(format!(
                "\"publicKey\":{}",
                json_string(&crypto::b64(&public))
            ));
        }
        let certificate = key
            .certificate()
            .or_else(|| okp.as_ref().and_then(|o| o.certificate.as_ref()));
        if let Some(c) = certificate {
            fields.push(format!("\"certificate\":{}", json_string(&c.stored())));
        }
        fields.push(format!("\"use\":{}", json_string(&key.key_use)));
        if let Some((_, not_after)) = certificate.and_then(|c| c.validity()) {
            fields.push(format!("\"validTo\":{not_after}"));
        }
        keys.push(format!("{{{}}}", fields.join(",")));
    }
    let active: Vec<String> = active
        .iter()
        .map(|(a, k)| format!("{}:{}", json_string(a), json_string(k)))
        .collect();
    format!(
        "{{\"active\":{{{}}},\"keys\":[{}]}}",
        active.join(","),
        keys.join(",")
    )
}

fn status_name(status: KeyStatus) -> &'static str {
    match status {
        KeyStatus::Active => "ACTIVE",
        KeyStatus::Passive => "PASSIVE",
        KeyStatus::Disabled => "DISABLED",
    }
}
