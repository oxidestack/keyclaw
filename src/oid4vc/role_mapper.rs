//! `OID4VCTargetRoleMapper` (`oid4vc-target-role-mapper`): the user's roles of one client as a `roles` claim of
//! `{names, target}` objects.

use crate::json::Json;
use crate::realm::Realm;

/// `OID4VCTargetRoleMapper.DEFAULT_CLAIM_NAME`.
pub const DEFAULT_CLAIM_NAME: &str = "roles";
/// `OID4VCTargetRoleMapper.CLIENT_CONFIG_KEY`.
pub const CLIENT_CONFIG_KEY: &str = "clientId";

/// `Role`: a client's role names and the client as target. `names` is a `Set`: its order is no contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub names: Vec<String>,
    pub target: String,
}

impl Role {
    /// `JsonSerialization.mapper.convertValue(role, Map)`: `names`, then `target`.
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            (
                "names".to_owned(),
                Json::Array(self.names.iter().cloned().map(Json::String).collect()),
            ),
            ("target".to_owned(), Json::String(self.target.clone())),
        ])
    }
}

/// `setClaim(claims, userSession)` with the mapper's configuration (`claim.name`, `clientId`) and the session user's
/// direct role mappings (`getClientRoleMappingsStream`): adds the client's `Role` to the claim's set; nothing when the
/// client is unknown or the user holds none of its roles. A claim that is no set of objects is left as it is.
pub fn set_claim(
    claims: &mut Vec<(String, Json)>,
    config: &[(String, String)],
    realm: &Realm,
    user_role_ids: &[String],
) {
    let get = |name: &str| {
        config
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let property = get("claim.name").unwrap_or(DEFAULT_CLAIM_NAME);
    let Some(client) = get(CLIENT_CONFIG_KEY).and_then(|c| realm.client_by_client_id(c)) else {
        return;
    };
    let mut names: Vec<String> = user_role_ids
        .iter()
        .filter_map(|id| realm.roles.get(id))
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .map(|r| r.name.clone())
        .collect();
    names.dedup();
    if names.is_empty() {
        return;
    }
    let role = Role {
        names,
        target: client.client_id.clone(),
    }
    .to_json();
    match claims.iter_mut().find(|(k, _)| k == property) {
        None => claims.push((property.to_owned(), Json::Array(vec![role]))),
        Some((_, Json::Array(set))) if set.iter().all(|r| matches!(r, Json::Object(_))) => {
            if !set.contains(&role) {
                set.push(role);
            }
        }
        Some(_) => {}
    }
}
