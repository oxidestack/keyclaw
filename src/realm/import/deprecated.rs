//! The representation's pre-client collections, converted as `DefaultExportImportManager.importRealm` converts them
//! before anything else (`convertDeprecatedSocialProviders`, `convertDeprecatedApplications`,
//! `convertDeprecatedClientTemplates`): `applications` and `oauthClients` become clients, `applicationScopeMappings`
//! client scope mappings, `roles.application` and the roles' `composites.application` client roles, the users'
//! `applicationRoles` client roles, `socialProviders` identity providers and `clientTemplates` client scopes.

use serde_json::{Map, Value, json};

use super::{boolean, field, string_map, text};

/// Sets `to` from `from` on `obj` when `from` is present and `to` is not (each conversion's `getX() == null` guard).
fn move_unless_set(obj: &mut Value, from: &str, to: &str) {
    let Some(m) = obj.as_object_mut() else { return };
    if m.get(to).is_none_or(Value::is_null)
        && let Some(v) = m.get(from).filter(|v| !v.is_null()).cloned()
    {
        m.insert(to.to_owned(), v);
    }
}

/// `convertDeprecatedSocialProviders(RealmRepresentation)`.
fn social_providers(rep: &mut Value) {
    if boolean(field(rep, "social")) != Some(true) || field(rep, "identityProviders").is_some() {
        return;
    }
    let providers = string_map(field(rep, "socialProviders"));
    if providers.is_empty() {
        return;
    }
    crate::admin::warn(
        "Using deprecated 'social' configuration in JSON representation. It will be removed in future versions",
    );
    let update_profile = boolean(field(rep, "updateProfileOnInitialSocialLogin")) == Some(true);
    let mut idps = Vec::new();
    for (k, key) in &providers {
        let Some(prefix) = k.strip_suffix(".key") else {
            continue;
        };
        let provider_id = prefix.split('.').next().unwrap_or_default();
        let secret = providers
            .iter()
            .find(|(n, _)| *n == k.replace(".key", ".secret"))
            .and_then(|(_, v)| v.clone());
        idps.push(json!({
            "alias": provider_id,
            "providerId": provider_id,
            "enabled": true,
            "linkOnly": false,
            "updateProfileFirstLogin": update_profile,
            "config": {"clientId": key, "clientSecret": secret},
        }));
    }
    rep["identityProviders"] = Value::Array(idps);
}

/// `convertDeprecatedApplications`.
fn applications(rep: &mut Value) {
    let apps = field(rep, "applications").cloned();
    let oauth = field(rep, "oauthClients").cloned();
    if apps.is_some() || oauth.is_some() {
        let mut clients: Vec<Value> = field(rep, "clients")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let convert = |app: &Value, oauth_client: bool| {
            let mut c: Map<String, Value> = app.as_object().cloned().unwrap_or_default();
            let name = c.remove("name").unwrap_or(Value::Null);
            c.insert("clientId".into(), name);
            if oauth_client {
                c.insert("consentRequired".into(), json!(true));
                c.insert("fullScopeAllowed".into(), json!(false));
            }
            // `getMappersForClaimMask(getClaimsMask(claims))`: `DefaultMigrationProvider.getAllDefaultMappers` is
            // empty since client scopes replaced the per-client default mappers, so whatever the mask the client gets
            // no protocol mappers (an empty list, which `createClient` treats as given).
            if field(app, "protocolMappers").is_none() && field(app, "claims").is_some() {
                c.insert("protocolMappers".into(), json!([]));
                c.remove("claims");
            }
            Value::Object(c)
        };
        for app in apps
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            clients.push(convert(app, false));
        }
        for app in oauth
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            clients.push(convert(app, true));
        }
        rep["clients"] = Value::Array(clients);
    }
    move_unless_set(rep, "applicationScopeMappings", "clientScopeMappings");
    if let Some(roles) = rep.get_mut("roles").filter(|r| r.is_object()) {
        move_unless_set(roles, "application", "client");
    }
    if let Some(Value::Array(users)) = rep.get_mut("users") {
        for u in users {
            move_unless_set(u, "applicationRoles", "clientRoles");
        }
    }
    let composites = |role: &mut Value| {
        if let Some(c) = role.get_mut("composites").filter(|c| c.is_object()) {
            move_unless_set(c, "application", "client");
        }
    };
    if let Some(Value::Array(realm_roles)) = rep.get_mut("roles").and_then(|r| r.get_mut("realm")) {
        realm_roles.iter_mut().for_each(composites);
    }
    if let Some(Value::Object(client_roles)) =
        rep.get_mut("roles").and_then(|r| r.get_mut("client"))
    {
        for list in client_roles.values_mut() {
            if let Value::Array(list) = list {
                list.iter_mut().for_each(composites);
            }
        }
    }
}

/// `convertDeprecatedClientTemplates`: the templates replace `clientScopes`.
fn client_templates(rep: &mut Value) {
    let Some(templates) = field(rep, "clientTemplates")
        .and_then(Value::as_array)
        .cloned()
    else {
        return;
    };
    let realm = text(field(rep, "realm")).unwrap_or_default();
    crate::admin::warn(&format!(
        "Using deprecated 'clientTemplates' configuration in JSON representation for realm '{realm}'. It will be removed in future versions"
    ));
    let scopes: Vec<Value> = templates
        .iter()
        .map(|t| {
            let mut s = Map::new();
            for k in [
                "id",
                "name",
                "protocol",
                "description",
                "attributes",
                "protocolMappers",
            ] {
                s.insert(k.into(), t.get(k).cloned().unwrap_or(Value::Null));
            }
            Value::Object(s)
        })
        .collect();
    rep["clientScopes"] = Value::Array(scopes);
}

/// The three conversions, in `importRealm`'s order.
pub fn convert(rep: &mut Value) {
    social_providers(rep);
    applications(rep);
    client_templates(rep);
}
