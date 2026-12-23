//! Clients: `RepresentationToModel.createClient` (with `JpaRealmProvider.addClient`, the protocol factory's default
//! client scopes and `updateClientScopes`), `createClients`' post-logout default, protocol mappers, and
//! `ClientManager.enableServiceAccount`.

use serde_json::{Value, json};

use super::{Failure, boolean, field, int, string_map, strings, text};
use crate::realm::rows::Staging;

/// `SecretGenerator.ALPHANUM`.
const ALPHANUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// `SecretGenerator.randomString(length)`: uniform over [`ALPHANUM`].
pub fn random_string(length: usize) -> String {
    let mut out = String::with_capacity(length);
    while out.len() < length {
        for b in crate::crypto::random_bytes(length * 2) {
            // 62 * 4 = 248: reject the top values so every symbol is equally likely.
            if b < 248 && out.len() < length {
                out.push(ALPHANUM[(b % 62) as usize] as char);
            }
        }
    }
    out
}

/// `KeycloakModelUtils.getSecretLengthByAuthenticationType` (the signing algorithm attribute is not set yet when a new
/// client's secret is generated).
pub fn secret_length(authenticator: &str) -> usize {
    secret_length_for(authenticator, None)
}

/// [`secret_length`] with the `token.endpoint.auth.signing.alg` attribute: a `client-secret-jwt` client's secret has
/// the entropy of its HMAC's key (`equivalentEntropySize(32|48|64 bytes, 62)`).
pub fn secret_length_for(authenticator: &str, signing_alg: Option<&str>) -> usize {
    if authenticator == "client-secret-jwt" {
        match signing_alg {
            Some("HS384") => 65,
            Some("HS512") => 86,
            _ => 43,
        }
    } else {
        32
    }
}

/// `Time.currentTime()`.
pub fn now_secs() -> i64 {
    crate::clock::current_time()
}

/// `UriUtils.getOrigin`.
pub fn origin(uri: &str) -> String {
    match uri.get(8..).and_then(|s| s.find('/')) {
        Some(i) => uri[..8 + i].to_owned(),
        None => uri.to_owned(),
    }
}

/// `CollectionUtil.collectionToSet`: each value once (a `HashSet`; its order is not contract).
pub fn set(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

/// A client scope's id and protocol by name (`KeycloakModelUtils.getClientScopeByName`).
pub fn client_scope_by_name(
    st: &Staging,
    realm_id: &str,
    name: &str,
) -> Option<(String, Option<String>)> {
    st.find("client_scope", &[("realm_id", realm_id), ("name", name)])
        .map(|r| (r.str("id").to_owned(), r.opt("protocol").map(str::to_owned)))
}

/// `KeycloakModelUtils.getAcceptedClientScopeProtocols`.
pub fn accepts(protocol: &str, scope_protocol: Option<&str>) -> bool {
    // `addClientScopes` gives a scope without protocol `openid-connect`.
    let scope_protocol = scope_protocol.unwrap_or("openid-connect");
    if protocol == "openid-connect" {
        scope_protocol == "openid-connect" || scope_protocol == "oid4vc"
    } else {
        scope_protocol == protocol
    }
}

/// The client's attached scopes: (scope id, default).
pub fn attached(st: &Staging, client: &str) -> Vec<(String, bool)> {
    st.rows("client_scope_client")
        .iter()
        .filter(|r| r.str("client_id") == client)
        .map(|r| {
            (
                r.str("scope_id").to_owned(),
                r.value("default_scope").as_bool() == Some(true),
            )
        })
        .collect()
}

/// `JpaRealmProvider.addClientScopes`: scopes the client does not hold yet whose protocol it accepts.
pub fn add_client_scopes(
    st: &mut Staging,
    client: &str,
    protocol: &str,
    scopes: &[(String, Option<String>)],
    default: bool,
) {
    for (id, scope_protocol) in scopes {
        if attached(st, client).iter().any(|(s, _)| s == id) {
            continue;
        }
        // "set default protocol if not set": the scope itself is changed.
        if scope_protocol.is_none()
            && let Some(i) = st.position("client_scope", |r| r.str("id") == id)
        {
            st.set("client_scope", i, "protocol", json!("openid-connect"));
        }
        if !accepts(protocol, scope_protocol.as_deref()) {
            continue;
        }
        st.insert(
            "client_scope_client",
            vec![
                ("client_id", json!(client)),
                ("scope_id", json!(id)),
                ("default_scope", json!(default)),
            ],
        );
    }
}

/// `RealmModel.getDefaultClientScopesStream(default)`: (scope id, protocol).
fn realm_default_scopes(
    st: &Staging,
    realm_id: &str,
    default: bool,
) -> Vec<(String, Option<String>)> {
    st.rows("default_client_scope")
        .iter()
        .filter(|r| {
            r.str("realm_id") == realm_id && r.value("default_scope").as_bool() == Some(default)
        })
        .filter_map(|r| {
            let id = r.str("scope_id").to_owned();
            let protocol = st
                .find("client_scope", &[("id", &id)])?
                .opt("protocol")
                .map(str::to_owned);
            Some((id, protocol))
        })
        .collect()
}

/// `AbstractLoginProtocolFactory.addDefaultClientScopes` on the protocol-updated event: the realm's default and
/// optional client scopes of the client's protocol.
pub fn add_default_client_scopes(st: &mut Staging, realm_id: &str, client: &str, protocol: &str) {
    let filter = |scopes: Vec<(String, Option<String>)>| -> Vec<(String, Option<String>)> {
        scopes
            .into_iter()
            .filter(|(_, p)| p.as_deref() == Some(protocol))
            .collect()
    };
    let defaults = filter(realm_default_scopes(st, realm_id, true));
    let optional = filter(realm_default_scopes(st, realm_id, false));
    add_client_scopes(st, client, protocol, &defaults, true);
    add_client_scopes(st, client, protocol, &optional, false);
}

/// `RepresentationToModel.updateClientScopes` on a new client.
pub fn update_client_scopes(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    protocol: &str,
    rep: &Value,
) {
    let (default, optional) = (
        field(rep, "defaultClientScopes"),
        field(rep, "optionalClientScopes"),
    );
    if default.is_none() && optional.is_none() {
        return;
    }
    // A `LinkedHashMap`: a name given in both lists is default.
    let mut wanted: Vec<(String, bool)> = Vec::new();
    for (list, is_default) in [(optional, false), (default, true)] {
        for name in strings(list) {
            match wanted.iter_mut().find(|(n, _)| *n == name) {
                Some(e) => e.1 = is_default,
                None => wanted.push((name, is_default)),
            }
        }
    }
    let names = |st: &Staging, id: &str| {
        st.find("client_scope", &[("id", id)])
            .map(|r| r.str("name").to_owned())
    };
    for (scope, is_default) in attached(st, client) {
        let name = names(st, &scope).unwrap_or_default();
        if !wanted.iter().any(|(n, d)| *n == name && *d == is_default)
            && let Some(i) = st.position("client_scope_client", |r| {
                r.str("client_id") == client && r.str("scope_id") == scope
            })
        {
            st.remove("client_scope_client", i);
        }
    }
    for (name, is_default) in wanted {
        let present = attached(st, client)
            .iter()
            .any(|(s, d)| *d == is_default && names(st, s).as_deref() == Some(name.as_str()));
        if present {
            continue;
        }
        match client_scope_by_name(st, realm_id, &name) {
            Some(scope) => add_client_scopes(st, client, protocol, &[scope], is_default),
            None => crate::admin::warn(&format!(
                "Referenced client scope '{name}' doesn't exist. Ignoring"
            )),
        }
    }
}

/// `RepresentationToModel.toModel(ProtocolMapperRepresentation)` added to a client or client scope, with
/// `MigrationUtils.updateProtocolMappers`' userinfo default.
pub fn add_protocol_mapper(st: &mut Staging, owner_column: &'static str, owner: &str, rep: &Value) {
    add_mapper(st, owner_column, owner, rep, true);
}

/// `ProtocolMapperContainerModel.addProtocolMapper(RepresentationToModel.toModel(rep))` as `ProtocolMappersResource`
/// does it: no userinfo migration. Returns the mapper's id.
pub fn add_protocol_mapper_plain(
    st: &mut Staging,
    owner_column: &'static str,
    owner: &str,
    rep: &Value,
) -> String {
    add_mapper(st, owner_column, owner, rep, false)
}

/// `RepresentationToModel.removeEmptyString` over a mapper's `config`.
pub fn mapper_config(rep: &Value) -> Vec<(String, String)> {
    string_map(field(rep, "config"))
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

fn add_mapper(
    st: &mut Staging,
    owner_column: &'static str,
    owner: &str,
    rep: &Value,
    migrate: bool,
) -> String {
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    let (client, scope) = if owner_column == "client_id" {
        (json!(owner), Value::Null)
    } else {
        (Value::Null, json!(owner))
    };
    st.insert(
        "protocol_mapper",
        vec![
            ("id", json!(id)),
            (
                "name",
                text(field(rep, "name")).map_or(Value::Null, Value::String),
            ),
            (
                "protocol",
                text(field(rep, "protocol")).map_or(Value::Null, Value::String),
            ),
            (
                "protocol_mapper_name",
                text(field(rep, "protocolMapper")).map_or(Value::Null, Value::String),
            ),
            ("client_id", client),
            ("client_scope_id", scope),
        ],
    );
    let mut config = mapper_config(rep);
    if migrate
        && !config.iter().any(|(k, _)| k == "userinfo.token.claim")
        && let Some((_, v)) = config.iter().find(|(k, _)| k == "id.token.claim").cloned()
    {
        config.push(("userinfo.token.claim".into(), v));
    }
    for (name, value) in config {
        st.insert(
            "protocol_mapper_config",
            vec![
                ("protocol_mapper_id", json!(id)),
                ("value", json!(value)),
                ("name", json!(name)),
            ],
        );
    }
    id
}

/// `ClientAdapter.setAttribute`: a blank value stores nothing; an existing attribute takes the new value.
pub fn set_attribute(st: &mut Staging, client: &str, name: &str, value: Option<&str>) {
    let existing = st.position("client_attributes", |r| {
        r.str("client_id") == client && r.str("name") == name
    });
    match (existing, value.filter(|v| !v.trim().is_empty())) {
        (Some(i), Some(v)) => st.set("client_attributes", i, "value", json!(v)),
        (Some(i), None) => st.remove("client_attributes", i),
        (None, Some(v)) => {
            st.insert(
                "client_attributes",
                vec![
                    ("client_id", json!(client)),
                    ("name", json!(name)),
                    ("value", json!(v)),
                ],
            );
        }
        (None, None) => {}
    }
}

/// What the rest of an import needs of a created client.
#[derive(Debug, Clone)]
pub struct Created {
    pub id: String,
    pub client_id: String,
    pub protocol: String,
    pub service_accounts_enabled: bool,
}

/// `RepresentationToModel.createClient` + `createClients`' `post.logout.redirect.uris` default.
pub fn create_client(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<Created, Failure> {
    let created = create_client_model(st, realm_id, rep)?;
    // `createClients`.
    if st
        .find(
            "client_attributes",
            &[
                ("client_id", &created.id),
                ("name", "post.logout.redirect.uris"),
            ],
        )
        .is_none()
    {
        set_attribute(st, &created.id, "post.logout.redirect.uris", Some("+"));
    }
    Ok(created)
}

/// `DefaultExportImportManager.addSamlEncryptionAttributes`: a SAML client that encrypts assertions keeps the
/// algorithms that were the defaults before 26.4.0.
pub fn saml_encryption_attributes(st: &mut Staging, client: &Created) {
    let encrypts = st
        .find(
            "client_attributes",
            &[("client_id", &client.id), ("name", "saml.encrypt")],
        )
        .is_some_and(|a| a.opt("value") == Some("true"));
    if client.protocol != "saml" || !encrypts {
        return;
    }
    for (name, value) in [
        (
            "saml.encryption.algorithm",
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
        ),
        (
            "saml.encryption.keyAlgorithm",
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
        ),
        (
            "saml.encryption.digestMethod",
            "http://www.w3.org/2000/09/xmldsig#sha1",
        ),
    ] {
        set_attribute(st, &client.id, name, Some(value));
    }
}

/// `RepresentationToModel.createClient`: what an import and `POST clients` (`ClientManager.createClient`) share.
pub fn create_client_model(
    st: &mut Staging,
    realm_id: &str,
    rep: &Value,
) -> Result<Created, Failure> {
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    if id.len() > 36 {
        return Err(Failure::Server(
            "Client ID must not exceed 36 characters".into(),
        ));
    }
    let client_id = text(field(rep, "clientId")).unwrap_or_else(|| id.clone());
    if super::roles::client_by_client_id(st, realm_id, &client_id).is_some()
        || st.find("client", &[("id", &id)]).is_some()
    {
        return Err(Failure::Conflict(Some(super::DUPLICATE_RESOURCE.into())));
    }
    let b = |name: &str, default: bool| boolean(field(rep, name)).unwrap_or(default);
    let s = |name: &str| text(field(rep, name)).map_or(Value::Null, Value::String);
    let public = b("publicClient", false);
    let bearer = b("bearerOnly", false);
    let consent = b("consentRequired", false);
    let protocol = text(field(rep, "protocol")).unwrap_or_else(|| "openid-connect".into());
    let authenticator =
        text(field(rep, "clientAuthenticatorType")).unwrap_or_else(|| "client-secret".into());
    let service_accounts = b("serviceAccountsEnabled", false);
    // `determineNewSecret`.
    let (secret, generated) = if public || bearer {
        (None, false)
    } else {
        match text(field(rep, "secret")) {
            Some(s) => (Some(s), false),
            None => (Some(random_string(secret_length(&authenticator))), true),
        }
    };
    st.insert(
        "client",
        vec![
            ("id", json!(id)),
            ("enabled", json!(b("enabled", true))),
            ("full_scope_allowed", json!(b("fullScopeAllowed", !consent))),
            ("client_id", json!(client_id)),
            (
                "not_before",
                json!(int(field(rep, "notBefore")).unwrap_or(0)),
            ),
            ("public_client", json!(public)),
            ("secret", secret.map_or(Value::Null, Value::String)),
            ("base_url", s("baseUrl")),
            ("bearer_only", json!(bearer)),
            ("management_url", s("adminUrl")),
            (
                "surrogate_auth_required",
                json!(b("surrogateAuthRequired", false)),
            ),
            ("realm_id", json!(realm_id)),
            ("protocol", json!(protocol)),
            (
                "node_rereg_timeout",
                json!(int(field(rep, "nodeReRegistrationTimeout")).unwrap_or(-1)),
            ),
            ("frontchannel_logout", json!(b("frontchannelLogout", false))),
            ("consent_required", json!(consent)),
            ("name", s("name")),
            ("service_accounts_enabled", json!(service_accounts)),
            ("client_authenticator_type", json!(authenticator)),
            ("root_url", s("rootUrl")),
            ("description", s("description")),
            ("registration_token", Value::Null),
            (
                "standard_flow_enabled",
                json!(b("standardFlowEnabled", true)),
            ),
            (
                "implicit_flow_enabled",
                json!(b("implicitFlowEnabled", false)),
            ),
            (
                "direct_access_grants_enabled",
                json!(b("directAccessGrantsEnabled", false)),
            ),
            (
                "always_display_in_console",
                json!(b("alwaysDisplayInConsole", false)),
            ),
        ],
    );
    // `setProtocol` on the new entity fires `ClientProtocolUpdatedEvent`: the realm's default scopes.
    add_default_client_scopes(st, realm_id, &id, &protocol);
    if generated {
        set_attribute(
            st,
            &id,
            "client.secret.creation.time",
            Some(&now_secs().to_string()),
        );
    }
    let redirects = set(strings(field(rep, "redirectUris")));
    for uri in &redirects {
        st.insert(
            "redirect_uris",
            vec![("client_id", json!(id)), ("value", json!(uri))],
        );
    }
    let origins = match field(rep, "webOrigins") {
        Some(_) => set(strings(field(rep, "webOrigins"))),
        // `defaultWebOrigins`.
        None => set(redirects
            .iter()
            .filter(|u| u.starts_with("http"))
            .map(|u| origin(u))
            .collect()),
    };
    for o in origins {
        st.insert(
            "web_origins",
            vec![("client_id", json!(id)), ("value", json!(o))],
        );
    }
    for (k, v) in string_map(field(rep, "attributes")) {
        set_attribute(st, &id, &k, v.as_deref());
    }
    if let Some(Value::Array(mappers)) = field(rep, "protocolMappers") {
        for m in mappers {
            add_protocol_mapper(st, "client_id", &id, m);
        }
    }
    update_client_scopes(st, realm_id, &id, &protocol, rep);
    Ok(Created {
        id,
        client_id,
        protocol,
        service_accounts_enabled: service_accounts,
    })
}

/// `setupClientServiceAccountsAndAuthorizationOnImport` -> `ClientManager.enableServiceAccount` for an imported client
/// without a service account user: the user, then the `service_account` scope as a default scope. A client whose
/// service account came with the import is left as it is.
pub fn enable_service_account(
    st: &mut Staging,
    realm_id: &str,
    client: &Created,
    with_scope: bool,
) {
    if st
        .find(
            "user_entity",
            &[
                ("realm_id", realm_id),
                ("service_account_client_link", &client.id),
            ],
        )
        .is_some()
    {
        return;
    }
    let username = format!("service-account-{}", client.client_id).to_lowercase();
    let user = super::users::add_user(st, realm_id, None, &username, true);
    if let Some(i) = st.position("user_entity", |r| r.str("id") == user) {
        st.set("user_entity", i, "enabled", json!(true));
        st.set(
            "user_entity",
            i,
            "service_account_client_link",
            json!(client.id),
        );
    }
    // `ClientManager.enableServiceAccount`: no `service_account` scope for a client with a client type.
    if with_scope && let Some(scope) = client_scope_by_name(st, realm_id, "service_account") {
        if let Some(i) = st.position("client_scope_client", |r| {
            r.str("client_id") == client.id
                && r.str("scope_id") == scope.0
                && r.value("default_scope").as_bool() == Some(false)
        }) {
            st.remove("client_scope_client", i);
        }
        add_client_scopes(st, &client.id, &client.protocol, &[scope], true);
    }
}

/// What `RepresentationToModel.createClient` applies to a created client beyond [`create_client_model`] (the realm
/// import and partial import apply them after it): a `saml` client's
/// `saml.artifact.binding.identifier` unless given, the `authenticationFlowBindingOverrides` (blank values skipped, a
/// flow the realm lacks a `RuntimeException`), the `registeredNodes` (a null time fails unboxing) and the deprecated
/// `clientTemplate` attached as a default scope (`convertClientScopeName`; a missing one is warned about and ignored).
pub fn create_client_extras(
    st: &mut Staging,
    realm_id: &str,
    created: &Created,
    rep: &Value,
) -> Result<(), Failure> {
    let client = created.id.as_str();
    let has_identifier = matches!(field(rep, "attributes"), Some(Value::Object(m)) if m.contains_key("saml.artifact.binding.identifier"));
    if text(field(rep, "protocol")).as_deref() == Some("saml") && !has_identifier {
        let identifier = crate::crypto::b64(&crate::crypto::sha1(created.client_id.as_bytes()));
        set_attribute(
            st,
            client,
            "saml.artifact.binding.identifier",
            Some(&identifier),
        );
    }
    for (binding, flow) in string_map(field(rep, "authenticationFlowBindingOverrides")) {
        let Some(flow) = flow.filter(|f| !f.trim_matches(|c: char| c <= ' ').is_empty()) else {
            continue;
        };
        if st
            .find(
                "authentication_flow",
                &[("id", &flow), ("realm_id", realm_id)],
            )
            .is_none()
        {
            return Err(Failure::Server(format!(
                "Unable to resolve auth flow binding override for: {binding}"
            )));
        }
        match st.position("client_auth_flow_bindings", |r| {
            r.str("client_id") == client && r.str("binding_name") == binding
        }) {
            Some(i) => st.set("client_auth_flow_bindings", i, "flow_id", json!(flow)),
            None => {
                st.insert(
                    "client_auth_flow_bindings",
                    vec![
                        ("client_id", json!(client)),
                        ("flow_id", json!(flow)),
                        ("binding_name", json!(binding)),
                    ],
                );
            }
        }
    }
    if let Some(Value::Object(nodes)) = field(rep, "registeredNodes") {
        for (node, time) in nodes {
            let time = int(Some(time))
                .ok_or_else(|| Failure::Server("java.lang.NullPointerException".into()))?;
            match st.position("client_node_registrations", |r| {
                r.str("client_id") == client && r.str("name") == node
            }) {
                Some(i) => st.set("client_node_registrations", i, "value", json!(time)),
                None => {
                    st.insert(
                        "client_node_registrations",
                        vec![
                            ("client_id", json!(client)),
                            ("value", json!(time)),
                            ("name", json!(node)),
                        ],
                    );
                }
            }
        }
    }
    if let Some(template) = text(field(rep, "clientTemplate")) {
        let name = template.replace(' ', "_");
        match client_scope_by_name(st, realm_id, &name) {
            Some(scope) => add_client_scopes(st, client, &created.protocol, &[scope], true),
            None => crate::admin::warn(&format!(
                "Referenced client scope '{name}' doesn't exist. Ignoring"
            )),
        }
        // `createClient` attaches the template before `updateClientScopes`, which [`create_client_model`] ran already:
        // run it again so given scope lists drop the template's scope as they would have.
        update_client_scopes(st, realm_id, client, &created.protocol, rep);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_secrets_follow_keycloak() {
        assert_eq!(origin("http://localhost:8080/*"), "http://localhost:8080");
        assert_eq!(origin("https://a.b"), "https://a.b");
        let s = random_string(32);
        assert_eq!(s.len(), 32);
        assert!(s.bytes().all(|b| ALPHANUM.contains(&b)));
        assert_eq!(secret_length("client-secret"), 32);
        assert_eq!(secret_length("client-secret-jwt"), 43);
        assert_eq!(secret_length_for("client-secret-jwt", Some("HS384")), 65);
        assert_eq!(secret_length_for("client-secret-jwt", Some("HS512")), 86);
        assert_eq!(secret_length_for("client-secret", Some("HS512")), 32);
    }
}
