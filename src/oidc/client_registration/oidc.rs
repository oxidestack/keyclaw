//! The `openid-connect` registration provider (`OIDCClientRegistrationProvider`): OpenID Connect Dynamic Client
//! Registration metadata (`OIDCClientRepresentation`) translated to and from Keycloak's client
//! (`DescriptionConverter.toInternal` / `toExternalResponse`), with the `Cors` answers its methods add.

use serde_json::{Map, Value, json};

use super::{Cx, Fail, INVALID_CLIENT_METADATA};
use crate::http1::Response;
use crate::json::json_string;
use crate::json::{self, BindError, Class, Shape};
use crate::realm::Realm;
use crate::realm::import::{boolean, field, strings, text};
use crate::realm::model::Client;
use crate::realm::rows::Staging;
use crate::store::Write;
use sha2::Digest;

static STRINGS: Shape = Shape::List(&Shape::Str);

/// `OIDCClientRepresentation`, in field order (`@JsonAutoDetect(fieldVisibility = ANY)`).
static OIDC_REP: Class = Class {
    name: "OIDCClientRepresentation",
    properties: &[
        ("redirect_uris", STRINGS),
        ("token_endpoint_auth_method", Shape::Str),
        ("token_endpoint_auth_signing_alg", Shape::Str),
        ("grant_types", STRINGS),
        ("response_types", STRINGS),
        ("application_type", Shape::Str),
        ("client_id", Shape::Str),
        ("client_secret", Shape::Str),
        ("client_name", Shape::Str),
        ("client_uri", Shape::Str),
        ("logo_uri", Shape::Str),
        ("scope", Shape::Str),
        ("contacts", STRINGS),
        ("tos_uri", Shape::Str),
        ("policy_uri", Shape::Str),
        ("jwks_uri", Shape::Str),
        ("jwks", Shape::Any),
        ("sector_identifier_uri", Shape::Str),
        ("subject_type", Shape::Str),
        ("id_token_signed_response_alg", Shape::Str),
        ("id_token_encrypted_response_alg", Shape::Str),
        ("id_token_encrypted_response_enc", Shape::Str),
        ("userinfo_signed_response_alg", Shape::Str),
        ("userinfo_encrypted_response_alg", Shape::Str),
        ("userinfo_encrypted_response_enc", Shape::Str),
        ("request_object_signing_alg", Shape::Str),
        ("request_object_encryption_alg", Shape::Str),
        ("request_object_encryption_enc", Shape::Str),
        ("default_max_age", Shape::Int),
        ("require_auth_time", Shape::Bool),
        ("default_acr_values", STRINGS),
        ("initiate_login_uri", Shape::Str),
        ("request_uris", STRINGS),
        ("tls_client_certificate_bound_access_tokens", Shape::Bool),
        ("tls_client_auth_subject_dn", Shape::Str),
        ("dpop_bound_access_tokens", Shape::Bool),
        ("post_logout_redirect_uris", STRINGS),
        ("software_id", Shape::Str),
        ("software_version", Shape::Str),
        ("client_id_issued_at", Shape::Int),
        ("client_secret_expires_at", Shape::Int),
        ("registration_client_uri", Shape::Str),
        ("registration_access_token", Shape::Str),
        ("backchannel_logout_uri", Shape::Str),
        ("backchannel_logout_session_required", Shape::Bool),
        ("backchannel_logout_revoke_offline_tokens", Shape::Bool),
        ("backchannel_token_delivery_mode", Shape::Str),
        ("backchannel_client_notification_endpoint", Shape::Str),
        ("backchannel_authentication_request_signing_alg", Shape::Str),
        ("authorization_signed_response_alg", Shape::Str),
        ("authorization_encrypted_response_alg", Shape::Str),
        ("authorization_encrypted_response_enc", Shape::Str),
        ("require_pushed_authorization_requests", Shape::Bool),
        ("frontchannel_logout_uri", Shape::Str),
        ("frontchannel_logout_session_required", Shape::Bool),
    ],
};

const AUTHORIZATION_CODE: &str = "authorization_code";
const IMPLICIT: &str = "implicit";
const PASSWORD: &str = "password";
const CLIENT_CREDENTIALS: &str = "client_credentials";
const REFRESH_TOKEN: &str = "refresh_token";
const CIBA_GRANT_TYPE: &str = "urn:openid:params:grant-type:ciba";
const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_AUTHORIZATION_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const UMA_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";

/// `Constants.CFG_DELIMITER`.
const DELIMITER: &str = "##";

pub(super) async fn route(
    cx: &mut Cx<'_>,
    segments: &[String],
    method: &str,
) -> Result<Response, Fail> {
    match (segments, method) {
        // `preflight` / `preflightClient`.
        ([] | [_], "OPTIONS") => Ok(crate::oidc::reply::preflight(
            cx.request,
            Some(cx.realm),
            "DELETE, POST, GET, OPTIONS, PUT",
        )),
        ([], "POST") => create(cx).await,
        ([id], "GET") => get(cx, id).await,
        ([id], "PUT") => update(cx, id).await,
        ([id], "DELETE") => delete(cx, id).await,
        _ => Ok(super::mismatch(cx.realm, method)),
    }
}

/// The request body bound as an `OIDCClientRepresentation` (a null one is the method's `NullPointerException`).
fn bind(cx: &Cx<'_>) -> Result<Value, Fail> {
    match json::bind(&cx.request.body, &OIDC_REP) {
        Ok(b) => Ok(b.value()),
        Err((BindError::Null, _)) => Err(Fail::Server("clientOIDC is null".into())),
        Err((e, class)) => Err(Fail::Answer(e.response(class))),
    }
}

/// `ClientRegistrationException` from `toInternal`: logged (KC-SERVICES0049), then 400 `Client metadata invalid`.
fn metadata_invalid(message: &str) -> Fail {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!("KC-SERVICES0049: {message}"),
    });
    Fail::error(400, INVALID_CLIENT_METADATA, "Client metadata invalid")
}

/// `OIDCResponseType.parse(List)`: each value split on spaces, every type known, `none` alone.
fn parse_response_types(values: &[String]) -> Result<Vec<String>, String> {
    let mut all = Vec::new();
    for v in values {
        let mut types = Vec::new();
        for t in v.trim().split(' ') {
            if matches!(t, "code" | "token" | "id_token" | "none") {
                types.push(t.to_owned());
            } else {
                return Err("Unsupported response_type".into());
            }
        }
        if types.contains(&"none".to_owned()) && types.len() > 1 {
            return Err("'None' not allowed with some other response_type".into());
        }
        all.extend(types);
    }
    Ok(all)
}

/// `AuthorizeClientUtil.findClientAuthenticatorForOIDCAuthMethod`: the authenticator serving an auth method.
fn authenticator_for(method: &str) -> Option<&'static str> {
    match method {
        "client_secret_basic" | "client_secret_post" => Some("client-secret"),
        "client_secret_jwt" => Some("client-secret-jwt"),
        "private_key_jwt" => Some("client-jwt"),
        "tls_client_auth" => Some("client-x509"),
        _ => None,
    }
}

/// `ClientAuthenticatorFactory.getProtocolAuthenticatorMethods(oidc)` (its first) and `supportsSecret`; `None` for an
/// authenticator keycloak does not have (a `NullPointerException` in `toExternalResponse`).
fn auth_method_of(authenticator: &str) -> Option<(Option<&'static str>, bool)> {
    Some(match authenticator {
        "client-secret" => (Some("client_secret_basic"), true),
        "client-secret-jwt" => (Some("client_secret_jwt"), true),
        "client-jwt" => (Some("private_key_jwt"), false),
        "client-x509" => (Some("tls_client_auth"), false),
        "federated-jwt" => (None, false),
        _ => return None,
    })
}

/// `DescriptionConverter.toInternal`: the `ClientRepresentation` the metadata describes, attributes as
/// `OIDCAdvancedConfigWrapper` sets them on a representation.
pub(crate) fn to_internal(oidc: &Value) -> Result<Value, String> {
    let mut client = Map::new();
    let mut attributes = Map::new();
    let s = |name: &str| text(field(oidc, name));
    // `AbstractClientConfigWrapper.setAttribute` on a representation: the first non-null value creates the attribute
    // map; a null is recorded (and later removes the attribute) only once the map exists.
    let set = |attributes: &mut Map<String, Value>, name: &str, value: Option<String>| match value {
        Some(v) => {
            attributes.insert(name.to_owned(), Value::String(v));
        }
        None if !attributes.is_empty() => {
            attributes.insert(name.to_owned(), Value::Null);
        }
        None => {}
    };
    let multivalued = |values: Vec<String>| (!values.is_empty()).then(|| values.join(DELIMITER));
    if let Some(v) = s("client_id") {
        client.insert("clientId".into(), json!(v));
    }
    if let Some(v) = s("client_name") {
        client.insert("name".into(), json!(v));
    }
    if field(oidc, "redirect_uris").is_some() {
        client.insert(
            "redirectUris".into(),
            json!(strings(field(oidc, "redirect_uris"))),
        );
    }
    if let Some(v) = s("client_uri") {
        client.insert("baseUrl".into(), json!(v));
    }
    client.insert("protocol".into(), json!("openid-connect"));
    if let Some(scope) = s("scope") {
        let scopes: Vec<String> = if scope.is_empty() {
            Vec::new()
        } else {
            scope.split(' ').map(str::to_owned).collect()
        };
        client.insert("optionalClientScopes".into(), json!(scopes));
    }
    let grant_types = field(oidc, "grant_types").map(|g| strings(Some(g)));
    let mut response_types = strings(field(oidc, "response_types"));
    if response_types.is_empty() {
        match &grant_types {
            None => response_types = vec!["code".into()],
            Some(g) if g.is_empty() => response_types = vec!["code".into()],
            Some(g) => {
                if g.iter().any(|x| x == AUTHORIZATION_CODE) {
                    response_types.push("code".into());
                }
                if g.iter().any(|x| x == IMPLICIT) {
                    response_types.push("id_token".into());
                }
            }
        }
    }
    let parsed = parse_response_types(&response_types)?;
    let has = |t: &str| parsed.iter().any(|x| x == t);
    client.insert(
        "standardFlowEnabled".into(),
        json!(has("code") || has("none")),
    );
    client.insert(
        "implicitFlowEnabled".into(),
        json!(has("token") || has("id_token")),
    );
    let grants = grant_types.clone().unwrap_or_default();
    let granted = |g: &str| grants.iter().any(|x| x == g);
    client.insert(
        "directAccessGrantsEnabled".into(),
        json!(grant_types.is_some() && granted(PASSWORD)),
    );
    if grant_types.is_some() {
        client.insert(
            "serviceAccountsEnabled".into(),
            json!(granted(CLIENT_CREDENTIALS)),
        );
        for (attribute, grant) in [
            ("oidc.ciba.grant.enabled", CIBA_GRANT_TYPE),
            (
                "oauth2.device.authorization.grant.enabled",
                DEVICE_CODE_GRANT_TYPE,
            ),
            ("standard.token.exchange.enabled", TOKEN_EXCHANGE_GRANT_TYPE),
            (
                "oauth2.jwt.authorization.grant.enabled",
                JWT_AUTHORIZATION_GRANT,
            ),
        ] {
            set(&mut attributes, attribute, Some(granted(grant).to_string()));
        }
        client.insert(
            "authorizationServicesEnabled".into(),
            json!(granted(UMA_GRANT_TYPE)),
        );
        set(
            &mut attributes,
            "use.refresh.tokens",
            Some(granted(REFRESH_TOKEN).to_string()),
        );
    }
    let auth_method = s("token_endpoint_auth_method");
    client.insert("publicClient".into(), json!(false));
    if auth_method.as_deref() == Some("none") {
        client.insert("clientAuthenticatorType".into(), json!("none"));
        client.insert("publicClient".into(), json!(true));
        if granted(TOKEN_EXCHANGE_GRANT_TYPE) {
            return Err("Token Exchange cannot be enabled in a public client".into());
        }
        if granted(JWT_AUTHORIZATION_GRANT) {
            return Err("JWT authorization grant cannot be enabled in a public client".into());
        }
    } else {
        let authenticator = match &auth_method {
            None => Some("client-secret"),
            Some(m) => authenticator_for(m),
        };
        let Some(authenticator) = authenticator else {
            return Err(
                "Not found clientAuthenticator for requested token_endpoint_auth_method".into(),
            );
        };
        client.insert("clientAuthenticatorType".into(), json!(authenticator));
    }
    // `setPublicKey`.
    let public_key_set = if let Some(jwks) = field(oidc, "jwks") {
        if field(oidc, "jwks_uri").is_some() {
            return Err("Illegal to use both jwks_uri and jwks".into());
        }
        let keys = match jwks.get("keys") {
            None | Some(Value::Null) => None,
            Some(Value::Array(keys)) => Some(keys),
            Some(_) => return Err(server("jwks keys is not an array")),
        };
        // `JWKSUtils.getKeyForUse(keySet, SIG)`: the first key with `use` `sig` of a supported type.
        let Some(keys) = keys else {
            return Err(server(
                "Cannot read the array length because the return value of \"org.keycloak.jose.jwk.JSONWebKeySet.getKeys()\" is null",
            ));
        };
        let signing = keys.iter().find(|k| {
            text(k.get("use")).as_deref() == Some("sig")
                && matches!(
                    text(k.get("kty")).as_deref(),
                    Some("RSA" | "EC" | "OKP" | "AKP")
                )
        });
        set(
            &mut attributes,
            "jwks.string",
            Some(jackson_pretty_jwks(jwks)),
        );
        set(&mut attributes, "use.jwks.string", Some("true".into()));
        set(&mut attributes, "use.jwks.url", Some("false".into()));
        match signing {
            None => false,
            Some(jwk) => {
                // `CertificateInfoHelper.updateClientRepresentationCertificateInfo(rep, {publicKey, kid},
                // "jwt.credential")`: absent values are removed from the representation's attributes.
                let pem = crate::crypto::b64(&jwk_spki(jwk)?);
                attributes.remove("jwt.credential.private.key");
                attributes.insert("jwt.credential.public.key".into(), Value::String(pem));
                attributes.remove("jwt.credential.certificate");
                match text(jwk.get("kid")) {
                    Some(kid) => {
                        attributes.insert("jwt.credential.kid".into(), Value::String(kid));
                    }
                    None => {
                        attributes.remove("jwt.credential.kid");
                    }
                }
                true
            }
        }
    } else if let Some(uri) = s("jwks_uri") {
        set(&mut attributes, "use.jwks.url", Some("true".into()));
        set(&mut attributes, "jwks.url", Some(uri));
        set(&mut attributes, "use.jwks.string", Some("false".into()));
        true
    } else {
        false
    };
    if auth_method.as_deref() == Some("private_key_jwt") && !public_key_set {
        return Err("Didn't find key of supported keyType for use sig".into());
    }
    for (property, attribute) in [
        (
            "userinfo_signed_response_alg",
            "user.info.response.signature.alg",
        ),
        ("request_object_signing_alg", "request.object.signature.alg"),
        (
            "userinfo_encrypted_response_alg",
            "user.info.encrypted.response.alg",
        ),
        (
            "userinfo_encrypted_response_enc",
            "user.info.encrypted.response.enc",
        ),
    ] {
        if let Some(v) = s(property) {
            set(&mut attributes, attribute, Some(v));
        }
    }
    if let Some(b) = boolean(field(oidc, "tls_client_certificate_bound_access_tokens")) {
        set(
            &mut attributes,
            "tls.client.certificate.bound.access.tokens",
            Some(b.to_string()),
        );
    }
    if let Some(dn) = s("tls_client_auth_subject_dn") {
        set(&mut attributes, "x509.subjectdn", Some(dn));
        set(
            &mut attributes,
            "x509.allow.regex.pattern.comparison",
            Some("false".into()),
        );
    }
    set(
        &mut attributes,
        "id.token.signed.response.alg",
        s("id_token_signed_response_alg"),
    );
    for (property, attribute) in [
        (
            "id_token_encrypted_response_alg",
            "id.token.encrypted.response.alg",
        ),
        (
            "id_token_encrypted_response_enc",
            "id.token.encrypted.response.enc",
        ),
    ] {
        if let Some(v) = s(property) {
            set(&mut attributes, attribute, Some(v));
        }
    }
    set(
        &mut attributes,
        "authorization.signed.response.alg",
        s("authorization_signed_response_alg"),
    );
    set(
        &mut attributes,
        "authorization.encrypted.response.alg",
        s("authorization_encrypted_response_alg"),
    );
    set(
        &mut attributes,
        "authorization.encrypted.response.enc",
        s("authorization_encrypted_response_enc"),
    );
    if field(oidc, "request_uris").is_some() {
        set(
            &mut attributes,
            "request.uris",
            multivalued(strings(field(oidc, "request_uris"))),
        );
    }
    set(
        &mut attributes,
        "token.endpoint.auth.signing.alg",
        s("token_endpoint_auth_signing_alg"),
    );
    set(
        &mut attributes,
        "backchannel.logout.url",
        s("backchannel_logout_uri"),
    );
    let flag =
        |name: &str, default: bool| boolean(field(oidc, name)).unwrap_or(default).to_string();
    set(
        &mut attributes,
        "backchannel.logout.session.required",
        Some(flag("backchannel_logout_session_required", true)),
    );
    set(
        &mut attributes,
        "backchannel.logout.revoke.offline.tokens",
        Some(flag("backchannel_logout_revoke_offline_tokens", false)),
    );
    for (property, attribute) in [
        ("logo_uri", "logoUri"),
        ("policy_uri", "policyUri"),
        ("tos_uri", "tosUri"),
    ] {
        if let Some(v) = s(property) {
            set(&mut attributes, attribute, Some(v));
        }
    }
    if field(oidc, "post_logout_redirect_uris").is_some() {
        set(
            &mut attributes,
            "post.logout.redirect.uris",
            multivalued(strings(field(oidc, "post_logout_redirect_uris"))),
        );
    }
    if let Some(b) = boolean(field(oidc, "dpop_bound_access_tokens")) {
        set(
            &mut attributes,
            "dpop.bound.access.tokens",
            Some(b.to_string()),
        );
    }
    for (property, attribute) in [
        (
            "backchannel_token_delivery_mode",
            "ciba.backchannel.token.delivery.mode",
        ),
        (
            "backchannel_client_notification_endpoint",
            "ciba.backchannel.client.notification.endpoint",
        ),
        (
            "backchannel_authentication_request_signing_alg",
            "ciba.backchannel.auth.request.signing.alg",
        ),
    ] {
        if let Some(v) = s(property) {
            set(&mut attributes, attribute, Some(v));
        }
    }
    if let Some(b) = boolean(field(oidc, "require_pushed_authorization_requests")) {
        set(
            &mut attributes,
            "require.pushed.authorization.requests",
            Some(b.to_string()),
        );
    }
    // `setFrontChannelLogoutUrl`: also `frontchannelLogout` = the URL is not blank.
    let front = s("frontchannel_logout_uri");
    client.insert(
        "frontchannelLogout".into(),
        json!(front.as_ref().is_some_and(|f| !f.trim().is_empty())),
    );
    set(&mut attributes, "frontchannel.logout.url", front);
    set(
        &mut attributes,
        "frontchannel.logout.session.required",
        Some(flag("frontchannel_logout_session_required", false)),
    );
    if field(oidc, "default_acr_values").is_some() {
        set(
            &mut attributes,
            "default.acr.values",
            multivalued(strings(field(oidc, "default_acr_values"))),
        );
    }
    client.insert("attributes".into(), Value::Object(attributes));
    Ok(Value::Object(client))
}

/// A failure of `toInternal` that is not a `ClientRegistrationException` (an unexpected exception: 500).
const SERVER: char = '\u{0}';

fn server(message: &str) -> String {
    format!("{SERVER}{message}")
}

/// `toInternal`: a `ClientRegistrationException` is `Client metadata invalid`, anything else a server error.
fn internal(oidc: &Value) -> Result<Value, Fail> {
    match to_internal(oidc) {
        Ok(v) => Ok(v),
        Err(m) => match m.strip_prefix(SERVER) {
            Some(m) => Err(Fail::Server(m.to_owned())),
            None => Err(metadata_invalid(&m)),
        },
    }
}

/// `JWKParser.toPublicKey(jwk).getEncoded()`: the key's `SubjectPublicKeyInfo` (DER), by [`crate::crypto::jwk`].
fn jwk_spki(jwk: &Value) -> Result<Vec<u8>, String> {
    use crate::crypto::jwk::{KeyError, public_key_spki};
    let Some(object) = jwk.as_object() else {
        return Err(server("JWK is not an object"));
    };
    public_key_spki(object).map_err(|e| match e {
        KeyError::Unsupported(kty) => {
            crate::admin::warn(&format!(
                "keyclaw does not register clients with inline {kty} jwks keys yet"
            ));
            server("unsupported key type")
        }
        KeyError::Invalid(message) => server(&message),
    })
}

/// `JsonSerialization.writeValueAsPrettyString(JSONWebKeySet)`: Jackson's default pretty printer over the key set
/// (`keys` only, `NON_NULL`). Each `JWK` writes its declared members (`kid`, `kty`, `alg`, `use`, `x5c`, `x5t`,
/// `x5t#S256`, the thumbprints computed from `x5c` when absent) and then its other members, here sorted by name: the
/// upstream order is a `HashMap`'s, which for the members of RSA (`e`, `n`), EC (`crv`, `x`, `y`) and OKP
/// (`crv`, `x`) keys is this order too.
fn jackson_pretty_jwks(jwks: &Value) -> String {
    let Some(Value::Array(keys)) = jwks.get("keys") else {
        return "{ }".into();
    };
    let mut out = String::from("{\n  \"keys\" : ");
    if keys.is_empty() {
        out.push_str("[ ]");
    } else {
        out.push_str("[ ");
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            match key.as_object() {
                Some(_) => {
                    let members = jwk_members(key);
                    let members: Vec<(String, &Value)> =
                        members.iter().map(|(k, v)| (k.clone(), v)).collect();
                    pretty_object(&mut out, &members, 1);
                }
                None => out.push_str("null"),
            }
        }
        out.push_str(" ]");
    }
    out.push_str("\n}");
    out
}

/// One `JWK`'s members as Jackson writes them, in output order.
fn jwk_members(jwk: &Value) -> Vec<(String, Value)> {
    let mut members: Vec<(String, Value)> = Vec::new();
    let Some(object) = jwk.as_object() else {
        return members;
    };
    let declared = ["kid", "kty", "alg", "use", "x5c", "x5t", "x5t#S256"];
    let chain: Vec<String> = strings(object.get("x5c"));
    for name in declared {
        let value = match name {
            "x5c" => object
                .get("x5c")
                .filter(|v| v.is_array())
                .map(|_| json!(chain)),
            "x5t" | "x5t#S256" => text(object.get(name)).map(Value::String).or_else(|| {
                let first = chain.first()?;
                let der = crate::crypto::b64_decode(&first.replace(['\r', '\n'], ""))?;
                let digest = if name == "x5t" {
                    crate::crypto::sha1(&der)
                } else {
                    sha2::Sha256::digest(&der).to_vec()
                };
                Some(Value::String(crate::crypto::b64url(&digest)))
            }),
            _ => text(object.get(name)).map(Value::String),
        };
        if let Some(v) = value {
            members.push((name.to_owned(), v));
        }
    }
    let mut others: Vec<(&String, &Value)> = object
        .iter()
        .filter(|(k, _)| !declared.contains(&k.as_str()))
        .collect();
    others.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in others {
        members.push((k.clone(), v.clone()));
    }
    members
}

/// Jackson's `DefaultPrettyPrinter` for a value inside a JWK: objects one member per line, arrays inline.
fn pretty(out: &mut String, v: &Value, depth: usize) {
    match v {
        Value::Object(map) => {
            let members: Vec<(String, &Value)> = map.iter().map(|(k, v)| (k.clone(), v)).collect();
            pretty_object(out, &members, depth);
        }
        Value::Array(items) if items.is_empty() => out.push_str("[ ]"),
        Value::Array(items) => {
            out.push_str("[ ");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                pretty(out, item, depth);
            }
            out.push_str(" ]");
        }
        other => out.push_str(&other.to_string()),
    }
}

/// An object as `DefaultPrettyPrinter` writes it at `depth`: `{`, each `"name" : value` on its own line indented
/// two spaces per level, `}` on its own line; `{ }` when empty.
fn pretty_object(out: &mut String, members: &[(String, &Value)], depth: usize) {
    if members.is_empty() {
        out.push_str("{ }");
        return;
    }
    out.push('{');
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str(&"  ".repeat(depth + 1));
        out.push_str(&json_string(k));
        out.push_str(" : ");
        pretty(out, v, depth + 1);
    }
    out.push('\n');
    out.push_str(&"  ".repeat(depth));
    out.push('}');
}

/// `SubjectType.parse`: whether the metadata asks for pairwise subjects (absent is public; an unknown type is
/// `valueOf`'s `IllegalArgumentException`).
fn is_pairwise(oidc: &Value) -> Result<bool, Fail> {
    match text(field(oidc, "subject_type"))
        .map(|s| s.to_uppercase())
        .as_deref()
    {
        None | Some("PUBLIC") => Ok(false),
        Some("PAIRWISE") => Ok(true),
        Some(other) => Err(Fail::Server(format!(
            "No enum constant org.keycloak.protocol.oidc.utils.SubjectType.{other}"
        ))),
    }
}

/// `AbstractPairwiseSubMapper.PROVIDER_ID_SUFFIX`.
const PAIRWISE_SUFFIX: &str = "-pairwise-sub-mapper";
/// `PairwiseSubMapperHelper.SECTOR_IDENTIFIER_URI`.
const SECTOR_IDENTIFIER_URI: &str = "sectorIdentifierUri";

/// What `createOIDC` / `updateOIDC` do after the shared operation: `updatePairwiseSubMappers` (the shared operation
/// then validates the client with the metadata, `validatePairwiseInOIDCClient` included).
fn pairwise_after(
    oidc: &Value,
) -> impl FnMut(&mut Staging, &mut Vec<Write>, &str) -> Result<(), Fail> + Send + use<> {
    let oidc = oidc.clone();
    move |st, writes, id| {
        let pairwise = is_pairwise(&oidc)?;
        let sector = text(field(&oidc, "sector_identifier_uri"));
        let existing: Vec<String> = st
            .rows("protocol_mapper")
            .iter()
            .filter(|r| {
                r.str("client_id") == id && r.str("protocol_mapper_name").ends_with(PAIRWISE_SUFFIX)
            })
            .map(|r| r.str("id").to_owned())
            .collect();
        if pairwise {
            // An existing pairwise mapper takes the sector identifier (`updateProtocolMapper`); else a new
            // `SHA256PairwiseSubMapper.createPairwiseMapper(sector, null)` with a generated salt.
            for mapper in &existing {
                writes.push(Write::Delete {
                    table: "protocol_mapper_config",
                    key: vec![
                        ("protocol_mapper_id", json!(mapper)),
                        ("name", json!(SECTOR_IDENTIFIER_URI)),
                    ],
                });
                if let Some(sector) = &sector {
                    writes.push(Write::Insert {
                        table: "protocol_mapper_config",
                        values: vec![
                            ("protocol_mapper_id", json!(mapper)),
                            ("value", json!(sector)),
                            ("name", json!(SECTOR_IDENTIFIER_URI)),
                        ],
                    });
                }
            }
            if existing.is_empty() {
                let mapper = json!({
                    "name": "pairwise subject identifier",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-sha256-pairwise-sub-mapper",
                    "config": {
                        SECTOR_IDENTIFIER_URI: sector,
                        "pairwiseSubAlgorithmSalt": crate::crypto::uuid_v4(),
                    },
                });
                crate::realm::import::clients::add_protocol_mapper_plain(
                    st,
                    "client_id",
                    id,
                    &mapper,
                );
            }
        } else {
            for mapper in &existing {
                writes.push(Write::Delete {
                    table: "protocol_mapper_config",
                    key: vec![("protocol_mapper_id", json!(mapper))],
                });
                if let Some(i) = st.position("protocol_mapper", |r| r.str("id") == mapper) {
                    st.remove("protocol_mapper", i);
                }
            }
        }
        Ok(())
    }
}

/// `Urls.clientRegistration(backend base, realm, "openid-connect", clientId)`.
fn registration_client_uri(cx: &Cx<'_>, client_id: &str) -> String {
    let base = crate::hostname::try_base(
        cx.request,
        Some(cx.realm),
        crate::hostname::UrlType::Backend,
    )
    .unwrap_or_else(|_| crate::hostname::Base {
        prefix: crate::hostname::base_url(
            cx.request,
            Some(cx.realm),
            crate::hostname::UrlType::Backend,
        ),
        suffix: String::new(),
    });
    base.join(&format!(
        "/realms/{}/clients-registrations/openid-connect/{}",
        crate::realm::http::path_segment(&cx.realm.name),
        crate::realm::http::path_segment(client_id)
    ))
}

/// `OIDCAdvancedConfigWrapper.getAttributeMultivalued`.
fn multivalued(client: &Client, name: &str) -> Vec<String> {
    client
        .attribute(name)
        .map(|v| v.split(DELIMITER).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|i| json_string(i))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// What `toExternalResponse` writes beyond the model.
pub(super) struct External<'a> {
    pub secret: Option<&'a str>,
    pub registration_access_token: Option<&'a str>,
    pub issued_at: Option<i64>,
    /// The client has a resource server (`toRepresentation`'s `authorizationServicesEnabled`).
    pub authorization: bool,
}

/// `DescriptionConverter.toExternalResponse` over the client's representation, in `OIDCClientRepresentation` field
/// order, nulls left out.
pub(super) fn to_external(
    cx: &Cx<'_>,
    realm: &Realm,
    client: &Client,
    extra: External<'_>,
) -> Result<String, Fail> {
    let col = |name: &str| client.columns.get(name).cloned().unwrap_or(Value::Null);
    let flag = |name: &str| col(name).as_bool().unwrap_or(false);
    let attr = |name: &str| client.attribute(name).map(str::to_owned);
    let authenticator = col("client_authenticator_type").as_str().map(str::to_owned);
    let (method, supports_secret) = if authenticator.as_deref() == Some("none") {
        (Some("none"), false)
    } else {
        auth_method_of(authenticator.as_deref().unwrap_or("null")).ok_or_else(|| {
            Fail::Server(format!(
                "Cannot invoke \"org.keycloak.authentication.ClientAuthenticatorFactory.getProtocolAuthenticatorMethods(String)\" because \"clientAuth\" is null ({})",
                authenticator.as_deref().unwrap_or("null")
            ))
        })?
    };
    let standard = flag("standard_flow_enabled");
    let implicit = flag("implicit_flow_enabled");
    let mut response_types: Vec<String> = Vec::new();
    if standard {
        response_types.extend(["code".into(), "none".into()]);
    }
    if implicit {
        response_types.extend(["id_token".into(), "id_token token".into()]);
    }
    if standard && implicit {
        response_types.extend([
            "code id_token".into(),
            "code token".into(),
            "code id_token token".into(),
        ]);
    }
    let attr_true = |name: &str, default: bool| {
        client
            .attribute(name)
            .map_or(default, |v| v.eq_ignore_ascii_case("true"))
    };
    let public = flag("public_client");
    let mut grant_types: Vec<String> = Vec::new();
    for (on, grant) in [
        (standard, AUTHORIZATION_CODE),
        (implicit, IMPLICIT),
        (flag("direct_access_grants_enabled"), PASSWORD),
        (flag("service_accounts_enabled"), CLIENT_CREDENTIALS),
        (
            attr_true("oauth2.device.authorization.grant.enabled", false),
            DEVICE_CODE_GRANT_TYPE,
        ),
        (attr_true("oidc.ciba.grant.enabled", false), CIBA_GRANT_TYPE),
        (extra.authorization, UMA_GRANT_TYPE),
        (attr_true("use.refresh.tokens", true), REFRESH_TOKEN),
        (
            !public && attr_true("standard.token.exchange.enabled", false),
            TOKEN_EXCHANGE_GRANT_TYPE,
        ),
        (
            !public && attr_true("oauth2.jwt.authorization.grant.enabled", false),
            JWT_AUTHORIZATION_GRANT,
        ),
    ] {
        if on {
            grant_types.push(grant.into());
        }
    }
    let scope: Vec<String> = crate::admin::clients::attached_scopes(realm, client, false)
        .into_iter()
        .map(|(_, n)| n.to_owned())
        .collect();
    let default_alg = realm
        .attribute("defaultSignatureAlgorithm")
        .filter(|a| !a.trim().is_empty() && *a != "RS256")
        .map(str::to_owned);
    let post_logout = {
        let stored = multivalued(client, "post.logout.redirect.uris");
        if stored.is_empty() {
            client.redirect_uris.clone()
        } else if stored[0] == "-" {
            Vec::new()
        } else if stored.iter().any(|u| u == "+") {
            // A Collectors.toSet set (OIDCAdvancedConfigWrapper.java:474-484): every URI once, order not contract.
            let mut out: Vec<String> = Vec::new();
            for u in stored
                .iter()
                .filter(|u| *u != "+")
                .chain(&client.redirect_uris)
            {
                if !out.contains(u) {
                    out.push(u.clone());
                }
            }
            out
        } else {
            stored
        }
    };
    let secret_expires_at: Option<i64> = if supports_secret {
        Some(match client.attribute("client.secret.expiration.time") {
            None => 0,
            Some(v) => v
                .parse::<i32>()
                .map(i64::from)
                .map_err(|_| Fail::Server(format!("For input string: \"{v}\"")))?,
        })
    } else {
        None
    };
    let jwks = if attr_true("use.jwks.string", false) {
        match attr("jwks.string") {
            Some(s) => Some(
                serde_json::from_str::<Value>(&s)
                    .map_err(|_| Fail::Server("Illegal jwks format".into()))?
                    .to_string(),
            ),
            None => None,
        }
    } else {
        None
    };
    // `PairwiseSubMapperUtils.getPairwiseSubMappers`: pairwise subjects, the sector identifier of the first.
    let pairwise: Vec<&crate::realm::model::ProtocolMapper> = client
        .mappers
        .iter()
        .filter(|m| m.mapper.ends_with(PAIRWISE_SUFFIX))
        .collect();
    let subject_type = if pairwise.is_empty() {
        "public"
    } else {
        "pairwise"
    };
    let sector_identifier_uri = pairwise
        .first()
        .and_then(|m| m.config(SECTOR_IDENTIFIER_URI))
        .map(str::to_owned);
    let s = |v: Option<String>| v.map(|v| json_string(&v));
    let acr = multivalued(client, "default.acr.values");
    let fields: Vec<(&str, Option<String>)> = vec![
        ("redirect_uris", Some(list(&client.redirect_uris))),
        ("token_endpoint_auth_method", method.map(json_string)),
        (
            "token_endpoint_auth_signing_alg",
            s(attr("token.endpoint.auth.signing.alg")),
        ),
        ("grant_types", Some(list(&grant_types))),
        ("response_types", Some(list(&response_types))),
        ("client_id", Some(json_string(&client.client_id))),
        (
            "client_secret",
            if supports_secret {
                extra.secret.map(json_string)
            } else {
                None
            },
        ),
        ("client_name", s(col("name").as_str().map(str::to_owned))),
        ("client_uri", s(col("base_url").as_str().map(str::to_owned))),
        ("scope", Some(json_string(&scope.join(" ")))),
        (
            "jwks_uri",
            if attr_true("use.jwks.url", false) {
                s(attr("jwks.url"))
            } else {
                None
            },
        ),
        ("jwks", jwks),
        ("sector_identifier_uri", s(sector_identifier_uri)),
        ("subject_type", Some(json_string(subject_type))),
        (
            "id_token_signed_response_alg",
            s(attr("id.token.signed.response.alg").or(default_alg)),
        ),
        (
            "id_token_encrypted_response_alg",
            s(attr("id.token.encrypted.response.alg")),
        ),
        (
            "id_token_encrypted_response_enc",
            s(attr("id.token.encrypted.response.enc")),
        ),
        (
            "userinfo_signed_response_alg",
            s(attr("user.info.response.signature.alg")),
        ),
        (
            "userinfo_encrypted_response_alg",
            s(attr("user.info.encrypted.response.alg")),
        ),
        (
            "userinfo_encrypted_response_enc",
            s(attr("user.info.encrypted.response.enc")),
        ),
        (
            "request_object_signing_alg",
            s(attr("request.object.signature.alg")),
        ),
        (
            "request_object_encryption_alg",
            s(attr("request.object.encryption.alg")),
        ),
        (
            "request_object_encryption_enc",
            s(attr("request.object.encryption.enc")),
        ),
        ("default_acr_values", (!acr.is_empty()).then(|| list(&acr))),
        (
            "request_uris",
            Some(list(&multivalued(client, "request.uris"))),
        ),
        (
            "tls_client_certificate_bound_access_tokens",
            Some(attr_true("tls.client.certificate.bound.access.tokens", false).to_string()),
        ),
        ("tls_client_auth_subject_dn", s(attr("x509.subjectdn"))),
        (
            "dpop_bound_access_tokens",
            Some(attr_true("dpop.bound.access.tokens", false).to_string()),
        ),
        ("post_logout_redirect_uris", Some(list(&post_logout))),
        (
            "client_id_issued_at",
            extra.issued_at.map(|t| t.to_string()),
        ),
        (
            "client_secret_expires_at",
            secret_expires_at.map(|t| t.to_string()),
        ),
        (
            "registration_client_uri",
            Some(json_string(&registration_client_uri(cx, &client.client_id))),
        ),
        (
            "registration_access_token",
            extra.registration_access_token.map(json_string),
        ),
        ("backchannel_logout_uri", s(attr("backchannel.logout.url"))),
        // `setBackchannelLogoutSessionRequired` is called twice, the second time with the revoke flag.
        (
            "backchannel_logout_session_required",
            Some(attr_true("backchannel.logout.revoke.offline.tokens", false).to_string()),
        ),
        (
            "backchannel_token_delivery_mode",
            s(attr("ciba.backchannel.token.delivery.mode").filter(|v| !v.trim().is_empty())),
        ),
        (
            "backchannel_client_notification_endpoint",
            s(attr("ciba.backchannel.client.notification.endpoint")
                .filter(|v| !v.trim().is_empty())),
        ),
        (
            "backchannel_authentication_request_signing_alg",
            s(attr("ciba.backchannel.auth.request.signing.alg").filter(|v| !v.trim().is_empty())),
        ),
        (
            "authorization_signed_response_alg",
            s(attr("authorization.signed.response.alg")),
        ),
        (
            "authorization_encrypted_response_alg",
            s(attr("authorization.encrypted.response.alg")),
        ),
        (
            "authorization_encrypted_response_enc",
            s(attr("authorization.encrypted.response.enc")),
        ),
        (
            "require_pushed_authorization_requests",
            Some(attr_true("require.pushed.authorization.requests", false).to_string()),
        ),
        (
            "frontchannel_logout_uri",
            s(attr("frontchannel.logout.url")),
        ),
        (
            "frontchannel_logout_session_required",
            Some(attr_true("frontchannel.logout.session.required", true).to_string()),
        ),
    ];
    let parts: Vec<String> = fields
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| format!("{}:{v}", json_string(k))))
        .collect();
    Ok(format!("{{{}}}", parts.join(",")))
}

/// `POST`: `createOIDC`.
async fn create(cx: &mut Cx<'_>) -> Result<Response, Fail> {
    let oidc = bind(cx)?;
    if field(&oidc, "client_id").is_some() {
        return Err(Fail::error(
            400,
            INVALID_CLIENT_METADATA,
            "Client Identifier included",
        ));
    }
    let mut rep = internal(&oidc)?;
    let mut after = pairwise_after(&oidc);
    let registered = super::create(cx, &mut rep, Some(&mut after), Some(&oidc)).await?;
    let origin = cx.cors_origin()?;
    super::commit(registered.writes).await?;
    cx.event.client(Some(&registered.client_id)).success();
    let (realm, client) = super::reloaded(cx.realm, &registered.client_id)?;
    let body = to_external(
        cx,
        &realm,
        &client,
        External {
            secret: client.secret.as_deref(),
            registration_access_token: Some(&registered.registration_access_token),
            issued_at: Some(crate::clock::current_time()),
            authorization: super::has_authorization(&client).await?,
        },
    )?;
    let uri = registration_client_uri(cx, &client.client_id);
    Ok(super::json_answer(
        cx.realm,
        201,
        origin.as_deref(),
        body,
        &[("Location", uri)],
    ))
}

/// `GET {clientId}`: `getOIDC`.
async fn get(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    let client = cx.realm.client_by_client_id(client_id).cloned();
    cx.event.event("CLIENT_INFO");
    cx.require_view(client.as_ref()).await?;
    let Some(client) = client else {
        return Err(Fail::Server("client is null".into()));
    };
    let token = cx.view_token()?;
    cx.event.client(Some(&client.client_id)).success();
    let secret = if client.bearer_only || client.public_client {
        None
    } else {
        client.secret.clone()
    };
    let body = to_external(
        cx,
        cx.realm,
        &client,
        External {
            secret: secret.as_deref(),
            registration_access_token: token.as_deref(),
            issued_at: None,
            authorization: super::has_authorization(&client).await?,
        },
    )?;
    let origin = cx.cors_origin()?;
    Ok(super::json_answer(
        cx.realm,
        200,
        origin.as_deref(),
        body,
        &[],
    ))
}

/// `PUT {clientId}`: `updateOIDC`.
async fn update(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    let oidc = bind(cx)?;
    let mut rep = internal(&oidc)?;
    if field(&oidc, "scope").is_some() {
        // `realm.getClientById(clientOIDC.getClientId())`: looked up by id with the body's client id.
        let id = text(field(&oidc, "client_id")).unwrap_or_default();
        let Some(old) = cx.realm.client_by_id(&id) else {
            return Err(Fail::Server("Cannot invoke \"org.keycloak.models.ClientModel.getClientScopes(boolean)\" because \"oldClient\" is null".into()));
        };
        let defaults: Vec<String> = crate::admin::clients::attached_scopes(cx.realm, old, true)
            .into_iter()
            .map(|(_, n)| n.to_owned())
            .collect();
        rep["defaultClientScopes"] = json!(defaults);
    }
    let mut after = pairwise_after(&oidc);
    let (writes, token, shown) =
        super::update(cx, client_id, &mut rep, Some(&mut after), Some(&oidc)).await?;
    let origin = cx.cors_origin()?;
    super::commit_update(cx.realm, writes).await?;
    let (realm, mut client) = super::reloaded(cx.realm, client_id)?;
    shown.apply(&mut client);
    cx.event.client(Some(&client.client_id)).success();
    let body = to_external(
        cx,
        &realm,
        &client,
        External {
            secret: client.secret.as_deref(),
            registration_access_token: token.as_deref(),
            issued_at: None,
            authorization: super::has_authorization(&client).await?,
        },
    )?;
    Ok(super::json_answer(
        cx.realm,
        200,
        origin.as_deref(),
        body,
        &[],
    ))
}

/// `DELETE {clientId}`: `deleteOIDC`.
async fn delete(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    let writes = super::delete(cx, client_id).await?;
    let origin = cx.cors_origin()?;
    super::commit(writes).await?;
    cx.event.success();
    Ok(super::no_content(cx.request, cx.realm, origin.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_types_parse_as_keycloak() {
        assert_eq!(
            parse_response_types(&["code id_token".into()]).unwrap(),
            vec!["code", "id_token"]
        );
        assert!(parse_response_types(&["none code".into()]).is_err());
        assert!(parse_response_types(&["".into()]).is_err());
        assert!(parse_response_types(&[]).unwrap().is_empty());
    }

    #[test]
    fn internal_representation_of_minimal_metadata() {
        let rep = to_internal(&json!({"client_name": "c1"})).unwrap();
        assert_eq!(rep["name"], "c1");
        assert_eq!(rep["standardFlowEnabled"], true);
        assert_eq!(rep["implicitFlowEnabled"], false);
        assert_eq!(rep["directAccessGrantsEnabled"], false);
        assert_eq!(rep["publicClient"], false);
        assert_eq!(rep["clientAuthenticatorType"], "client-secret");
        assert_eq!(rep["frontchannelLogout"], false);
        assert_eq!(
            rep["attributes"]["backchannel.logout.session.required"],
            "true"
        );
        assert_eq!(
            rep["attributes"]["frontchannel.logout.session.required"],
            "false"
        );
        // Nulls set before the attribute map exists are dropped; later ones are kept.
        assert!(
            rep["attributes"]
                .get("id.token.signed.response.alg")
                .is_none()
        );
        assert!(rep["attributes"]["frontchannel.logout.url"].is_null());
        assert!(rep.get("serviceAccountsEnabled").is_none());
        assert_eq!(
            to_internal(&json!({"token_endpoint_auth_method": "x"})).unwrap_err(),
            "Not found clientAuthenticator for requested token_endpoint_auth_method"
        );
        let grants =
            to_internal(&json!({"grant_types": ["client_credentials", "password"]})).unwrap();
        assert_eq!(grants["serviceAccountsEnabled"], true);
        assert_eq!(grants["directAccessGrantsEnabled"], true);
        assert_eq!(grants["standardFlowEnabled"], false);
        assert_eq!(grants["attributes"]["use.refresh.tokens"], "false");
    }
}
