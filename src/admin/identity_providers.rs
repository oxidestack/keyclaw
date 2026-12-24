//! `IdentityProvidersResource` and `IdentityProviderResource` (`/admin/realms/{realm}/identity-provider/...`):
//! provider factories, instance list / create / read / update / delete, the instance's mappers and mapper types, and
//! `reload-keys`, over the `IDENTITY_PROVIDER*` and `IDP_MAPPER_CONFIG` rows, with admin events.
//!
//! Every factory the product ships is modelled (config classes in [`crate::realm::idps::Kind`]); factory
//! descriptions and mapper types are the oracle's answers (`golden/idp_providers.txt`, `golden/idp_mapper_types.txt`).

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::realms::query_param;
use super::users::server_error;
use super::{NOT_FOUND, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{BindError, Class, Json, Shape};
use crate::realm::Realm;
use crate::realm::idps::{self, IdentityProvider, IdpMapper, Invalid, Kind};
use crate::store::Write;

/// `IdentityProviderRepresentation` as Jackson binds it.
pub(crate) static IDP_REP: Class = Class {
    name: "IdentityProviderRepresentation",
    properties: &[
        ("alias", Shape::Str),
        ("displayName", Shape::Str),
        ("internalId", Shape::Str),
        ("providerId", Shape::Str),
        ("enabled", Shape::Bool),
        ("updateProfileFirstLoginMode", Shape::Str),
        ("updateProfileFirstLogin", Shape::Bool),
        ("trustEmail", Shape::Bool),
        ("storeToken", Shape::Bool),
        ("addReadTokenRoleOnCreate", Shape::Bool),
        ("authenticateByDefault", Shape::Bool),
        ("linkOnly", Shape::Bool),
        ("hideOnLogin", Shape::Bool),
        ("firstBrokerLoginFlowAlias", Shape::Str),
        ("postBrokerLoginFlowAlias", Shape::Str),
        ("organizationId", Shape::Str),
        ("config", Shape::Map(&Shape::Str)),
        ("types", Shape::List(&Shape::Str)),
    ],
};

/// `IdentityProviderMapperRepresentation`.
pub(crate) static MAPPER_REP: Class = Class {
    name: "IdentityProviderMapperRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("identityProviderAlias", Shape::Str),
        ("identityProviderMapper", Shape::Str),
        ("config", Shape::Map(&Shape::Str)),
    ],
};

/// `ModelDuplicateException` raised at commit (a `NOT NULL` or primary key violation): `KeycloakErrorHandler`.
const CONFLICT: &str = r#"{"error":"conflict","error_description":"Duplicate resource error"}"#;

/// Everything under `/admin/realms/{realm}/identity-provider`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = rest
        .split('/')
        .map(crate::realm::http::percent_decode)
        .collect();
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    match (segs.as_slice(), method) {
        (["providers", id], "GET") => {
            if let Err(r) = p.require(p.can_view_identity_providers()) {
                return r;
            }
            provider_factory(target, id)
        }
        (["instances"], "GET") => {
            if let Err(r) = p.require(p.can_view_identity_providers()) {
                return r;
            }
            list(request, target).await
        }
        (["instances"], "POST") => create(request, auth, target).await,
        (["import-config"], "POST") => import_config(request, auth, target).await,
        (["upload-certificate"], "POST") => {
            if let Err(r) = p.require(p.can_manage_identity_providers()) {
                return r;
            }
            upload_certificate(request, target).await
        }
        (["instances", key, tail @ ..], _) => {
            // `getIdentityProvider(alias)`: the sub-resource locator checks view rights first.
            if let Err(r) = p.require(p.can_view_identity_providers()) {
                return r;
            }
            let idp = target.identity_provider_by_id_or_alias(key).cloned();
            instance(request, auth, target, idp, tail, method).await
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `POST upload-certificate`: `IdentityProvidersResource.uploadCertificate`, which is
/// `CertificateInfoHelper.getCertificateFromRequest` without storing anything (no admin event). A key set or public
/// key is answered as read; a certificate (PEM or from a key store) gains its `publicKey` (`PemUtils.encodeKey`, the
/// base64 `SubjectPublicKeyInfo`); nothing usable is 400 `certificate-not-found`, and so is the key set's
/// `IllegalStateException`. Not `@NoCache`.
async fn upload_certificate(request: &Request, target: &Realm) -> Response {
    use super::client_certificates::{self as cc, JwksFailure};
    use crate::crypto::jwk::KeySetError;
    let Some(parts) = cc::form_parts(request).await else {
        return cc::plain(target, 400, "keystoreFormat cannot be null");
    };
    let first = |name: &str| {
        parts
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    };
    let Some(format) = first("keystoreFormat").map(|f| String::from_utf8_lossy(f).into_owned())
    else {
        return cc::plain(target, 400, "keystoreFormat cannot be null");
    };
    let Some(file) = first("file") else {
        return cc::plain(target, 400, "file cannot be empty");
    };
    let text = String::from_utf8_lossy(file).into_owned();
    // `KeycloakModelUtils.getCertificate(pem).getPublicKey()`: a certificate that does not decode (or nothing at all) is
    // an uncaught server error.
    let with_public_key =
        |private_key: Option<&str>, certificate: &str| match crate::crypto::b64_decode(
            &cc::mime_base64(certificate),
        )
        .and_then(|der| crate::crypto::der::certificate_spki(&der))
        {
            Some(spki) => super::entity_with(
                Some(target),
                super::clients::certificate_rep(
                    private_key,
                    Some(&crate::crypto::b64(&spki)),
                    Some(certificate),
                    None,
                ),
                false,
            ),
            None => cc::uncaught_certificate_pem(),
        };
    match format.as_str() {
        cc::CERTIFICATE_PEM => with_public_key(None, &cc::remove_begin_end(&text)),
        cc::PUBLIC_KEY_PEM => {
            if crate::crypto::b64_decode(&cc::mime_base64(&cc::remove_begin_end(&text)))
                .is_none_or(|der| !cc::is_spki(&der))
            {
                return cc::uncaught_public_key_pem();
            }
            super::entity_with(
                Some(target),
                super::clients::certificate_rep(None, Some(&text), None, None),
                false,
            )
        }
        cc::JSON_WEB_KEY_SET => match cc::sig_certificate(&text) {
            Ok((public_key, kid)) => super::entity_with(
                Some(target),
                cc::jwks_rep(&public_key, kid.as_deref(), &text),
                false,
            ),
            // A null key is a NullPointerException, not an IllegalStateException.
            Err(JwksFailure::KeySet(KeySetError::NullKey)) => cc::uncaught_null_jwk(),
            Err(JwksFailure::KeySet(_)) => cc::bad_request(
                target,
                "certificate-not-found",
                "Certificate or key error loding from uploaded file",
            ),
            Err(JwksFailure::Key(e)) => cc::key_failure(None, &e),
        },
        other => {
            let Some(alias) = first("keyAlias").map(|a| String::from_utf8_lossy(a).into_owned())
            else {
                // `uploadForm.getFirst("keyAlias").asString()`: a NullPointerException.
                return cc::uncaught_missing_key_alias();
            };
            let key_password =
                first("keyPassword").map(|a| String::from_utf8_lossy(a).into_owned());
            let store_password = first("storePassword")
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .unwrap_or_default();
            match cc::load_keystore(
                other,
                file,
                &alias,
                key_password.as_deref(),
                &store_password,
            ) {
                Ok((private_key, _, Some(certificate))) => {
                    with_public_key(private_key.as_deref(), &certificate)
                }
                Ok(_) => cc::bad_request(
                    target,
                    "certificate-not-found",
                    "Invalid certificate/key in file",
                ),
                // `logger.error("Error loading keystore", e)`: the exception, not the answer (oracle).
                Err(f) => {
                    super::log_error_in(
                        super::CERTIFICATE_INFO_HELPER,
                        &super::with_exception("Error loading keystore", &f.exception),
                    );
                    cc::plain(target, 400, &f.message)
                }
            }
        }
    }
}

fn not_found(target: &Realm) -> Response {
    error(Some(target), 404, NOT_FOUND)
}

fn model_not_found(target: &Realm) -> Response {
    error(Some(target), 404, r#"{"error":"Model not found"}"#)
}

/// `IdentityProviderResource`'s methods.
async fn instance(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    idp: Option<IdentityProvider>,
    tail: &[&str],
    method: &str,
) -> Response {
    let p = auth.on(target);
    let view = || p.require(p.can_view_identity_providers());
    let manage = || p.require(p.can_manage_identity_providers());
    match (tail, method) {
        ([], "GET") => {
            let Some(idp) = idp else {
                return not_found(target);
            };
            match idps::representation(&idp, &|id| target.rows.flow_aliases.get(id).cloned()) {
                Ok(body) => entity(Some(target), body),
                Err(m) => server_error(&m),
            }
        }
        ([], "PUT") => {
            let rep = match bind(request, &IDP_REP) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    return super::uncaught_null(
                        None,
                        "org.keycloak.representations.idm.IdentityProviderRepresentation.getInternalId()",
                        "providerRep",
                    );
                }
                Err(r) => return r,
            };
            if let Err(r) = manage() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            update(request, auth, target, idp, &rep).await
        }
        ([], "DELETE") => {
            if let Err(r) = manage() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            delete(request, auth, target, &idp).await
        }
        (["export"], "GET") => {
            if let Err(r) = view() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            export(request, target, &idp)
        }
        (["mapper-types"], "GET") => {
            if let Err(r) = view() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            match mapper_types(&idp.provider_id) {
                Some(body) => entity(Some(target), body),
                None => {
                    super::warn(&format!(
                        "keyclaw does not list the mapper types of {} identity providers yet",
                        idp.provider_id
                    ));
                    error(None, 500, SERVER_ERROR)
                }
            }
        }
        (["mappers"], "GET") => {
            if let Err(r) = view() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            let items: Vec<String> = target
                .idp_mappers
                .iter()
                .filter(|m| m.idp_alias.is_some() && m.idp_alias == idp.alias)
                .map(idps::mapper_representation)
                .collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        (["mappers"], "POST") => {
            let rep = match bind(request, &MAPPER_REP) {
                Ok(Some(r)) => r,
                Ok(None) => return null_mapper(),
                Err(r) => return r,
            };
            if let Err(r) = manage() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            add_mapper(request, auth, target, &idp, &rep).await
        }
        (["mappers", id], "GET") => {
            if let Err(r) = view() {
                return r;
            }
            if idp.is_none() {
                return not_found(target);
            }
            match target.idp_mappers.iter().find(|m| m.id == *id) {
                Some(m) => entity(Some(target), idps::mapper_representation(m)),
                None => model_not_found(target),
            }
        }
        (["mappers", id], "PUT") => {
            let rep = match bind(request, &MAPPER_REP) {
                Ok(Some(r)) => r,
                Ok(None) => return null_mapper(),
                Err(r) => return r,
            };
            if let Err(r) = manage() {
                return r;
            }
            if idp.is_none() {
                return not_found(target);
            }
            if !target.idp_mappers.iter().any(|m| m.id == *id) {
                return model_not_found(target);
            }
            update_mapper(request, auth, target, &rep).await
        }
        (["mappers", id], "DELETE") => {
            if let Err(r) = manage() {
                return r;
            }
            if idp.is_none() {
                return not_found(target);
            }
            let Some(m) = target.idp_mappers.iter().find(|m| m.id == *id) else {
                return model_not_found(target);
            };
            let writes = vec![
                Write::Delete {
                    table: "idp_mapper_config",
                    key: vec![("idp_mapper_id", json!(m.id))],
                },
                Write::Delete {
                    table: "identity_provider_mapper",
                    key: vec![("id", json!(m.id))],
                },
            ];
            let ev = event(
                request,
                auth,
                target,
                "IDENTITY_PROVIDER_MAPPER",
                Operation::Delete,
                &relative_path(request, target),
            );
            if let Err(r) = commit(target, writes, Some(&ev)).await {
                return r;
            }
            super::no_content_with(request, Some(target), true)
        }
        (["reload-keys"], "GET") => {
            if let Err(r) = manage() {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            let reloaded = crate::oidc::federated::reload_keys(target, &idp).await;
            entity(Some(target), reloaded.to_string())
        }
        // `getManagementPermissions` / `setManagementPermissionsEnabled`: the body bound, the feature required, the
        // view (GET) or manage (PUT) check, then a bare `NotFoundException` for an unknown alias.
        (["management", "permissions"], "GET" | "PUT") => {
            use super::roles::{
                ManagementRequest, bind_management, management_answer, require_management_feature,
            };
            let req = match bind_management(request, method) {
                Ok(r) => r,
                Err(r) => return r,
            };
            if let Err(r) = require_management_feature(target) {
                return r;
            }
            let allowed = match req {
                ManagementRequest::Get => view(),
                ManagementRequest::Put(_) => manage(),
            };
            if let Err(r) = allowed {
                return r;
            }
            let Some(idp) = idp else {
                return not_found(target);
            };
            management_answer(
                target,
                crate::authz::admin_permissions_v1::Object::IdentityProvider(&idp.internal_id),
                req,
            )
            .await
        }
        (["management", "permissions"], _) => {
            if matches!(method, "DELETE" | "POST") {
                not_found(target)
            } else {
                error(Some(target), 405, super::METHOD_NOT_ALLOWED)
            }
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// A bound body; `Ok(None)` for an empty or `null` body.
fn bind(request: &Request, class: &'static Class) -> Result<Option<Json>, Response> {
    match crate::json::bind(&request.body, class) {
        Ok(root) => Ok(Some(root)),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, name)) => {
            // A numeric `config`: the setter's `Map.getClass()` on a null map is logged before the 400 (oracle probe,
            // wave 119; other scalar kinds are not probed).
            if matches!(e, BindError::Mapping)
                && std::ptr::eq(class, &IDP_REP)
                && serde_json::from_slice::<serde_json::Value>(&request.body)
                    .is_ok_and(|v| v.get("config").is_some_and(|c| c.is_number()))
            {
                super::log_uncaught(
                    "java.lang.NullPointerException: Cannot invoke \"java.util.Map.getClass()\" because \"m\" is null",
                );
            }
            Err(e.response(name))
        }
    }
}

fn member<'a>(rep: &'a Json, name: &str) -> Option<&'a Json> {
    rep.members()?
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// A scalar member as Jackson's `String`.
fn text(rep: &Json, name: &str) -> Option<String> {
    match member(rep, name)? {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A scalar member as Jackson's `Boolean` (an empty string is null).
fn boolean(rep: &Json, name: &str) -> Option<bool> {
    match member(rep, name)? {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => Some(n != "0"),
        Json::String(s) => match s.trim() {
            "" => None,
            t => Some(t.eq_ignore_ascii_case("true")),
        },
        _ => None,
    }
}

/// The representation's `config` in document order (a repeated key keeps its last value); `None` for `null`.
fn config(rep: &Json) -> Option<Vec<(String, Option<String>)>> {
    match member(rep, "config") {
        None => Some(Vec::new()),
        Some(Json::Null) => None,
        Some(Json::Object(members)) => {
            let mut out: Vec<(String, Option<String>)> = Vec::new();
            for (k, v) in members {
                let v = match v {
                    Json::Null => None,
                    Json::String(s) => Some(s.clone()),
                    other => Some(other.to_text()),
                };
                match out.iter_mut().find(|(n, _)| n == k) {
                    Some((_, slot)) => *slot = v,
                    None => out.push((k.clone(), v)),
                }
            }
            Some(out)
        }
        Some(_) => Some(Vec::new()),
    }
}

/// The bound representation as the `serde_json` value [`idps::to_model`] reads (config in document order).
fn as_value(rep: &Json, config: &[(String, Option<String>)]) -> Value {
    let mut v = rep.value();
    if let Some(o) = v.as_object_mut() {
        // `setUpdateProfileFirstLogin` only feeds the deprecated mode; nothing in the model.
        let mut c = serde_json::Map::new();
        for (k, val) in config {
            c.insert(k.clone(), val.clone().map_or(Value::Null, Value::String));
        }
        o.insert("config".into(), Value::Object(c));
    }
    v
}

fn str_member(name: &str, v: Option<String>) -> Option<String> {
    v.map(|v| format!("\"{name}\":{}", json_string(&v)))
}

fn bool_member(name: &str, v: Option<bool>) -> Option<String> {
    v.map(|v| format!("\"{name}\":{v}"))
}

/// The request's `IdentityProviderRepresentation` as the admin event writes it: Jackson's field order, the model's
/// `internalId` and `hideOnLogin`, the config the request sent less the legacy `hideOnLoginPage` entry, stripped.
fn event_representation(
    rep: &Json,
    config: &[(String, Option<String>)],
    model: &IdentityProvider,
) -> String {
    let mode = match member(rep, "updateProfileFirstLoginMode") {
        Some(_) => text(rep, "updateProfileFirstLoginMode"),
        None => {
            boolean(rep, "updateProfileFirstLogin").map(|b| if b { "on" } else { "off" }.to_owned())
        }
    };
    let config: Vec<(String, Option<String>)> = config
        .iter()
        .filter(|(k, _)| k != "hideOnLoginPage")
        .cloned()
        .collect();
    let types = match member(rep, "types") {
        Some(Json::Array(items)) => Some(format!(
            "\"types\":[{}]",
            items
                .iter()
                .map(|i| match i {
                    Json::Null => "null".to_owned(),
                    Json::String(s) => json_string(s),
                    other => json_string(&other.to_text()),
                })
                .collect::<Vec<_>>()
                .join(",")
        )),
        _ => None,
    };
    let parts: Vec<String> = [
        str_member("alias", text(rep, "alias")),
        str_member("displayName", text(rep, "displayName")),
        str_member("internalId", Some(model.internal_id.clone())),
        str_member("providerId", text(rep, "providerId")),
        Some(format!("\"enabled\":{}", model.enabled)),
        str_member("updateProfileFirstLoginMode", mode),
        bool_member("trustEmail", boolean(rep, "trustEmail")),
        bool_member("storeToken", boolean(rep, "storeToken")),
        bool_member(
            "addReadTokenRoleOnCreate",
            boolean(rep, "addReadTokenRoleOnCreate"),
        ),
        bool_member(
            "authenticateByDefault",
            boolean(rep, "authenticateByDefault"),
        ),
        bool_member("linkOnly", boolean(rep, "linkOnly")),
        bool_member("hideOnLogin", model.hide_on_login()),
        str_member(
            "firstBrokerLoginFlowAlias",
            text(rep, "firstBrokerLoginFlowAlias"),
        ),
        str_member(
            "postBrokerLoginFlowAlias",
            text(rep, "postBrokerLoginFlowAlias"),
        ),
        // `updateOrganizationBroker` set the representation's organization to the model's.
        str_member("organizationId", model.organization_id.clone()),
        Some(format!(
            "\"config\":{}",
            idps::config_json(&idps::strip_config(&config))
        )),
        types,
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

/// `RepresentationToModel.updateOrganizationBroker` (organization feature on), run inside `toModel` once the provider
/// id is known: the organization is the existing broker's (by the representation's alias, else its internal id), or
/// for a new one the representation's `organizationId` or its `kc.org` config entry (removed). It must exist, and so
/// must a requested one (400 "Organization associated with broker does not exist"; another realm's is the
/// `ModelException` 500); a blank `kc.org.domain` is dropped and any other must be `ANY` or one of the organization's
/// domains. Answers the organization id the model gets: the link never moves through this path.
async fn organization_broker(
    target: &Realm,
    rep: &Json,
    config: &mut Vec<(String, Option<String>)>,
    existing: Option<&IdentityProvider>,
) -> Result<Option<String>, Response> {
    let requested = text(rep, "organizationId");
    let provider_known = text(rep, "providerId").is_some_and(|p| idps::known_provider(&p));
    if !crate::realm::features::enabled("organization") || !provider_known {
        return Ok(requested);
    }
    let requested = match requested {
        Some(r) => Some(r),
        None => match config.iter().position(|(k, _)| k == "kc.org") {
            Some(i) => config.remove(i).1,
            None => None,
        },
    };
    let organization = match existing {
        Some(e) => e.organization_id.clone(),
        None => requested.clone(),
    };
    let Some(organization) = organization else {
        return Ok(text(rep, "organizationId"));
    };
    let missing = || {
        error_message_in(
            Some(target),
            400,
            "Organization associated with broker does not exist",
        )
    };
    let lookup = |id: String| async move {
        match super::organizations::broker_organization_domains(target, &id).await {
            Ok(d) => Ok(d),
            Err(m) => {
                super::log_uncaught(&m);
                Err(error(None, 500, SERVER_ERROR))
            }
        }
    };
    let Some(domains) = lookup(organization.clone()).await? else {
        return Err(missing());
    };
    if let Some(r) = requested
        && lookup(r).await?.is_none()
    {
        return Err(missing());
    }
    let domain = config.iter().position(|(k, _)| k == "kc.org.domain");
    if let Some(i) = domain {
        match config[i].1.as_deref() {
            None => {
                config.remove(i);
            }
            Some(d) if d.trim().is_empty() => {
                config.remove(i);
            }
            Some(d) if d != "ANY" && !domains.iter().any(|n| n == d) => {
                return Err(error_message_in(
                    Some(target),
                    400,
                    "Domain does not match any domain from the organization",
                ));
            }
            Some(_) => {}
        }
    }
    Ok(Some(organization))
}

/// `ReservedCharValidator.validateNoSpace`: a WARN and 400 `{"error": message}`.
fn reserved_chars(target: &Realm, alias: Option<&str>) -> Result<(), Response> {
    let Some(alias) = alias else { return Ok(()) };
    let message = if alias.chars().any(char::is_whitespace) {
        "Empty Space not allowed.".to_owned()
    } else if let Some(c) = alias.chars().find(|c| ":/?#@!$&()*+,;=[]\\".contains(*c)) {
        format!("Character '{c}' not allowed.")
    } else {
        return Ok(());
    };
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.utils.ReservedCharValidator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &message,
    });
    Err(error(
        Some(target),
        400,
        format!(r#"{{"error":{}}}"#, json_string(&message)),
    ))
}

/// A `toModel` failure as the admin resource answers it.
fn refused(target: &Realm, e: Invalid) -> Response {
    match e {
        Invalid::Argument(m) => error_message_in(Some(target), 400, &m),
        Invalid::Model(m) => {
            super::log_uncaught(&m);
            error(None, 500, SERVER_ERROR)
        }
    }
}

fn flow_lookup(target: &Realm) -> impl Fn(&str) -> Option<String> + '_ {
    |alias: &str| {
        target
            .rows
            .flow_aliases
            .iter()
            .find(|(_, a)| a.as_str() == alias)
            .map(|(id, _)| id.clone())
    }
}

fn ssl_required(target: &Realm) -> String {
    target
        .column_str("ssl_required")
        .unwrap_or("external")
        .to_owned()
}

/// The inserts of an identity provider and its configuration.
fn insert_writes(model: &IdentityProvider, realm_id: &str) -> Vec<Write> {
    let (row, config) = idps::rows(model, realm_id);
    let mut writes = vec![Write::Insert {
        table: "identity_provider",
        values: row,
    }];
    writes.extend(config.into_iter().map(|values| Write::Insert {
        table: "identity_provider_config",
        values,
    }));
    writes
}

/// `rep.getId()` of a JSON `null` mapper (`addMapper`, `update`).
fn null_mapper() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.idm.IdentityProviderMapperRepresentation.getId()",
        "rep",
    )
}

/// `POST instances`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let rep = match bind(request, &IDP_REP) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.IdentityProviderRepresentation.getAlias()",
                "representation",
            );
        }
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_identity_providers()) {
        return r;
    }
    if let Err(r) = reserved_chars(target, text(&rep, "alias").as_deref()) {
        return r;
    }
    let Some(mut config) = config(&rep) else {
        return error(None, 500, SERVER_ERROR);
    };
    let existing = text(&rep, "alias")
        .and_then(|a| target.identity_provider(&a))
        .or_else(|| {
            text(&rep, "internalId").and_then(|id| {
                target
                    .identity_providers
                    .iter()
                    .find(|i| i.internal_id == id)
            })
        });
    let organization = match organization_broker(target, &rep, &mut config, existing).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut value = as_value(&rep, &config);
    value["organizationId"] = organization.map_or(Value::Null, Value::String);
    let lookup = flow_lookup(target);
    let mut model = match idps::to_model(&value, &lookup, &ssl_required(target)) {
        Ok(m) => m,
        Err(e) => return refused(target, e),
    };
    if model.internal_id.is_empty() {
        model.internal_id = crate::crypto::uuid_v4();
    }
    let duplicate = target.identity_providers.iter().any(|i| {
        i.internal_id == model.internal_id || (model.alias.is_some() && i.alias == model.alias)
    });
    if duplicate {
        if let Some(alias) = &model.alias
            && !target
                .identity_providers
                .iter()
                .any(|i| i.internal_id == model.internal_id)
        {
            // The unique key (`PROVIDER_ALIAS`, `REALM_ID`) fails at the flush of the new provider's insert.
            crate::storage::h2::flush_violation(
                crate::storage::h2::statements::IDENTITY_PROVIDER_INSERT,
                vec![
                    ("provider_alias", json!(alias)),
                    ("realm_id", json!(target.id)),
                ],
                Vec::new(),
            )
            .await;
        }
        let alias = model.alias.as_deref().unwrap_or("null");
        return error_message_in(
            Some(target),
            409,
            &format!("Identity Provider {alias} already exists"),
        );
    }
    if let Err(r) = caught_uri_failure(request, target) {
        return r;
    }
    // `Response.created(uri.path(alias))` throws for a null alias: the transaction rolls back.
    let Some(alias) = model.alias.clone() else {
        return error_message_in(Some(target), 400, "path is null");
    };
    let path = format!("{}/{}", relative_path(request, target), alias);
    let ev = event(
        request,
        auth,
        target,
        "IDENTITY_PROVIDER",
        Operation::Create,
        &path,
    )
    .representation(event_representation(&rep, &config, &model));
    if let Err(r) = commit(target, insert_writes(&model, &target.id), Some(&ev)).await {
        return r;
    }
    // `getAbsolutePathBuilder().path(alias)` (`IdentityProvidersResource.java:284`): the request URL.
    let location = super::location::below(request, &crate::realm::http::path_segment(&alias));
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `PUT instances/{alias}` (`updateIdpFromRep`): the request becomes a model under the stored internal id; a masked
/// `clientSecret` keeps the stored one; an alias change moves the users' federated identities.
/// The event's `session.getContext().getUri()` inside `create`'s and `update`'s `catch (IllegalArgumentException)`: a
/// realm `frontendUrl` that does not build is a 400 with the exception's message, rolled back (oracle); any other
/// failure stays uncaught.
fn caught_uri_failure(request: &Request, target: &Realm) -> Result<(), Response> {
    super::location::context_uri(request, target).map_err(|e| match e.illegal_argument() {
        Some(message) => error_message_in(Some(target), 400, &message),
        None => super::location::uncaught(&e),
    })
}

async fn update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    idp: IdentityProvider,
    rep: &Json,
) -> Response {
    let Some(mut config) = config(rep) else {
        return error(None, 500, SERVER_ERROR);
    };
    // `updateIdpFromRep`: the representation carries the stored internal id, so the broker itself is found when the
    // alias names no other one.
    let existing = text(rep, "alias")
        .and_then(|a| target.identity_provider(&a))
        .or(Some(&idp));
    let organization = match organization_broker(target, rep, &mut config, existing).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut value = as_value(rep, &config);
    value["internalId"] = json!(idp.internal_id);
    value["organizationId"] = organization.map_or(Value::Null, Value::String);
    let lookup = flow_lookup(target);
    let mut updated = match idps::to_model(&value, &lookup, &ssl_required(target)) {
        Ok(m) => m,
        Err(e) => return refused(target, e),
    };
    if updated.config("clientSecret") == Some(idps::SECRET_VALUE) {
        match idp.config("clientSecret") {
            Some(stored) => {
                let stored = stored.to_owned();
                if let Some(slot) = updated.config.iter_mut().find(|(k, _)| k == "clientSecret") {
                    slot.1 = stored;
                }
            }
            None => updated.config.retain(|(k, _)| k != "clientSecret"),
        }
    }
    if updated.alias.is_some()
        && target
            .identity_providers
            .iter()
            .any(|i| i.internal_id != idp.internal_id && i.alias == updated.alias)
    {
        crate::storage::h2::flush_violation(
            crate::storage::h2::statements::IDENTITY_PROVIDER_UPDATE,
            vec![("internal_id", json!(idp.internal_id))],
            vec![("provider_alias", json!(updated.alias))],
        )
        .await;
        let alias = updated.alias.as_deref().unwrap_or("null");
        return error_message_in(
            Some(target),
            409,
            &format!("Identity Provider {alias} already exists"),
        );
    }
    // `JpaIdentityProviderStorageProvider.update`: every column but the provider id (the model's `isHideOnLogin` is
    // the config class the request's provider id names); the config replaced.
    let (row, config_rows) = idps::rows(&updated, &target.id);
    let set: Vec<(&'static str, Value)> = row
        .into_iter()
        .filter(|(c, _)| !matches!(*c, "internal_id" | "provider_id" | "realm_id"))
        .collect();
    let mut writes = vec![
        Write::Delete {
            table: "identity_provider_config",
            key: vec![("identity_provider_id", json!(idp.internal_id))],
        },
        Write::Update {
            table: "identity_provider",
            key: vec![("internal_id", json!(idp.internal_id))],
            set,
        },
    ];
    writes.extend(config_rows.into_iter().map(|values| Write::Insert {
        table: "identity_provider_config",
        values,
    }));
    if updated.alias != idp.alias
        && let (Some(old), Some(new)) = (&idp.alias, &updated.alias)
    {
        writes.push(Write::Update {
            table: "federated_identity",
            key: vec![
                ("realm_id", json!(target.id)),
                ("identity_provider", json!(old)),
            ],
            set: vec![("identity_provider", json!(new))],
        });
    }
    if let Err(r) = caught_uri_failure(request, target) {
        return r;
    }
    let ev = event(
        request,
        auth,
        target,
        "IDENTITY_PROVIDER",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(event_representation(rep, &config, &updated));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    crate::oidc::federated::invalidate_keys(&target.id, &idp.internal_id);
    super::no_content_with(request, Some(target), true)
}

/// `DELETE instances/{alias}`: the users' links (`preRemove`), the provider, its config and its mappers.
async fn delete(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    idp: &IdentityProvider,
) -> Response {
    let mut writes = Vec::new();
    if let Some(alias) = &idp.alias {
        writes.push(Write::Delete {
            table: "federated_identity",
            key: vec![
                ("realm_id", json!(target.id)),
                ("identity_provider", json!(alias)),
            ],
        });
        // `JpaUserFederatedStorageProvider.preRemove(realm, provider)`: the links of storage users.
        writes.push(Write::Delete {
            table: "broker_link",
            key: vec![
                ("realm_id", json!(target.id)),
                ("identity_provider", json!(alias)),
            ],
        });
    }
    writes.push(Write::Delete {
        table: "identity_provider_config",
        key: vec![("identity_provider_id", json!(idp.internal_id))],
    });
    writes.push(Write::Delete {
        table: "identity_provider",
        key: vec![("internal_id", json!(idp.internal_id))],
    });
    let mappers: Vec<String> = target
        .idp_mappers
        .iter()
        .filter(|m| idp.alias.is_some() && m.idp_alias == idp.alias)
        .map(|m| m.id.clone())
        .collect();
    writes.push(Write::DeleteIn {
        table: "idp_mapper_config",
        column: "idp_mapper_id",
        values: mappers.clone(),
    });
    writes.push(Write::DeleteIn {
        table: "identity_provider_mapper",
        column: "id",
        values: mappers,
    });
    let ev = event(
        request,
        auth,
        target,
        "IDENTITY_PROVIDER",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    crate::oidc::federated::invalidate_keys(&target.id, &idp.internal_id);
    super::no_content_with(request, Some(target), true)
}

/// The request's mapper representation as the admin event writes it (no id unless sent; `config` always present).
fn mapper_event_representation(rep: &Json, config: &[(String, Option<String>)]) -> String {
    let parts: Vec<String> = [
        str_member("id", text(rep, "id")),
        str_member("name", text(rep, "name")),
        str_member("identityProviderAlias", text(rep, "identityProviderAlias")),
        str_member(
            "identityProviderMapper",
            text(rep, "identityProviderMapper"),
        ),
        Some(format!("\"config\":{}", idps::config_json(config))),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

fn mapper_model(rep: &Json, config: &[(String, Option<String>)]) -> IdpMapper {
    idps::mapper_to_model(&as_value(rep, config))
}

fn mapper_writes(m: &IdpMapper, realm_id: &str) -> Vec<Write> {
    let (row, config) = idps::mapper_rows(m, realm_id);
    let mut writes = vec![Write::Insert {
        table: "identity_provider_mapper",
        values: row,
    }];
    writes.extend(config.into_iter().map(|values| Write::Insert {
        table: "idp_mapper_config",
        values,
    }));
    writes
}

/// `POST instances/{alias}/mappers`.
async fn add_mapper(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    idp: &IdentityProvider,
    rep: &Json,
) -> Response {
    let config = config(rep).unwrap_or_default();
    let mut m = mapper_model(rep, &config);
    // `checkUniqueMapperNamePerIdentityProvider`, caught as any exception.
    if m.name.is_some()
        && m.idp_alias.is_some()
        && target
            .idp_mappers
            .iter()
            .any(|x| x.idp_alias == m.idp_alias && x.name == m.name)
    {
        return error_message_in(
            Some(target),
            400,
            &format!(
                "Failed to add mapper '{}' to identity provider [{}].",
                m.name.as_deref().unwrap_or("null"),
                idp.provider_id
            ),
        );
    }
    if m.id.is_empty() {
        m.id = crate::crypto::uuid_v4();
    }
    // The `NOT NULL` columns and the primary key fail at commit: `ModelDuplicateException`.
    if m.name.is_none()
        || m.idp_alias.is_none()
        || m.mapper.is_none()
        || target.idp_mappers.iter().any(|x| x.id == m.id)
    {
        return error(Some(target), 409, CONFLICT);
    }
    let path = format!("{}/{}", relative_path(request, target), m.id);
    let ev = event(
        request,
        auth,
        target,
        "IDENTITY_PROVIDER_MAPPER",
        Operation::Create,
        &path,
    )
    .representation(mapper_event_representation(rep, &config));
    if let Err(r) = commit(target, mapper_writes(&m, &target.id), Some(&ev)).await {
        return r;
    }
    // `getAbsolutePathBuilder().path(id)` (`IdentityProviderResource.java:361`): the request URL.
    let location = super::location::below(request, &m.id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `PUT instances/{alias}/mappers/{id}`: `updateMapper` of the model the body names (by its own `id`).
async fn update_mapper(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rep: &Json,
) -> Response {
    let config = config(rep).unwrap_or_default();
    let m = mapper_model(rep, &config);
    // `em.find(null)` throws; an unknown id is a `ModelException`; so is a name another mapper of the alias has.
    let Some(stored) = target
        .idp_mappers
        .iter()
        .find(|x| !m.id.is_empty() && x.id == m.id)
    else {
        super::warn("Identity Provider Mapper to update does not exist");
        return error(None, 500, SERVER_ERROR);
    };
    let Some(name) = &m.name else {
        return error(None, 500, SERVER_ERROR);
    };
    if Some(name) != stored.name.as_ref()
        && target
            .idp_mappers
            .iter()
            .any(|x| x.idp_alias == m.idp_alias && x.name.as_ref() == Some(name))
    {
        super::log_uncaught(
            "org.keycloak.models.ModelException: Identity provider mapper name must be unique per identity provider",
        );
        return error(None, 500, SERVER_ERROR);
    }
    if m.idp_alias.is_none() || m.mapper.is_none() {
        return error(Some(target), 409, CONFLICT);
    }
    let (row, config_rows) = idps::mapper_rows(&m, &target.id);
    let set: Vec<(&'static str, Value)> = row
        .into_iter()
        .filter(|(c, _)| !matches!(*c, "id" | "realm_id"))
        .collect();
    let mut writes = vec![
        Write::Delete {
            table: "idp_mapper_config",
            key: vec![("idp_mapper_id", json!(m.id))],
        },
        Write::Update {
            table: "identity_provider_mapper",
            key: vec![("id", json!(m.id))],
            set,
        },
    ];
    writes.extend(config_rows.into_iter().map(|values| Write::Insert {
        table: "idp_mapper_config",
        values,
    }));
    let ev = event(
        request,
        auth,
        target,
        "IDENTITY_PROVIDER_MAPPER",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(mapper_event_representation(rep, &config));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `GET instances/{alias}/export`: `IdentityProvider.export` of the provider's instance; only the SAML broker exports
/// something (its SP descriptor), the others answer `204`. A failure is the resource's 404.
fn export(request: &Request, target: &Realm, idp: &IdentityProvider) -> Response {
    let failed = || {
        error_message_in(
            Some(target),
            404,
            &format!(
                "Could not export public broker configuration for identity provider [{}].",
                idp.provider_id
            ),
        )
    };
    let saml = match idps::kind(&idp.provider_id) {
        Some(Kind::Saml) => true,
        // `OpenshiftV4IdentityProvider`'s constructor fetches the cluster's OAuth metadata from its base URL.
        _ if idp.provider_id == "openshift-v4" => {
            super::warn("keyclaw does not fetch OpenShift v4 OAuth metadata");
            return failed();
        }
        Some(_) => false,
        None => return failed(),
    };
    // `session.getContext().getUri()`, the export's argument, throws inside the resource's try: its 404.
    let base = match crate::hostname::try_base(
        request,
        Some(target),
        crate::hostname::UrlType::Frontend,
    ) {
        Ok(b) => b,
        Err(_) => return failed(),
    };
    if !saml {
        return super::no_content_with(request, Some(target), true);
    }
    match crate::saml::broker::export(&base, target, idp) {
        Ok(xml) => {
            let mut r = super::entity_with(Some(target), xml, true);
            for (name, value) in r.headers.iter_mut() {
                if name.eq_ignore_ascii_case("Content-Type") {
                    *value = "application/xml".to_owned();
                }
            }
            r
        }
        Err(e) => {
            super::warn(&format!("Failed to export SAML SP Metadata!: {e}"));
            failed()
        }
    }
}

/// The essence of the request's media type, lower case.
fn media_type(request: &Request) -> Option<String> {
    request.header("Content-Type").map(|t| {
        t.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
}

/// `HTTP 400 Bad Request` from a `BadRequestException` without entity.
fn bad_request(target: &Realm) -> Response {
    error(Some(target), 400, r#"{"error":"HTTP 400 Bad Request"}"#)
}

/// `POST import-config`: the JSON `importFrom(Map)` (`providerId`, `fromUrl`, `alias`; the descriptor fetched through
/// the shared HTTP client, `metadataDescriptorUrl` added) or the `multipart/form-data` one (`providerId`, `file`).
async fn import_config(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    let multipart = media_type(request).as_deref() == Some("multipart/form-data");
    if multipart {
        if let Err(r) = p.require(p.can_manage_identity_providers()) {
            return r;
        }
        let parts = form_parts(request).await.unwrap_or_default();
        let first = |name: &str| {
            parts
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_slice())
        };
        let (Some(provider_id), Some(file)) = (first("providerId"), first("file")) else {
            return bad_request(target);
        };
        let provider_id = String::from_utf8_lossy(provider_id).into_owned();
        let config = match parse_config(&provider_id, &String::from_utf8_lossy(file)) {
            Ok(c) => c,
            Err(r) => return r,
        };
        return entity_with_config(target, &config, None);
    }
    let data =
        match crate::json::bind_shape(&request.body, Shape::Map(&Shape::Any), "LinkedHashMap") {
            Ok(Json::Object(members)) => Some(members),
            Ok(_) | Err((BindError::Null, _)) => None,
            Err((e, class)) => return e.response(class),
        };
    if let Err(r) = p.require(p.can_manage_identity_providers()) {
        return r;
    }
    let Some(data) = data else {
        return bad_request(target);
    };
    let get = |name: &str| data.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v);
    let (Some(provider_id), Some(from)) = (get("providerId"), get("fromUrl")) else {
        return bad_request(target);
    };
    // `(String) data.get("alias")`: anything but a string or null is a `ClassCastException`.
    let alias = match get("alias") {
        None | Some(Json::Null) => None,
        Some(Json::String(a)) => Some(a.as_str()),
        Some(other) => {
            let class = match other {
                Json::Bool(_) => "java.lang.Boolean",
                Json::Number(n) if n.contains(['.', 'e', 'E']) => "java.lang.Double",
                Json::Number(_) => "java.lang.Integer",
                Json::Object(_) => "java.util.LinkedHashMap",
                _ => "java.util.ArrayList",
            };
            return super::uncaught(&format!(
                "java.lang.ClassCastException: class {class} cannot be cast to class java.lang.String ({class} and java.lang.String are in module java.base of loader 'bootstrap')"
            ));
        }
    };
    if let Err(r) = reserved_chars(target, alias) {
        return r;
    }
    // `toString()`: a null is a `NullPointerException`; a map or list never names a provider or a fetchable URL.
    let scalar = |v: &Json| match v {
        Json::String(s) => Some(s.clone()),
        Json::Number(_) | Json::Bool(_) => Some(v.to_text()),
        _ => None,
    };
    let (Some(provider_id), Some(from)) = (scalar(provider_id), scalar(from)) else {
        if matches!(provider_id, Json::Null) || matches!(from, Json::Null) {
            return super::uncaught(
                "java.lang.NullPointerException: Cannot invoke \"Object.toString()\" because the return value of \"java.util.Map.get(Object)\" is null",
            );
        }
        return error(None, 500, SERVER_ERROR);
    };
    let fetched = crate::outgoing::blocking(|| crate::outgoing::get(&from, &[]));
    let file = match fetched {
        Ok(r) if (200..300).contains(&r.status) => String::from_utf8_lossy(&r.body).into_owned(),
        Ok(r) => {
            super::log_uncaught(&format!(
                "org.apache.http.client.HttpResponseException: status code: {}, reason phrase: {}",
                r.status,
                crate::http1::reason(r.status)
            ));
            return error(None, 500, SERVER_ERROR);
        }
        Err(e) => {
            super::log_uncaught(&e);
            return error(None, 500, SERVER_ERROR);
        }
    };
    let config = match parse_config(&provider_id, &file) {
        Ok(c) => c,
        Err(r) => return r,
    };
    entity_with_config(target, &config, Some(&from))
}

/// The oracle's `HashMap` order of the keys `import-config` answers (not contract).
const IMPORT_ORDER_OIDC: [&str; 10] = [
    "userInfoUrl",
    "validateSignature",
    "tokenIntrospectionUrl",
    "metadataDescriptorUrl",
    "tokenUrl",
    "authorizationUrl",
    "jwksUrl",
    "logoutUrl",
    "issuer",
    "useJwksUrl",
];

/// The `Map<String, String>` answer, `metadataDescriptorUrl` (when fetched from a URL) placed as the oracle's map
/// places it.
fn entity_with_config(target: &Realm, config: &[(String, String)], from: Option<&str>) -> Response {
    let mut config: Vec<(String, String)> = config.to_vec();
    if let Some(from) = from {
        config.retain(|(k, _)| k != "metadataDescriptorUrl");
        let saml = config.iter().any(|(k, _)| k == "idpEntityId");
        let at = if saml {
            config
                .iter()
                .position(|(k, _)| k == "loginHint")
                .map_or(config.len(), |i| i + 1)
        } else {
            let rank = |k: &str| {
                IMPORT_ORDER_OIDC
                    .iter()
                    .position(|o| *o == k)
                    .unwrap_or(usize::MAX)
            };
            let mine = rank("metadataDescriptorUrl");
            config
                .iter()
                .position(|(k, _)| rank(k) > mine)
                .unwrap_or(config.len())
        };
        config.insert(at, ("metadataDescriptorUrl".to_owned(), from.to_owned()));
    }
    let config: Vec<(String, Option<String>)> =
        config.into_iter().map(|(k, v)| (k, Some(v))).collect();
    super::entity_with(Some(target), idps::config_json(&config), false)
}

/// `IdentityProviderFactory.parseConfig` of the factory `provider_id` names; `Err` is the answer to a failure.
fn parse_config(provider_id: &str, file: &str) -> Result<Vec<(String, String)>, Response> {
    let kind = idps::kind(provider_id).ok_or_else(|| {
        super::log_uncaught(&format!("java.lang.NullPointerException: Cannot invoke \"parseConfig\" because no identity provider factory is {provider_id}"));
        error(None, 500, SERVER_ERROR)
    })?;
    match (provider_id, kind) {
        ("saml", _) => crate::realm::saml_metadata::parse_idp_config(
            file,
            crate::clock::current_time_millis(),
        )
        .map_err(|e| {
            super::log_uncaught(&format!(
                "java.lang.RuntimeException: Could not parse IdP SAML Metadata\nCaused by: {e}"
            ));
            error(None, 500, SERVER_ERROR)
        }),
        ("oidc" | "keycloak-oidc" | idps::TEST_KEYCLOAK_OIDC | idps::LEGACY_ID_IDP, _) => {
            parse_discovery(file, true)
        }
        ("oauth2", _) => parse_discovery(file, false),
        (_, Kind::Spiffe | Kind::Kubernetes | Kind::JwtGrant) => {
            super::log_uncaught("java.lang.UnsupportedOperationException");
            Err(error(None, 500, SERVER_ERROR))
        }
        // `AbstractIdentityProviderFactory.parseConfig`: nothing.
        _ => Ok(Vec::new()),
    }
}

/// `OIDCIdentityProviderFactory.parseOIDCConfig` (`oidc`: also the JWKS URL and logout URL) and
/// `OAuth2IdentityProviderFactory.parseConfig`: the discovery document as `OIDCConfigurationRepresentation`.
fn parse_discovery(file: &str, oidc: bool) -> Result<Vec<(String, String)>, Response> {
    let cannot_parse = |error: &str| {
        super::error(
            None,
            500,
            format!(r#"{{"error":"{error}","error_description":"Cannot parse the JSON"}}"#),
        )
    };
    let members = match crate::json::bind_shape(
        file.as_bytes(),
        Shape::Map(&Shape::Any),
        "OIDCConfigurationRepresentation",
    ) {
        Ok(Json::Object(members)) => members,
        Ok(_) => return Err(cannot_parse("unknown_error")),
        Err((BindError::Syntax, _)) => return Err(cannot_parse("invalid_request")),
        // No content at all is a mapping failure; a JSON `null` binds to null and fails later.
        Err((BindError::Null, _)) if !file.trim().is_empty() => {
            return Err(error(None, 500, SERVER_ERROR));
        }
        Err(_) => return Err(cannot_parse("unknown_error")),
    };
    let mut fields: Vec<(&str, Option<String>)> = Vec::new();
    for name in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "end_session_endpoint",
        "jwks_uri",
        "introspection_endpoint",
    ] {
        // Jackson's `String` property: a scalar's text, `null`; an object or array does not bind.
        let value = match members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
        {
            None | Some(Json::Null) => None,
            Some(Json::String(s)) => Some(s.clone()),
            Some(v @ (Json::Number(_) | Json::Bool(_))) => Some(v.to_text()),
            Some(_) => return Err(cannot_parse("unknown_error")),
        };
        fields.push((name, value));
    }
    let field = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.clone())
    };
    let mut config: Vec<(&str, Option<String>)> = vec![
        ("userInfoUrl", field("userinfo_endpoint")),
        ("tokenIntrospectionUrl", field("introspection_endpoint")),
        ("tokenUrl", field("token_endpoint")),
        ("authorizationUrl", field("authorization_endpoint")),
        ("issuer", field("issuer")),
    ];
    if oidc {
        config.push(("logoutUrl", field("end_session_endpoint")));
        if let Some(jwks) = field("jwks_uri") {
            config.push(("validateSignature", Some("true".into())));
            config.push(("useJwksUrl", Some("true".into())));
            config.push(("jwksUrl", Some(jwks)));
        }
    }
    let rank = |k: &str| {
        IMPORT_ORDER_OIDC
            .iter()
            .position(|o| *o == k)
            .unwrap_or(usize::MAX)
    };
    config.sort_by_key(|(k, _)| rank(k));
    Ok(config
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_owned(), v?)))
        .collect())
}

/// The parts of a `multipart/form-data` body, (name, content) in order; `None` when the body is not one.
async fn form_parts(request: &Request) -> Option<Vec<(String, Vec<u8>)>> {
    let content_type = request.header("Content-Type")?;
    let boundary = multer::parse_boundary(content_type).ok()?;
    let mut form = multer::Multipart::with_reader(request.body.as_slice(), boundary);
    let mut parts = Vec::new();
    while let Ok(Some(field)) = form.next_field().await {
        let name = field.name().unwrap_or_default().to_owned();
        let bytes = field.bytes().await.ok()?;
        parts.push((name, bytes.to_vec()));
    }
    Some(parts)
}

/// `GET instances`: `type`, `capability`, `search`, `realmOnly`, `briefRepresentation`, `first` and `max`
/// (default 100), ordered by alias in the store's collation and paged there (`JpaIdentityProviderStorageProvider.java:311`).
async fn list(request: &Request, target: &Realm) -> Response {
    let brief =
        query_param(request, "briefRepresentation").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let int = |name: &str| query_param(request, name).and_then(|v| v.trim().parse::<i64>().ok());
    let first = int("first");
    let max = int("max").unwrap_or(100);
    // `IdentityProviderType.valueOf` / `IdentityProviderCapability.valueOf`: an unknown name throws.
    let wanted: Option<Vec<&'static str>> = if let Some(t) = query_param(request, "type") {
        match t.as_str() {
            "ANY" => None,
            "USER_AUTHENTICATION" => Some(vec!["USER_AUTHENTICATION"]),
            "CLIENT_ASSERTION" => Some(vec!["CLIENT_ASSERTION"]),
            "EXCHANGE_EXTERNAL_TOKEN" => Some(vec!["EXCHANGE_EXTERNAL_TOKEN"]),
            "JWT_AUTHORIZATION_GRANT" => Some(vec!["JWT_AUTHORIZATION_GRANT"]),
            _ => {
                return super::uncaught(&format!(
                    "java.lang.IllegalArgumentException: No enum constant org.keycloak.models.IdentityProviderType.{t}"
                ));
            }
        }
    } else if let Some(c) = query_param(request, "capability") {
        match c.as_str() {
            "USER_LINKING" => Some(vec![
                "USER_AUTHENTICATION",
                "EXCHANGE_EXTERNAL_TOKEN",
                "JWT_AUTHORIZATION_GRANT",
            ]),
            _ => {
                return super::uncaught(&format!(
                    "java.lang.IllegalArgumentException: No enum constant org.keycloak.models.IdentityProviderCapability.{c}"
                ));
            }
        }
    } else {
        None
    };
    let search = query_param(request, "search").filter(|s| !s.trim().is_empty());
    let realm_only =
        query_param(request, "realmOnly").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let matches_type = |i: &IdentityProvider| {
        let Some(wanted) = &wanted else { return true };
        let types = idps::types(&i.provider_id);
        // Social factories count for the user authentication types only (`listFactoriesByTypes`).
        let social = types.is_empty() && idps::known_provider(&i.provider_id);
        wanted
            .iter()
            .any(|w| types.contains(w) || (social && *w == "USER_AUTHENTICATION"))
    };
    let mut found: Vec<&IdentityProvider> = target
        .identity_providers
        .iter()
        .filter(|i| matches_type(i))
        .filter(|i| search.as_deref().is_none_or(|s| search_matches(i, s)))
        .filter(|i| !realm_only || i.organization_id.is_none())
        .collect();
    if let Err(e) =
        crate::storage::collation::sort_by_key(&mut found, |i| i.alias.as_deref().unwrap_or(""))
            .await
    {
        return super::users::server_error(&e);
    }
    let items: Vec<String> = found
        .into_iter()
        .skip(first.filter(|f| *f >= 0).unwrap_or(0) as usize)
        .take(if max >= 0 { max as usize } else { usize::MAX })
        .map(|i| {
            if brief {
                Ok(idps::brief_representation(i))
            } else {
                idps::representation(i, &|id| target.rows.flow_aliases.get(id).cloned())
            }
        })
        .collect::<Result<_, _>>()
        .unwrap_or_default();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `getAliasSearchPredicate`: `"exact"` on alias or display name; otherwise a case-insensitive `LIKE` (`*` is `%`,
/// prefix by default).
pub(crate) fn search_matches(i: &IdentityProvider, search: &str) -> bool {
    if search.len() >= 2 && search.starts_with('"') && search.ends_with('"') {
        let exact = &search[1..search.len() - 1];
        return i.alias.as_deref() == Some(exact) || i.display_name.as_deref() == Some(exact);
    }
    let mut pattern = search.to_lowercase();
    if !pattern.ends_with('*') {
        pattern.push('*');
    }
    let like = |v: &Option<String>| {
        v.as_deref()
            .is_some_and(|v| glob(&v.to_lowercase(), &pattern))
    };
    like(&i.alias) || like(&i.display_name)
}

/// `*` matches any run of characters; everything else (including `%` and `_`, escaped by Keycloak) literally.
fn glob(value: &str, pattern: &str) -> bool {
    fn go(v: &[char], p: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some('*') => (0..=v.len()).any(|i| go(&v[i..], &p[1..])),
            Some(c) => v.first() == Some(c) && go(&v[1..], &p[1..]),
        }
    }
    let v: Vec<char> = value.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    go(&v, &p)
}

/// `GET providers/{provider_id}`: the factory as Jackson writes it (the oracle's answers); an unknown id is a 400.
fn provider_factory(target: &Realm, id: &str) -> Response {
    if !idps::known_provider(id) {
        return error(Some(target), 400, r#"{"error":"HTTP 400 Bad Request"}"#);
    }
    if let Some(body) = golden_entry(PROVIDERS, id) {
        return entity(Some(target), body.to_owned());
    }
    let name = match id {
        "kubernetes" => "Kubernetes",
        "jwt-authorization-grant" => "JWT Authorization Grant",
        // Jackson serializes the factory bean, and `getClientAssertionStrategy()`'s `SpiffeClientAssertionStrategy` has
        // no serializer: the failure comes after the resource returned, so Quarkus's error handler answers (oracle,
        // 2026-10-06).
        // `getName()` answers the provider id.
        idps::OVERWRITTEN_MAPPERS => idps::OVERWRITTEN_MAPPERS,
        "spiffe" => {
            return quarkus_error_page(&format!(
                "keyclaw: no serializer for the {id} factory's client assertion strategy"
            ));
        }
        _ => {
            super::warn(&format!(
                "keyclaw does not describe the {id} identity provider factory yet"
            ));
            return error(None, 500, SERVER_ERROR);
        }
    };
    entity(
        Some(target),
        format!(
            r#"{{"name":{},"id":{},"configProperties":[],"helpText":"","configMetadata":[]}}"#,
            json_string(name),
            json_string(id)
        ),
    )
}

/// Quarkus's 500 page as JSON (`QuarkusErrorHandler`): an error id of a per-process random base and a counter, logged
/// at ERROR.
fn quarkus_error_page(message: &str) -> Response {
    static BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = BASE.get_or_init(crate::crypto::uuid_v4);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    super::log_error_in(
        "io.quarkus.vertx.http.runtime.QuarkusErrorHandler",
        &format!("HTTP Request failed, error id: {base}-{count}: {message}"),
    );
    let body = format!(r#"{{"details":"Error id {base}-{count}","stack":""}}"#);
    Response::new(500)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", body.len().to_string())
        .body(body)
}

/// The oracle's factory answers, one `"<id>":<answer>` line each.
const PROVIDERS: &str = include_str!("golden/idp_providers.txt");

/// The oracle's `IdentityProviderMapper` factory descriptions, one `"<id>":<representation>` line each.
const MAPPER_TYPES: &str = include_str!("golden/idp_mapper_types.txt");

/// The `"<id>":<value>` line (a JSON object member) of a golden for this id.
fn golden_line(golden: &'static str, id: &str) -> Option<&'static str> {
    let prefix = format!("{}:", json_string(id));
    golden.lines().find(|l| l.starts_with(&prefix))
}

/// The value of [`golden_line`].
fn golden_entry(golden: &'static str, id: &str) -> Option<&'static str> {
    golden_line(golden, id).map(|l| &l[json_string(id).len() + 1..])
}

/// Mapper types common to every provider (`HardcodedAttributeMapper` and the other `ANY_PROVIDER` mappers).
const ANY: [&str; 4] = [
    "hardcoded-user-session-attribute-idp-mapper",
    "oidc-hardcoded-role-idp-mapper",
    "oidc-hardcoded-group-idp-mapper",
    "hardcoded-attribute-idp-mapper",
];

/// `getMapperTypes`: the `IdentityProviderMapper` factories each provider's `isMapperSupported` accepts, in the
/// oracle's `HashMap` order (not contract). `None` when the provider cannot be instantiated here.
fn mapper_type_ids(provider_id: &str) -> Option<Vec<&'static str>> {
    let [session, role, group, attribute] = ANY;
    let social = |own: Option<&'static str>, first: bool| -> Vec<&'static str> {
        match own {
            Some(own) if first => vec![
                own,
                session,
                role,
                group,
                attribute,
                "oidc-username-idp-mapper",
            ],
            Some(own) => vec![
                session,
                role,
                own,
                group,
                attribute,
                "oidc-username-idp-mapper",
            ],
            None => vec![session, role, group, attribute, "oidc-username-idp-mapper"],
        }
    };
    let ids = match (provider_id, idps::kind(provider_id)?) {
        ("oidc", _) => vec![
            "oidc-advanced-group-idp-mapper",
            session,
            "oidc-user-attribute-idp-mapper",
            "oidc-advanced-role-idp-mapper",
            role,
            group,
            "oidc-user-session-note-idp-mapper",
            "oidc-role-idp-mapper",
            attribute,
            "oidc-username-idp-mapper",
        ],
        (
            "keycloak-oidc"
            | idps::OVERWRITTEN_MAPPERS
            | idps::TEST_KEYCLOAK_OIDC
            | idps::LEGACY_ID_IDP,
            _,
        ) => vec![
            "oidc-advanced-group-idp-mapper",
            session,
            "oidc-user-attribute-idp-mapper",
            "keycloak-oidc-role-to-role-idp-mapper",
            "oidc-advanced-role-idp-mapper",
            role,
            group,
            "oidc-user-session-note-idp-mapper",
            "oidc-role-idp-mapper",
            attribute,
            "oidc-username-idp-mapper",
        ],
        ("saml", _) => vec![
            "saml-username-idp-mapper",
            "saml-advanced-role-idp-mapper",
            "saml-xpath-attribute-idp-mapper",
            session,
            "saml-user-attribute-idp-mapper",
            role,
            group,
            "saml-advanced-group-idp-mapper",
            attribute,
            "saml-role-idp-mapper",
        ],
        ("github", _) => social(Some("github-user-attribute-mapper"), true),
        ("microsoft", _) => social(Some("microsoft-user-attribute-mapper"), true),
        ("stackoverflow", _) => social(Some("stackoverflow-user-attribute-mapper"), true),
        ("instagram", _) => social(Some("instagram-user-attribute-mapper"), true),
        ("facebook", _) => social(Some("facebook-user-attribute-mapper"), false),
        ("paypal", _) => social(Some("paypal-user-attribute-mapper"), false),
        ("google", _) => vec![
            session,
            role,
            group,
            "google-user-attribute-mapper",
            attribute,
            "oidc-username-idp-mapper",
        ],
        ("linkedin-openid-connect", _) => vec![
            session,
            role,
            group,
            "linkedin-user-attribute-mapper",
            attribute,
            "oidc-username-idp-mapper",
        ],
        ("twitter" | "gitlab" | "bitbucket", _) => social(None, false),
        // `OpenshiftV4IdentityProvider`'s constructor fetches the cluster's OAuth metadata.
        ("openshift-v4", _) => return None,
        (_, Kind::OAuth2 | Kind::Spiffe | Kind::Kubernetes | Kind::JwtGrant) => ANY.to_vec(),
        _ => return None,
    };
    Some(ids)
}

/// The `mapper-types` answer.
fn mapper_types(provider_id: &str) -> Option<String> {
    let members: Vec<&str> = mapper_type_ids(provider_id)?
        .into_iter()
        .map(|id| golden_line(MAPPER_TYPES, id))
        .collect::<Option<_>>()?;
    Some(format!("{{{}}}", members.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_follows_the_alias_predicate() {
        let i = IdentityProvider {
            alias: Some("Ext-One".into()),
            display_name: Some("Display".into()),
            ..Default::default()
        };
        assert!(search_matches(&i, "ext"));
        assert!(search_matches(&i, "*one"));
        assert!(search_matches(&i, "disp"));
        assert!(!search_matches(&i, "one"));
        assert!(search_matches(&i, "\"Ext-One\""));
        assert!(!search_matches(&i, "\"ext-one\""));
    }

    #[test]
    fn mapper_types_and_factories_come_from_the_goldens() {
        for id in [
            "oidc",
            "keycloak-oidc",
            "saml",
            "oauth2",
            "google",
            "github",
            "facebook",
            "microsoft",
            "linkedin-openid-connect",
            "twitter",
            "stackoverflow",
            "gitlab",
            "bitbucket",
            "paypal",
        ] {
            let body = mapper_types(id).unwrap_or_else(|| panic!("{id}"));
            assert!(
                serde_json::from_str::<Value>(&body).unwrap().is_object(),
                "{id}"
            );
            let factory: Value =
                serde_json::from_str(golden_entry(PROVIDERS, id).unwrap()).unwrap();
            assert_eq!(factory["id"], id);
        }
        assert_eq!(mapper_types("openshift-v4"), None);
        // `instagram` is behind the `instagram-broker` feature (off here); its goldens are still there to recombine.
        let factory: Value =
            serde_json::from_str(golden_entry(PROVIDERS, "instagram").unwrap()).unwrap();
        assert_eq!(factory["id"], "instagram");
        assert!(golden_line(MAPPER_TYPES, "instagram-user-attribute-mapper").is_some());
        let oidc = mapper_types("oidc").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&oidc)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            10
        );
    }
}
