//! `SamlProtocol.authenticated`: the login response of an authenticated SAML tab (`browser::finish_with` hands the
//! tab here once the user session and its client session exist), and the client session notes it sets
//! (`SAML_NAME_ID`, `SAML_NAME_ID_FORMAT`).
//!
//! The artifact binding answers through `super::artifact`; assertion encryption (`saml.encrypt`) is
//! `super::encrypt`. Not ported here: the built-in script mapper `saml-javascript-mapper` (deployed SAML script mappers are).

use super::response::{self, Attribute, LoginResponse};
use super::xml;
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::browser::Headers;
use crate::realm::Realm;
use crate::realm::model::{Client, ProtocolMapper};
use crate::realm::saml_metadata::SignatureAlgorithm;
use crate::theme::login_forms::{
    FormMessage, LoginForms, MessageType, Page, RealmView, SamlPostView,
};
use crate::users::User;

/// `SamlProtocol.SAML_NAME_ID`, `SAML_NAME_ID_FORMAT` (client session notes).
pub const SAML_NAME_ID: &str = "SAML_NAME_ID";
pub const SAML_NAME_ID_FORMAT: &str = "SAML_NAME_ID_FORMAT";
const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const NAMEID_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const NAMEID_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

fn attribute_true(client: &Client, name: &str) -> bool {
    client.attribute(name) == Some("true")
}

/// `SamlClient.getNameIDFormat`.
fn configured_name_id_format(client: &Client) -> Option<&'static str> {
    client.attribute("saml_name_id_format").map(|f| match f {
        "email" => NAMEID_EMAIL,
        "persistent" => NAMEID_PERSISTENT,
        "transient" => NAMEID_TRANSIENT,
        _ => NAMEID_UNSPECIFIED,
    })
}

/// `SamlProtocol.getNameIdFormat`: the request's `NameIDPolicy` format unless the client forces its own.
fn name_id_format(client: &Client, tab: &AuthSession) -> String {
    let requested = tab.note(super::NAMEID_FORMAT);
    let configured = configured_name_id_format(client);
    match (requested, configured) {
        (None, Some(c)) => c.to_owned(),
        (Some(_), Some(c)) if attribute_true(client, "saml_force_name_id_format") => c.to_owned(),
        (Some(r), _) => r.to_owned(),
        (None, None) => NAMEID_UNSPECIFIED.to_owned(),
    }
}

/// `SamlProtocol.getNameId`; `None` where upstream's is null (an email name ID of a user without email). The second
/// element is the attribute write `getPersistentNameId` makes when it generates the id.
fn name_id(
    format: &str,
    client: &Client,
    user: &User,
) -> (Option<String>, Option<(String, String)>) {
    match format {
        NAMEID_EMAIL => (user.email.clone(), None),
        NAMEID_TRANSIENT => (Some(format!("G-{}", crate::crypto::uuid_v4())), None),
        NAMEID_PERSISTENT => {
            let for_client = format!("{PERSISTENT_NAME_ID_FOR}.{}", client.client_id);
            if let Some(id) = user
                .first_attribute(&for_client)
                .or_else(|| user.first_attribute(&format!("{PERSISTENT_NAME_ID_FOR}.*")))
            {
                return (Some(id), None);
            }
            // "G-" stands for "generated"; the client's attribute is set on the user.
            let id = format!("G-{}", crate::crypto::uuid_v4());
            (Some(id.clone()), Some((for_client, id)))
        }
        _ => (Some(user.username.clone()), None),
    }
}

/// `SamlProtocol.SAML_PERSISTENT_NAME_ID_FOR`.
const PERSISTENT_NAME_ID_FOR: &str = "saml.persistent.name.id.for";

/// The SAML protocol mappers of the client session context in `getSortedProtocolMappers` order: the allowed scopes'
/// distinct mappers of the client's protocol (every SAML mapper has the default priority).
fn saml_mappers<'a>(ctx: &crate::oidc::tokens::Context<'a>) -> Vec<&'a ProtocolMapper> {
    let mut mappers: Vec<&ProtocolMapper> = Vec::new();
    for scope in &ctx.allowed {
        let own = match scope {
            crate::oidc::tokens::Scope::Scope(s) | crate::oidc::tokens::Scope::Dynamic(s, _) => {
                &s.mappers
            }
            crate::oidc::tokens::Scope::Client(c) => &c.mappers,
        };
        for m in own {
            if m.protocol == "saml" && !mappers.iter().any(|x| x.id == m.id) {
                mappers.push(m);
            }
        }
    }
    mappers
}

/// The client session notes `authenticated` adds to the tab's: the name ID and its format (`getSAMLNameId`: the first
/// name ID mapper of the format, else `getNameId`, which stores a generated persistent name ID on the user). `None`
/// when the user has no name ID in the format (the caller answers `InvalidNameIDPolicy`).
pub async fn client_session_notes(
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: &User,
) -> Result<Option<Vec<(String, String)>>, String> {
    let format = name_id_format(client, tab);
    let role_ids = crate::oidc::verify::user_role_ids(user).await?;
    let ctx = crate::oidc::tokens::Context::new(realm, client, user, &role_ids, None, "ac");
    let mapped = saml_mappers(&ctx).into_iter().find(|m| {
        m.mapper == "saml-user-attribute-nameid-mapper"
            && m.config("mapper.nameid.format") == Some(format.as_str())
    });
    let id = if let Some(m) = mapped {
        m.config("user.attribute")
            .and_then(|a| user.first_attribute(a))
    } else {
        let (id, store) = name_id(&format, client, user);
        if let Some((name, value)) = store {
            let mut writes = vec![crate::store::Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(&user.id, &name, &value),
            }];
            if crate::providers::custom_storage::storage_id(&user.id).is_some() {
                writes =
                    crate::providers::custom_storage::federate(&user.realm_id, &user.id, writes);
            }
            crate::store::backend().execute(&writes).await?;
        }
        id
    };
    let Some(id) = id else {
        return Ok(None);
    };
    Ok(Some(vec![
        (SAML_NAME_ID.to_owned(), id),
        (SAML_NAME_ID_FORMAT.to_owned(), format),
    ]))
}

/// `ProtocolMapperUtils.getUserModelValue`: the user's getter of that property.
fn user_property(user: &User, property: &str) -> Option<String> {
    match property.to_ascii_lowercase().as_str() {
        "username" => Some(user.username.clone()),
        "email" => user.email.clone(),
        "firstname" => user.first_name.clone(),
        "lastname" => user.last_name.clone(),
        "id" => Some(user.id.clone()),
        "emailverified" => Some(user.email_verified.to_string()),
        "enabled" => Some(user.enabled.to_string()),
        _ => None,
    }
}

/// `AttributeStatementHelper.createAttributeType` with no values.
fn attribute_type(mapper: &ProtocolMapper) -> Attribute {
    let name_format = match mapper.config("attribute.nameformat") {
        Some("URI Reference") => response::ATTRIBUTE_FORMAT_URI,
        Some("Unspecified") => response::ATTRIBUTE_FORMAT_UNSPECIFIED,
        _ => response::ATTRIBUTE_FORMAT_BASIC,
    };
    Attribute {
        name: mapper
            .config("attribute.name")
            .unwrap_or_default()
            .to_owned(),
        friendly_name: mapper
            .config("friendly.name")
            .filter(|f| !f.trim().is_empty())
            .map(str::to_owned),
        name_format,
        values: Vec::new(),
        null_value: false,
    }
}

/// `LOGGER.error("Error during execution of ProtocolMapper script", ex)` of `ScriptBasedMapper`.
fn log_script_error(exception: &str) {
    crate::logging::request_record(
        crate::logging::Level::Error,
        "org.keycloak.protocol.saml.mappers.ScriptBasedMapper",
        &format!("Error during execution of ProtocolMapper script: {exception}"),
    );
}

/// `ScriptBasedMapper.transformAttributeStatement` of the deployed script `id`: an array or list result is one
/// attribute with all values (`single`) or one attribute per value; any other result is one value by `toString()`; a
/// script that fails (or answers `null`) leaves an attribute without a value after the logged error.
fn script_attributes(
    id: &str,
    m: &ProtocolMapper,
    ctx: &crate::oidc::tokens::Context<'_>,
    out: &mut Vec<Attribute>,
) -> Result<(), Failure> {
    use crate::scripts::{Failure as Fail, Value as Js};
    let Some(script) = crate::providers::scripts::saml_mapper(id) else {
        return Ok(());
    };
    let bindings = crate::scripts::oidc_bindings(ctx.user, ctx.realm);
    let name = format!("attribute-mapper-script_{}", m.name);
    let value = match crate::scripts::eval_named(&name, &script.code, &bindings) {
        // `prepareEvaluatableScript` sits outside the `try`: the compilation failure reaches `KeycloakErrorHandler`.
        Err(Fail::Compile(exception)) => return Err(Failure::Caught(exception)),
        Ok(Js::Null) => {
            log_script_error(
                "java.lang.NullPointerException: Cannot invoke \"Object.getClass()\" because \"attributeValue\" is null",
            );
            None
        }
        Ok(value) => Some(value),
        Err(Fail::Execution(exception)) => {
            log_script_error(&exception);
            None
        }
    };
    fn text(value: &Js) -> String {
        match value {
            Js::Null => "null".into(),
            Js::Str(s) => s.clone(),
            Js::Bool(b) => b.to_string(),
            Js::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => format!("{}", *n as i64),
            Js::Num(n) => n.to_string(),
            Js::Object { class, .. } => format!("[object {class}]"),
            Js::List(_) => String::new(),
        }
    }
    let single = m
        .config("single")
        .is_some_and(|s| s.eq_ignore_ascii_case("true"));
    match value {
        None => out.push(Attribute {
            null_value: true,
            ..attribute_type(m)
        }),
        Some(Js::List(items)) if single => out.push(Attribute {
            values: items.iter().map(text).collect(),
            ..attribute_type(m)
        }),
        Some(Js::List(items)) => out.extend(items.iter().map(|v| Attribute {
            values: vec![text(v)],
            ..attribute_type(m)
        })),
        Some(other) => out.push(Attribute {
            values: vec![text(&other)],
            ..attribute_type(m)
        }),
    }
    Ok(())
}

/// Why the attribute statement was not built: an exception `SamlProtocol.authenticated` catches (`failed`, the error
/// page) or any other failure.
enum Failure {
    Caught(String),
    Other(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}

/// What the mappers make of the login: the attribute statement and the audiences `transformLoginResponse` adds.
struct Mapped {
    attributes: Vec<Attribute>,
    audiences: Vec<String>,
}

/// `RoleNameMapper.mapName` over `role`: the new name when the mapper names this role.
fn role_name(
    realm: &Realm,
    m: &ProtocolMapper,
    role: &crate::realm::model::Role,
) -> Option<String> {
    let app = role
        .client
        .as_deref()
        .and_then(|c| realm.any_client_by_id(c));
    let mut name = m.config("role").unwrap_or_default();
    let new_name = m.config("new.role.name");
    if name.contains('.') && app.is_some() {
        let prefix = format!("{}.", app?.client_id);
        name = name.strip_prefix(prefix.as_str())?;
    } else if app.is_some() {
        return None;
    }
    (role.name == name).then(|| new_name.unwrap_or_default().to_owned())
}

/// `populateAttributeStatements`, `populateRoles` and `transformLoginResponse` over the client session context's SAML
/// mappers.
async fn attributes(
    realm: &Realm,
    client: &Client,
    user: &User,
    sid: &str,
) -> Result<Mapped, Failure> {
    let role_ids = crate::oidc::verify::user_role_ids(user).await?;
    let mut ctx = crate::oidc::tokens::Context::new(realm, client, user, &role_ids, None, "ac");
    let mappers = saml_mappers(&ctx);
    if mappers
        .iter()
        .any(|m| m.mapper == "saml-user-session-note-mapper")
    {
        if let Some(stored) = crate::oidc::session::load(sid, false, &client.id).await? {
            ctx.user_session_notes = stored.note_strings();
        }
    }
    let mut out = Vec::new();
    for m in &mappers {
        match m.mapper.as_str() {
            "saml-user-attribute-mapper" => {
                let Some(name) = m.config("user.attribute") else {
                    continue;
                };
                // `KeycloakModelUtils.resolveAttribute`: the user's own values, else its groups', or both when aggregating.
                let aggregate = m
                    .config("aggregate.attrs")
                    .is_some_and(|a| a.eq_ignore_ascii_case("true"));
                let values: Vec<String> = user
                    .resolve_attribute(name, aggregate)
                    .into_iter()
                    .flatten()
                    .collect();
                if values.is_empty() {
                    continue;
                }
                out.push(Attribute {
                    values,
                    ..attribute_type(m)
                });
            }
            "saml-user-property-mapper" => {
                let Some(property) = m.config("user.attribute").filter(|p| !p.trim().is_empty())
                else {
                    continue;
                };
                let Some(value) = user_property(user, property) else {
                    continue;
                };
                out.push(Attribute {
                    values: vec![value],
                    ..attribute_type(m)
                });
            }
            "saml-hardcode-attribute-mapper" => {
                let value = m.config("attribute.value").map(str::to_owned);
                out.push(Attribute {
                    null_value: value.is_none(),
                    values: value.into_iter().collect(),
                    ..attribute_type(m)
                });
            }
            "saml-user-session-note-mapper" => {
                let Some(value) = m.config("note").and_then(|n| ctx.user_session_notes.get(n))
                else {
                    continue;
                };
                out.push(Attribute {
                    values: vec![value.clone()],
                    ..attribute_type(m)
                });
            }
            "saml-group-membership-mapper" => {
                let single = m
                    .config("single")
                    .is_some_and(|s| s.eq_ignore_ascii_case("true"));
                let full_path = m.config("full.path") == Some("true");
                let mut one: Option<Attribute> = None;
                for g in &user.groups {
                    let name = if full_path {
                        g.path.clone()
                    } else {
                        g.name.clone()
                    };
                    if single {
                        one.get_or_insert_with(|| attribute_type(m))
                            .values
                            .push(name);
                    } else {
                        out.push(Attribute {
                            values: vec![name],
                            ..attribute_type(m)
                        });
                    }
                }
                out.extend(one);
            }
            // `OrganizationMembershipMapper.transformAttributeStatement` (saml): one `organization` attribute with the
            // alias of every enabled organization the user is a member of, none without one.
            "saml-organization-membership-mapper"
                if crate::realm::features::enabled("organization") =>
            {
                let values: Vec<String> =
                    crate::oidc::tokens::member_organizations(realm, &user.id)
                        .await?
                        .into_iter()
                        .filter(|o| o.enabled)
                        .map(|o| o.alias)
                        .collect();
                if values.is_empty() {
                    continue;
                }
                out.push(Attribute {
                    name: "organization".into(),
                    friendly_name: Some("organization".into()),
                    name_format: response::ATTRIBUTE_FORMAT_BASIC,
                    values,
                    null_value: false,
                });
            }
            id if crate::providers::scripts::saml_mapper(id).is_some() => {
                script_attributes(id, m, &ctx, &mut out)?;
            }
            _ => {}
        }
    }
    // The role list mapper (the last one of the sorted mappers wins): the hardcoded roles, then one attribute per role
    // (named by the first role name mapper that renames it), or one for all.
    if let Some(m) = mappers
        .iter()
        .rev()
        .find(|m| m.mapper == "saml-role-list-mapper")
    {
        let single = m
            .config("single")
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        let mut values: Vec<String> = mappers
            .iter()
            .filter(|x| x.mapper == "saml-hardcode-role-mapper")
            .map(|x| x.config("role").unwrap_or_default().to_owned())
            .collect();
        // `getRolesStream()` is a set upstream: by name here.
        let mut names: Vec<String> = ctx
            .roles
            .iter()
            .map(|r| {
                mappers
                    .iter()
                    .filter(|x| x.mapper == "saml-role-name-mapper")
                    .find_map(|x| role_name(realm, x, r))
                    .unwrap_or_else(|| r.name.clone())
            })
            .collect();
        names.sort_unstable();
        if single {
            values.extend(names);
            if !values.is_empty() {
                out.push(Attribute {
                    values,
                    ..attribute_type(m)
                });
            }
        } else {
            for v in values.into_iter().chain(names) {
                out.push(Attribute {
                    values: vec![v],
                    ..attribute_type(m)
                });
            }
        }
    }
    // `SamlProtocol.transformLoginResponse`: the audience mappers add to the assertion's audience restriction.
    let mut audiences = Vec::new();
    for m in &mappers {
        match m.mapper.as_str() {
            "saml-audience-mapper" => {
                let audience = m
                    .config("included.client.audience")
                    .filter(|a| !a.is_empty())
                    .or_else(|| m.config("included.custom.audience"));
                if let Some(a) = audience.filter(|a| !a.is_empty()) {
                    audiences.push(a.to_owned());
                }
            }
            "saml-audience-resolve-mapper" => {
                // Every SAML client other than this one that owns a role of the context.
                let mut resolved: Vec<String> = ctx
                    .roles
                    .iter()
                    .filter_map(|r| r.client.as_deref())
                    .filter_map(|c| realm.any_client_by_id(c))
                    .filter(|a| {
                        a.protocol.as_deref() == Some("saml") && a.client_id != client.client_id
                    })
                    .map(|a| a.client_id.clone())
                    .collect();
                resolved.sort();
                audiences.extend(resolved);
            }
            _ => {}
        }
    }
    Ok(Mapped {
        attributes: out,
        audiences,
    })
}

/// `SamlProtocol.isPostBinding(authSession)`.
fn post_binding(client: &Client, tab: &AuthSession) -> bool {
    tab.note(super::SAML_BINDING) == Some(super::POST_BINDING)
        || attribute_true(client, "saml.force.post.binding")
}

/// `SamlProtocol.authenticated` for the tab's user session `sid`: the response document to the assertion consumer
/// URL. `html` is whether the answer is a login form's (`BrowserHistoryHelper`, the login forms' security headers).
#[allow(clippy::too_many_arguments)]
pub async fn authenticated(
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: &User,
    sid: &str,
    notes: &[(String, String)],
    headers: Headers,
    html: bool,
) -> Result<Response, String> {
    let note = |k: &str| notes.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let redirect = tab.redirect_uri.clone();
    let relay_state = tab.note(super::RELAY_STATE).map(str::to_owned);
    let assertion_lifespan = client
        .attribute("saml.assertion.lifespan")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0);
    let now = crate::clock::current_time_millis();
    let mut login = LoginResponse {
        key_extension: None,
        id: format!("ID_{}", crate::crypto::uuid_v4()),
        assertion_id: format!("ID_{}", crate::crypto::uuid_v4()),
        issuer: crate::oidc::verify::realm_url(request, realm),
        destination: redirect.clone(),
        request_id: tab.note(super::SAML_REQUEST_ID).map(str::to_owned),
        audience: client.client_id.clone(),
        name_id_format: note(SAML_NAME_ID_FORMAT).unwrap_or_else(|| NAMEID_UNSPECIFIED.into()),
        name_id: note(SAML_NAME_ID).unwrap_or_default(),
        now,
        response_instant: now,
        authn_instant: now,
        assertion_lifespan: assertion_lifespan
            .unwrap_or_else(|| realm.column_i64("access_code_lifespan")),
        subject_lifespan: assertion_lifespan
            .unwrap_or_else(|| realm.column_i64("access_token_lifespan")),
        session_lifespan: realm.column_i64("sso_max_lifespan"),
        // `SamlSessionUtils.getSessionIndex`: the user session's id and the client's.
        session_index: format!("{sid}::{}", client.id),
        authn_statement: attribute_true(client, "saml.authnstatement"),
        one_time_use: attribute_true(client, "saml.onetimeuse.condition"),
        attributes: Vec::new(),
        extra_audiences: Vec::new(),
    };
    let mapped = match attributes(realm, client, user, sid).await {
        Ok(mapped) => mapped,
        Err(Failure::Caught(e)) => {
            log_failed(&e);
            return Ok(failed_to_process(
                request, realm, client, tab, headers, html,
            ));
        }
        Err(Failure::Other(e)) => return Err(e),
    };
    login.attributes = mapped.attributes;
    login.extra_audiences = mapped.audiences;
    // `buildArtifactAuthenticatedResponse`: the unsigned response kept, an artifact sent; the resolve signs it.
    if tab.note(super::artifact::ARTIFACT_NOTE) == Some("true") {
        let message = login.response(login.assertion());
        let artifact = super::artifact::build_and_store(
            request, realm, sid, &client.id, message, false, false,
        )
        .await?;
        return Ok(super::artifact::answer(
            request,
            realm,
            &redirect,
            &artifact,
            relay_state.as_deref(),
            post_binding(client, tab),
            headers,
            html,
            html.then_some(tab),
        ));
    }
    // `SamlProtocolUtils.setupEncryption`: an unusable encryption certificate or algorithm is the error
    // page (`ErrorPage.error(..., FAILED_TO_PROCESS_RESPONSE)`), the user session already established.
    let encryption = match super::encrypt::setup(&realm.id, client) {
        Ok(e) => e,
        Err(e) => {
            log_failed(&e);
            return Ok(failed_to_process(
                request, realm, client, tab, headers, html,
            ));
        }
    };
    let sign_document = attribute_true(client, "saml.server.signature");
    let sign_assertion = attribute_true(client, "saml.assertion.signature");
    // The ECP profile's `buildAuthenticatedResponse` takes `bindingBuilder.postBinding(document).getDocument()`: the
    // document is built, encrypted and signed as the POST binding's, and sent as a SOAP message.
    let soap = super::soap::active();
    let post = soap || post_binding(client, tab);
    // The redirect binding encrypts before it signs assertions, which then finds none (`BaseRedirectBindingBuilder`).
    let sign_assertion = sign_assertion && (post || encryption.is_none());
    let mut query_signer = None;
    let document = if sign_document || sign_assertion {
        let algorithm = client
            .attribute("saml.signature.algorithm")
            .and_then(SignatureAlgorithm::from_name)
            .unwrap_or(SignatureAlgorithm::RsaSha256);
        // `keyManager.getActiveKey(realm, SIG, RS256)`.
        let key = realm
            .active_key("SIG", "RS256")
            .ok_or("the realm has no active RS256 key")?;
        let (rsa, certificate) = match &key.material {
            crate::realm::Material::Rsa {
                key,
                certificate: Some(certificate),
            } => (key, certificate),
            _ => return Err("the realm's RS256 key has no certificate".into()),
        };
        // `samlClient.getXmlSigKeyInfoKeyNameTransformer().getKeyName(kid, certificate)`.
        let key_name = super::idp_logout::KeyName::Transformer(
            client
                .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                .unwrap_or("KEY_ID")
                .to_owned(),
        )
        .of(key);
        // The ECP profile signs as the POST binding but is no POST binding for `isPostBinding`.
        if (soap || !post)
            && sign_document
            && attribute_true(client, "saml.server.signature.keyinfo.ext")
        {
            login.key_extension = Some(key_name.clone());
        }
        let digest = |data: &[u8]| algorithm.digest(data);
        let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
        let signer = xml::Signer {
            method: algorithm.xml_signature_method(),
            digest_method: algorithm.xml_digest_method(),
            digest: &digest,
            sign: &sign,
            key_name,
            certificate: certificate.der.clone(),
        };
        // The redirect binding signs the query string, not the document (`RedirectBindingBuilder` with `signDocument`).
        if sign_document && !post {
            query_signer = Some((algorithm, &**rsa));
        }
        login.document_el(
            Some(&signer),
            sign_assertion,
            sign_document && post,
            encryption.as_ref(),
        )
    } else {
        login.document_el(None, false, false, encryption.as_ref())
    };
    let root = match document {
        Ok(d) => d,
        Err(e) => {
            log_failed(&e);
            return Ok(failed_to_process(
                request, realm, client, tab, headers, html,
            ));
        }
    };
    if soap {
        return Ok(super::soap::ecp_response(
            realm, client, &redirect, root, headers,
        ));
    }
    let document = xml::to_string(&root);
    if post {
        post_form(
            request,
            realm,
            Some(client),
            tab,
            &redirect,
            &document,
            relay_state.as_deref(),
            headers,
            html,
            false,
            None,
            None,
        )
        .await
    } else if let Some((algorithm, rsa)) = query_signer {
        let location = super::logout::redirect_uri_of(
            "SAMLResponse",
            &redirect,
            &document,
            relay_state.as_deref().filter(|s| !s.is_empty()),
            Some((&algorithm, rsa)),
        )?;
        Ok(redirect_location(realm, location, headers, html))
    } else {
        redirect_binding(
            realm,
            &redirect,
            &document,
            relay_state.as_deref(),
            headers,
            html,
        )
    }
}

/// `logger.error("failed", e)` of `SamlProtocol.authenticated`.
fn log_failed(e: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.protocol.saml.SamlProtocol",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("failed: {e}"),
    });
}

/// `ErrorPage.error(session, null, BAD_REQUEST, FAILED_TO_PROCESS_RESPONSE)`: the realm's error page with the client
/// in context and no authentication session, after the resource method's `headers` (its cookies); after a login
/// form POST, `BrowserHistoryHelper`'s script rewrites the history entry to the finished tab's action URL.
fn failed_to_process(
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    headers: Headers,
    html: bool,
) -> Response {
    let mut page = crate::theme::resources::error_page_with(
        realm,
        request,
        Some(client),
        400,
        "failedToProcessResponseMessage",
        &[],
    );
    page.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("Cache-Control"));
    if html && request.method == "POST" {
        let mut finished = tab.clone();
        finished.execution = None;
        let url = crate::oidc::browser::action_url(
            request,
            realm,
            &finished,
            None,
            crate::oidc::browser::AUTHENTICATE_PATH,
        );
        let body =
            crate::oidc::browser::with_history_replace(&String::from_utf8_lossy(&page.body), &url);
        for h in &mut page.headers {
            if h.0.eq_ignore_ascii_case("content-length") {
                h.1 = body.len().to_string();
            }
        }
        page.body = body.into_bytes();
    }
    for (i, h) in headers.0.into_iter().enumerate() {
        page.headers.insert(i, h);
    }
    page
}

/// `RedirectBindingBuilder.response`: the deflated, base64 document in the query, no-cache headers.
pub fn redirect_binding(
    realm: &Realm,
    redirect: &str,
    document: &str,
    relay_state: Option<&str>,
    headers: Headers,
    html: bool,
) -> Result<Response, String> {
    use base64::Engine;
    let deflated = crate::crypto::zlib::saml_deflate(document.as_bytes())
        .ok_or("zlib failed to deflate the document")?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(deflated);
    let enc = crate::theme::login_forms::encode_query;
    let mut location = format!(
        "{redirect}{}SAMLResponse={}",
        if redirect.contains('?') { '&' } else { '?' },
        enc(&encoded)
    );
    if let Some(relay_state) = relay_state.filter(|s| !s.is_empty()) {
        location.push_str("&RelayState=");
        location.push_str(&enc(relay_state));
    }
    Ok(redirect_location(realm, location, headers, html))
}

/// `RedirectBindingBuilder.response`'s 302 to a built binding URI: `Pragma` and `Cache-Control: no-cache, no-store`
/// after the resource method's `headers`.
pub fn redirect_location(
    realm: &Realm,
    location: String,
    mut headers: Headers,
    html: bool,
) -> Response {
    headers.push("Cache-Control", "no-cache, no-store");
    let base = if html {
        crate::realm::http::html_security_headers(Response::new(302), Some(realm))
    } else {
        crate::realm::http::security_headers(Response::new(302), Some(realm), false)
    };
    let mut sorted = base.headers;
    sorted.push(("Location", location));
    sorted.push(("Pragma", "no-cache".to_owned()));
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(302);
    for (k, v) in headers.0 {
        r = r.header(k, v);
    }
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    r.header("content-length", "0")
}

/// `PostBindingBuilder.response`: `saml-post-form.ftl` with the base64 document (`LoginFormsProvider.setSamlPost`),
/// rendered with the tab's restart URL; a form posted to the login actions replaces the browser's history entry.
/// `is_request` makes the field `SAMLRequest` (`PostBindingBuilder.request`, a logout request) rather than `SAMLResponse`.
#[allow(clippy::too_many_arguments)]
pub async fn post_form(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    tab: &AuthSession,
    redirect: &str,
    document: &str,
    relay_state: Option<&str>,
    headers: Headers,
    html: bool,
    is_request: bool,
    root_id: Option<&str>,
    message: Option<&str>,
) -> Result<Response, String> {
    use base64::Engine;
    let mut forms = LoginForms::new(RealmView::of(realm));
    forms.realm.localization_texts = crate::email::templates::localization_texts(&realm.id).await?;
    forms.locale_inputs = crate::oidc::browser::locale_inputs(request, Some(tab), None);
    forms.request_path = Some(request.path().to_owned());
    forms.client = client.map(|c| crate::oidc::browser::client_view_for(request, realm, c));
    // A page without an authentication session (the LogoutResponse of `idp_logout`) names no tab.
    forms.tab_id = Some(tab.tab_id.clone()).filter(|t| !t.is_empty());
    // The page of a tab still authenticating carries the `authenticationSession` bean (`authChecker.js`).
    forms.auth_session_id = root_id.map(str::to_owned);
    // The logout tab has no client data: the restart URL then names none.
    forms.client_data = Some(tab.client_data.clone()).filter(|d| !d.is_empty());
    let encoded = base64::engine::general_purpose::STANDARD.encode(document);
    forms.saml_post = Some(SamlPostView {
        url: redirect.to_owned(),
        saml_request: is_request.then(|| encoded.clone()),
        saml_response: (!is_request).then_some(encoded),
        relay_state: relay_state.map(str::to_owned),
    });
    if let Some(message) = message {
        // An error the login forms provider still holds from a page it rendered before this one.
        forms.messages = vec![FormMessage::new(message)];
        forms.message_type = MessageType::Error;
    }
    let locale = forms.locale();
    match forms.render(Page::SamlPostForm) {
        Ok(mut page) => {
            if html && request.method == "POST" {
                // The flow is over: the URL names no execution.
                let mut finished = tab.clone();
                finished.execution = None;
                let url = crate::oidc::browser::action_url(
                    request,
                    realm,
                    &finished,
                    None,
                    crate::oidc::browser::AUTHENTICATE_PATH,
                );
                page = crate::oidc::browser::with_history_replace(&page, &url);
            }
            Ok(headers.page(realm, 200, &locale.to_language_tag(), page))
        }
        Err(e) => Ok(crate::oidc::browser::template_failure(
            realm,
            Page::SamlPostForm,
            &e,
        )),
    }
}
