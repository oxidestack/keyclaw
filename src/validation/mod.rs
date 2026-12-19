//! Client validation: `ValidationUtil.validateClient` with `DefaultClientValidationProvider`
//! (`services/.../validation/DefaultClientValidationProvider.java`), shared by the admin API (`ClientsResource`,
//! `ClientResource`) and client registration (`AbstractClientRegistrationProvider.validateClient`).
//!
//! The client under validation is read from the staged rows of the operation (nothing is written until it passes); the
//! realm from the loaded [`Realm`] plus, when an ACR value needs them, the browser flow's level-of-authentication
//! conditions from the store.

use crate::java::uri as java_uri;

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::rows::Staging;

/// One `ValidationError`: the field, the message and the key of its localized message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub field: &'static str,
    pub message: String,
    pub key: Option<&'static str>,
}

impl Error {
    fn new(field: &'static str, message: impl Into<String>, key: Option<&'static str>) -> Error {
        Error {
            field,
            message: message.into(),
            key,
        }
    }

    /// `getLocalizedMessage(messagesBundle)` over the admin theme's English messages
    /// (`themes/.../base/admin/messages/messages_en.properties`): the bundle's text for a key it has, else the message.
    pub fn admin_localized(&self) -> String {
        self.key
            .and_then(|k| ADMIN_MESSAGES.iter().find(|(key, _)| *key == k))
            .map_or_else(|| self.message.clone(), |(_, text)| (*text).to_owned())
    }
}

/// The admin bundle's entries for the keys these validations use (the others fall back to the message).
const ADMIN_MESSAGES: &[(&str, &str)] = &[
    (
        "clientRedirectURIsFragmentError",
        "Redirect URIs must not contain an URI fragment",
    ),
    (
        "clientRootURLFragmentError",
        "Root URL must not contain an URL fragment",
    ),
    (
        "clientRootURLIllegalSchemeError",
        "Root URL uses an illegal scheme",
    ),
    (
        "clientBaseURLIllegalSchemeError",
        "Base URL uses an illegal scheme",
    ),
    (
        "backchannelLogoutUrlIllegalSchemeError",
        "Backchannel logout URL uses an illegal scheme",
    ),
    (
        "clientRedirectURIsIllegalSchemeError",
        "A redirect URI uses an illegal scheme",
    ),
    ("clientBaseURLInvalid", "Base URL is not a valid URL"),
    ("clientRootURLInvalid", "Root URL is not a valid URL"),
    (
        "clientRedirectURIsInvalid",
        "A redirect URI is not a valid URI",
    ),
    (
        "backchannelLogoutUrlIsInvalid",
        "Backchannel logout URL is not a valid URL",
    ),
    (
        "pairwiseMalformedClientRedirectURI",
        "Client contained an invalid redirect URI.",
    ),
    (
        "pairwiseClientRedirectURIsMissingHost",
        "Client redirect URIs must contain a valid host component.",
    ),
    (
        "pairwiseClientRedirectURIsMultipleHosts",
        "Without a configured Sector Identifier URI, client redirect URIs must not contain multiple host components.",
    ),
    (
        "pairwiseMalformedSectorIdentifierURI",
        "Malformed Sector Identifier URI.",
    ),
    (
        "pairwiseFailedToGetRedirectURIs",
        "Failed to get redirect URIs from the Sector Identifier URI.",
    ),
    (
        "pairwiseRedirectURIsMismatch",
        "Client redirect URIs does not match redirect URIs fetched from the Sector Identifier URI.",
    ),
    (
        "duplicatedJwksSettings",
        "The \"Use JWKS\" switch and the switch \"Use JWKS URL\" cannot be ON at the same time.",
    ),
    (
        "clientIdleExceedsRealmRememberMeIdle",
        "Client session idle timeout cannot exceed realm SSO session idle timeout and RememberMe idle timeout.",
    ),
    (
        "clientSessionIdleTimeoutExceedsRealm",
        "Client session idle timeout cannot exceed realm SSO session idle timeout.",
    ),
    (
        "clientSessionMaxLifespanExceedsRealm",
        "Client session max lifespan cannot exceed realm SSO session max lifespan.",
    ),
    (
        "clientSessionMaxLifespanExceedsRealmRememberMeMaxSpan",
        "Client session max lifespan cannot exceed realm SSO session max lifespan and RememberMe Max span.",
    ),
];

/// The outcome of a validation: the errors (a `HashSet`: equal errors once, in the order found here; the oracle's
/// order of several errors is its `HashSet`'s), or an exception the validation itself throws (answered 500).
pub type Outcome = Result<Vec<Error>, String>;

/// How the pairwise subject validation runs.
#[derive(Debug, Clone)]
pub enum Pairwise {
    /// `validatePairwiseInClientModel`: the sector identifier URI of each pairwise mapper of the client (`None`
    /// when the mapper has none).
    Model(Vec<Option<String>>),
    /// `validatePairwiseInOIDCClient`: the registration metadata's `subject_type` is pairwise, and its
    /// `sector_identifier_uri`.
    Oidc {
        pairwise: bool,
        sector: Option<String>,
    },
}

/// The `ClientModel` the validation reads.
#[derive(Debug, Clone, Default)]
pub struct ClientView {
    pub client_id: Option<String>,
    pub protocol: Option<String>,
    pub root_url: Option<String>,
    pub base_url: Option<String>,
    pub management_url: Option<String>,
    pub redirect_uris: Vec<String>,
    pub attributes: HashMap<String, String>,
}

impl ClientView {
    /// The client `id` as the staged rows hold it.
    pub fn from_staging(st: &Staging, id: &str) -> ClientView {
        let row = st.find("client", &[("id", id)]);
        let column = |name: &str| row.as_ref().and_then(|r| r.opt(name).map(str::to_owned));
        ClientView {
            client_id: column("client_id"),
            protocol: column("protocol"),
            root_url: column("root_url"),
            base_url: column("base_url"),
            management_url: column("management_url"),
            redirect_uris: st
                .rows("redirect_uris")
                .iter()
                .filter(|r| r.str("client_id") == id)
                .map(|r| r.str("value").to_owned())
                .collect(),
            attributes: st
                .rows("client_attributes")
                .iter()
                .filter(|r| r.str("client_id") == id)
                .filter_map(|r| Some((r.str("name").to_owned(), r.opt("value")?.to_owned())))
                .collect(),
        }
    }

    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }
}

/// `PairwiseSubMapperUtils.getPairwiseSubMappers(toRepresentation(client))` after a create or update: the sector
/// identifier URI of each pairwise mapper. A new client's mappers are its staged rows; an updated client's are the
/// representation's `protocolMappers` when it has them (`updateClientProtocolMappers` makes the client's mappers
/// exactly those), else the stored ones.
pub fn pairwise_sectors(
    st: &Staging,
    id: &str,
    rep: &Value,
    existing: Option<&Client>,
) -> Vec<Option<String>> {
    const SUFFIX: &str = "-pairwise-sub-mapper";
    const SECTOR: &str = "sectorIdentifierUri";
    let Some(existing) = existing else {
        return st
            .rows("protocol_mapper")
            .iter()
            .filter(|r| r.str("client_id") == id && r.str("protocol_mapper_name").ends_with(SUFFIX))
            .map(|m| {
                st.find(
                    "protocol_mapper_config",
                    &[("protocol_mapper_id", m.str("id")), ("name", SECTOR)],
                )
                .and_then(|c| c.opt("value").map(str::to_owned))
            })
            .collect();
    };
    match crate::realm::import::field(rep, "protocolMappers") {
        Some(Value::Array(mappers)) => mappers
            .iter()
            .filter(|m| {
                crate::realm::import::text(crate::realm::import::field(m, "protocolMapper"))
                    .is_some_and(|t| t.ends_with(SUFFIX))
            })
            .map(|m| {
                crate::realm::import::clients::mapper_config(m)
                    .into_iter()
                    .find(|(k, _)| k == SECTOR)
                    .map(|(_, v)| v)
            })
            .collect(),
        _ => existing
            .mappers
            .iter()
            .filter(|m| m.mapper.ends_with(SUFFIX))
            .map(|m| m.config(SECTOR).map(str::to_owned))
            .collect(),
    }
}

/// `DefaultClientValidationProvider.validate`: client id, URLs, pairwise, CIBA, jwks (not for an OIDC registration),
/// default and minimum ACR values, client session timeouts (not for an OIDC registration).
pub async fn validate(realm: &Realm, client: &ClientView, pairwise: &Pairwise) -> Outcome {
    let mut v = validate_head(client);
    let oidc = matches!(pairwise, Pairwise::Oidc { .. });
    match pairwise {
        Pairwise::Model(sectors) => {
            for sector in sectors {
                validate_pairwise(&mut v, client, sector.as_deref()).await;
            }
        }
        Pairwise::Oidc { pairwise, sector } => {
            if *pairwise || sector.as_deref().is_some_and(|s| !s.is_empty()) {
                validate_pairwise(&mut v, client, sector.as_deref()).await;
            }
        }
    }
    validate_ciba(&mut v, realm, client)?;
    if !oidc {
        validate_jwks(&mut v, client);
    }
    let levels = if acr_needs_levels(realm, client) {
        Some(browser_flow_levels(realm).await?)
    } else {
        None
    };
    validate_acr(&mut v, realm, client, levels.as_deref());
    if !oidc {
        validate_client_session_timeout(&mut v, realm, client);
    }
    Ok(v.errors)
}

/// [`validate`] for a client of a realm import (`DefaultExportImportManager.createClients`:
/// `validatePairwiseInClientModel`), over the new realm's staged rows: `tables` holds the realm's flows, so the
/// browser flow's level-of-authentication conditions are read from them, not from the store. Synchronous: the
/// sector identifier URI of a pairwise mapper is fetched blocking ([`crate::outgoing::get`]).
pub fn validate_import(
    realm: &Realm,
    tables: &crate::realm::Tables,
    client: &ClientView,
    sectors: &[Option<String>],
) -> Outcome {
    let mut v = validate_head(client);
    for sector in sectors {
        if let Err((message, key)) = pairwise_check_blocking(
            client.root_url.as_deref(),
            &client.redirect_uris,
            sector.as_deref(),
        ) {
            v.add(Error::new("pairWise", message, Some(key)));
        }
    }
    validate_ciba(&mut v, realm, client)?;
    validate_jwks(&mut v, client);
    let levels = if acr_needs_levels(realm, client) {
        Some(levels_in(realm, tables, tables)?)
    } else {
        None
    };
    validate_acr(&mut v, realm, client, levels.as_deref());
    validate_client_session_timeout(&mut v, realm, client);
    Ok(v.errors)
}

/// `getAllErrorsAsString()`: the (unlocalized) messages joined with `"; "`.
pub fn all_errors_as_string(errors: &[Error]) -> String {
    errors
        .iter()
        .map(|e| e.message.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// `validateClientId` and the URL checks, which run first.
fn validate_head(client: &ClientView) -> Validation {
    let mut v = Validation::default();
    // `validateClientId`.
    if client
        .client_id
        .as_deref()
        .is_none_or(|c| c.trim().is_empty())
    {
        v.add(Error::new("", "Client ID cannot be blank", None));
    }
    validate_urls(&mut v, client);
    v
}

#[derive(Default)]
struct Validation {
    errors: Vec<Error>,
}

impl Validation {
    fn add(&mut self, e: Error) {
        if !self.errors.contains(&e) {
            self.errors.push(e);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------------------------------------------

/// `FieldMessages`: field id, invalid / fragment / scheme messages and their keys.
struct Field {
    id: &'static str,
    invalid: (&'static str, &'static str),
    fragment: Option<(&'static str, &'static str)>,
    scheme: (&'static str, &'static str),
}

const fn field(
    id: &'static str,
    invalid: (&'static str, &'static str),
    fragment: Option<(&'static str, &'static str)>,
    scheme: (&'static str, &'static str),
) -> Field {
    Field {
        id,
        invalid,
        fragment,
        scheme,
    }
}

const ROOT_URL: Field = field(
    "rootUrl",
    ("Root URL is not a valid URL", "clientRootURLInvalid"),
    Some((
        "Root URL must not contain an URL fragment",
        "clientRootURLFragmentError",
    )),
    (
        "Root URL uses an illegal scheme",
        "clientRootURLIllegalSchemeError",
    ),
);
const BASE_URL: Field = field(
    "baseUrl",
    ("Base URL is not a valid URL", "clientBaseURLInvalid"),
    None,
    (
        "Base URL uses an illegal scheme",
        "clientBaseURLIllegalSchemeError",
    ),
);
const REDIRECT_URIS: Field = field(
    "redirectUris",
    (
        "A redirect URI is not a valid URI",
        "clientRedirectURIsInvalid",
    ),
    Some((
        "Redirect URIs must not contain an URI fragment",
        "clientRedirectURIsFragmentError",
    )),
    (
        "A redirect URI uses an illegal scheme",
        "clientRedirectURIsIllegalSchemeError",
    ),
);
const BACKCHANNEL_LOGOUT_URL: Field = field(
    "backchannelLogoutUrl",
    (
        "Backchannel logout URL is not a valid URL",
        "backchannelLogoutUrlIsInvalid",
    ),
    None,
    (
        "Backchannel logout URL uses an illegal scheme",
        "backchannelLogoutUrlIllegalSchemeError",
    ),
);
const LOGO_URI: Field = field(
    "logoUri",
    ("Logo URL is not a valid URL", "logoURLInvalid"),
    None,
    (
        "Logo URL uses an illegal scheme",
        "logoURLIllegalSchemeError",
    ),
);
const POLICY_URI: Field = field(
    "policyUri",
    ("Policy URL is not a valid URL", "policyURLInvalid"),
    None,
    (
        "Policy URL uses an illegal scheme",
        "policyURLIllegalSchemeError",
    ),
);
const TOS_URI: Field = field(
    "tosUri",
    ("Terms of service URL is not a valid URL", "tosURLInvalid"),
    None,
    (
        "Terms of service URL uses an illegal scheme",
        "tosURLIllegalSchemeError",
    ),
);
const ADMIN_URL: Field = field(
    "masterSamlProcessingUrl",
    (
        "Master SAML Processing URL is not a valid URL",
        "adminUrlURLInvalid",
    ),
    None,
    (
        "Master SAML Processing URL uses an illegal scheme",
        "adminUrlURLIllegalSchemeError",
    ),
);

/// The SAML client attributes checked as URLs: attribute (also the field id), the invalid and scheme messages and keys.
const SAML_URLS: &[(&str, (&str, &str), (&str, &str))] = &[
    (
        "saml_assertion_consumer_url_post",
        (
            "Assertion Consumer Service POST Binding URL is not a valid URL",
            "samlAssertionConsumerUrlPostURLInvalid",
        ),
        (
            "Assertion Consumer Service POST Binding URL uses an illegal scheme",
            "samlAssertionConsumerUrlPostURLIllegalSchemeError",
        ),
    ),
    (
        "saml_assertion_consumer_url_redirect",
        (
            "Assertion Consumer Service Redirect Binding URL is not a valid URL",
            "samlAssertionConsumerUrlRedirectURLInvalid",
        ),
        (
            "Assertion Consumer Service Redirect Binding URL uses an illegal scheme",
            "samlAssertionConsumerUrlRedirectURLIllegalSchemeError",
        ),
    ),
    (
        "saml_artifact_binding_url",
        (
            "Artifact Binding URL is not a valid URL",
            "samlAssertionConsumerUrlArtifactURLInvalid",
        ),
        (
            "Artifact Binding URL uses an illegal scheme",
            "samlAssertionConsumerUrlArtifactURLIllegalSchemeError",
        ),
    ),
    (
        "saml_single_logout_service_url_post",
        (
            "Logout Service POST Binding URL is not a valid URL",
            "samlLogoutServiceUrlPostURLInvalid",
        ),
        (
            "Logout Service POST Binding URL uses an illegal scheme",
            "samlLogoutServiceUrlPostURLIllegalSchemeError",
        ),
    ),
    (
        "saml_single_logout_service_url_artifact",
        (
            "Logout Service ARTIFACT Binding URL is not a valid URL",
            "samlLogoutServiceUrlArtifactURLInvalid",
        ),
        (
            "Logout Service ARTIFACT Binding URL uses an illegal scheme",
            "samlLogoutServiceUrlArtifactURLIllegalSchemeError",
        ),
    ),
    (
        "saml_single_logout_service_url_redirect",
        (
            "Logout Service Redirect Binding URL is not a valid URL",
            "samlLogoutServiceUrlRedirectURLInvalid",
        ),
        (
            "Logout Service Redirect Binding URL uses an illegal scheme",
            "samlLogoutServiceUrlRedirectURLIllegalSchemeError",
        ),
    ),
    (
        "saml_single_logout_service_url_soap",
        (
            "Logout Service SOAP Binding URL is not a valid URL",
            "samlLogoutServiceUrlSoapURLInvalid",
        ),
        (
            "Logout Service SOAP Binding URL uses an illegal scheme",
            "samlAssertionConsumerUrlPostURLIllegalSchemeError",
        ),
    ),
    (
        "saml_artifact_resolution_service_url",
        (
            "Artifact Resolution Service is not a valid URL",
            "samlAssertionConsumerUrlPostURLInvalid",
        ),
        (
            "Artifact Resolution Service uses an illegal scheme",
            "samlAssertionConsumerUrlPostURLIllegalSchemeError",
        ),
    ),
    (
        "saml.metadataDescriptorUrl",
        (
            "Metadata descriptor URL is not a valid URL",
            "saml.metadataDescriptorUrl",
        ),
        (
            "Metadata descriptor URL uses an illegal scheme",
            "saml.metadataDescriptorUrl",
        ),
    ),
];

/// The made-up server URL `validateUrls` resolves relative URLs against (validation may run outside a request).
const AUTH_SERVER_URL: &str = "https://localhost/auth";

/// `ResolveRelative.resolveRootUrl(frontendUrl, adminUrl, rootUrl)` with both URLs the made-up one.
fn resolve_root_url(root_url: Option<&str>) -> Option<String> {
    match root_url {
        Some("${authBaseUrl}" | "${authAdminUrl}") => {
            Some(AUTH_SERVER_URL.trim_end_matches('/').to_owned())
        }
        other => other.map(str::to_owned),
    }
}

/// `ResolveRelative.resolveRelativeUri(frontendUrl, adminUrl, rootUrl, url)` with the made-up server URL: `None` for a
/// relative URL without a root URL, which `UriBuilder.replacePath` makes a valid, fragment-free URL that no check
/// can refuse.
fn resolve_relative_uri(root_url: Option<&str>, url: Option<&str>) -> Option<String> {
    let url = url?;
    let resolved = if !url.starts_with('/') {
        url.to_owned()
    } else if let Some(root) = root_url.filter(|r| !r.is_empty()) {
        format!("{}{url}", resolve_root_url(Some(root)).unwrap_or_default())
    } else {
        return None;
    };
    Some(replace_properties(&resolved))
}

fn validate_urls(v: &mut Validation, client: &ClientView) {
    let root_url = resolve_root_url(client.root_url.as_deref());
    // The base and backchannel logout URLs are resolved against the server URL, not the client's root URL.
    let base_url = resolve_relative_uri(Some(AUTH_SERVER_URL), client.base_url.as_deref());
    let backchannel = resolve_relative_uri(
        Some(AUTH_SERVER_URL),
        client.attribute("backchannel.logout.url"),
    );
    check_uri(v, &ROOT_URL, root_url.as_deref(), true, true);
    check_uri(v, &BASE_URL, base_url.as_deref(), true, false);
    check_uri(
        v,
        &BACKCHANNEL_LOGOUT_URL,
        backchannel.as_deref(),
        true,
        false,
    );
    for uri in &client.redirect_uris {
        let resolved = resolve_relative_uri(root_url.as_deref(), Some(uri));
        check_uri(v, &REDIRECT_URIS, resolved.as_deref(), false, true);
    }
    check_uri_logo(v, client.attribute("logoUri"));
    check_uri(v, &POLICY_URI, client.attribute("policyUri"), true, false);
    check_uri(v, &TOS_URI, client.attribute("tosUri"), true, false);
    if client.protocol.as_deref() == Some("saml") {
        check_uri(v, &ADMIN_URL, client.management_url.as_deref(), true, false);
        for (attribute, invalid, scheme) in SAML_URLS {
            let f = Field {
                id: attribute,
                invalid: *invalid,
                fragment: None,
                scheme: *scheme,
            };
            check_uri(v, &f, client.attribute(attribute), true, false);
        }
    }
}

/// `checkUri(field, url, context, checkValidUrl, checkFragment)`.
fn check_uri(
    v: &mut Validation,
    f: &Field,
    url: Option<&str>,
    check_valid_url: bool,
    check_fragment: bool,
) {
    let Some(url) = url.filter(|u| !u.is_empty()) else {
        return;
    };
    let invalid = || Error::new(f.id, f.invalid.0, Some(f.invalid.1));
    let to_check = if f.id == BACKCHANNEL_LOGOUT_URL.id {
        // A parametrised backchannel logout URL (`http://{host}/{path}`) is checked with its braces escaped.
        if !curly_brackets_balanced(url) {
            v.add(invalid());
            return;
        }
        url.replace('{', "%7B").replace('}', "%7D")
    } else {
        url.to_owned()
    };
    let uri = match java_uri::parse(&to_check) {
        Ok(u) => u,
        Err(_) => {
            v.add(invalid());
            return;
        }
    };
    let mut valid = true;
    if matches!(uri.scheme.as_deref(), Some("data" | "javascript")) {
        v.add(Error::new(f.id, f.scheme.0, Some(f.scheme.1)));
        valid = false;
    }
    if check_fragment
        && uri.fragment.is_some()
        && let Some((message, key)) = f.fragment
    {
        v.add(Error::new(f.id, message, Some(key)));
        valid = false;
    }
    if check_valid_url && valid && java_uri::to_url_problem(&to_check, &uri).is_some() {
        v.add(invalid());
    }
}

/// `checkUriLogo`: only `javascript:` is refused (a `data:` logo is fine).
fn check_uri_logo(v: &mut Validation, url: Option<&str>) {
    let Some(url) = url.filter(|u| !u.is_empty()) else {
        return;
    };
    match java_uri::parse(url) {
        Err(_) => v.add(Error::new(
            LOGO_URI.id,
            LOGO_URI.invalid.0,
            Some(LOGO_URI.invalid.1),
        )),
        Ok(uri) if uri.scheme.as_deref() == Some("javascript") => v.add(Error::new(
            LOGO_URI.id,
            LOGO_URI.scheme.0,
            Some(LOGO_URI.scheme.1),
        )),
        Ok(_) => {}
    }
}

/// `checkCurlyBracketsBalanced`.
pub fn curly_brackets_balanced(url: &str) -> bool {
    let mut depth = 0usize;
    for c in url.chars() {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => return false,
            '}' => depth -= 1,
            _ => {}
        }
    }
    depth == 0
}

/// `StringPropertyReplacer.replaceProperties` with Keycloak's default resolver (`SystemEnvProperties` over no allowed
/// environment variables). Not ported: system properties of the server (`${user.home}` and the like stay as they
/// are); `${/}`, `${:}` and `${key:default}` defaults are.
pub fn replace_properties(s: &str) -> String {
    let Some(index) = s.find("${") else {
        return s.to_owned();
    };
    let chars: Vec<char> = s[index..].chars().collect();
    let mut pos = 0;
    let (rest, _) = replace_stream(&chars, &mut pos, false);
    format!("{}{rest}", &s[..index])
}

/// The replacing stream of `replaceProperties(InputStream, readUntilCurlyBrace, resolver)`: the text up to the end (or,
/// reading a key, up to its `}`), and whether a closing `}` ended it.
fn replace_stream(chars: &[char], pos: &mut usize, until_brace: bool) -> (String, bool) {
    let mut out = String::new();
    while *pos < chars.len() {
        let c = chars[*pos];
        *pos += 1;
        if c == '}' && until_brace {
            return (out, true);
        }
        if c != '$' {
            out.push(c);
            continue;
        }
        let Some(&next) = chars.get(*pos) else {
            // `(byte) -1` after the `$`: not valid UTF-8.
            out.push('$');
            out.push('\u{FFFD}');
            continue;
        };
        *pos += 1;
        if next != '{' {
            out.push(c);
            out.push(next);
            continue;
        }
        let (key, closed) = replace_stream(chars, pos, true);
        if !closed {
            out.push_str("${");
            out.push_str(&key);
            continue;
        }
        match replace_property(&key) {
            Some(value) => out.push_str(&replace_properties(&value)),
            None => {
                out.push_str("${");
                out.push_str(&key);
                out.push('}');
            }
        }
    }
    (out, false)
}

/// `replaceProperty(resolver, key)`: the separator aliases, else a `key:default` default (nothing resolves).
fn replace_property(key: &str) -> Option<String> {
    match key {
        "/" => Some("/".into()),
        ":" => Some(":".into()),
        _ => match key.find(':') {
            Some(colon) if colon > 0 => Some(key[colon + 1..].to_owned()),
            _ => None,
        },
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pairwise subject identifiers
// ---------------------------------------------------------------------------------------------------------------

/// `PairwiseSubMapperUtils.resolveValidRedirectUris`: relative ones against the root URL (dropped without one), blanks
/// dropped, as a set.
fn resolve_valid_redirect_uris(root_url: Option<&str>, uris: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for uri in uris {
        let resolved = if uri.starts_with('/') {
            match root_url.filter(|r| !r.is_empty()) {
                Some(root) => format!("{root}{uri}"),
                None => continue,
            }
        } else {
            uri.clone()
        };
        if !resolved.trim().is_empty() && !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

/// `validatePairwise` (`PairwiseSubMapperValidator.validate(session, rootUrl, redirectUris, sectorIdentifierUri)`).
async fn validate_pairwise(v: &mut Validation, client: &ClientView, sector: Option<&str>) {
    if let Err((message, key)) =
        pairwise_check(client.root_url.as_deref(), &client.redirect_uris, sector).await
    {
        v.add(Error::new("pairWise", message, Some(key)));
    }
}

/// `PairwiseSubMapperValidator.validate`: the error message and key of its `ProtocolMapperConfigException`.
pub async fn pairwise_check(
    root_url: Option<&str>,
    redirect_uris: &[String],
    sector: Option<&str>,
) -> Result<(), (&'static str, &'static str)> {
    let Some(url) = pairwise_sector_to_fetch(root_url, redirect_uris, sector)? else {
        return Ok(());
    };
    let fetched = tokio::task::spawn_blocking(move || crate::outgoing::get(&url, &[]))
        .await
        .ok()
        .and_then(Result::ok)
        .filter(|r| r.status < 300)
        .map(|r| r.body);
    pairwise_sector_match(root_url, redirect_uris, fetched)
}

/// [`pairwise_check`] with the sector identifier URI fetched on this thread (`block_in_place` on a multi-thread
/// runtime's worker, so the other tasks move on).
pub fn pairwise_check_blocking(
    root_url: Option<&str>,
    redirect_uris: &[String],
    sector: Option<&str>,
) -> Result<(), (&'static str, &'static str)> {
    let Some(url) = pairwise_sector_to_fetch(root_url, redirect_uris, sector)? else {
        return Ok(());
    };
    let fetch = || crate::outgoing::get(&url, &[]);
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let fetched = if multi_thread {
        tokio::task::block_in_place(fetch)
    } else {
        fetch()
    };
    let fetched = fetched.ok().filter(|r| r.status < 300).map(|r| r.body);
    pairwise_sector_match(root_url, redirect_uris, fetched)
}

/// The part of `PairwiseSubMapperValidator.validate` before the sector identifier fetch: the redirect URI hosts
/// without a sector identifier (`Ok(None)` when they pass), else the sector identifier URI checked and returned.
fn pairwise_sector_to_fetch(
    root_url: Option<&str>,
    redirect_uris: &[String],
    sector: Option<&str>,
) -> Result<Option<String>, (&'static str, &'static str)> {
    let Some(sector) = sector.filter(|s| !s.is_empty()) else {
        // `validateClientRedirectUris`: the set of hosts (a URI without one counts as `null`) must be exactly one.
        let mut hosts: Vec<Option<String>> = Vec::new();
        for uri in resolve_valid_redirect_uris(root_url, redirect_uris) {
            let host = java_uri::parse(&uri)
                .map_err(|_| {
                    (
                        "Client contained an invalid redirect URI.",
                        "pairwiseMalformedClientRedirectURI",
                    )
                })?
                .host;
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        if hosts.is_empty() {
            return Err((
                "Client redirect URIs must contain a valid host component.",
                "pairwiseClientRedirectURIsMissingHost",
            ));
        }
        if hosts.len() > 1 {
            return Err((
                "Without a configured Sector Identifier URI, client redirect URIs must not contain multiple host components.",
                "pairwiseClientRedirectURIsMultipleHosts",
            ));
        }
        return Ok(None);
    };
    // `validateSectorIdentifierUri(uri)`: a scheme and a host.
    match java_uri::parse(sector) {
        Ok(u) if u.scheme.is_some() && u.host.is_some() => {}
        _ => {
            return Err((
                "Invalid Sector Identifier URI.",
                "pairwiseMalformedSectorIdentifierURI",
            ));
        }
    }
    Ok(Some(sector.to_owned()))
}

/// The rest of `PairwiseSubMapperValidator.validate`: `getSectorRedirects` (`HttpClientProvider.getString`: a status
/// of 300 or more, a failure or no body is an `IOException`, here `None`), then the body as a JSON list of strings
/// that every resolved redirect URI must match.
fn pairwise_sector_match(
    root_url: Option<&str>,
    redirect_uris: &[String],
    fetched: Option<Vec<u8>>,
) -> Result<(), (&'static str, &'static str)> {
    let failed = (
        "Failed to get redirect URIs from the Sector Identifier URI.",
        "pairwiseFailedToGetRedirectURIs",
    );
    let Some(body) = fetched else {
        return Err(failed);
    };
    let sector_redirects: Vec<String> = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => out.push(s),
                    _ => return Err(failed),
                }
            }
            out
        }
        _ => return Err(failed),
    };
    let matches = resolve_valid_redirect_uris(root_url, redirect_uris)
        .iter()
        .all(|r| matches_redirect(&sector_redirects, r));
    if !matches {
        return Err((
            "Client redirect URIs does not match redirect URIs fetched from the Sector Identifier URI.",
            "pairwiseRedirectURIsMismatch",
        ));
    }
    Ok(())
}

/// `PairwiseSubMapperUtils.matchesRedirect`.
fn matches_redirect(valid: &[String], redirect: &str) -> bool {
    for v in valid {
        if v.ends_with('*') && !v.contains('?') {
            let r = redirect.split('?').next().unwrap_or(redirect);
            let mut length = v.len() - 1;
            let stripped = &v[..length];
            if r.starts_with(stripped) {
                return true;
            }
            if length > 1 && stripped.as_bytes()[length - 1] == b'/' {
                length -= 1;
            }
            if &v[..length] == r {
                return true;
            }
        } else if v == redirect {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------------------------
// CIBA, jwks
// ---------------------------------------------------------------------------------------------------------------

/// `CibaClientValidation.validate`.
fn validate_ciba(v: &mut Validation, realm: &Realm, client: &ClientView) -> Result<(), String> {
    let mode = client
        .attribute("ciba.backchannel.token.delivery.mode")
        .filter(|m| !m.trim().is_empty())
        .or_else(|| {
            realm
                .attribute("cibaBackchannelTokenDeliveryMode")
                .filter(|m| !m.is_empty())
        })
        .unwrap_or("poll");
    if !matches!(mode, "poll" | "ping") {
        v.add(Error::new(
            "cibaBackchannelTokenDeliveryMode",
            "Unsupported requested CIBA Backchannel Token Delivery Mode",
            Some("invalidCibaBackchannelTokenDeliveryMode"),
        ));
    }
    let endpoint = client.attribute("ciba.backchannel.client.notification.endpoint");
    if mode == "ping" && endpoint.is_none() {
        v.add(Error::new(
            "cibaBackchannelClientNotificationEndpoint",
            "CIBA Backchannel Client Notification Endpoint must be set for the CIBA ping mode",
            Some("missingCibaBackchannelClientNotificationEndpoint"),
        ));
    }
    if let Some(url) = endpoint
        && let Err(message) = check_url(realm, url, "backchannel_client_notification_endpoint")
    {
        v.add(Error::new(
            "cibaBackchannelClientNotificationEndpoint",
            message,
            Some("invalidBackchannelClientNotificationEndpoint"),
        ));
    }
    // `Enum.valueOf(Algorithm.class, alg)`, then the signature provider's `isAsymmetricAlgorithm`.
    if let Some(alg) = client.attribute("ciba.backchannel.auth.request.signing.alg") {
        match alg {
            "none" | "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256"
            | "ES384" | "ES512" | "EdDSA" => {}
            "HS256" | "HS384" | "HS512" => v.add(Error::new(
                "cibaBackchannelAuthRequestSigningAlg",
                "Unsupported requested CIBA Backchannel Authentication Request Signing Algorithm",
                Some("invalidCibaBackchannelAuthRequestSigningAlg"),
            )),
            // No signature provider by these names: `signatureProvider.isAsymmetricAlgorithm()` on null.
            "Ed25519" | "Ed448" => {
                return Err(format!(
                    "Cannot invoke \"org.keycloak.crypto.SignatureProvider.isAsymmetricAlgorithm()\" because \"signatureProvider\" is null ({alg})"
                ));
            }
            other => {
                return Err(format!(
                    "No enum constant org.keycloak.jose.jws.Algorithm.{other}"
                ));
            }
        }
    }
    Ok(())
}

/// `UriUtils.checkUrl(sslRequired, url, name)`.
fn check_url(realm: &Realm, url: &str, name: &str) -> Result<(), String> {
    if java_uri::url_problem(url).is_some() {
        return Err(format!("The url [{name}] is malformed"));
    }
    let (protocol, host) = java_uri::url_protocol_host(url);
    if protocol != "http" && protocol != "https" {
        return Err(format!("Invalid protocol/scheme for url [{name}]"));
    }
    let ssl_required = realm
        .column_str("ssl_required")
        .unwrap_or("external")
        .to_owned();
    if protocol != "https"
        && crate::outgoing::blocking(|| crate::realm::idps::ssl_is_required(&ssl_required, &host))
    {
        return Err(format!("The url [{name}] requires secure connections"));
    }
    Ok(())
}

/// `validateJwks`: `use.jwks.url` and `use.jwks.string` both on.
fn validate_jwks(v: &mut Validation, client: &ClientView) {
    let on = |name: &str| {
        client
            .attribute(name)
            .is_some_and(|s| s.eq_ignore_ascii_case("true"))
    };
    if on("use.jwks.url") && on("use.jwks.string") {
        v.add(Error::new(
            "jwksUrl",
            "Illegal to use both jwks_uri and jwks_string",
            Some("duplicatedJwksSettings"),
        ));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ACR values
// ---------------------------------------------------------------------------------------------------------------

/// `String.split("##")` as `getAttributeMultivalued` does it: trailing empty strings dropped, an input without the
/// delimiter as the one element.
fn split_multivalued(value: &str) -> Vec<String> {
    let mut parts: Vec<String> = value.split("##").map(str::to_owned).collect();
    if parts.len() > 1 {
        while parts.last().is_some_and(String::is_empty) {
            parts.pop();
        }
    }
    parts
}

/// `JsonSerialization.readValue(map, Map<String, Integer>)`: the keys, or `None` when it does not read (then the map
/// is empty).
fn acr_loa_keys(map: Option<&str>) -> Option<Vec<String>> {
    let map = map.filter(|m| !m.is_empty())?;
    let Ok(Value::Object(entries)) = serde_json::from_str::<Value>(map) else {
        return None;
    };
    for value in entries.values() {
        let ok = match value {
            Value::Null => true,
            Value::Number(n) => n
                .as_f64()
                .is_some_and(|f| f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX)),
            Value::String(s) => s.is_empty() || java_uri::parse_int(s.trim()).is_some(),
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    Some(entries.keys().cloned().collect())
}

/// `validateDefaultAcrValues` and `validateMinimumAcrValue`.
/// `levels` are the browser flow's ([`browser_flow_levels`]), read when [`acr_needs_levels`].
fn validate_acr(v: &mut Validation, realm: &Realm, client: &ClientView, levels: Option<&[i32]>) {
    let Some((defaults, minimum, map)) = acr_inputs(realm, client) else {
        return;
    };
    let is_level = |acr: &str| levels.is_some_and(|l| l.iter().any(|n| n.to_string() == acr));
    for acr in &defaults {
        if !map.contains(acr) && !is_level(acr) {
            v.add(Error::new(
                "defaultAcrValues",
                "Default ACR values need to contain values specified in the ACR-To-Loa mapping or number levels from set realm browser flow",
                None,
            ));
        }
    }
    if let Some(minimum) = minimum
        && !map.iter().any(|k| k == minimum)
        && !is_level(minimum)
    {
        v.add(Error::new(
            "minimumAcrValue",
            "Minimum ACR value needs to be value specified in the ACR-To-Loa mapping or number level from set realm browser flow",
            None,
        ));
    }
}

/// The client's default ACR values, minimum ACR value and the ACR-to-LoA map's keys (the client's, else the
/// realm's); `None` when the client has neither ACR attribute.
fn acr_inputs<'a>(
    realm: &Realm,
    client: &'a ClientView,
) -> Option<(Vec<String>, Option<&'a str>, Vec<String>)> {
    let defaults = client
        .attribute("default.acr.values")
        .map(split_multivalued)
        .unwrap_or_default();
    let minimum = client.attribute("minimum.acr.value");
    if defaults.is_empty() && minimum.is_none() {
        return None;
    }
    let map = acr_loa_keys(client.attribute("acr.loa.map"))
        .filter(|k| !k.is_empty())
        .or_else(|| acr_loa_keys(realm.attribute("acr.loa.map")))
        .unwrap_or_default();
    Some((defaults, minimum, map))
}

/// Whether [`validate_acr`] reads the browser flow's levels (`LoAUtil.getLoAConfiguredInRealmBrowserFlow` runs, and
/// can throw, only for a value the ACR-to-LoA map lacks).
fn acr_needs_levels(realm: &Realm, client: &ClientView) -> bool {
    acr_inputs(realm, client).is_some_and(|(defaults, minimum, map)| {
        defaults.iter().any(|a| !map.contains(a))
            || minimum.is_some_and(|m| !map.iter().any(|k| k == m))
    })
}

/// `LoAUtil.getLoAConfiguredInRealmBrowserFlow`: 0 and the levels of the `conditional-level-of-authentication`
/// executions in the browser flow and its subflows, or 0 and 1 when there are none.
async fn browser_flow_levels(realm: &Realm) -> Result<Vec<i32>, String> {
    let Some(flow) = realm.column_str("browser_flow").map(str::to_owned) else {
        return Ok(vec![0, 1]);
    };
    let tables = crate::admin::clients::stored(&[
        (
            "authentication_execution",
            vec![("realm_id", json!(realm.id))],
        ),
        ("authenticator_config", vec![("realm_id", json!(realm.id))]),
    ])
    .await?;
    let found = loa_conditions(realm, &tables, flow);
    if found.is_empty() {
        return Ok(vec![0, 1]);
    }
    let entries = if found.iter().flatten().next().is_some() {
        crate::admin::clients::stored(&[("authenticator_config_entry", vec![])]).await?
    } else {
        crate::realm::Tables(Vec::new())
    };
    levels_from(realm, found, &tables, &entries)
}

/// [`browser_flow_levels`] over rows at hand: `tables` holds the realm's executions and authenticator configs,
/// `entries` the config entries.
fn levels_in(
    realm: &Realm,
    tables: &crate::realm::Tables,
    entries: &crate::realm::Tables,
) -> Result<Vec<i32>, String> {
    let Some(flow) = realm.column_str("browser_flow").map(str::to_owned) else {
        return Ok(vec![0, 1]);
    };
    let found = loa_conditions(realm, tables, flow);
    if found.is_empty() {
        return Ok(vec![0, 1]);
    }
    levels_from(realm, found, tables, entries)
}

/// The authenticator config of each `conditional-level-of-authentication` execution in `flow` and its subflows.
fn loa_conditions(
    realm: &Realm,
    tables: &crate::realm::Tables,
    flow: String,
) -> Vec<Option<String>> {
    let executions: Vec<_> = tables
        .rows("authentication_execution")
        .into_iter()
        .filter(|e| e.str("realm_id") == realm.id)
        .collect();
    let mut found: Vec<Option<String>> = Vec::new();
    let mut pending = vec![flow];
    let mut seen: Vec<String> = Vec::new();
    while let Some(flow_id) = pending.pop() {
        if seen.contains(&flow_id) {
            continue;
        }
        seen.push(flow_id.clone());
        let mut in_flow: Vec<_> = executions
            .iter()
            .filter(|e| e.str("flow_id") == flow_id)
            .collect();
        in_flow.sort_by_key(|e| e.value("priority").as_i64().unwrap_or(0));
        for e in in_flow.into_iter().rev() {
            if e.str("authenticator") == "conditional-level-of-authentication" {
                found.push(e.opt("auth_config").map(str::to_owned));
            } else if e.value("authenticator_flow").as_bool() == Some(true)
                && let Some(sub) = e.opt("auth_flow_id")
            {
                pending.push(sub.to_owned());
            }
        }
    }
    found
}

/// 0 and the `loa-condition-level` of each found condition whose config exists.
fn levels_from(
    realm: &Realm,
    found: Vec<Option<String>>,
    tables: &crate::realm::Tables,
    entries: &crate::realm::Tables,
) -> Result<Vec<i32>, String> {
    let configs: Vec<_> = tables
        .rows("authenticator_config")
        .into_iter()
        .filter(|c| c.str("realm_id") == realm.id)
        .collect();
    let mut levels = vec![0];
    for config in found.into_iter().flatten() {
        if !configs.iter().any(|c| c.str("id") == config) {
            continue;
        }
        let level = entries
            .rows("authenticator_config_entry")
            .iter()
            .find(|r| r.str("authenticator_id") == config && r.str("name") == "loa-condition-level")
            .and_then(|r| r.opt("value").and_then(java_uri::parse_int));
        if let Some(level) = level {
            if levels[1..].contains(&level) {
                // `Collectors.toMap` on a duplicate key.
                return Err(format!("Duplicate key {level}"));
            }
            levels.push(level);
        }
    }
    Ok(levels)
}

// ---------------------------------------------------------------------------------------------------------------
// Client session timeouts
// ---------------------------------------------------------------------------------------------------------------

/// `validateClientSessionTimeout`.
fn validate_client_session_timeout(v: &mut Validation, realm: &Realm, client: &ClientView) {
    let realm_idle = realm.column_i64("sso_idle_timeout");
    let realm_max = realm.column_i64("sso_max_lifespan");
    let realm_remember_idle = realm.column_i64("sso_idle_timeout_remember_me");
    let realm_remember_max = realm.column_i64("sso_max_lifespan_remember_me");
    let int = |name: &str| {
        client
            .attribute(name)
            .filter(|s| !s.is_empty())
            .and_then(java_uri::parse_int)
            .map(i64::from)
    };
    let idle = int("client.session.idle.timeout");
    let max = int("client.session.max.lifespan");
    if !realm.column_bool("remember_me") {
        if idle.is_some_and(|i| i > realm_idle) {
            v.add(Error::new(
                "client.session.idle.timeout",
                "Client session idle timeout cannot exceed realm SSO session idle timeout.",
                Some("clientSessionIdleTimeoutExceedsRealm"),
            ));
        }
        if max.is_some_and(|m| m > realm_max) {
            v.add(Error::new(
                "client.session.max.lifespan",
                "Client session max lifespan cannot exceed realm SSO session max lifespan.",
                Some("clientSessionMaxLifespanExceedsRealm"),
            ));
        }
    } else {
        if idle.is_some_and(|i| i > realm_idle.max(realm_remember_idle)) {
            v.add(Error::new(
                "client.session.idle.timeout",
                "Client session idle timeout cannot exceed realm SSO session idle timeout and RememberMe idle timeout.",
                Some("clientIdleExceedsRealmRememberMeIdle"),
            ));
        }
        if max.is_some_and(|m| m > realm_max.max(realm_remember_max)) {
            v.add(Error::new(
                "client.session.max.lifespan",
                "Client session max lifespan cannot exceed realm SSO session max lifespan and RememberMe Max span.",
                Some("clientSessionMaxLifespanExceedsRealmRememberMeMaxSpan"),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn properties_are_replaced_as_string_property_replacer_does() {
        assert_eq!(replace_properties("http://x/${a:b}/c"), "http://x/b/c");
        assert_eq!(replace_properties("${nope}/x"), "${nope}/x");
        assert_eq!(replace_properties("a${/}b${:}c"), "a/b:c");
        assert_eq!(replace_properties("${open"), "${open");
        assert_eq!(replace_properties("$x${a:${b:c}}"), "$xc");
        assert_eq!(replace_properties("no placeholders"), "no placeholders");
    }

    #[test]
    fn curly_brackets_balance_in_order() {
        assert!(curly_brackets_balanced("http://{a}/{b}"));
        assert!(!curly_brackets_balanced("http://{a/x"));
        assert!(!curly_brackets_balanced("http://a}/{b"));
    }

    #[test]
    fn multivalued_attributes_split_as_java_does() {
        assert_eq!(split_multivalued("a##b"), vec!["a", "b"]);
        assert_eq!(split_multivalued(""), vec![""]);
        assert_eq!(split_multivalued("a####"), vec!["a"]);
        assert!(split_multivalued("##").is_empty());
    }

    #[test]
    fn urls_are_checked_as_the_oracle_checks_them() {
        let errors = |client: ClientView| {
            let mut v = Validation::default();
            validate_urls(&mut v, &client);
            v.errors.into_iter().map(|e| e.message).collect::<Vec<_>>()
        };
        let root = |u: &str| ClientView {
            root_url: Some(u.into()),
            ..ClientView::default()
        };
        assert_eq!(errors(root("invalid")), vec!["Root URL is not a valid URL"]);
        assert_eq!(
            errors(root("myapp://some-fake-app")),
            vec!["Root URL is not a valid URL"]
        );
        assert_eq!(
            errors(root("javascript:confirm(document.domain)/*")),
            vec!["Root URL uses an illegal scheme"]
        );
        assert_eq!(
            errors(root("http://redhat.com/abcd#someFragment")),
            vec!["Root URL must not contain an URL fragment"]
        );
        assert!(errors(root("${authBaseUrl}")).is_empty());
        let redirects = ClientView {
            redirect_uris: vec!["/relative#frag".into()],
            ..ClientView::default()
        };
        assert!(errors(redirects).is_empty());
        let backchannel = ClientView {
            attributes: HashMap::from([(
                "backchannel.logout.url".into(),
                "http://{host}/{path}".into(),
            )]),
            ..ClientView::default()
        };
        assert!(errors(backchannel).is_empty());
    }

    #[test]
    fn wildcard_sector_redirects_match() {
        let valid = vec!["https://a.example/*".to_owned()];
        assert!(matches_redirect(&valid, "https://a.example/cb?x=1"));
        assert!(matches_redirect(&valid, "https://a.example"));
        assert!(!matches_redirect(&valid, "https://b.example/cb"));
    }
}
