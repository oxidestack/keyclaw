//! Identity providers as Keycloak models them (`IdentityProviderModel` and the provider factories' config classes):
//! the model read from the `IDENTITY_PROVIDER*` rows (`JpaIdentityProviderStorageProvider.toModel`), the model a
//! representation becomes (`RepresentationToModel.toModel(realm, IdentityProviderRepresentation, session)`, with the
//! factory's `createConfig()` and `validate(realm)`), the rows `create` writes, and the admin representations
//! (`ModelToRepresentation.toRepresentation` / `toBriefRepresentation`, `StripSecretsUtils.stripBroker`).
//!
//! Shared by the realm import (039), the admin resource (056) and the read model the token endpoint uses (051).

use serde_json::{Value, json};
use std::net::ToSocketAddrs;

use super::Tables;
use crate::json::json_string;

/// `IdentityProviderType`s, in declaration order (`IdentityProviderTypeUtil.listTypesFromFactory`).
const USER_AUTHENTICATION: &str = "USER_AUTHENTICATION";
const CLIENT_ASSERTION: &str = "CLIENT_ASSERTION";
const EXCHANGE_EXTERNAL_TOKEN: &str = "EXCHANGE_EXTERNAL_TOKEN";
const JWT_AUTHORIZATION_GRANT: &str = "JWT_AUTHORIZATION_GRANT";

/// The config class a provider factory's `createConfig()` returns, as far as keyclaw models it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `OIDCIdentityProviderConfig` and its subclasses without validation of their own (`oidc`, `keycloak-oidc`,
    /// `gitlab`, `linkedin-openid-connect`, `google`, `microsoft`).
    Oidc,
    /// The `oauth2` factory's anonymous `OAuth2IdentityProviderConfig` (claims required).
    OAuth2,
    /// A plain `OAuth2IdentityProviderConfig` or a subclass without validation of its own (`github`, `facebook`,
    /// `twitter`, `bitbucket`, `instagram`, `stackoverflow`, `paypal`, `openshift-v4`).
    OAuth2Social,
    /// `SAMLIdentityProviderConfig`.
    Saml,
    Spiffe,
    Kubernetes,
    JwtGrant,
}

/// Provider ids of the identity provider factories the product ships, with the feature that gates each (`None`:
/// always on), their config class and their `IdentityProviderType`s (social factories have none: they are not
/// `IdentityProvider` factories).
const PROVIDERS: [Provider; 19] = [
    ("oidc", None, Kind::Oidc, &OIDC_TYPES),
    ("keycloak-oidc", None, Kind::Oidc, &OIDC_TYPES),
    ("saml", None, Kind::Saml, &[USER_AUTHENTICATION]),
    (
        "oauth2",
        None,
        Kind::OAuth2,
        &[USER_AUTHENTICATION, EXCHANGE_EXTERNAL_TOKEN],
    ),
    ("google", None, Kind::Oidc, &[]),
    ("github", None, Kind::OAuth2Social, &[]),
    ("facebook", None, Kind::OAuth2Social, &[]),
    ("microsoft", None, Kind::Oidc, &[]),
    ("linkedin-openid-connect", None, Kind::Oidc, &[]),
    ("twitter", None, Kind::OAuth2Social, &[]),
    ("stackoverflow", None, Kind::OAuth2Social, &[]),
    ("gitlab", None, Kind::Oidc, &[]),
    ("bitbucket", None, Kind::OAuth2Social, &[]),
    ("paypal", None, Kind::OAuth2Social, &[]),
    ("openshift-v4", None, Kind::OAuth2Social, &[]),
    (
        "instagram",
        Some("instagram-broker"),
        Kind::OAuth2Social,
        &[],
    ),
    ("spiffe", Some("spiffe"), Kind::Spiffe, &[CLIENT_ASSERTION]),
    (
        "kubernetes",
        Some("kubernetes-service-accounts"),
        Kind::Kubernetes,
        &[CLIENT_ASSERTION],
    ),
    (
        "jwt-authorization-grant",
        Some("jwt-authorization-grant"),
        Kind::JwtGrant,
        &[JWT_AUTHORIZATION_GRANT],
    ),
];

const OIDC_TYPES: [&str; 4] = [
    USER_AUTHENTICATION,
    CLIENT_ASSERTION,
    EXCHANGE_EXTERNAL_TOKEN,
    JWT_AUTHORIZATION_GRANT,
];

/// `OverwrittenMappersTestIdentityProviderFactory.PROVIDER_ID` of `keycloak-tests-custom-providers`: the `oidc`
/// factory under another id (its `OIDCIdentityProviderConfig`, the same types), whose provider offers `keycloak-oidc`'s
/// mapper types.
pub const OVERWRITTEN_MAPPERS: &str = "overwritten-mappers-test-id-idp";

const OVERWRITTEN_MAPPERS_FACTORY: Provider = (OVERWRITTEN_MAPPERS, None, Kind::Oidc, &OIDC_TYPES);

/// `TestKeycloakOidcIdentityProviderFactory.ID` of `integration-arquillian-testsuite-providers`: `keycloak-oidc`'s
/// factory under another id, whose provider adds the `preferred-username`, `use-single-refresh-token` and
/// `ignore-max-age-param` settings and whose config class names the `my-custom-idp-icon` icon classes.
pub const TEST_KEYCLOAK_OIDC: &str = "test-keycloak-oidc";

const TEST_KEYCLOAK_OIDC_FACTORY: Provider = (TEST_KEYCLOAK_OIDC, None, Kind::Oidc, &OIDC_TYPES);

/// `LegacyIdIdentityProviderFactory.PROVIDER_ID` of `integration-arquillian-testsuite-providers`: `keycloak-oidc`'s
/// factory under another id, whose provider sets the legacy id `3.14159265359` on every identity it brokers.
pub const LEGACY_ID_IDP: &str = "legacy-id-idp";

const LEGACY_ID_IDP_FACTORY: Provider = (LEGACY_ID_IDP, None, Kind::Oidc, &OIDC_TYPES);

/// Whether the factory is `keycloak-oidc`'s, or a subclass of it (the old suite's test factories).
pub fn is_keycloak_oidc(provider_id: &str) -> bool {
    provider_id == "keycloak-oidc"
        || provider_id == TEST_KEYCLOAK_OIDC
        || provider_id == LEGACY_ID_IDP
}

/// Whether the factory brokers as `OIDCIdentityProvider` (`oidc`, `keycloak-oidc` and the old suite's subclass of it).
pub fn is_oidc_broker(provider_id: &str) -> bool {
    provider_id == "oidc" || is_keycloak_oidc(provider_id)
}

/// `IdentityProviderModel.getDisplayIconClasses` of the factory's config class (the login page's `iconClasses`).
pub fn display_icon_classes(provider_id: &str) -> Option<&'static str> {
    (provider_id == TEST_KEYCLOAK_OIDC).then_some("my-custom-idp-icon")
}

fn provider(provider_id: &str) -> Option<&'static Provider> {
    if provider_id == OVERWRITTEN_MAPPERS {
        return crate::providers::idp_factory_enabled(provider_id)
            .then_some(&OVERWRITTEN_MAPPERS_FACTORY);
    }
    if provider_id == TEST_KEYCLOAK_OIDC {
        return crate::providers::idp_factory_enabled(provider_id)
            .then_some(&TEST_KEYCLOAK_OIDC_FACTORY);
    }
    if provider_id == LEGACY_ID_IDP {
        return crate::providers::idp_factory_enabled(provider_id)
            .then_some(&LEGACY_ID_IDP_FACTORY);
    }
    PROVIDERS.iter().find(|(id, feature, _, _)| {
        *id == provider_id && feature.is_none_or(super::features::enabled)
    })
}

/// Whether an identity provider factory with this id is deployed.
pub fn known_provider(provider_id: &str) -> bool {
    provider(provider_id).is_some()
}

/// The config class of a deployed factory.
pub fn kind(provider_id: &str) -> Option<Kind> {
    provider(provider_id).map(|p| p.2)
}

/// `IdentityProviderTypeUtil.listTypesFromFactory`: empty for an unknown or social factory.
pub fn types(provider_id: &str) -> &'static [&'static str] {
    provider(provider_id).map_or(&[], |p| p.3)
}

/// An identity provider (`IdentityProviderModel`); unset `Boolean`s are `None`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IdentityProvider {
    pub internal_id: String,
    pub alias: Option<String>,
    pub provider_id: String,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub trust_email: Option<bool>,
    pub store_token: Option<bool>,
    pub add_read_token_role_on_create: Option<bool>,
    pub authenticate_by_default: Option<bool>,
    pub link_only: Option<bool>,
    /// The stored `HIDE_ON_LOGIN` (read through [`IdentityProvider::hide_on_login`]).
    pub hide_on_login_column: Option<bool>,
    pub first_broker_login_flow_id: Option<String>,
    pub post_broker_login_flow_id: Option<String>,
    pub organization_id: Option<String>,
    /// The configuration (a `HashMap` in Keycloak; its order is not contract): stored order here.
    pub config: Vec<(String, String)>,
}

impl IdentityProvider {
    pub fn config(&self, key: &str) -> Option<&str> {
        self.config
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// `IdentityProviderModel.isTransientUsers`: `TRANSIENT_USERS` is on and `doNotStoreUsers` is `true`.
    pub fn transient_users(&self) -> bool {
        crate::realm::features::enabled("transient-users") && self.config_true("doNotStoreUsers")
    }

    fn config_true(&self, key: &str) -> bool {
        self.config(key)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    fn set_config(&mut self, key: &str, value: String) {
        match self.config.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => self.config.push((key.to_owned(), value)),
        }
    }

    /// `isHideOnLogin()`: `KubernetesIdentityProviderConfig` always hides itself.
    pub fn hide_on_login(&self) -> Option<bool> {
        if kind(&self.provider_id) == Some(Kind::Kubernetes) {
            return Some(true);
        }
        self.hide_on_login_column
    }

    pub fn issuer(&self) -> Option<&str> {
        self.config("issuer")
    }

    /// `getAllowedClockSkew()` of the OIDC, SPIFFE and Kubernetes configs: a blank or unparsable value is 0.
    pub fn allowed_clock_skew(&self) -> i64 {
        self.config("allowedClockSkew")
            .and_then(|v| v.parse::<i32>().ok())
            .map_or(0, i64::from)
    }

    pub fn supports_client_assertions(&self) -> bool {
        self.config_true("supportsClientAssertions")
    }

    pub fn supports_client_assertion_reuse(&self) -> bool {
        self.config_true("supportsClientAssertionReuse")
    }

    pub fn use_jwks_url(&self) -> bool {
        self.config_true("useJwksUrl")
    }
}

/// An identity provider mapper (`IdentityProviderMapperModel`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IdpMapper {
    pub id: String,
    pub name: Option<String>,
    pub idp_alias: Option<String>,
    pub mapper: Option<String>,
    pub config: Vec<(String, String)>,
}

/// The realm's identity providers ordered by alias (`getAllStream` orders by `alias`) and its mappers ordered by id
/// (`getMappersByAliasStream`), from the stored rows.
pub fn from_tables(tables: &Tables, realm_id: &str) -> (Vec<IdentityProvider>, Vec<IdpMapper>) {
    let mut idps: Vec<IdentityProvider> = tables
        .rows_where("identity_provider", "realm_id", realm_id)
        .iter()
        .map(|r| {
            let b = |c: &str| r.value(c).as_bool();
            let s = |c: &str| r.value(c).as_str().map(str::to_owned);
            IdentityProvider {
                internal_id: r.str("internal_id").to_owned(),
                alias: s("provider_alias"),
                provider_id: s("provider_id").unwrap_or_default(),
                display_name: s("provider_display_name"),
                enabled: b("enabled").unwrap_or(false),
                trust_email: b("trust_email"),
                store_token: b("store_token"),
                add_read_token_role_on_create: b("add_token_role"),
                authenticate_by_default: b("authenticate_by_default"),
                link_only: b("link_only"),
                hide_on_login_column: b("hide_on_login"),
                first_broker_login_flow_id: s("first_broker_login_flow_id"),
                post_broker_login_flow_id: s("post_broker_login_flow_id"),
                organization_id: s("organization_id"),
                config: Vec::new(),
            }
        })
        .collect();
    for idp in &mut idps {
        for c in tables.rows_where(
            "identity_provider_config",
            "identity_provider_id",
            &idp.internal_id,
        ) {
            idp.config.push((
                c.str("name").to_owned(),
                c.opt("value").unwrap_or_default().to_owned(),
            ));
        }
    }
    sort_by_alias(&mut idps);
    let mut mappers: Vec<IdpMapper> = tables
        .rows_where("identity_provider_mapper", "realm_id", realm_id)
        .iter()
        .map(|r| IdpMapper {
            id: r.str("id").to_owned(),
            name: r.opt("name").map(str::to_owned),
            idp_alias: r.opt("idp_alias").map(str::to_owned),
            mapper: r.opt("idp_mapper_name").map(str::to_owned),
            config: Vec::new(),
        })
        .collect();
    for m in &mut mappers {
        for c in tables.rows_where("idp_mapper_config", "idp_mapper_id", &m.id) {
            m.config.push((
                c.str("name").to_owned(),
                c.opt("value").unwrap_or_default().to_owned(),
            ));
        }
    }
    mappers.sort_by(|a, b| a.id.cmp(&b.id));
    (idps, mappers)
}

/// `ORDER BY alias`: nulls last, as PostgreSQL sorts ascending.
pub fn sort_by_alias(idps: &mut [IdentityProvider]) {
    idps.sort_by(|a, b| match (&a.alias, &b.alias) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
}

/// Why a representation does not become a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// `IllegalArgumentException` (unknown provider id, `validate`): 400 `errorMessage` from the admin resource.
    Argument(String),
    /// `ModelException` (an unknown flow alias).
    Model(String),
}

/// A property's non-null value.
fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.get(name).filter(|v| !v.is_null())
}

/// Jackson's `String` from a scalar.
fn text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Jackson's `Boolean` from a scalar (an empty string is null).
fn boolean(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64() != Some(0)),
        Value::String(s) => match s.trim() {
            "" => None,
            t => Some(t.eq_ignore_ascii_case("true")),
        },
        _ => None,
    }
}

/// The representation's `config` (`Map<String, String>`) in document order; a repeated key keeps its last value.
pub fn rep_config(rep: &Value) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    if let Some(Value::Object(m)) = field(rep, "config") {
        for (k, v) in m {
            let v = text(Some(v));
            match out.iter_mut().find(|(n, _)| n == k) {
                Some((_, slot)) => *slot = v,
                None => out.push((k.clone(), v)),
            }
        }
    }
    out
}

/// `RepresentationToModel.toModel(realm, rep, session)`: the factory's config with the representation's fields, its
/// non-empty config entries, the flows by alias (`flow_by_alias`), then `validate(realm)` under the realm's
/// `sslRequired`. The legacy `hideOnLoginPage` config entry sets `hideOnLogin`.
pub fn to_model(
    rep: &Value,
    flow_by_alias: &dyn Fn(&str) -> Option<String>,
    ssl_required: &str,
) -> Result<IdentityProvider, Invalid> {
    let provider_id = text(field(rep, "providerId"));
    let Some(kind) = provider_id.as_deref().and_then(kind) else {
        return Err(Invalid::Argument(format!(
            "Invalid identity provider id [{}]",
            provider_id.as_deref().unwrap_or("null")
        )));
    };
    let provider_id = provider_id.unwrap_or_default();
    let mut config = rep_config(rep);
    let legacy_hide = config
        .iter()
        .position(|(k, _)| k == "hideOnLoginPage")
        .map(|i| config.remove(i).1);
    let hide_on_login = match legacy_hide {
        Some(Some(v)) => Some(v.eq_ignore_ascii_case("true")),
        Some(None) | None => boolean(field(rep, "hideOnLogin")),
    };
    let mut model = IdentityProvider {
        internal_id: text(field(rep, "internalId")).unwrap_or_default(),
        alias: text(field(rep, "alias")),
        provider_id,
        display_name: text(field(rep, "displayName")),
        // A primitive `boolean`: absent is the field's default (true), `null` is false.
        enabled: match rep.get("enabled") {
            None => true,
            Some(v) => boolean(Some(v)).unwrap_or(false),
        },
        trust_email: boolean(field(rep, "trustEmail")),
        store_token: boolean(field(rep, "storeToken")),
        add_read_token_role_on_create: boolean(field(rep, "addReadTokenRoleOnCreate")),
        authenticate_by_default: boolean(field(rep, "authenticateByDefault")),
        link_only: boolean(field(rep, "linkOnly")),
        hide_on_login_column: hide_on_login,
        first_broker_login_flow_id: None,
        post_broker_login_flow_id: None,
        organization_id: text(field(rep, "organizationId")),
        config: Vec::new(),
    };
    // `removeEmptyString`, merged over the factory's (empty) default config.
    for (k, v) in config {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            model.set_config(&k, v);
        }
    }
    let flow = |name: &str| -> Result<Option<String>, Invalid> {
        match text(field(rep, name)).filter(|a| !a.trim().is_empty()) {
            None => Ok(None),
            Some(alias) => flow_by_alias(&alias).map(Some).ok_or_else(|| {
                Invalid::Model(format!(
                    "No available authentication flow with alias: {alias}"
                ))
            }),
        }
    };
    model.first_broker_login_flow_id = flow("firstBrokerLoginFlowAlias")?;
    model.post_broker_login_flow_id = flow("postBrokerLoginFlowAlias")?;
    validate(&model, kind, ssl_required)?;
    Ok(model)
}

/// The factory config's `validate(realm)`.
fn validate(m: &IdentityProvider, kind: Kind, ssl_required: &str) -> Result<(), Invalid> {
    let url = |key: &str, name: &str| check_url(ssl_required, m.config(key), name);
    let blank = |key: &str| m.config(key).is_none_or(|v| v.trim().is_empty());
    let oauth2 = || -> Result<(), Invalid> {
        url("authorizationUrl", "authorization_url")?;
        url("tokenUrl", "token_url")?;
        url("userInfoUrl", "userinfo_url")?;
        url("tokenIntrospectionUrl", "tokenIntrospection_url")?;
        if m.config_true("pkceEnabled") {
            let method = m.config("pkceMethod");
            if !matches!(method, Some("plain" | "S256")) {
                return Err(Invalid::Argument(format!(
                    "PKCE Method not supported: {}",
                    method.unwrap_or("null")
                )));
            }
        }
        Ok(())
    };
    match kind {
        Kind::OAuth2Social => oauth2(),
        Kind::OAuth2 => {
            // `getUserIDClaim()` and its siblings are `getOrDefault(key, "sub" | "preferred_username" | "email")`: an
            // absent key takes the default and only a blank value is refused; the user info URL has no default.
            for (key, message, has_default) in [
                ("userInfoUrl", "User Info URL not provided", false),
                ("userIDClaim", "User ID Claim not provided", true),
                ("userNameClaim", "User Name Claim not provided", true),
                ("emailClaim", "User Email Claim not provided", true),
            ] {
                if blank(key) && !(has_default && m.config(key).is_none()) {
                    return Err(Invalid::Argument(message.into()));
                }
            }
            oauth2()
        }
        Kind::Oidc => {
            oauth2()?;
            url("jwksUrl", "jwks_url")?;
            url("logoutUrl", "logout_url")?;
            let validate_signature = m.config_true("validateSignature");
            let grant = m.config_true("jwtAuthorizationGrantEnabled");
            if validate_signature || grant || m.supports_client_assertions() {
                let option = if validate_signature {
                    "Validate signatures"
                } else if grant {
                    "JWT Authorization Grant"
                } else {
                    "Supports client assertions"
                };
                if m.use_jwks_url() {
                    if m.config("jwksUrl").is_none() {
                        return Err(Invalid::Argument(format!(
                            "JWKS URL is required when '{option}' enabled and 'Use JWKS URL' enabled"
                        )));
                    }
                } else if m.config("publicKeySignatureVerifier").is_none() {
                    return Err(Invalid::Argument(format!(
                        "The 'Validating public key' is required when '{option}' enabled and 'Use JWKS URL' disabled"
                    )));
                }
            }
            Ok(())
        }
        Kind::Spiffe => {
            let domain_ok = m.config("trustDomain").is_some_and(|d| {
                d.strip_prefix("spiffe://").is_some_and(|rest| {
                    rest.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')
                    })
                })
            });
            if !domain_ok {
                return Err(Invalid::Argument("Invalid trust domain name".into()));
            }
            url("bundleEndpoint", "bundleEndpoint")
        }
        Kind::Kubernetes => {
            if m.issuer().is_none_or(str::is_empty) {
                return Err(Invalid::Argument("issuer is required".into()));
            }
            url("issuer", "issuer")
        }
        Kind::JwtGrant => {
            url("issuer", "issuer")?;
            url("jwksUrl", "jwksUrl")
        }
        Kind::Saml => {
            url("singleLogoutServiceUrl", "singleLogoutServiceUrl")?;
            url("singleSignOnServiceUrl", "singleSignOnServiceUrl")?;
            if !blank("metadataDescriptorUrl") {
                url("metadataDescriptorUrl", "metadataDescriptorUrl")?;
            }
            if m.config_true("useMetadataDescriptorUrl") && blank("metadataDescriptorUrl") {
                return Err(Invalid::Argument(
                    "useMetadataDescriptorUrl needs a non-empty URL for metadataDescriptorUrl"
                        .into(),
                ));
            }
            if !blank("artifactResolutionServiceUrl") {
                url(
                    "artifactResolutionServiceUrl",
                    "artifactResolutionServiceUrl",
                )?;
            }
            // `SamlPrincipalType.from(value, SUBJECT)`: an unknown name is the default.
            let subject = !matches!(
                m.config("principalType"),
                Some("ATTRIBUTE" | "FRIENDLY_ATTRIBUTE")
            );
            if m.config("nameIDPolicyFormat")
                == Some("urn:oasis:names:tc:SAML:2.0:nameid-format:transient")
                && subject
            {
                return Err(Invalid::Argument(
                    "Can not have Transient NameID Policy Format together with SUBJECT Principal Type".into(),
                ));
            }
            Ok(())
        }
    }
}

/// `UriUtils.checkUrl(sslRequired, url, name)`.
pub fn check_url(ssl_required: &str, url: Option<&str>, name: &str) -> Result<(), Invalid> {
    let Some(url) = url else {
        return Ok(());
    };
    let malformed = || Invalid::Argument(format!("The url [{name}] is malformed"));
    // `new URL(url)`: a scheme the JDK has a handler for.
    let (scheme, rest) = url.split_once(':').ok_or_else(malformed)?;
    let scheme = scheme.trim_start().to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || !matches!(
            scheme.as_str(),
            "http" | "https" | "ftp" | "file" | "jar" | "mailto" | "jrt"
        )
    {
        return Err(malformed());
    }
    if scheme != "http" && scheme != "https" {
        return Err(Invalid::Argument(format!(
            "Invalid protocol/scheme for url [{name}]"
        )));
    }
    if scheme != "https" && ssl_is_required(ssl_required, &url_host(rest)) {
        return Err(Invalid::Argument(format!(
            "The url [{name}] requires secure connections"
        )));
    }
    Ok(())
}

/// `URL.getHost()` of the part after the scheme.
fn url_host(rest: &str) -> String {
    let Some(authority) = rest.strip_prefix("//") else {
        return String::new();
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = host_port.strip_prefix('[') {
        return format!("[{}]", v6.split(']').next().unwrap_or(""));
    }
    host_port.split(':').next().unwrap_or("").to_owned()
}

/// `SslRequired.isRequired(host)`: `external` exempts loopback, site-local, link-local and unique-local addresses.
pub fn ssl_is_required(ssl_required: &str, host: &str) -> bool {
    match ssl_required.to_ascii_lowercase().as_str() {
        "none" => false,
        "all" => true,
        _ => !is_local(host),
    }
}

fn is_local(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addr = match host.parse::<std::net::IpAddr>() {
        Ok(a) => a,
        Err(_) => match (host, 0).to_socket_addrs().ok().and_then(|mut a| a.next()) {
            Some(a) => a.ip(),
            None => return false,
        },
    };
    match addr {
        std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        std::net::IpAddr::V6(a) => {
            let first = a.segments()[0];
            a.is_loopback()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xffc0) == 0xfec0
                || (first & 0xfe00) == 0xfc00
                || a.to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
    }
}

/// A row (column, value) and its config rows.
pub type Rows = (Vec<(&'static str, Value)>, Vec<Vec<(&'static str, Value)>>);

/// A provider factory: id, gating feature, config class, `IdentityProviderType`s.
type Provider = (
    &'static str,
    Option<&'static str>,
    Kind,
    &'static [&'static str],
);

/// The `IDENTITY_PROVIDER` row `JpaIdentityProviderStorageProvider.create` persists (every column) and its config rows.
pub fn rows(m: &IdentityProvider, realm_id: &str) -> Rows {
    let opt_bool = |b: Option<bool>| b.map_or(Value::Null, Value::Bool);
    let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
    let row = vec![
        ("internal_id", json!(m.internal_id)),
        ("enabled", json!(m.enabled)),
        ("provider_alias", opt(&m.alias)),
        ("provider_id", json!(m.provider_id)),
        ("store_token", opt_bool(m.store_token)),
        (
            "authenticate_by_default",
            opt_bool(m.authenticate_by_default),
        ),
        ("realm_id", json!(realm_id)),
        ("add_token_role", opt_bool(m.add_read_token_role_on_create)),
        ("trust_email", opt_bool(m.trust_email)),
        (
            "first_broker_login_flow_id",
            opt(&m.first_broker_login_flow_id),
        ),
        (
            "post_broker_login_flow_id",
            opt(&m.post_broker_login_flow_id),
        ),
        ("provider_display_name", opt(&m.display_name)),
        ("link_only", opt_bool(m.link_only)),
        ("organization_id", opt(&m.organization_id)),
        ("hide_on_login", opt_bool(m.hide_on_login())),
    ];
    let config = m
        .config
        .iter()
        .map(|(k, v)| {
            vec![
                ("identity_provider_id", json!(m.internal_id)),
                ("value", json!(v)),
                ("name", json!(k)),
            ]
        })
        .collect();
    (row, config)
}

/// The `IDENTITY_PROVIDER_MAPPER` row and its config rows (`createMapper`; blank config values removed).
pub fn mapper_rows(m: &IdpMapper, realm_id: &str) -> Rows {
    let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
    let row = vec![
        ("id", json!(m.id)),
        ("name", opt(&m.name)),
        ("idp_alias", opt(&m.idp_alias)),
        ("idp_mapper_name", opt(&m.mapper)),
        ("realm_id", json!(realm_id)),
    ];
    let config = m
        .config
        .iter()
        .map(|(k, v)| {
            vec![
                ("idp_mapper_id", json!(m.id)),
                ("value", json!(v)),
                ("name", json!(k)),
            ]
        })
        .collect();
    (row, config)
}

/// `RepresentationToModel.toModel(IdentityProviderMapperRepresentation)`.
pub fn mapper_to_model(rep: &Value) -> IdpMapper {
    IdpMapper {
        id: text(field(rep, "id")).unwrap_or_default(),
        name: text(field(rep, "name")),
        idp_alias: text(field(rep, "identityProviderAlias")),
        mapper: text(field(rep, "identityProviderMapper")),
        config: rep_config(rep)
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.filter(|v| !v.is_empty())?)))
            .collect(),
    }
}

/// `ComponentRepresentation.SECRET_VALUE`.
pub const SECRET_VALUE: &str = "**********";

/// `StripSecretsUtils.maskNonVaultValue`: a value that is not a `${vault.<key>}` reference is masked.
pub fn mask_non_vault(v: &str) -> String {
    let vault = v
        .strip_prefix("${vault.")
        .and_then(|r| r.strip_suffix('}'))
        .is_some_and(|inner| !inner.is_empty());
    if vault {
        v.to_owned()
    } else {
        SECRET_VALUE.to_owned()
    }
}

/// A `Map<String, String>` as Jackson writes it (null values as `null`).
pub fn config_json(config: &[(String, Option<String>)]) -> String {
    let items: Vec<String> = config
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                json_string(k),
                v.as_deref().map_or_else(|| "null".to_owned(), json_string)
            )
        })
        .collect();
    format!("{{{}}}", items.join(","))
}

/// `stripBroker`: `clientSecret` masked unless it is a vault reference.
pub fn strip_config(config: &[(String, Option<String>)]) -> Vec<(String, Option<String>)> {
    config
        .iter()
        .map(|(k, v)| {
            if k == "clientSecret" {
                (k.clone(), v.as_deref().map(mask_non_vault))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

fn member_str(name: &str, v: &Option<String>) -> Option<String> {
    v.as_ref().map(|v| format!("\"{name}\":{}", json_string(v)))
}

fn member_bool(name: &str, v: Option<bool>) -> Option<String> {
    v.map(|v| format!("\"{name}\":{v}"))
}

/// `toBriefRepresentation`.
pub fn brief_representation(m: &IdentityProvider) -> String {
    let parts: Vec<String> = [
        member_str("alias", &m.alias),
        member_str("displayName", &m.display_name),
        member_str("internalId", &Some(m.internal_id.clone())),
        member_str("providerId", &Some(m.provider_id.clone())),
        Some(format!("\"enabled\":{}", m.enabled)),
        Some("\"config\":{}".to_owned()),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

/// `toRepresentation(session, realm, model)` then `StripSecretsUtils.stripSecrets`; flows are named by `flow_alias`.
/// `Err` is the `ModelException` for a flow that no longer exists.
pub fn representation(
    m: &IdentityProvider,
    flow_alias: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let flow = |id: &Option<String>| -> Result<Option<String>, String> {
        match id {
            None => Ok(None),
            Some(id) => flow_alias(id)
                .map(Some)
                .ok_or_else(|| format!("Couldn't find authentication flow with id {id}")),
        }
    };
    let config: Vec<(String, Option<String>)> = m
        .config
        .iter()
        .map(|(k, v)| (k.clone(), Some(v.clone())))
        .collect();
    let types: Vec<String> = types(&m.provider_id)
        .iter()
        .map(|t| json_string(t))
        .collect();
    let parts: Vec<String> = [
        member_str("alias", &m.alias),
        member_str("displayName", &m.display_name),
        member_str("internalId", &Some(m.internal_id.clone())),
        member_str("providerId", &Some(m.provider_id.clone())),
        Some(format!("\"enabled\":{}", m.enabled)),
        member_bool("trustEmail", m.trust_email),
        member_bool("storeToken", m.store_token),
        member_bool("addReadTokenRoleOnCreate", m.add_read_token_role_on_create),
        member_bool("authenticateByDefault", m.authenticate_by_default),
        member_bool("linkOnly", m.link_only),
        member_bool("hideOnLogin", m.hide_on_login()),
        member_str(
            "firstBrokerLoginFlowAlias",
            &flow(&m.first_broker_login_flow_id)?,
        ),
        member_str(
            "postBrokerLoginFlowAlias",
            &flow(&m.post_broker_login_flow_id)?,
        ),
        member_str("organizationId", &m.organization_id),
        Some(format!(
            "\"config\":{}",
            config_json(&strip_config(&config))
        )),
        Some(format!("\"types\":[{}]", types.join(","))),
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(format!("{{{}}}", parts.join(",")))
}

/// `ModelToRepresentation.toRepresentation(IdentityProviderMapperModel)`.
pub fn mapper_representation(m: &IdpMapper) -> String {
    let config: Vec<(String, Option<String>)> = m
        .config
        .iter()
        .map(|(k, v)| (k.clone(), Some(v.clone())))
        .collect();
    let parts: Vec<String> = [
        member_str("id", &Some(m.id.clone())),
        member_str("name", &m.name),
        member_str("identityProviderAlias", &m.idp_alias),
        member_str("identityProviderMapper", &m.mapper),
        Some(format!("\"config\":{}", config_json(&config))),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(rep: Value) -> Result<IdentityProvider, Invalid> {
        to_model(
            &rep,
            &|a| (a == "browser").then(|| "flow-id".to_owned()),
            "external",
        )
    }

    #[test]
    fn oidc_validation_follows_the_config_class() {
        assert_eq!(
            model(json!({"alias": "a", "providerId": "nope"})),
            Err(Invalid::Argument(
                "Invalid identity provider id [nope]".into()
            ))
        );
        assert_eq!(
            model(json!({"alias": "a", "providerId": "oidc", "config": {"validateSignature": "true"}})),
            Err(Invalid::Argument(
                "The 'Validating public key' is required when 'Validate signatures' enabled and 'Use JWKS URL' disabled"
                    .into()
            ))
        );
        let ok = model(
            json!({"alias": "a", "providerId": "oidc", "config": {"supportsClientAssertions": "true", "useJwksUrl": "true"}}),
        );
        assert_eq!(
            ok,
            Err(Invalid::Argument(
                "JWKS URL is required when 'Supports client assertions' enabled and 'Use JWKS URL' enabled".into()
            ))
        );
        for (url, message) in [
            ("ftp://x", "Invalid protocol/scheme for url [token_url]"),
            (
                "http://example.com/x",
                "The url [token_url] requires secure connections",
            ),
            ("::", "The url [token_url] is malformed"),
        ] {
            assert_eq!(
                model(json!({"alias": "a", "providerId": "oidc", "config": {"tokenUrl": url}})),
                Err(Invalid::Argument(message.into()))
            );
        }
        assert!(model(json!({"alias": "a", "providerId": "oidc", "config": {"tokenUrl": "http://127.0.0.1:8500/t"}})).is_ok());
        assert_eq!(
            model(
                json!({"alias": "a", "providerId": "oidc", "config": {"pkceEnabled": "true", "pkceMethod": "x"}})
            ),
            Err(Invalid::Argument("PKCE Method not supported: x".into()))
        );
        assert_eq!(
            model(json!({"alias": "a", "providerId": "oauth2"})),
            Err(Invalid::Argument("User Info URL not provided".into()))
        );
        assert_eq!(
            model(json!({"alias": "a", "providerId": "oidc", "firstBrokerLoginFlowAlias": "zzz"})),
            Err(Invalid::Model(
                "No available authentication flow with alias: zzz".into()
            ))
        );
    }

    #[test]
    fn saml_and_social_configs_validate_as_their_classes() {
        for id in [
            "saml",
            "google",
            "microsoft",
            "stackoverflow",
            "paypal",
            "openshift-v4",
        ] {
            assert!(
                model(json!({"alias": "a", "providerId": id})).is_ok(),
                "{id}"
            );
        }
        let saml =
            |config: Value| model(json!({"alias": "a", "providerId": "saml", "config": config}));
        let transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
        for (config, message) in [
            (
                json!({"nameIDPolicyFormat": transient, "principalType": "bogus"}),
                "Can not have Transient NameID Policy Format together with SUBJECT Principal Type",
            ),
            (
                json!({"useMetadataDescriptorUrl": "true"}),
                "useMetadataDescriptorUrl needs a non-empty URL for metadataDescriptorUrl",
            ),
            (
                json!({"singleSignOnServiceUrl": "ftp://x"}),
                "Invalid protocol/scheme for url [singleSignOnServiceUrl]",
            ),
            (
                json!({"metadataDescriptorUrl": "http://example.com"}),
                "The url [metadataDescriptorUrl] requires secure connections",
            ),
            (
                json!({"artifactResolutionServiceUrl": "x"}),
                "The url [artifactResolutionServiceUrl] is malformed",
            ),
        ] {
            assert_eq!(saml(config), Err(Invalid::Argument(message.into())));
        }
        assert!(
            saml(json!({"nameIDPolicyFormat": transient, "principalType": "ATTRIBUTE"})).is_ok()
        );
        assert_eq!(
            model(json!({"alias": "a", "providerId": "google", "config": {"tokenUrl": "x"}})),
            Err(Invalid::Argument("The url [token_url] is malformed".into()))
        );
    }

    #[test]
    fn the_model_keeps_non_empty_config_and_the_legacy_hide_flag() {
        let m = model(
            json!({"alias": "a", "providerId": "oidc", "postBrokerLoginFlowAlias": "browser",
            "config": {"x": "1", "e": "", "hideOnLoginPage": "true"}}),
        )
        .unwrap();
        assert_eq!(m.config, vec![("x".to_owned(), "1".to_owned())]);
        assert_eq!(m.hide_on_login(), Some(true));
        assert_eq!(m.post_broker_login_flow_id.as_deref(), Some("flow-id"));
        assert!(m.enabled);
        let rep = representation(&m, &|_| Some("browser".into())).unwrap();
        assert_eq!(
            rep,
            r#"{"alias":"a","internalId":"","providerId":"oidc","enabled":true,"hideOnLogin":true,"postBrokerLoginFlowAlias":"browser","config":{"x":"1"},"types":["USER_AUTHENTICATION","CLIENT_ASSERTION","EXCHANGE_EXTERNAL_TOKEN","JWT_AUTHORIZATION_GRANT"]}"#
        );
    }

    #[test]
    fn secrets_are_masked_unless_vault_references() {
        let c = vec![
            ("clientSecret".to_owned(), Some("s".to_owned())),
            ("other".to_owned(), Some("s".to_owned())),
        ];
        assert_eq!(
            config_json(&strip_config(&c)),
            r#"{"clientSecret":"**********","other":"s"}"#
        );
        assert_eq!(mask_non_vault("${vault.x}"), "${vault.x}");
    }

    #[test]
    fn urls_follow_ssl_required() {
        assert!(check_url("external", Some("http://localhost:8080/x"), "n").is_ok());
        assert!(check_url("external", Some("http://10.1.2.3/x"), "n").is_ok());
        assert!(check_url("all", Some("http://127.0.0.1/x"), "n").is_err());
        assert!(check_url("none", Some("http://example.com/x"), "n").is_ok());
        assert_eq!(
            check_url("external", Some("invalid-url"), "bundleEndpoint"),
            Err(Invalid::Argument(
                "The url [bundleEndpoint] is malformed".into()
            ))
        );
    }
}
