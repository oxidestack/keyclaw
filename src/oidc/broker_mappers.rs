//! Identity provider mappers: `IdentityProviderMapper.preprocessFederatedIdentity`, `importNewUser` and
//! `updateBrokeredUser` with `IdentityProviderMapperSyncModeDelegate`'s sync modes, over the brokered identity.
//!
//! The mappers read the brokered identity as `SerializedBrokeredIdentityContext` keeps it (the JSON of
//! [`super::broker`]'s `brokered_context`): its `contextData` holds the validated ID token, the access token when the
//! provider's `isAccessTokenJWT` is set, and the user info claim set. So the first login (the context comes back from
//! the tab after the first broker login flow) and a later login (the context built from the fresh identity) go
//! through the same code.
//!
//! Ported (OIDC providers; hardcoded ones for any provider):
//!
//! - `oidc-user-attribute-idp-mapper` (attribute importer: `preprocess`, `update`),
//! - `hardcoded-attribute-idp-mapper` (`preprocess`, `update`),
//! - `oidc-hardcoded-role-idp-mapper` (`import`, `update`; nothing for LEGACY),
//! - `oidc-role-idp-mapper`, `oidc-advanced-role-idp-mapper` (`import`, `update`, LEGACY removes a role the claims no
//!   longer justify),
//! - `oidc-hardcoded-group-idp-mapper`, `oidc-advanced-group-idp-mapper` (`import`, `update`).
//!
//! Ported (SAML providers): `saml-user-attribute-idp-mapper` (attribute importer: `preprocess`, `update`),
//! `saml-role-idp-mapper`, `saml-advanced-role-idp-mapper` (`import`, `update`), `saml-advanced-group-idp-mapper`
//! (`import`, `update`). The SAML mappers do not override `updateBrokeredUserLegacy`, so LEGACY runs their `update`
//! exactly as FORCE does (`AbstractIdentityProviderMapper`).
//!
//! `oidc-username-idp-mapper` (`preprocess`: `${ALIAS}`, `${UUID}`, `${CLAIM.x}`, the `uppercase`,
//! `lowercase` and `localpart` transformers, the `LOCAL`, `BROKER_ID` and `BROKER_USERNAME` targets; `update`: the
//! `LOCAL` target renames an existing user under FORCE).
//!
//! `hardcoded-user-session-attribute-idp-mapper` and `oidc-user-session-note-idp-mapper` set user session notes
//! (`BrokeredIdentityContext.setSessionNote`, which writes through to the authentication session): [`session_notes`].
//! `keycloak-oidc-role-to-role-idp-mapper` reads the access token's `realm_access` / `resource_access` roles.
//!
//! Mappers run in the realm's stored order (`getMappersByAliasStream`); mapper types not listed here do nothing.
//! Collection order is not contract: the sets the mappers build (roles, groups) are written sorted.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::broker::Identity;
use crate::realm::Realm;
use crate::realm::idps::{IdentityProvider, IdpMapper};
use crate::store::{self, Write};
use crate::users::User;
use serde_json::json;

/// `OIDCIdentityProvider.VALIDATED_ID_TOKEN`, `VALIDATED_ACCESS_TOKEN` and `USER_INFO` in the context's data.
pub(crate) const VALIDATED_ID_TOKEN: &str = "VALIDATED_ID_TOKEN";
pub(crate) const VALIDATED_ACCESS_TOKEN: &str = "VALIDATED_ACCESS_TOKEN";
pub(crate) const USER_INFO: &str = "UserInfo";

const ATTRIBUTE_IMPORTER: &str = "oidc-user-attribute-idp-mapper";
const HARDCODED_ATTRIBUTE: &str = "hardcoded-attribute-idp-mapper";
const HARDCODED_ROLE: &str = "oidc-hardcoded-role-idp-mapper";
const CLAIM_TO_ROLE: &str = "oidc-role-idp-mapper";
const ADVANCED_CLAIM_TO_ROLE: &str = "oidc-advanced-role-idp-mapper";
const HARDCODED_GROUP: &str = "oidc-hardcoded-group-idp-mapper";
const ADVANCED_CLAIM_TO_GROUP: &str = "oidc-advanced-group-idp-mapper";
const SAML_ATTRIBUTE_IMPORTER: &str = "saml-user-attribute-idp-mapper";
const SAML_ATTRIBUTE_TO_ROLE: &str = "saml-role-idp-mapper";
const SAML_ADVANCED_ATTRIBUTE_TO_ROLE: &str = "saml-advanced-role-idp-mapper";
const SAML_ADVANCED_ATTRIBUTE_TO_GROUP: &str = "saml-advanced-group-idp-mapper";
const SAML_XPATH_ATTRIBUTE_IMPORTER: &str = "saml-xpath-attribute-idp-mapper";
const SAML_USERNAME_TEMPLATE: &str = "saml-username-idp-mapper";
/// The social providers' `*-user-attribute-mapper`s: all `AbstractJsonUserAttributeMapper`.
const SOCIAL_USER_ATTRIBUTE: &[&str] = &[
    "facebook-user-attribute-mapper",
    "github-user-attribute-mapper",
    "google-user-attribute-mapper",
    "instagram-user-attribute-mapper",
    "linkedin-user-attribute-mapper",
    "microsoft-user-attribute-mapper",
    "paypal-user-attribute-mapper",
    "stackoverflow-user-attribute-mapper",
];
const HARDCODED_SESSION_ATTRIBUTE: &str = "hardcoded-user-session-attribute-idp-mapper";
const CLAIM_TO_SESSION_NOTE: &str = "oidc-user-session-note-idp-mapper";
const EXTERNAL_ROLE_TO_ROLE: &str = "keycloak-oidc-role-to-role-idp-mapper";
const USERNAME_TEMPLATE: &str = "oidc-username-idp-mapper";

/// The key of the SAML context data (`SAML_FEDERATED`'s object) that holds the assertion's attributes: what upstream's
/// `SAMLEndpoint.SAML_ASSERTION` context entry gives the SAML mappers (`name`, `friendlyName`, `values` each).
pub(crate) const SAML_ASSERTION_ATTRIBUTES: &str = "assertionAttributes";

/// Why a mapper's `importNewUser` or `updateBrokeredUser` did not finish.
pub(crate) enum Failure {
    /// The store failed.
    Store(String),
    /// A mapper threw (a `NullPointerException` reading a token that is not there).
    Mapper(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Self {
        Failure::Store(e)
    }
}

/// `ExternalKeycloakRoleToRoleMapper.applies` reads the access token with no null check: a provider that keeps none
/// (a plain `oidc` one without `isAccessTokenJWT`) makes the mapper throw.
fn missing_access_token(m: &IdpMapper, context: &Value) -> Option<Failure> {
    (m.mapper.as_deref() == Some(EXTERNAL_ROLE_TO_ROLE)
        && !context
            .get("contextData")
            .and_then(|d| d.get(VALIDATED_ACCESS_TOKEN))
            .is_some_and(Value::is_object))
    .then(|| {
        Failure::Mapper(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.representations.JsonWebToken.getOtherClaims()\" because \"token\" is null".to_owned(),
        )
    })
}

/// `IdentityProviderSyncMode`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sync {
    Import,
    Legacy,
    Force,
}

/// The mapper's config entry.
fn cfg<'a>(m: &'a IdpMapper, key: &str) -> Option<&'a str> {
    m.config
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn mappers<'a>(realm: &'a Realm, alias: &'a str) -> impl Iterator<Item = &'a IdpMapper> {
    realm
        .idp_mappers
        .iter()
        .filter(move |m| m.idp_alias.as_deref() == Some(alias))
}

/// `IdentityProviderMapperSyncModeDelegate.combineIdpAndMapperSyncMode`: the mapper's own mode unless it inherits
/// (`IdentityProviderMapperModel.getSyncMode` defaults to LEGACY); the provider's mode is LEGACY when unset.
fn effective_sync(idp: &IdentityProvider, m: &IdpMapper) -> Sync {
    let parse = |s: &str| match s {
        "IMPORT" => Some(Sync::Import),
        "FORCE" => Some(Sync::Force),
        "LEGACY" => Some(Sync::Legacy),
        _ => None,
    };
    match cfg(m, "syncMode").unwrap_or("LEGACY") {
        "INHERIT" => idp
            .config("syncMode")
            .and_then(parse)
            .unwrap_or(Sync::Legacy),
        other => parse(other).unwrap_or(Sync::Legacy),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------------------------------------------

/// The fields `JsonWebToken` itself declares: not in `getOtherClaims`.
const TOKEN_FIELDS: &[&str] = &[
    "jti", "exp", "nbf", "iat", "iss", "aud", "sub", "typ", "azp",
];

/// `Object.toString` of a claim value as the mappers' lists carry it (a JSON number is an `Integer`/`Long` or a
/// `Double`).
fn java_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_f64() => format!("{:?}", n.as_f64().unwrap_or_default()),
        other => other.to_string(),
    }
}

/// `AbstractClaimMapper.getClaimValue(JsonWebToken, claim)`.
fn token_claim(token: &Value, claim: &str) -> Option<Value> {
    if claim == "sub" {
        return token.get("sub").filter(|v| !v.is_null()).cloned();
    }
    let path = super::tokens::split_claim_path(claim);
    let mut current = token;
    for (i, component) in path.iter().enumerate() {
        if i == 0 && TOKEN_FIELDS.contains(&component.as_str()) {
            return None;
        }
        match current.get(component) {
            None => return None,
            Some(next) if i + 1 == path.len() => {
                return (!next.is_null()).then(|| next.clone());
            }
            Some(next) if next.is_object() => current = next,
            Some(_) => return None,
        }
    }
    None
}

/// `AbstractJsonUserAttributeMapper.getJsonValue(JsonNode, path)` (the user info claim set): a path component may end
/// in `[index]`; an array becomes the list of its texts and a value node its trimmed text (`asText`), either of them
/// ending the walk at once; an object goes on, and the one the path ends at is the answer.
fn json_claim(node: &Value, path: &str) -> Option<Value> {
    let fields = super::tokens::split_claim_path(path);
    if fields.is_empty() || path.ends_with('.') {
        return None;
    }
    let mut current = node;
    for field in &fields {
        let (name, index) = if field.ends_with(']') {
            let open = field.find('[')?;
            let index: usize = field[open + 1..field.len() - 1].trim().parse().ok()?;
            (field[..open].trim(), Some(index))
        } else {
            (field.as_str(), None)
        };
        let mut next = current.get(name)?;
        if let Some(i) = index
            && next.is_array()
        {
            next = next.get(i)?;
        }
        match next {
            Value::Array(list) => {
                let texts: Vec<Value> = list.iter().filter(|v| v.is_string()).cloned().collect();
                return (!texts.is_empty()).then_some(Value::Array(texts));
            }
            Value::Null => return None,
            Value::Object(_) => current = next,
            value => {
                let text = java_string(value);
                let text = text.trim();
                return (!text.is_empty()).then(|| Value::String(text.to_owned()));
            }
        }
    }
    Some(current.clone())
}

/// `AbstractClaimMapper.getClaimValue(context, claim)`: the access token, then the ID token, then the user info.
fn claim_value(context: &Value, claim: &str) -> Option<Value> {
    let data = context.get("contextData")?;
    for key in [VALIDATED_ACCESS_TOKEN, VALIDATED_ID_TOKEN] {
        if let Some(token) = data.get(key).filter(|t| t.is_object())
            && let Some(v) = token_claim(token, claim)
        {
            return Some(v);
        }
    }
    data.get(USER_INFO)
        .filter(|n| n.is_object())
        .and_then(|n| json_claim(n, claim))
}

/// `AbstractClaimMapper.valueEquals(desired, value)`.
fn value_equals(desired: &str, value: &Value) -> bool {
    match value {
        Value::String(s) => desired == s,
        Value::Number(n) if n.is_f64() => {
            desired.parse::<f64>().is_ok_and(|d| Some(d) == n.as_f64())
        }
        // `Integer`: a number beyond 32 bits is a `Long`, which no branch compares.
        Value::Number(n) => match (n.as_i64(), desired.parse::<i32>()) {
            (Some(v), Ok(d)) => i32::try_from(v).is_ok_and(|v| v == d),
            _ => false,
        },
        Value::Bool(b) => (desired.eq_ignore_ascii_case("true")) == *b,
        Value::Array(list) => list.iter().any(|v| value_equals(desired, v)),
        _ => false,
    }
}

/// `RegexUtils.valueMatchesRegex(regex, value)`: `String.matches` of the value's text, any element of a list.
fn value_matches_regex(regex: &str, value: &Value) -> bool {
    match value {
        Value::Array(list) => list.iter().any(|v| value_matches_regex(regex, v)),
        Value::Null => false,
        v => regex::Regex::new(&format!("^(?:{regex})$"))
            .is_ok_and(|re| re.is_match(&java_string(v))),
    }
}

/// `toList`: the values' texts, nulls dropped.
fn to_list(value: Option<&Value>) -> Vec<String> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .filter(|v| !v.is_null())
            .map(java_string)
            .collect(),
        Some(v) => vec![java_string(v)],
    }
}

/// `IdentityProviderMapperModel.getConfigMap(name)`: `MapperTypeSerializer.deserialize` of a `[{key, value}]` list.
fn config_map(m: &IdpMapper, key: &str) -> Vec<(String, Vec<String>)> {
    let Some(text) = cfg(m, key) else {
        return Vec::new();
    };
    let Ok(Value::Array(pairs)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut map: Vec<(String, Vec<String>)> = Vec::new();
    for p in pairs {
        let k = p.get("key").and_then(Value::as_str).unwrap_or_default();
        let v = p.get("value").and_then(Value::as_str).unwrap_or_default();
        match map.iter_mut().find(|(n, _)| n == k) {
            Some((_, values)) => values.push(v.to_owned()),
            None => map.push((k.to_owned(), vec![v.to_owned()])),
        }
    }
    map
}

/// The assertion's attributes in the context data: (name, friendly name, values).
fn saml_attributes(context: &Value) -> Vec<(Option<String>, Option<String>, Vec<String>)> {
    let list = context
        .pointer(&format!(
            "/contextData/{}/{SAML_ASSERTION_ATTRIBUTES}",
            super::broker::SAML_CONTEXT
        ))
        .and_then(Value::as_array);
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    list.into_iter()
        .flatten()
        .map(|a| {
            let values = a
                .get("values")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .map(|v| v.as_str().unwrap_or_default().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            (text(a, "name"), text(a, "friendlyName"), values)
        })
        .collect()
}

/// `UserAttributeMapper.findAttributeValuesInContext` (SAML): the values of every attribute whose name or friendly name
/// equals `name` (`Objects.equals`, so a missing name matches an attribute without one).
fn saml_values_named(context: &Value, name: Option<&str>) -> Vec<String> {
    saml_attributes(context)
        .into_iter()
        .filter(|(n, f, _)| n.as_deref() == name || f.as_deref() == name)
        .flat_map(|(_, _, v)| v)
        .collect()
}

/// `XPathAttributeMapper.findAttributeValuesInContext`: each text value of an attribute named (or friendly-named) as the
/// mapper says (any attribute without a name), wrapped in `<root>`, the XPath's string result, the empty ones dropped.
/// An `Err` is the `RuntimeException` upstream throws, which ends the login in a 500.
fn saml_xpath_values(
    context: &Value,
    name: Option<&str>,
    xpath: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for v in saml_attributes(context)
        .into_iter()
        .filter(|(n, f, _)| name.is_none() || n.as_deref() == name || f.as_deref() == name)
        .flat_map(|(_, _, v)| v)
    {
        let value = apply_xpath(xpath, &format!("<root>{v}</root>"))?;
        if !value.is_empty() {
            out.push(value);
        }
    }
    Ok(out)
}

/// The first `RuntimeException` the provider's XPath attribute importers raise over the assertion's attributes (a
/// mapper with a user attribute but no `attribute.xpath`, a value that is not well-formed or has an unbound prefix once
/// wrapped in `<root>`): the login answers 500.
pub(crate) fn saml_xpath_failure(
    realm: &Realm,
    alias: &str,
    identity: &Identity,
) -> Option<String> {
    let context = identity.context();
    mappers(realm, alias)
        .filter(|m| m.mapper.as_deref() == Some(SAML_XPATH_ATTRIBUTE_IMPORTER))
        .filter(|m| cfg(m, "user.attribute").is_some_and(|a| !a.is_empty()))
        .find_map(|m| {
            saml_xpath_values(&context, saml_attribute_name(m), cfg(m, "attribute.xpath")).err()
        })
}

/// `XPathAttributeMapper.applyXPath`: the `xmlns:prefix="uri"` declarations found in the text give the namespace context;
/// an expression that does not compile or evaluate gives "" (`XPathExpressionException`), no expression (a null pointer)
/// or text that does not parse is a `RuntimeException`.
fn apply_xpath(xpath: Option<&str>, xml: &str) -> Result<String, String> {
    use sxd_xpath::{Context, Factory};
    let Some(xpath) = xpath else {
        return Err("java.lang.NullPointerException: no attribute.xpath".into());
    };
    let Ok(package) = sxd_document::parser::parse(xml) else {
        return Err("Could not parse xml element".into());
    };
    let document = package.as_document();
    let mut context = Context::new();
    let namespaces = regex::Regex::new(r#"xmlns:(\w+)="(.+?)""#).expect("regex");
    for c in namespaces.captures_iter(xml) {
        context.set_namespace(&c[1], &c[2]);
    }
    let Ok(Some(compiled)) = Factory::new().build(xpath) else {
        return Ok(String::new());
    };
    // sxd-xpath panics on a prefix nothing declares (`/root/q:x`), which the JDK engine reports as no match: an
    // `XPathExpressionException` or an empty result, either way "".
    let evaluated = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        compiled
            .evaluate(&context, document.root())
            .map(|v| v.string())
    }));
    Ok(evaluated.ok().and_then(Result::ok).unwrap_or_default())
}

/// `UserAttributeMapper.getAttributeNameFromMapperModel`: `attribute.name`, else `attribute.friendly.name`.
fn saml_attribute_name(m: &IdpMapper) -> Option<&str> {
    cfg(m, "attribute.name").or_else(|| cfg(m, "attribute.friendly.name"))
}

/// `AttributeToRoleMapper.applies`: an attribute with the configured name and friendly name (blank ones do not
/// constrain) that has the desired value (a null value is empty).
fn saml_role_applies(m: &IdpMapper, context: &Value) -> bool {
    let blank = |k: &str| cfg(m, k).filter(|v| !v.trim().is_empty());
    let (name, friendly) = (blank("attribute.name"), blank("attribute.friendly.name"));
    let desired = cfg(m, "attribute.value").unwrap_or_default();
    saml_attributes(context).iter().any(|(n, f, values)| {
        name.is_none_or(|w| n.as_deref() == Some(w))
            && friendly.is_none_or(|w| f.as_deref() == Some(w))
            && values.iter().any(|v| v == desired)
    })
}

/// `AdvancedAttributeToRoleMapper.applies` (and the group mapper's): every configured attribute value must be met, the
/// values of all attributes of that name or friendly name together; exact or, with `are.attribute.values.regex`,
/// `String.matches`.
fn saml_advanced_applies(m: &IdpMapper, context: &Value) -> bool {
    let regex =
        cfg(m, "are.attribute.values.regex").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    for (key, wanted) in config_map(m, "attributes") {
        let present: Vec<String> = saml_attributes(context)
            .into_iter()
            .filter(|(n, f, _)| {
                n.as_deref() == Some(key.as_str()) || f.as_deref() == Some(key.as_str())
            })
            .flat_map(|(_, _, v)| v)
            .collect();
        for desired in wanted {
            let ok = if regex {
                value_matches_regex(
                    &desired,
                    &Value::Array(present.iter().map(|v| json!(v)).collect()),
                )
            } else {
                present.contains(&desired)
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

/// `ClaimToRoleMapper.applies` (`hasClaimValue`), `AdvancedClaimToRoleMapper.applies` and the group mappers'.
fn applies(m: &IdpMapper, context: &Value) -> bool {
    match m.mapper.as_deref() {
        Some(CLAIM_TO_ROLE) => {
            let value = cfg(m, "claim").and_then(|c| claim_value(context, c));
            match (cfg(m, "claim.value"), value) {
                (Some(desired), Some(value)) => value_equals(desired, &value),
                _ => false,
            }
        }
        Some(ADVANCED_CLAIM_TO_ROLE | ADVANCED_CLAIM_TO_GROUP) => {
            let regex =
                cfg(m, "are.claim.values.regex").is_some_and(|v| v.eq_ignore_ascii_case("true"));
            for (claim, wanted) in config_map(m, "claims") {
                let value = claim_value(context, &claim);
                for desired in wanted {
                    let ok = match &value {
                        None => false,
                        Some(v) if regex => value_matches_regex(&desired, v),
                        Some(v) => value_equals(&desired, v),
                    };
                    if !ok {
                        return false;
                    }
                }
            }
            true
        }
        Some(EXTERNAL_ROLE_TO_ROLE) => {
            // `ExternalKeycloakRoleToRoleMapper.applies`: the access token only; a role `client.role` is read from
            // `resource_access.client.roles`, a bare one from `realm_access.roles`.
            let Some(external) = cfg(m, "external.role") else {
                return false;
            };
            let (client, role) = match external.rfind('.') {
                Some(i) => (Some(&external[..i]), &external[i + 1..]),
                None => (None, external),
            };
            let claim = match client {
                None => "realm_access.roles".to_owned(),
                Some(c) => format!("resource_access.{c}.roles"),
            };
            context
                .get("contextData")
                .and_then(|d| d.get(VALIDATED_ACCESS_TOKEN))
                .filter(|t| t.is_object())
                .and_then(|t| token_claim(t, &claim))
                .is_some_and(|v| value_equals(role, &v))
        }
        Some(HARDCODED_GROUP) => true,
        Some(SAML_ATTRIBUTE_TO_ROLE) => saml_role_applies(m, context),
        Some(SAML_ADVANCED_ATTRIBUTE_TO_ROLE | SAML_ADVANCED_ATTRIBUTE_TO_GROUP) => {
            saml_advanced_applies(m, context)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The social providers' user attribute mappers (AbstractJsonUserAttributeMapper)
// ---------------------------------------------------------------------------------------------------------------

/// `getAttribute`: the trimmed `userAttribute`, none when blank (a warning upstream).
fn social_attribute(m: &IdpMapper) -> Option<&str> {
    cfg(m, "userAttribute")
        .map(str::trim)
        .filter(|a| !a.is_empty())
}

/// `getJsonValue(mapperModel, context)`: the `jsonField` path over the user info claim set. A blank path or one that
/// starts with `.` or `[` or ends with `.` is invalid (a warning upstream).
fn social_json_value(m: &IdpMapper, context: &Value) -> Option<Value> {
    let field = cfg(m, "jsonField")
        .map(str::trim)
        .filter(|f| !f.is_empty())?;
    if field.starts_with('.') || field.ends_with('.') || field.starts_with('[') {
        return None;
    }
    let profile = context
        .get("contextData")
        .and_then(|d| d.get(USER_INFO))
        .filter(|n| n.is_object())?;
    json_claim(profile, field)
}

/// The values a found JSON value stores: a list as it is, anything else as its text (a `JsonNode` object prints as
/// JSON, not as a map).
fn social_values(value: Value) -> Vec<String> {
    match value {
        Value::Array(list) => list.iter().map(java_string).collect(),
        Value::Object(_) => vec![value.to_string()],
        other => vec![java_string(&other)],
    }
}

// ---------------------------------------------------------------------------------------------------------------
// User session notes
// ---------------------------------------------------------------------------------------------------------------

/// Which mapper step sets the notes.
pub(crate) enum NoteStep<'a> {
    /// `preprocessFederatedIdentity`: the hardcoded session attribute only.
    Preprocess,
    /// `importNewUser`.
    Import,
    /// `updateBrokeredUser`: not for a mapper whose effective sync mode is IMPORT (neither mapper overrides
    /// `updateBrokeredUserLegacy`, so LEGACY runs the update as FORCE does).
    Update(&'a IdentityProvider),
}

/// The user session notes (name, value) the provider's mappers set in `step`, in mapper order (a later one of the same
/// name wins when the caller applies them in turn): `HardcodedUserSessionAttributeMapper` (a missing `attribute` is a
/// null name, which no note takes) and `ClaimToUserSessionNoteMapper` (a string claim that equals, or with
/// `are.claim.values.regex` matches, one of the configured values becomes the note named as the claim).
pub(crate) fn session_notes(
    realm: &Realm,
    alias: &str,
    context: &Value,
    step: NoteStep<'_>,
) -> Vec<(String, String)> {
    let mut notes = Vec::new();
    for m in mappers(realm, alias) {
        if let NoteStep::Update(idp) = &step
            && effective_sync(idp, m) == Sync::Import
        {
            continue;
        }
        match m.mapper.as_deref() {
            Some(HARDCODED_SESSION_ATTRIBUTE) => {
                if let (Some(name), Some(value)) = (cfg(m, "attribute"), cfg(m, "attribute.value"))
                {
                    notes.push((name.to_owned(), value.to_owned()));
                }
            }
            Some(CLAIM_TO_SESSION_NOTE) if !matches!(step, NoteStep::Preprocess) => {
                let regex = cfg(m, "are.claim.values.regex")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                for (claim, wanted) in config_map(m, "claims") {
                    let Some(value) = claim_value(context, &claim) else {
                        continue;
                    };
                    for desired in wanted {
                        // Not a string: a warning upstream, no note.
                        let Value::String(text) = &value else {
                            continue;
                        };
                        let matches = if regex {
                            value_matches_regex(&desired, &value)
                        } else {
                            value_equals(&desired, &value)
                        };
                        if matches {
                            notes.push((claim.clone(), text.clone()));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    notes
}

// ---------------------------------------------------------------------------------------------------------------
// oidc-username-idp-mapper
// ---------------------------------------------------------------------------------------------------------------

/// `Object.toString` of a claim value (`value.toString()` in `UsernameTemplateMapper`): a list prints as `[a, b]`, a
/// map as `{k=v}`.
fn java_to_string(v: &Value) -> String {
    match v {
        Value::Array(list) => format!(
            "[{}]",
            list.iter()
                .map(java_to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{k}={}", java_to_string(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Null => "null".to_owned(),
        other => java_string(other),
    }
}

/// `UsernameTemplateMapper.TRANSFORMERS`: an unknown name is the identity.
fn transform(name: Option<&str>, value: String) -> String {
    match name {
        Some("uppercase") => value.to_uppercase(),
        Some("lowercase") => value.to_lowercase(),
        Some("localpart") => match value.rfind('@') {
            Some(i) => value[..i].to_owned(),
            None => value,
        },
        _ => value,
    }
}

/// `UsernameTemplateMapper.setUserNameFromTemplate` (OIDC): the template with its substitutions
/// (`SUBSTITUTION` is `\$\{([^}]+?)(?:\s*\|\s*(\S+)\s*)?\}`) expanded.
fn expand_username_template(template: &str, alias: &str, context: &Value) -> String {
    static SUBSTITUTION: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = SUBSTITUTION.get_or_init(|| {
        regex::Regex::new(r"\$\{([^}]+?)(?:\s*\|\s*(\S+)\s*)?\}").expect("substitution regex")
    });
    let mut out = String::new();
    let mut last = 0;
    for m in re.captures_iter(template) {
        let whole = m.get(0).expect("group 0");
        out.push_str(&template[last..whole.start()]);
        last = whole.end();
        let variable = &m[1];
        let transformer = m.get(2).map(|t| t.as_str());
        let value = if variable == "ALIAS" {
            transform(transformer, alias.to_owned())
        } else if variable == "UUID" {
            transform(transformer, crate::crypto::uuid_v4())
        } else if let Some(name) = variable.strip_prefix("CLAIM.") {
            let text = match claim_value(context, name) {
                None => String::new(),
                // A list of one value is printed as the value, not as `[value]`.
                Some(Value::Array(list)) if list.len() == 1 => java_to_string(&list[0]),
                Some(v) => java_to_string(&v),
            };
            transform(transformer, text)
        } else {
            variable.to_owned()
        };
        out.push_str(&value);
    }
    out.push_str(&template[last..]);
    out
}

/// The mapper's username `Target` (`getTarget`: unknown or unset is `LOCAL`).
fn username_target(m: &IdpMapper) -> &str {
    match cfg(m, "target") {
        Some(t @ ("BROKER_ID" | "BROKER_USERNAME")) => t,
        _ => "LOCAL",
    }
}

// ---------------------------------------------------------------------------------------------------------------
// preprocessFederatedIdentity
// ---------------------------------------------------------------------------------------------------------------

/// `context.setUserAttribute(name, values)`: no values leave the attribute out.
fn set_identity_attribute(identity: &mut Identity, name: &str, values: Vec<String>) {
    identity.attributes.retain(|(n, _)| n != name);
    if !values.is_empty() {
        identity.attributes.push((name.to_owned(), values));
    }
}

/// `IdentityBrokerService.authenticated`'s `preprocessFederatedIdentity` of the provider's mappers over an OIDC identity.
pub(crate) fn preprocess(realm: &Realm, alias: &str, identity: &mut Identity) {
    let context = identity.context();
    for m in mappers(realm, alias) {
        match m.mapper.as_deref() {
            Some(ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let value = cfg(m, "claim").and_then(|c| claim_value(&context, c));
                let values = to_list(value.as_ref());
                if attribute.eq_ignore_ascii_case("email") {
                    identity.email = values.first().cloned().or(identity.email.take());
                } else if attribute.eq_ignore_ascii_case("firstName") {
                    identity.first_name = values.first().cloned().or(identity.first_name.take());
                } else if attribute.eq_ignore_ascii_case("lastName") {
                    identity.last_name = values.first().cloned().or(identity.last_name.take());
                } else {
                    set_identity_attribute(identity, attribute, values);
                }
            }
            Some(SAML_ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let values = saml_values_named(&context, saml_attribute_name(m));
                let Some(first) = values.first() else {
                    continue;
                };
                if attribute.eq_ignore_ascii_case("email") {
                    identity.email = Some(first.clone());
                } else if attribute.eq_ignore_ascii_case("firstName") {
                    identity.first_name = Some(first.clone());
                } else if attribute.eq_ignore_ascii_case("lastName") {
                    identity.last_name = Some(first.clone());
                } else {
                    set_identity_attribute(identity, attribute, values);
                }
            }
            Some(SAML_XPATH_ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let values =
                    saml_xpath_values(&context, saml_attribute_name(m), cfg(m, "attribute.xpath"))
                        .unwrap_or_default();
                if let Some(first) = values.first() {
                    // The profile of the first login reads these three from the context's own fields.
                    match attribute {
                        "email" => identity.email = Some(first.clone()),
                        "firstName" => identity.first_name = Some(first.clone()),
                        "lastName" => identity.last_name = Some(first.clone()),
                        _ => {}
                    }
                    set_identity_attribute(identity, attribute, values);
                }
            }
            Some(USERNAME_TEMPLATE) => {
                // A mapper without a template is a `NullPointerException` upstream; none is configured.
                let Some(template) = cfg(m, "template") else {
                    continue;
                };
                let value = expand_username_template(template, alias, &context);
                match username_target(m) {
                    "BROKER_ID" => identity.id = value,
                    "BROKER_USERNAME" => identity.username = value,
                    _ => identity.model_username = Some(value),
                }
            }
            Some(t) if SOCIAL_USER_ATTRIBUTE.contains(&t) => {
                if let Some(attribute) = social_attribute(m)
                    && let Some(value) = social_json_value(m, &context)
                {
                    set_identity_attribute(identity, attribute, social_values(value));
                }
            }
            Some(HARDCODED_ATTRIBUTE) => {
                let (Some(attribute), value) = (cfg(m, "attribute"), cfg(m, "attribute.value"))
                else {
                    continue;
                };
                set_identity_attribute(
                    identity,
                    attribute,
                    value.map(str::to_owned).into_iter().collect(),
                );
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The user model the mappers change
// ---------------------------------------------------------------------------------------------------------------

/// The user as the mappers change it, written back as one list of writes.
struct Edit<'a> {
    realm: &'a Realm,
    user: &'a User,
    roles: BTreeSet<String>,
    groups: BTreeSet<String>,
    /// Attributes the mappers set (name -> values), by name.
    attributes: BTreeMap<String, Vec<String>>,
    columns: Vec<(&'static str, Value)>,
    /// `context.addMapperGrantedRole` / `addMapperAssignedGroup`.
    granted_roles: BTreeSet<String>,
    assigned_groups: BTreeSet<String>,
}

impl<'a> Edit<'a> {
    fn new(realm: &'a Realm, user: &'a User) -> Self {
        Edit {
            realm,
            user,
            roles: user.role_ids.iter().cloned().collect(),
            groups: user.groups.iter().map(|g| g.id.clone()).collect(),
            attributes: BTreeMap::new(),
            columns: Vec::new(),
            granted_roles: BTreeSet::new(),
            assigned_groups: BTreeSet::new(),
        }
    }

    /// The user's attribute values as they stand now.
    fn attribute(&self, name: &str) -> Vec<String> {
        match self.attributes.get(name) {
            Some(values) => values.clone(),
            None => self
                .user
                .attributes
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
                .collect(),
        }
    }

    fn set_column(&mut self, name: &'static str, value: Value) {
        self.columns.retain(|(n, _)| *n != name);
        self.columns.push((name, value));
    }

    /// `UserModel.setEmail`: lower case; the unique-email column follows the realm's duplicate-email setting.
    fn set_email(&mut self, email: &str) {
        let email = crate::user_profile::java_lower(email);
        let constraint = if self.realm.column_bool("duplicate_emails_allowed") {
            crate::crypto::uuid_v4()
        } else {
            email.clone()
        };
        self.set_column("email", json!(email));
        self.set_column("email_constraint", json!(constraint));
    }

    /// `UserModel.setAttribute(name, values)` (`setSingleAttribute`, `removeAttribute`): the names backed by the user's
    /// columns go there.
    fn set_attribute(&mut self, name: &str, values: Vec<String>) {
        match name {
            "firstName" => self.set_column(
                "first_name",
                values.first().map_or(Value::Null, |v| json!(v)),
            ),
            "lastName" => self.set_column(
                "last_name",
                values.first().map_or(Value::Null, |v| json!(v)),
            ),
            "email" => match values.first() {
                Some(e) => self.set_email(e),
                None => {
                    self.set_column("email", Value::Null);
                    self.set_column("email_constraint", json!(crate::crypto::uuid_v4()));
                }
            },
            "username" => {}
            _ => {
                self.attributes.insert(name.to_owned(), values);
            }
        }
    }

    /// The writes: columns, changed attributes, role and group membership differences.
    fn writes(self) -> Vec<Write> {
        let mut writes = Vec::new();
        if !self.columns.is_empty() {
            writes.push(Write::Update {
                table: "user_entity",
                key: vec![("id", json!(self.user.id))],
                set: self.columns,
            });
        }
        for (name, values) in self.attributes {
            writes.push(Write::Delete {
                table: "user_attribute",
                key: vec![("user_id", json!(self.user.id)), ("name", json!(name))],
            });
            for v in values {
                writes.push(Write::Insert {
                    table: "user_attribute",
                    values: crate::users::attribute_row(&self.user.id, &name, &v),
                });
            }
        }
        let before: BTreeSet<&String> = self.user.role_ids.iter().collect();
        for id in self.roles.iter().filter(|r| !before.contains(r)) {
            writes.push(Write::Insert {
                table: "user_role_mapping",
                values: vec![("role_id", json!(id)), ("user_id", json!(self.user.id))],
            });
        }
        for id in before.iter().filter(|r| !self.roles.contains(**r)) {
            writes.push(Write::Delete {
                table: "user_role_mapping",
                key: vec![("user_id", json!(self.user.id)), ("role_id", json!(id))],
            });
        }
        let before: BTreeSet<&String> = self.user.groups.iter().map(|g| &g.id).collect();
        for id in self.groups.iter().filter(|g| !before.contains(g)) {
            writes.push(Write::Insert {
                table: "user_group_membership",
                values: vec![
                    ("group_id", json!(id)),
                    ("user_id", json!(self.user.id)),
                    ("membership_type", json!("UNMANAGED")),
                ],
            });
        }
        for id in before.iter().filter(|g| !self.groups.contains(**g)) {
            writes.push(Write::Delete {
                table: "user_group_membership",
                key: vec![("user_id", json!(self.user.id)), ("group_id", json!(id))],
            });
        }
        writes
    }
}

/// `KeycloakModelUtils.getRoleFromString`: a client role for the first split at a dot (from the last one, at most 25
/// tries) whose prefix names a client, else a realm role. The role's id.
fn role_from_string(realm: &Realm, name: &str) -> Option<String> {
    let mut end = name.len();
    let mut tries = 0;
    while let Some(i) = name[..end].rfind('.') {
        tries += 1;
        if tries > 25 {
            return None;
        }
        if let Some(client) = realm.client_by_client_id(&name[..i]) {
            let role = &name[i + 1..];
            return realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role)
                .map(|r| r.id.clone());
        }
        if i == 0 {
            break;
        }
        end = i;
    }
    realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == name)
        .map(|r| r.id.clone())
}

/// `KeycloakModelUtils.findGroupByPath`: each level takes the first name among the next segment, the next two joined
/// by `/`, and so on that a group of that parent has; no backtracking. The group's id.
async fn group_by_path(realm: &Realm, path: &str) -> Result<Option<String>, String> {
    let rows = store::backend()
        .select("keycloak_group", &[("realm_id", json!(realm.id))])
        .await?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok(None);
    }
    let find = |parent: Option<&str>, name: &str| {
        rows.iter()
            .find(|g| {
                g.str("name") == name
                    && g.opt("parent_group").filter(|p| !p.trim().is_empty()) == parent
                    && g.value("type").as_i64().unwrap_or(0) == 0
            })
            .map(|g| g.str("id").to_owned())
    };
    let mut parent: Option<String> = None;
    let mut index = 0;
    'level: loop {
        let mut name = String::new();
        for i in index..segments.len() {
            name.push_str(segments[i]);
            if let Some(id) = find(parent.as_deref(), &name) {
                if i < segments.len() - 1 {
                    parent = Some(id);
                    index = i + 1;
                    continue 'level;
                }
                return Ok(Some(id));
            }
            name.push('/');
        }
        return Ok(None);
    }
}

fn warn(message: String) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.broker.provider.HardcodedRoleMapper",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &message,
    });
}

// ---------------------------------------------------------------------------------------------------------------
// importNewUser and updateBrokeredUser
// ---------------------------------------------------------------------------------------------------------------

/// `IdentityBrokerService.afterFirstBrokerLogin`'s `importNewUser` of the provider's mappers, for the user the first
/// broker login created. The writes to apply.
pub(crate) async fn import_new_user(
    realm: &Realm,
    alias: &str,
    context: &Value,
    user: &User,
) -> Result<Vec<Write>, Failure> {
    let mut edit = Edit::new(realm, user);
    for m in mappers(realm, alias) {
        match m.mapper.as_deref() {
            Some(HARDCODED_ROLE) => grant_hardcoded(&mut edit, m),
            Some(
                CLAIM_TO_ROLE
                | ADVANCED_CLAIM_TO_ROLE
                | SAML_ATTRIBUTE_TO_ROLE
                | SAML_ADVANCED_ATTRIBUTE_TO_ROLE
                | EXTERNAL_ROLE_TO_ROLE,
            ) => {
                let Some(role) = mapped_role(realm, m) else {
                    continue;
                };
                if let Some(failure) = missing_access_token(m, context) {
                    return Err(failure);
                }
                if applies(m, context) {
                    edit.roles.insert(role);
                }
            }
            Some(HARDCODED_GROUP | ADVANCED_CLAIM_TO_GROUP | SAML_ADVANCED_ATTRIBUTE_TO_GROUP) => {
                if let Some(group) = mapped_group(realm, m).await?
                    && applies(m, context)
                {
                    edit.groups.insert(group);
                }
            }
            _ => {}
        }
    }
    Ok(edit.writes())
}

fn grant_hardcoded(edit: &mut Edit<'_>, m: &IdpMapper) {
    if let Some(role) = mapped_role(edit.realm, m) {
        edit.roles.insert(role);
    }
}

/// The role a mapper's `role` names; a warning when there is none.
fn mapped_role(realm: &Realm, m: &IdpMapper) -> Option<String> {
    let name = cfg(m, "role");
    let found = name.and_then(|n| role_from_string(realm, n));
    if found.is_none() {
        warn(format!(
            "Unable to find role '{}' referenced by mapper '{}' on realm '{}'.",
            name.unwrap_or("null"),
            m.name.as_deref().unwrap_or("null"),
            realm.name
        ));
    }
    found
}

/// The group a mapper's `group` path names; a warning when there is none.
async fn mapped_group(realm: &Realm, m: &IdpMapper) -> Result<Option<String>, String> {
    let path = cfg(m, "group");
    let found = match path {
        Some(p) => group_by_path(realm, p).await?,
        None => None,
    };
    if found.is_none() {
        warn(format!(
            "Unable to find group by path '{}' referenced by mapper '{}' on realm '{}'.",
            path.unwrap_or("null"),
            m.name.as_deref().unwrap_or("null"),
            realm.name
        ));
    }
    Ok(found)
}

/// `AbstractIdentityProvider.updateEmail` (`updateBrokeredUser` of every provider): for a user the first login just
/// registered, or a provider in `FORCE` sync mode, the provider's email replaces the user's, and its verification
/// follows `setEmailVerified`. `email_changed` is the tab's `UPDATE_PROFILE_EMAIL_CHANGED` note: an email the user
/// edited on the review page is unverified and kept.
fn update_email(
    edit: &mut Edit<'_>,
    idp: &IdentityProvider,
    context: &Value,
    is_new_user: bool,
    email_changed: bool,
) {
    let Some(email) = context
        .get("email")
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty())
    else {
        return;
    };
    if !(is_new_user || idp.config("syncMode") == Some("FORCE")) {
        return;
    }
    if email_changed {
        set_email_verified_column(edit, false);
        return;
    }
    // `OIDCIdentityProvider.setEmailVerified`: a trusted provider's `email_verified` claim of the ID token (else the
    // access token) is the user's, when it has one.
    let claim = (crate::realm::idps::is_oidc_broker(&idp.provider_id)
        && idp.trust_email == Some(true))
    .then(|| {
        let data = context.get("contextData")?;
        let token = data
            .get(VALIDATED_ID_TOKEN)
            .filter(|t| t.is_object())
            .or_else(|| data.get(VALIDATED_ACCESS_TOKEN).filter(|t| t.is_object()))?;
        match token.get("email_verified")? {
            Value::Null => None,
            Value::Bool(b) => Some(*b),
            other => Some(java_string(other).eq_ignore_ascii_case("true")),
        }
    })
    .flatten();
    match claim {
        Some(verified) => set_email_verified_column(edit, verified),
        None => {
            // `AbstractIdentityProvider.setEmailVerified`.
            let local = edit.user.email.as_deref();
            if is_new_user || !email.eq_ignore_ascii_case(local.unwrap_or_default()) {
                set_email_verified_column(edit, idp.trust_email == Some(true));
            }
        }
    }
    if edit.user.email.as_deref() != Some(crate::user_profile::java_lower(email).as_str()) {
        edit.set_email(email);
    }
}

fn set_email_verified_column(edit: &mut Edit<'_>, verified: bool) {
    if edit.user.email_verified != verified {
        edit.set_column("email_verified", json!(verified));
    }
}

/// [`update_email`] of the user a first broker login registered: its writes.
pub(crate) fn new_user_email_writes(
    realm: &Realm,
    idp: &IdentityProvider,
    context: &Value,
    user: &User,
    email_changed: bool,
) -> Vec<Write> {
    let mut edit = Edit::new(realm, user);
    update_email(&mut edit, idp, context, true, email_changed);
    edit.writes()
}

/// `IdentityBrokerService.updateFederatedIdentity` for the user a login found or linked: FORCE brings the names and the
/// link's username up to date; each mapper then runs its `updateBrokeredUser` by its effective sync mode. The writes.
pub(crate) async fn update_brokered_user(
    realm: &Realm,
    idp: &IdentityProvider,
    context: &Value,
    user: &User,
    federated_username: Option<&str>,
) -> Result<Vec<Write>, Failure> {
    update_brokered_user_with(realm, idp, context, user, federated_username, true).await
}

/// [`update_brokered_user`]; the token exchange's import of an external identity (`importUserFromExternalIdentity`)
/// has no `setBasicUserAttributes` of FORCE (`basic` false): the idp's `updateBrokeredUser` and the mappers only.
pub(crate) async fn update_brokered_user_with(
    realm: &Realm,
    idp: &IdentityProvider,
    context: &Value,
    user: &User,
    federated_username: Option<&str>,
    basic: bool,
) -> Result<Vec<Write>, Failure> {
    let alias = idp.alias.clone().unwrap_or_default();
    let mut edit = Edit::new(realm, user);
    let mut writes = Vec::new();
    if basic && idp.config("syncMode") == Some("FORCE") {
        // `setBasicUserAttributes`: a new value that differs from the current one (a missing one is empty).
        let text = |k: &str| context.get(k).and_then(Value::as_str);
        if let Some(first) = text("firstName")
            && first != user.first_name.as_deref().unwrap_or_default()
        {
            edit.set_column("first_name", json!(first));
        }
        if let Some(last) = text("lastName")
            && last != user.last_name.as_deref().unwrap_or_default()
        {
            edit.set_column("last_name", json!(last));
        }
        if let Some(name) = text("brokerUsername")
            && Some(name) != federated_username
        {
            writes.push(Write::Update {
                table: "federated_identity",
                key: vec![
                    ("identity_provider", json!(alias)),
                    ("user_id", json!(user.id)),
                ],
                set: vec![("federated_username", json!(name))],
            });
        }
    }
    update_email(&mut edit, idp, context, false, false);
    for m in mappers(realm, &alias) {
        let sync = effective_sync(idp, m);
        if sync == Sync::Import {
            continue;
        }
        let legacy = sync == Sync::Legacy;
        match m.mapper.as_deref() {
            Some(ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let value = cfg(m, "claim").and_then(|c| claim_value(context, c));
                let values = to_list(value.as_ref());
                if attribute.eq_ignore_ascii_case("email") {
                    if let Some(v) = values.first() {
                        edit.set_email(v);
                    }
                } else if attribute.eq_ignore_ascii_case("firstName") {
                    if let Some(v) = values.first() {
                        edit.set_column("first_name", json!(v));
                    }
                } else if attribute.eq_ignore_ascii_case("lastName") {
                    if let Some(v) = values.first() {
                        edit.set_column("last_name", json!(v));
                    }
                } else if edit.attribute(attribute) != values || values.is_empty() {
                    edit.set_attribute(attribute, values);
                }
            }
            Some(SAML_ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let values = saml_values_named(context, saml_attribute_name(m));
                // `setIfNotEmptyAndDifferent`: a new first value that differs from the user's current one.
                let first = values.first();
                if attribute.eq_ignore_ascii_case("email") {
                    if let Some(v) = first.filter(|v| Some(v.as_str()) != user.email.as_deref()) {
                        edit.set_email(v);
                    }
                } else if attribute.eq_ignore_ascii_case("firstName") {
                    if let Some(v) =
                        first.filter(|v| Some(v.as_str()) != user.first_name.as_deref())
                    {
                        edit.set_column("first_name", json!(v));
                    }
                } else if attribute.eq_ignore_ascii_case("lastName") {
                    if let Some(v) = first.filter(|v| Some(v.as_str()) != user.last_name.as_deref())
                    {
                        edit.set_column("last_name", json!(v));
                    }
                } else {
                    // The attribute is written when new or different (`CollectionUtil.collectionEquals`: the same
                    // values in any order; collection order is not contract), an empty list removes it.
                    let current = edit.attribute(attribute);
                    let (mut a, mut b) = (current.clone(), values.clone());
                    a.sort();
                    b.sort();
                    if a != b {
                        edit.set_attribute(attribute, values);
                    }
                }
            }
            Some(SAML_XPATH_ATTRIBUTE_IMPORTER) => {
                let Some(attribute) = cfg(m, "user.attribute").filter(|a| !a.is_empty()) else {
                    continue;
                };
                let values =
                    saml_xpath_values(context, saml_attribute_name(m), cfg(m, "attribute.xpath"))
                        .unwrap_or_default();
                // `user.setAttribute(attribute, values)`: plainly, whatever the user had; no change when nothing came out.
                if let Some(first) = values.first() {
                    match attribute {
                        "email" => edit.set_email(first),
                        "firstName" => edit.set_column("first_name", json!(first)),
                        "lastName" => edit.set_column("last_name", json!(first)),
                        _ => edit.set_attribute(attribute, values),
                    }
                }
            }
            // `updateBrokeredUserLegacy` is empty; FORCE (and IMPORT never) renames the user from `modelUsername`, except
            // for an email-as-username realm.
            Some(USERNAME_TEMPLATE | SAML_USERNAME_TEMPLATE) => {
                if !legacy
                    && username_target(m) == "LOCAL"
                    && !realm.column_bool("registration_email_as_username")
                    && let Some(name) = context.get("modelUsername").and_then(Value::as_str)
                {
                    edit.set_column("username", json!(crate::user_profile::java_lower(name)));
                }
            }
            // `updateBrokeredUserLegacy` ("we do not update user profile from social provider") is empty; the update
            // sets what the user info has and removes what it lacks.
            Some(t) if SOCIAL_USER_ATTRIBUTE.contains(&t) => {
                if !legacy && let Some(attribute) = social_attribute(m) {
                    let values = social_json_value(m, context).map(social_values);
                    edit.set_attribute(attribute, values.unwrap_or_default());
                }
            }
            Some(HARDCODED_ATTRIBUTE) => {
                if let (Some(attribute), Some(value)) =
                    (cfg(m, "attribute"), cfg(m, "attribute.value"))
                {
                    edit.set_attribute(attribute, vec![value.to_owned()]);
                }
            }
            // `updateBrokeredUserLegacy` of the hardcoded role is empty.
            Some(HARDCODED_ROLE) => {
                if !legacy {
                    grant_hardcoded(&mut edit, m);
                }
            }
            Some(
                CLAIM_TO_ROLE
                | ADVANCED_CLAIM_TO_ROLE
                | SAML_ATTRIBUTE_TO_ROLE
                | SAML_ADVANCED_ATTRIBUTE_TO_ROLE
                | EXTERNAL_ROLE_TO_ROLE,
            ) => {
                let Some(role) = mapped_role(realm, m) else {
                    continue;
                };
                if let Some(failure) = missing_access_token(m, context) {
                    return Err(failure);
                }
                let applies = applies(m, context);
                // The SAML role mappers have no `updateBrokeredUserLegacy` of their own: LEGACY is their FORCE.
                let saml = matches!(
                    m.mapper.as_deref(),
                    Some(SAML_ATTRIBUTE_TO_ROLE | SAML_ADVANCED_ATTRIBUTE_TO_ROLE)
                );
                if legacy && m.mapper.as_deref() == Some(EXTERNAL_ROLE_TO_ROLE) {
                    // `updateBrokeredUserLegacy` "actually did nothing".
                } else if legacy && !saml {
                    if !applies {
                        edit.roles.remove(&role);
                    }
                } else {
                    let name = cfg(m, "role").unwrap_or_default().to_owned();
                    // KEYCLOAK-8730: a role another mapper granted in this login is left alone.
                    if !edit.granted_roles.contains(&name) {
                        if applies {
                            edit.granted_roles.insert(name);
                            edit.roles.insert(role);
                        } else {
                            edit.roles.remove(&role);
                        }
                    }
                }
            }
            Some(HARDCODED_GROUP | ADVANCED_CLAIM_TO_GROUP | SAML_ADVANCED_ATTRIBUTE_TO_GROUP) => {
                let Some(group) = mapped_group(realm, m).await? else {
                    continue;
                };
                if !edit.assigned_groups.contains(&group) {
                    if applies(m, context) {
                        edit.assigned_groups.insert(group.clone());
                        edit.groups.insert(group);
                    } else {
                        edit.groups.remove(&group);
                    }
                }
            }
            _ => {}
        }
    }
    writes.extend(edit.writes());
    Ok(writes)
}
