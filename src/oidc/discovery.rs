//! `OIDCWellKnownProvider.getConfig`: the discovery document ([`document`]; `realm::http` serves it). The default
//! feature set's template (`src/oidc/discovery.json`) is narrowed or widened to the server's feature profile and the
//! realm, then its URL placeholders and realm-dependent lists are filled in. The feature-dependent parts:
//!
//! - `grant_types_supported`: the `OAuth2GrantType` factories (`EnvironmentDependentProviderFactory.isSupported`
//!   drops `DeviceGrantTypeFactory` without `device-flow`, `CibaGrantTypeFactory` without `ciba`,
//!   `TokenExchangeGrantTypeFactory` without `token-exchange` and `token-exchange-standard`; it adds
//!   `PreAuthorizedCodeGrantTypeFactory` with `oid4vc-vci` and `JWTAuthorizationGrantTypeFactory` with
//!   `jwt-authorization-grant`), plus `implicit`, sorted (`getGrantTypesSupported`).
//! - `device_authorization_endpoint` and its `mtls_endpoint_aliases` entry follow `device-flow`.
//! - `dpop_signing_alg_values_supported` follows `dpop`.
//! - `authorization_details_types_supported` (the last field of `OIDCConfigurationRepresentation`) lists
//!   `openid_credential` when `oid4vc-vci` is on and the realm has verifiable credentials enabled
//!   (`OID4VCAuthorizationDetailsProcessor.isSupported`); it is absent otherwise.
//!
//! Feature-independent on the oracle (recorded under `discovery_features_*`): the CIBA backchannel entries, the PAR
//! endpoint and `require_pushed_authorization_requests`, the algorithm lists, and the client authentication methods
//! (`FederatedJWTClientAuthenticator`, the one feature-gated `ClientAuthenticator`, has no protocol methods).

use std::borrow::Cow;

use crate::realm::Realm;

/// The oracle's discovery document for the default feature set, with the realm URL and the realm-dependent lists as
/// placeholders (recorded from a fresh master realm).
const DISCOVERY: &str = include_str!("discovery.json");

/// The feature switches the discovery document reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Features {
    device_flow: bool,
    ciba: bool,
    token_exchange: bool,
    dpop: bool,
    oid4vc_vci: bool,
    jwt_authorization_grant: bool,
}

impl Features {
    /// The oracle's default profile.
    #[cfg(test)]
    const DEFAULT: Features = Features {
        device_flow: true,
        ciba: true,
        token_exchange: true,
        dpop: true,
        oid4vc_vci: false,
        jwt_authorization_grant: false,
    };

    fn current() -> Features {
        use crate::realm::features::enabled;
        Features {
            device_flow: enabled("device-flow"),
            ciba: enabled("ciba"),
            token_exchange: enabled("token-exchange") || enabled("token-exchange-standard"),
            dpop: enabled("dpop"),
            oid4vc_vci: enabled("oid4vc-vci"),
            jwt_authorization_grant: enabled("jwt-authorization-grant"),
        }
    }

    /// `getGrantTypesSupported`: the supported factories' ids and `implicit`, in `String.compareTo` order.
    fn grant_types(self) -> Vec<&'static str> {
        let mut grants = vec![
            "authorization_code",
            "client_credentials",
            "implicit",
            "password",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:uma-ticket",
        ];
        for (on, id) in [
            (
                self.device_flow,
                "urn:ietf:params:oauth:grant-type:device_code",
            ),
            (
                self.token_exchange,
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            (self.ciba, "urn:openid:params:grant-type:ciba"),
            (
                self.oid4vc_vci,
                "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            ),
            (
                self.jwt_authorization_grant,
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ),
        ] {
            if on {
                grants.push(id);
            }
        }
        // ASCII ids: byte order is `String.compareTo`'s UTF-16 order.
        grants.sort_unstable();
        grants
    }
}

/// The discovery template `base` (the default feature set's document) for the server's features and `realm`.
fn template<'a>(base: &'a str, realm: &Realm) -> Cow<'a, str> {
    let verifiable_credentials = realm
        .attribute("verifiableCredentialsEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    template_for(base, Features::current(), verifiable_credentials)
}

fn template_for(base: &str, features: Features, verifiable_credentials: bool) -> Cow<'_, str> {
    let mut doc = Cow::Borrowed(base);
    // The default document's list, replaced whole.
    if let Some(range) = member_range(&doc, "grant_types_supported") {
        let list = serde_json::to_string(&features.grant_types()).unwrap_or_default();
        let replacement = format!(r#""grant_types_supported":{list}"#);
        if doc[range.clone()] != replacement {
            doc.to_mut().replace_range(range, &replacement);
        }
    }
    if !features.device_flow {
        // Top level and in `mtls_endpoint_aliases`: neither is the last member of its object.
        while let Some(range) = member_range(&doc, "device_authorization_endpoint") {
            remove_member(doc.to_mut(), range);
        }
    }
    if !features.dpop
        && let Some(range) = member_range(&doc, "dpop_signing_alg_values_supported")
    {
        remove_member(doc.to_mut(), range);
    }
    if features.oid4vc_vci && verifiable_credentials {
        let doc = doc.to_mut();
        if let Some(end) = doc.rfind('}') {
            doc.insert_str(
                end,
                r#","authorization_details_types_supported":["openid_credential"]"#,
            );
        }
    }
    doc
}

/// The byte range of the member `"key":<value>` in the compact JSON `doc` (the first one, at any depth), its value a
/// string, a literal or a flat array of strings.
fn member_range(doc: &str, key: &str) -> Option<std::ops::Range<usize>> {
    let start = doc.find(&format!(r#""{key}":"#))?;
    let value = start + key.len() + 3;
    let rest = &doc[value..];
    let len = match rest.as_bytes().first()? {
        b'[' => rest.find(']')? + 1,
        b'"' => rest[1..].find('"')? + 2,
        _ => rest.find([',', '}'])?,
    };
    Some(start..value + len)
}

/// Removes the member at `range` with the comma that follows it (or, for a last member, the one before it).
fn remove_member(doc: &mut String, range: std::ops::Range<usize>) {
    if doc[range.end..].starts_with(',') {
        doc.replace_range(range.start..range.end + 1, "");
    } else if range.start > 0 && doc[..range.start].ends_with(',') {
        doc.replace_range(range.start - 1..range.end, "");
    } else {
        doc.replace_range(range, "");
    }
}

/// `OIDCWellKnownProvider.getConfig` for the default feature set.
/// Every `"{realm-url}<path>"` and `"{backend-url}<path>"` string of the template becomes `Base::join(<path>)`: the
/// realm `frontendUrl`'s query and fragment follow the path (`UriBuilder.path`).
/// `includeClientScopes` false leaves `scopes_supported` out.
pub fn document(
    realm: &Realm,
    realm_url: &crate::hostname::Base,
    backend_url: &crate::hostname::Base,
    include_client_scopes: bool,
) -> String {
    // `getAcrValuesSupported`: `AcrUtils.getAcrLoaMap(realm)` keys, then `LoAUtil.getLoAConfiguredInRealmBrowserFlow`.
    let mut acr: Vec<String> = super::acr::realm_loa_map(realm)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    acr.extend(
        super::acr::browser_flow_levels_blocking(realm)
            .iter()
            .map(i64::to_string),
    );
    let mut prompt: Vec<String> = ["none", "login", "consent"].map(String::from).to_vec();
    if realm.registration_allowed {
        prompt.push("create".into());
    }
    let mut scopes: Vec<String> = realm
        .client_scopes
        .iter()
        .filter(|s| {
            s.protocol.as_deref() == Some("openid-connect")
                && s.attributes
                    .get("include.in.openid.provider.metadata")
                    .is_none_or(|v| v.eq_ignore_ascii_case("true"))
        })
        .map(|s| s.name.clone())
        .collect();
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".into());
    }
    let template = template(DISCOVERY, realm);
    let mut urls = String::with_capacity(template.len());
    let mut rest: &str = &template;
    while let Some(i) = rest.find("\"{") {
        let (base, placeholder) = if rest[i + 1..].starts_with("{realm-url}") {
            (realm_url, "{realm-url}")
        } else if rest[i + 1..].starts_with("{backend-url}") {
            (backend_url, "{backend-url}")
        } else {
            urls.push_str(&rest[..i + 2]);
            rest = &rest[i + 2..];
            continue;
        };
        urls.push_str(&rest[..i]);
        let after = &rest[i + 1 + placeholder.len()..];
        let end = after.find('"').unwrap_or(after.len());
        urls.push_str(&json_string(&base.join(&after[..end])));
        rest = &after[(end + 1).min(after.len())..];
    }
    urls.push_str(rest);
    if !include_client_scopes {
        urls = urls.replace(r#""scopes_supported":{scopes},"#, "");
    }
    urls.replace("{acr}", &json_list(&acr))
        .replace("{prompt}", &json_list(&prompt))
        .replace("{scopes}", &json_list(&scopes))
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).expect("string")
}

fn json_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| json_string(s))
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = include_str!("discovery.json");

    fn value(doc: &str) -> serde_json::Value {
        serde_json::from_str(
            &doc.replace("{acr}", "[]")
                .replace("{prompt}", "[]")
                .replace("{scopes}", "[]"),
        )
        .expect("the template stays JSON")
    }

    #[test]
    fn the_default_profile_keeps_the_recorded_document() {
        assert!(matches!(
            template_for(BASE, Features::DEFAULT, false),
            Cow::Borrowed(_)
        ));
        assert_eq!(template_for(BASE, Features::DEFAULT, true), BASE);
    }

    #[test]
    fn disabled_defaults_drop_their_grants_endpoints_and_dpop() {
        let features = Features {
            device_flow: false,
            ciba: false,
            token_exchange: false,
            dpop: false,
            ..Features::DEFAULT
        };
        let doc = template_for(BASE, features, false);
        let v = value(&doc);
        assert_eq!(
            v["grant_types_supported"],
            serde_json::json!([
                "authorization_code",
                "client_credentials",
                "implicit",
                "password",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:uma-ticket"
            ])
        );
        assert!(v.get("device_authorization_endpoint").is_none());
        assert!(
            v["mtls_endpoint_aliases"]
                .get("device_authorization_endpoint")
                .is_none()
        );
        assert!(v.get("dpop_signing_alg_values_supported").is_none());
        // The CIBA backchannel entries are not feature-gated.
        assert!(v.get("backchannel_authentication_endpoint").is_some());
    }

    #[test]
    fn preview_grants_sort_into_the_list() {
        let features = Features {
            oid4vc_vci: true,
            jwt_authorization_grant: true,
            ..Features::DEFAULT
        };
        let v = value(&template_for(BASE, features, false));
        assert_eq!(
            v["grant_types_supported"],
            serde_json::json!([
                "authorization_code",
                "client_credentials",
                "implicit",
                "password",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "urn:ietf:params:oauth:grant-type:pre-authorized_code",
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "urn:ietf:params:oauth:grant-type:uma-ticket",
                "urn:openid:params:grant-type:ciba"
            ])
        );
        assert!(v.get("authorization_details_types_supported").is_none());
    }

    #[test]
    fn authorization_details_types_need_the_feature_and_the_realm_flag() {
        let features = Features {
            oid4vc_vci: true,
            ..Features::DEFAULT
        };
        let doc = template_for(BASE, features, true);
        assert!(doc.ends_with(
            r#""authorization_response_iss_parameter_supported":true,"authorization_details_types_supported":["openid_credential"]}"#
        ));
        assert!(
            !template_for(BASE, Features::DEFAULT, true)
                .contains("authorization_details_types_supported")
        );
    }
}
