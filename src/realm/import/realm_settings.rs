//! The parts of `importRealm` that set the new realm's own settings from a full `RealmRepresentation` (what `GET
//! /admin/realms/{realm}` and `kc.sh export` write) rather than create models: the default role given by
//! representation (`RealmManager.importRealm`), the OTP and WebAuthn policies, localization texts, the organization and
//! verifiable-credential switches and the flow bindings by alias.

use serde_json::{Map, Value, json};

use super::{Failure, boolean, field, int, roles, set_realm_attribute, string_lists, text};
use crate::realm::rows::Staging;

/// `realm.setDefaultRole(RepresentationToModel.createRole(realm, rep.getDefaultRole()))` instead of
/// `setupDefaultRole`: the template's default role takes the representation's id, name, description (none unless
/// given) and attributes; the composites `setupRealmDefaults` and the built-in clients add stay on it.
pub fn default_role(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let Some(i) = st.position("realm", |r| r.str("id") == realm_id) else {
        return Ok(());
    };
    let old = st.rows("realm")[i]
        .opt("default_role")
        .map(str::to_owned)
        .unwrap_or_default();
    let Some(name) = text(field(rep, "name")) else {
        // `addRole(null)`: the role's `NAME` column is not nullable.
        return Err(Failure::Server("the default role has no name".into()));
    };
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    let role_row = st.position("keycloak_role", |r| r.str("id") == old);
    if roles::realm_role(st, realm_id, &name).is_some_and(|r| r != old) {
        return Err(Failure::Conflict(None));
    }
    if let Some(r) = role_row {
        st.set("keycloak_role", r, "id", json!(id));
        st.set("keycloak_role", r, "name", json!(name));
    }
    roles::set_description(st, &id, text(field(rep, "description")));
    while let Some(c) = st.position("composite_role", |r| r.str("composite") == old) {
        st.set("composite_role", c, "composite", json!(id));
    }
    st.set("realm", i, "default_role", json!(id));
    for (k, values) in string_lists(field(rep, "attributes")) {
        roles::set_attribute(st, &id, &k, &values);
    }
    Ok(())
}

/// `RealmManager.determineDefaultRoleName`: with no default role in the representation, `default-roles-<realm>` unless
/// the representation's realm roles hold that name, then `default-roles-<realm>-<i>` for the first `i` from 1 they do
/// not; the template's default role takes that name.
pub fn default_role_name_when_taken(st: &mut Staging, realm_id: &str, rep: &Value) {
    let Some(realm) = text(field(rep, "realm")) else {
        return;
    };
    let taken: Vec<String> = field(rep, "roles")
        .and_then(|r| field(r, "realm"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| text(field(r, "name")))
        .collect();
    let base = format!("default-roles-{}", realm.to_lowercase());
    if !taken.contains(&base) {
        return;
    }
    let name = (1..)
        .map(|i| format!("{base}-{i}"))
        .find(|n| !taken.contains(n))
        .unwrap_or_default();
    let Some(i) = st.position("realm", |r| r.str("id") == realm_id) else {
        return;
    };
    let default_role = st.rows("realm")[i]
        .opt("default_role")
        .map(str::to_owned)
        .unwrap_or_default();
    if let Some(r) = st.position("keycloak_role", |r| r.str("id") == default_role) {
        st.set("keycloak_role", r, "name", json!(name));
    }
}

/// `newRealm.setOTPPolicy(toPolicy(rep))` when `otpPolicyType` is given (`OTPPolicy.DEFAULT_POLICY`, the template's,
/// otherwise): unset properties keep `new OTPPolicy()`'s nulls and zeros.
fn otp_policy(st: &mut Staging, realm_id: &str, rep: &Value) {
    let Some(kind) = text(field(rep, "otpPolicyType")) else {
        return;
    };
    let Some(i) = st.position("realm", |r| r.str("id") == realm_id) else {
        return;
    };
    let number = |name: &str| json!(int(field(rep, name)).map_or(0, |n| n as i32));
    let values = [
        (
            "otp_policy_alg",
            text(field(rep, "otpPolicyAlgorithm")).map_or(Value::Null, Value::String),
        ),
        ("otp_policy_digits", number("otpPolicyDigits")),
        ("otp_policy_counter", number("otpPolicyInitialCounter")),
        ("otp_policy_window", number("otpPolicyLookAheadWindow")),
        ("otp_policy_type", json!(kind)),
        ("otp_policy_period", number("otpPolicyPeriod")),
    ];
    for (column, value) in values {
        st.set("realm", i, column, value);
    }
    let reusable = boolean(field(rep, "otpPolicyCodeReusable")).unwrap_or(false);
    set_realm_attribute(st, realm_id, "realmReusableOtpCode", &reusable.to_string());
}

/// `RealmAdapter.removeAttribute`.
fn remove_realm_attribute(st: &mut Staging, realm_id: &str, name: &str) {
    while let Some(i) = st.position("realm_attribute", |r| {
        r.str("realm_id") == realm_id && r.str("name") == name
    }) {
        st.remove("realm_attribute", i);
    }
}

/// `getWebAuthnPolicyTwoFactor` / `getWebAuthnPolicyPasswordless` (defaults for what the representation leaves out),
/// written by `RealmAdapter.setWebAuthnPolicy`.
fn webauthn_policy(st: &mut Staging, realm_id: &str, rep: &Value, passwordless: bool) {
    let property = |name: &str| {
        if passwordless {
            format!("webAuthnPolicyPasswordless{name}")
        } else {
            format!("webAuthnPolicy{name}")
        }
    };
    let attribute = |name: &str| {
        if passwordless {
            format!("webAuthnPolicy{name}Passwordless")
        } else {
            format!("webAuthnPolicy{name}")
        }
    };
    let value = |name: &str| field(rep, &property(name));
    let non_empty = |name: &str| text(value(name)).filter(|s| !s.is_empty());
    let not_specified = "not specified";
    let entries: Vec<(&str, String)> = vec![
        (
            "RpEntityName",
            non_empty("RpEntityName").unwrap_or_else(|| "keycloak".into()),
        ),
        (
            "SignatureAlgorithms",
            Some(list(value("SignatureAlgorithms")))
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| vec!["ES256".into(), "RS256".into()])
                .join(","),
        ),
        ("RpId", non_empty("RpId").unwrap_or_default()),
        (
            "AttestationConveyancePreference",
            non_empty("AttestationConveyancePreference").unwrap_or_else(|| not_specified.into()),
        ),
        (
            "AuthenticatorAttachment",
            non_empty("AuthenticatorAttachment").unwrap_or_else(|| not_specified.into()),
        ),
        (
            "RequireResidentKey",
            non_empty("RequireResidentKey")
                .unwrap_or_else(|| if passwordless { "Yes" } else { not_specified }.into()),
        ),
        (
            "UserVerificationRequirement",
            non_empty("UserVerificationRequirement").unwrap_or_else(|| {
                if passwordless {
                    "required"
                } else {
                    not_specified
                }
                .into()
            }),
        ),
        (
            "CreateTimeout",
            (int(value("CreateTimeout")).unwrap_or(0) as i32).to_string(),
        ),
        (
            "AvoidSameAuthenticatorRegister",
            boolean(value("AvoidSameAuthenticatorRegister"))
                .unwrap_or(false)
                .to_string(),
        ),
    ];
    for (name, v) in entries {
        set_realm_attribute(st, realm_id, &attribute(name), &v);
    }
    for name in ["AcceptableAaguids", "ExtraOrigins"] {
        let items = list(value(name));
        if items.is_empty() {
            remove_realm_attribute(st, realm_id, &attribute(name));
        } else {
            set_realm_attribute(st, realm_id, &attribute(name), &items.join(","));
        }
    }
    // Only the passwordless policy reads `webAuthnPolicyPasswordlessPasskeysEnabled`; the defaults leave it null.
    let passkeys = if passwordless {
        boolean(value("PasskeysEnabled"))
    } else {
        None
    };
    match passkeys {
        Some(b) => set_realm_attribute(st, realm_id, &attribute("PasskeysEnabled"), &b.to_string()),
        None => remove_realm_attribute(st, realm_id, &attribute("PasskeysEnabled")),
    }
}

/// A `List<String>` as `String.join` writes it: null elements as `null`.
fn list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| text(Some(i)).unwrap_or_else(|| "null".into()))
            .collect(),
        _ => Vec::new(),
    }
}

/// `newRealm.createOrUpdateRealmLocalizationTexts(locale, texts)` per locale: one `realm_localizations` row, the
/// texts as `MapStringConverter` writes them.
fn localization_texts(st: &mut Staging, realm_id: &str, rep: &Value) {
    let Some(Value::Object(locales)) = field(rep, "localizationTexts") else {
        return;
    };
    for (locale, texts) in locales {
        let texts = match texts {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let json = format!(
            "{{{}}}",
            texts
                .iter()
                .map(|(k, v)| {
                    let v = text(Some(v))
                        .map_or_else(|| "null".into(), |s| crate::json::json_string(&s));
                    format!("{}:{v}", crate::json::json_string(k))
                })
                .collect::<Vec<_>>()
                .join(",")
        );
        match st.position("realm_localizations", |r| {
            r.str("realm_id") == realm_id && r.str("locale") == locale
        }) {
            Some(i) => st.set("realm_localizations", i, "texts", json!(json)),
            None => {
                st.insert(
                    "realm_localizations",
                    vec![
                        ("realm_id", json!(realm_id)),
                        ("locale", json!(locale)),
                        ("texts", json!(json)),
                    ],
                );
            }
        }
    }
}

/// The settings `importRealm` applies between the scalars and the authentication flows.
pub fn apply(st: &mut Staging, realm_id: &str, rep: &Value) {
    if let Some(b) = boolean(field(rep, "organizationsEnabled")) {
        set_realm_attribute(st, realm_id, "organizationsEnabled", &b.to_string());
    }
    localization_texts(st, realm_id, rep);
    otp_policy(st, realm_id, rep);
    webauthn_policy(st, realm_id, rep, false);
    webauthn_policy(st, realm_id, rep, true);
}

/// `setVerifiableCredentialsEnabled`, after the users.
pub fn apply_late(st: &mut Staging, realm_id: &str, rep: &Value) {
    if let Some(b) = boolean(field(rep, "verifiableCredentialsEnabled")) {
        set_realm_attribute(st, realm_id, "verifiableCredentialsEnabled", &b.to_string());
    }
}

/// A top-level flow's id by alias (`RealmModel.getFlowByAlias`).
pub fn flow_by_alias(st: &Staging, realm_id: &str, alias: &str) -> Option<String> {
    st.rows("authentication_flow")
        .into_iter()
        .find(|r| {
            r.value("realm_id").as_str() == Some(realm_id)
                && r.value("alias").as_str() == Some(alias)
        })
        .map(|r| r.str("id").to_owned())
}

/// The flow bindings `importAuthenticationFlows` sets by alias, each to the default flow of its kind when the
/// representation names none (the flows may have been replaced by the representation's): an alias no flow has is a
/// `NullPointerException` in `setBrowserFlow(null)` and the like.
pub fn flow_bindings(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let Some(i) = st.position("realm", |r| r.str("id") == realm_id) else {
        return Ok(());
    };
    for (property, column, default) in [
        ("browserFlow", "browser_flow", "browser"),
        ("registrationFlow", "registration_flow", "registration"),
        ("directGrantFlow", "direct_grant_flow", "direct grant"),
        (
            "resetCredentialsFlow",
            "reset_credentials_flow",
            "reset credentials",
        ),
        ("clientAuthenticationFlow", "client_auth_flow", "clients"),
        ("firstBrokerLoginFlow", "", "first broker login"),
        (
            "dockerAuthenticationFlow",
            "docker_auth_flow",
            "docker auth",
        ),
    ] {
        let given = text(field(rep, property));
        let id = match &given {
            Some(alias) => Some(flow_by_alias(st, realm_id, alias).ok_or_else(|| {
                Failure::Server(format!(
                    "Cannot invoke \"org.keycloak.models.AuthenticationFlowModel.getId()\" because \"flow\" is null ({property} {alias})"
                ))
            })?),
            None => flow_by_alias(st, realm_id, default),
        };
        let Some(id) = id else { continue };
        if column.is_empty() {
            set_realm_attribute(st, realm_id, "firstBrokerLoginFlowId", &id);
        } else {
            st.set("realm", i, column, json!(id));
        }
    }
    Ok(())
}
