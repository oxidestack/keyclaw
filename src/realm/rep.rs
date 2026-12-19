//! `RealmRepresentation` as the admin API writes it (`ModelToRepresentation.toRepresentation(session, realm, false)`,
//! `toBriefRepresentation`), from the stored rows with the getters' defaults of the JPA `RealmAdapter` and the Java
//! collection orders the cached realm hands Jackson.

use super::Realm;
use std::collections::BTreeMap;

use crate::json::{ObjectWriter, json_string};

/// `ModelToRepresentation.REALM_EXCLUDED_ATTRIBUTES`: attributes the representation carries as fields.
const EXCLUDED_ATTRIBUTES: &[&str] = &[
    "displayName",
    "displayNameHtml",
    "defaultSignatureAlgorithm",
    "bruteForceProtected",
    "permanentLockout",
    "maxTemporaryLockouts",
    "bruteForceStrategy",
    "maxFailureWaitSeconds",
    "waitIncrementSeconds",
    "quickLoginCheckMilliSeconds",
    "minimumQuickLoginWaitSeconds",
    "maxDeltaTimeSeconds",
    "failureFactor",
    "actionTokenGeneratedByAdminLifespan",
    "actionTokenGeneratedByUserLifespan",
    "offlineSessionMaxLifespanEnabled",
    "offlineSessionMaxLifespan",
    "webAuthnPolicyRpEntityName",
    "webAuthnPolicySignatureAlgorithms",
    "webAuthnPolicyRpId",
    "webAuthnPolicyAttestationConveyancePreference",
    "webAuthnPolicyAuthenticatorAttachment",
    "webAuthnPolicyRequireResidentKey",
    "webAuthnPolicyUserVerificationRequirement",
    "webAuthnPolicyCreateTimeout",
    "webAuthnPolicyAvoidSameAuthenticatorRegister",
    "webAuthnPolicyAcceptableAaguids",
    "webAuthnPolicyRpEntityNamePasswordless",
    "webAuthnPolicySignatureAlgorithmsPasswordless",
    "webAuthnPolicyRpIdPasswordless",
    "webAuthnPolicyAttestationConveyancePreferencePasswordless",
    "webAuthnPolicyAuthenticatorAttachmentPasswordless",
    "webAuthnPolicyRequireResidentKeyPasswordless",
    "webAuthnPolicyUserVerificationRequirementPasswordless",
    "webAuthnPolicyCreateTimeoutPasswordless",
    "webAuthnPolicyAvoidSameAuthenticatorRegisterPasswordless",
    "webAuthnPolicyAcceptableAaguidsPasswordless",
    "webAuthnPolicyPasskeysEnabledPasswordless",
    "client-policies.policies",
    "client-policies.profiles",
    "firstBrokerLoginFlowId",
    "organizationsEnabled",
    "verifiableCredentialsEnabled",
    "adminPermissionsEnabled",
    "adminPermissionsClientId",
];

pub(crate) fn excluded(name: &str) -> bool {
    EXCLUDED_ATTRIBUTES.contains(&name)
}

/// The elements of a Java `Set` in stored order, each once (a set's iteration order is not contract).
fn distinct(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for i in items {
        if !out.contains(i) {
            out.push(i.clone());
        }
    }
    out
}

fn list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| json_string(s))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// A `Map<String, String>` as `JsonSerialization` writes it: null values left out (`NON_NULL` content inclusion).
/// Member order is not contract; the map's key order is used.
fn map(m: &BTreeMap<String, Option<String>>) -> String {
    let mut out = String::from("{");
    let mut first = true;
    for (k, v) in m.iter() {
        let Some(v) = v else { continue };
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&json_string(k));
        out.push(':');
        out.push_str(&json_string(v));
    }
    out.push('}');
    out
}

/// The realm's attributes as `RealmAdapter.getAttributes` (JPA) returns them (a `HashMap`; its order is not contract).
fn attributes(realm: &Realm) -> BTreeMap<String, Option<String>> {
    let mut m = BTreeMap::new();
    for (k, v) in &realm.rows.attributes {
        m.insert(k.clone(), v.clone());
    }
    m
}

impl Realm {
    fn attr(&self, name: &str) -> Option<&str> {
        self.rows
            .attributes
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_deref())
    }

    fn attr_i64(&self, name: &str, default: i64) -> i64 {
        self.attr(name)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(default)
    }

    fn attr_bool(&self, name: &str, default: bool) -> bool {
        self.attr(name)
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(default)
    }

    fn col_i64(&self, name: &str) -> i64 {
        self.column_i64(name)
    }

    fn flow_alias(&self, id: Option<&str>) -> Option<&str> {
        id.and_then(|id| self.rows.flow_aliases.get(id))
            .map(String::as_str)
    }

    pub fn display_name(&self) -> Option<&str> {
        self.attr("displayName")
    }

    pub fn display_name_html(&self) -> Option<&str> {
        self.attr("displayNameHtml")
    }

    pub fn enabled(&self) -> bool {
        self.column_bool("enabled")
    }

    pub fn brute_force_protected(&self) -> bool {
        self.attr_bool("bruteForceProtected", false)
    }

    pub fn registration_email_as_username(&self) -> bool {
        self.column_bool("reg_email_as_username")
    }

    pub fn default_locale(&self) -> Option<&str> {
        self.column_str("default_locale")
    }

    /// `getSupportedLocalesStream().collect(toSet())`: a set, written in stored order.
    pub fn supported_locales(&self) -> Vec<String> {
        distinct(&self.rows.supported_locales)
    }
}

/// `toBriefRepresentation(RealmModel)`.
pub fn brief(realm: &Realm) -> String {
    ObjectWriter::new()
        .str("id", Some(&realm.id))
        .str("realm", Some(&realm.name))
        .str("displayName", realm.display_name())
        .str("displayNameHtml", realm.display_name_html())
        .raw("enabled", &realm.enabled().to_string())
        .finish()
}

/// `{"realm":name}`: what a caller with some admin role but no view right gets in the realm list.
pub fn name_only(realm: &Realm) -> String {
    ObjectWriter::new().str("realm", Some(&realm.name)).finish()
}

/// The reduced representation of `GET /admin/realms/{realm}` for callers who may only list realm names.
pub fn name_list(realm: &Realm, can_view_users: bool) -> String {
    let locales = realm.supported_locales();
    let mut w = ObjectWriter::new();
    w.str("realm", Some(&realm.name))
        .str("displayName", realm.display_name())
        .str("displayNameHtml", realm.display_name_html());
    if can_view_users {
        w.raw(
            "registrationEmailAsUsername",
            &realm.registration_email_as_username().to_string(),
        );
    }
    w.raw(
        "bruteForceProtected",
        &realm.brute_force_protected().to_string(),
    )
    .raw("supportedLocales", &list(&locales))
    .str("defaultLocale", realm.default_locale());
    w.finish()
}

/// `WebAuthnPolicy` fields from the attributes with `suffix` (`""` or `Passwordless`), defaults as
/// `WebAuthnPolicyTwoFactorDefaults` / `WebAuthnPolicyPasswordlessDefaults`.
fn webauthn(realm: &Realm, w: &mut ObjectWriter, suffix: &str) {
    let passwordless = !suffix.is_empty();
    let a = |name: &str| {
        realm
            .attr(&format!("{name}{suffix}"))
            .filter(|v| !v.is_empty())
    };
    let field = |name: &str| format!("webAuthnPolicy{suffix}{name}");
    let split = |v: Option<&str>| -> Vec<String> {
        v.map(|v| v.split(',').map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let algs = a("webAuthnPolicySignatureAlgorithms")
        .map(|v| split(Some(v)))
        .unwrap_or_else(|| vec!["ES256".into(), "RS256".into()]);
    let not_specified = "not specified";
    w.str(
        &field("RpEntityName"),
        Some(a("webAuthnPolicyRpEntityName").unwrap_or("keycloak")),
    )
    .raw(&field("SignatureAlgorithms"), &list(&algs))
    .str(&field("RpId"), Some(a("webAuthnPolicyRpId").unwrap_or("")))
    .str(
        &field("AttestationConveyancePreference"),
        Some(a("webAuthnPolicyAttestationConveyancePreference").unwrap_or(not_specified)),
    )
    .str(
        &field("AuthenticatorAttachment"),
        Some(a("webAuthnPolicyAuthenticatorAttachment").unwrap_or(not_specified)),
    )
    .str(
        &field("RequireResidentKey"),
        Some(
            a("webAuthnPolicyRequireResidentKey").unwrap_or(if passwordless {
                "Yes"
            } else {
                not_specified
            }),
        ),
    )
    .str(
        &field("UserVerificationRequirement"),
        Some(
            a("webAuthnPolicyUserVerificationRequirement").unwrap_or(if passwordless {
                "required"
            } else {
                not_specified
            }),
        ),
    );
    let raw = |name: &str| realm.attr(&format!("{name}{suffix}"));
    w.num(
        &field("CreateTimeout"),
        Some(
            raw("webAuthnPolicyCreateTimeout")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0),
        ),
    )
    .raw(
        &field("AvoidSameAuthenticatorRegister"),
        &raw("webAuthnPolicyAvoidSameAuthenticatorRegister")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
            .to_string(),
    )
    .raw(
        &field("AcceptableAaguids"),
        &list(&split(a("webAuthnPolicyAcceptableAaguids"))),
    )
    .raw(
        &field("ExtraOrigins"),
        &list(&split(a("webAuthnPolicyExtraOrigins"))),
    );
    if passwordless && let Some(v) = raw("webAuthnPolicyPasskeysEnabled") {
        w.raw(
            &field("PasskeysEnabled"),
            &v.eq_ignore_ascii_case("true").to_string(),
        );
    }
}

/// `OTPApplicationProvider.supports` of FreeOTP, Google Authenticator and Microsoft Authenticator, sorted by name.
fn otp_applications(kind: &str, alg: &str, digits: i64, period: i64) -> Vec<String> {
    let mut out = vec!["totpAppFreeOTPName".to_owned()];
    if kind != "totp" || period == 30 {
        out.push("totpAppGoogleName".into());
    }
    if digits == 6 && alg == "HmacSHA1" && kind == "totp" && period == 30 {
        out.push("totpAppMicrosoftAuthenticatorName".into());
    }
    out.sort();
    out
}

/// A stored client policies document as the representation writes it (`getClientProfiles(realm, false)`: the global
/// ones are not stored per realm), with the stored member order.
fn client_policies(realm: &Realm, attribute: &str, field: &str) -> String {
    super::client_policies::representation(realm.attr(attribute), field)
}

/// `toRepresentation(session, realm, false)`, secrets stripped.
pub fn full(realm: &Realm) -> String {
    representation(realm, false)
}

/// `toRepresentation(session, realm, true)` as far as the realm's own fields go: secrets kept. The internal
/// representation's flows, required actions and groups (`exportAuthenticationFlows`, `exportRequiredActions`,
/// `exportGroups`) are not added.
pub fn internal(realm: &Realm) -> String {
    representation(realm, true)
}

fn representation(realm: &Realm, internal: bool) -> String {
    let user_action = realm.col_i64("user_action_lifespan");
    let mut w = ObjectWriter::new();
    w.str("id", Some(&realm.id))
        .str("realm", Some(&realm.name))
        .str("displayName", realm.display_name())
        .str("displayNameHtml", realm.display_name_html())
        .num("notBefore", Some(realm.col_i64("not_before")))
        .str(
            "defaultSignatureAlgorithm",
            realm.attr("defaultSignatureAlgorithm"),
        )
        .raw(
            "revokeRefreshToken",
            &realm.column_bool("revoke_refresh_token").to_string(),
        )
        .num(
            "refreshTokenMaxReuse",
            Some(realm.col_i64("refresh_token_max_reuse")),
        )
        .num(
            "accessTokenLifespan",
            Some(realm.col_i64("access_token_lifespan")),
        )
        .num(
            "accessTokenLifespanForImplicitFlow",
            Some(realm.col_i64("access_token_life_implicit")),
        )
        .num(
            "ssoSessionIdleTimeout",
            Some(realm.col_i64("sso_idle_timeout")),
        )
        .num(
            "ssoSessionMaxLifespan",
            Some(realm.col_i64("sso_max_lifespan")),
        )
        .num(
            "ssoSessionIdleTimeoutRememberMe",
            Some(realm.col_i64("sso_idle_timeout_remember_me")),
        )
        .num(
            "ssoSessionMaxLifespanRememberMe",
            Some(realm.col_i64("sso_max_lifespan_remember_me")),
        )
        .num(
            "offlineSessionIdleTimeout",
            Some(realm.col_i64("offline_session_idle_timeout")),
        )
        .raw(
            "offlineSessionMaxLifespanEnabled",
            &realm
                .attr_bool("offlineSessionMaxLifespanEnabled", false)
                .to_string(),
        )
        .num(
            "offlineSessionMaxLifespan",
            Some(realm.attr_i64("offlineSessionMaxLifespan", 5_184_000)),
        )
        .num(
            "clientSessionIdleTimeout",
            Some(realm.attr_i64("clientSessionIdleTimeout", 0)),
        )
        .num(
            "clientSessionMaxLifespan",
            Some(realm.attr_i64("clientSessionMaxLifespan", 0)),
        )
        .num(
            "clientOfflineSessionIdleTimeout",
            Some(realm.attr_i64("clientOfflineSessionIdleTimeout", 0)),
        )
        .num(
            "clientOfflineSessionMaxLifespan",
            Some(realm.attr_i64("clientOfflineSessionMaxLifespan", 0)),
        )
        .num(
            "accessCodeLifespan",
            Some(realm.col_i64("access_code_lifespan")),
        )
        .num("accessCodeLifespanUserAction", Some(user_action))
        .num(
            "accessCodeLifespanLogin",
            Some(realm.col_i64("login_lifespan")),
        )
        .num(
            "actionTokenGeneratedByAdminLifespan",
            Some(realm.attr_i64("actionTokenGeneratedByAdminLifespan", 43_200)),
        )
        .num(
            "actionTokenGeneratedByUserLifespan",
            Some(realm.attr_i64("actionTokenGeneratedByUserLifespan", user_action)),
        )
        .num(
            "oauth2DeviceCodeLifespan",
            Some(realm.attr_i64("oauth2DeviceCodeLifespan", 600)),
        )
        .num(
            "oauth2DevicePollingInterval",
            Some(realm.attr_i64("oauth2DevicePollingInterval", 5)),
        )
        .raw("enabled", &realm.enabled().to_string())
        .str(
            "sslRequired",
            Some(
                &realm
                    .column_str("ssl_required")
                    .unwrap_or("EXTERNAL")
                    .to_ascii_lowercase(),
            ),
        );
    for (field, column) in [
        ("registrationAllowed", "registration_allowed"),
        ("registrationEmailAsUsername", "reg_email_as_username"),
        ("rememberMe", "remember_me"),
        ("verifyEmail", "verify_email"),
        ("loginWithEmailAllowed", "login_with_email_allowed"),
        ("duplicateEmailsAllowed", "duplicate_emails_allowed"),
        ("resetPasswordAllowed", "reset_password_allowed"),
        ("editUsernameAllowed", "edit_username_allowed"),
    ] {
        w.raw(field, &realm.column_bool(column).to_string());
    }
    w.raw(
        "bruteForceProtected",
        &realm.brute_force_protected().to_string(),
    )
    .raw(
        "permanentLockout",
        &realm.attr_bool("permanentLockout", false).to_string(),
    )
    .num(
        "maxTemporaryLockouts",
        Some(realm.attr_i64("maxTemporaryLockouts", 0)),
    )
    .str(
        "bruteForceStrategy",
        Some(realm.attr("bruteForceStrategy").unwrap_or("MULTIPLE")),
    );
    for name in [
        "maxFailureWaitSeconds",
        "minimumQuickLoginWaitSeconds",
        "waitIncrementSeconds",
        "quickLoginCheckMilliSeconds",
        "maxDeltaTimeSeconds",
        "failureFactor",
    ] {
        w.num(name, Some(realm.attr_i64(name, 0)));
    }
    if let Some(role) = &realm.rows.default_role {
        w.raw(
            "defaultRole",
            &ObjectWriter::new()
                .str("id", Some(&role.id))
                .str("name", Some(&role.name))
                .str("description", role.description.as_deref())
                .raw("composite", &role.composite.to_string())
                .raw("clientRole", &role.client_role.to_string())
                .str("containerId", Some(&role.container_id))
                .finish(),
        );
    }
    if let Some(id) = realm.attr("adminPermissionsClientId")
        && let Some(client) = realm.client_by_id(id)
    {
        w.raw(
            "adminPermissionsClient",
            &ObjectWriter::new()
                .str("id", Some(&client.id))
                .str("clientId", Some(&client.client_id))
                .finish(),
        );
    }
    if !realm.rows.default_groups.is_empty() {
        w.raw("defaultGroups", &list(&realm.rows.default_groups));
    }
    // `Collectors.toSet()` over the required credential types: a set, written in stored order.
    let credentials = distinct(&realm.rows.required_credentials);
    if !credentials.is_empty() {
        w.raw("requiredCredentials", &list(&credentials));
    }
    w.str("passwordPolicy", realm.column_str("password_policy"));
    // `OTPPolicy` holds the stored columns as they are; a `PUT` with only `otpPolicyType` nulls the algorithm.
    let otp_type = realm.column_str("otp_policy_type");
    let otp_alg = realm.column_str("otp_policy_alg");
    let digits = realm.col_i64("otp_policy_digits");
    let period = realm.col_i64("otp_policy_period");
    w.str("otpPolicyType", otp_type)
        .str("otpPolicyAlgorithm", otp_alg)
        .num(
            "otpPolicyInitialCounter",
            Some(realm.col_i64("otp_policy_counter")),
        )
        .num("otpPolicyDigits", Some(digits))
        .num(
            "otpPolicyLookAheadWindow",
            Some(realm.col_i64("otp_policy_window")),
        )
        .num("otpPolicyPeriod", Some(period))
        .raw(
            "otpPolicyCodeReusable",
            &realm.attr_bool("realmReusableOtpCode", false).to_string(),
        )
        .raw(
            "otpSupportedApplications",
            &list(&otp_applications(
                otp_type.unwrap_or_default(),
                otp_alg.unwrap_or_default(),
                digits,
                period,
            )),
        );
    webauthn(realm, &mut w, "");
    webauthn(realm, &mut w, "Passwordless");

    // `getBrowserSecurityHeaders`: a map of the `_browser_header.` attributes.
    let attrs = attributes(realm);
    let mut headers: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in attrs.iter() {
        if let Some(name) = k.strip_prefix("_browser_header.") {
            headers.insert(name.to_owned(), v.clone());
        }
    }
    w.raw("browserSecurityHeaders", &map(&headers));
    // `new HashMap<>(getSmtpConfig())`, the password masked by `stripSecrets`.
    let mut smtp: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in &realm.rows.smtp {
        let masked = !internal
            && matches!(k.as_str(), "password" | "authTokenClientSecret")
            && v.as_deref()
                .is_some_and(|v| !(v.starts_with("${vault.") && v.ends_with('}')));
        smtp.insert(
            k.clone(),
            if masked {
                Some("**********".into())
            } else {
                v.clone()
            },
        );
    }
    w.raw("smtpServer", &map(&smtp));
    for (field, column) in [
        ("loginTheme", "login_theme"),
        ("accountTheme", "account_theme"),
        ("adminTheme", "admin_theme"),
        ("emailTheme", "email_theme"),
    ] {
        w.str(field, realm.column_str(column));
    }
    w.raw(
        "eventsEnabled",
        &realm.column_bool("events_enabled").to_string(),
    );
    let expiration = realm.col_i64("events_expiration");
    if expiration != 0 {
        w.num("eventsExpiration", Some(expiration));
    }
    w.raw(
        "eventsListeners",
        &list(&distinct(&realm.rows.events_listeners)),
    )
    .raw(
        "enabledEventTypes",
        &list(&distinct(&realm.rows.enabled_event_types)),
    )
    .raw(
        "adminEventsEnabled",
        &realm.column_bool("admin_events_enabled").to_string(),
    )
    .raw(
        "adminEventsDetailsEnabled",
        &realm
            .column_bool("admin_events_details_enabled")
            .to_string(),
    )
    .raw(
        "internationalizationEnabled",
        &realm
            .column_bool("internationalization_enabled")
            .to_string(),
    );
    let locales = realm.supported_locales();
    if !locales.is_empty() {
        w.raw("supportedLocales", &list(&locales));
    }
    w.str("defaultLocale", realm.default_locale());
    for (field, column) in [
        ("browserFlow", "browser_flow"),
        ("registrationFlow", "registration_flow"),
        ("directGrantFlow", "direct_grant_flow"),
        ("resetCredentialsFlow", "reset_credentials_flow"),
        ("clientAuthenticationFlow", "client_auth_flow"),
        ("dockerAuthenticationFlow", "docker_auth_flow"),
    ] {
        w.str(field, realm.flow_alias(realm.column_str(column)));
    }
    w.str(
        "firstBrokerLoginFlow",
        realm.flow_alias(realm.attr("firstBrokerLoginFlowId")),
    );

    // `attrMap`: the CIBA and PAR values first, then the attributes not carried as fields.
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    out.insert(
        "cibaBackchannelTokenDeliveryMode".into(),
        Some(
            realm
                .attr("cibaBackchannelTokenDeliveryMode")
                .unwrap_or("poll")
                .into(),
        ),
    );
    out.insert(
        "cibaExpiresIn".into(),
        Some(realm.attr_i64("cibaExpiresIn", 120).to_string()),
    );
    out.insert(
        "cibaInterval".into(),
        Some(realm.attr_i64("cibaInterval", 5).to_string()),
    );
    out.insert(
        "cibaAuthRequestedUserHint".into(),
        Some(
            realm
                .attr("cibaAuthRequestedUserHint")
                .unwrap_or("login_hint")
                .into(),
        ),
    );
    out.insert(
        "parRequestUriLifespan".into(),
        Some(realm.attr_i64("parRequestUriLifespan", 60).to_string()),
    );
    for (k, v) in attrs.iter() {
        if excluded(k) || k.starts_with("_browser_header") {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    w.raw("attributes", &map(&out))
        .raw(
            "userManagedAccessAllowed",
            &realm.column_bool("allow_user_managed_access").to_string(),
        )
        .raw(
            "organizationsEnabled",
            &realm.attr_bool("organizationsEnabled", false).to_string(),
        )
        .raw(
            "verifiableCredentialsEnabled",
            &(crate::realm::features::enabled("oid4vc-vci")
                && realm.attr_bool("verifiableCredentialsEnabled", false))
            .to_string(),
        )
        .raw(
            "adminPermissionsEnabled",
            &realm
                .attr_bool("adminPermissionsEnabled", false)
                .to_string(),
        )
        .raw(
            "clientProfiles",
            &client_policies(realm, "client-policies.profiles", "profiles"),
        )
        .raw(
            "clientPolicies",
            &client_policies(realm, "client-policies.policies", "policies"),
        );
    w.finish()
}

/// The oracle comparison rules, for the golden test below.
#[cfg(test)]
#[path = "../../tests/common/canonical.rs"]
mod canonical;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn mask_ids(s: &str) -> String {
        let mut out = String::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if i + 36 <= b.len()
                && s.is_char_boundary(i + 36)
                && crate::realm::seed::is_uuid(&s[i..i + 36])
            {
                out.push_str("<id>");
                i += 36;
            } else {
                out.push(b[i] as char);
                i += 1;
            }
        }
        out
    }

    /// The oracle's `GET /admin/realms/master` on a fresh start-dev master realm (26.5.3), ids masked, compared under
    /// the oracle comparison rules (member order and declared sets' order are not contract).
    #[test]
    fn the_seeded_master_realm_has_the_oracles_representation() {
        let tables = crate::realm::seed::master_realm(None, &HashMap::new()).unwrap();
        let realm = Realm::from_tables(&tables, "master").unwrap();
        let oracle = include_str!("golden/master_admin_rep.json").trim_end();
        assert_eq!(
            super::canonical::text(&mask_ids(&full(&realm))),
            super::canonical::text(&mask_ids(oracle))
        );
        assert_eq!(
            mask_ids(&brief(&realm)),
            r#"{"id":"<id>","realm":"master","displayName":"Keycloak","displayNameHtml":"<div class=\"kc-logo-text\"><span>Keycloak</span></div>","enabled":true}"#
        );
    }
}
