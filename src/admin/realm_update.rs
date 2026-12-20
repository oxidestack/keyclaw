//! `PUT /admin/realms/{realm}`: `RealmAdminResource.updateRealm` and `DefaultExportImportManager.updateRealm` over the
//! JPA `RealmAdapter`'s storage.
//!
//! The update runs against a copy of the realm's stored state (realm columns, attributes, side tables), applying each
//! setter in `updateRealm`'s order with the adapter's side effects; the writes are the difference between the copy
//! and the stored rows, committed in one transaction with the admin event. Client profiles and policies go through
//! `realm::client_policies`; enabling `adminPermissionsEnabled` adds `authz::admin_permissions`' rows. Parts keyclaw
//! cannot apply yet are accepted only when they leave the realm as it is, and otherwise refused with a 500 rather
//! than half-applied (`docs/divergences.md`).

use serde_json::Value;
use std::collections::HashMap;

use super::auth::AdminAuth;
use super::events::{AdminEventBuilder, Operation};
use super::realm_input::{self, Typed};
use super::{error_message_in, no_content, warn};
use crate::authz::admin_permissions as fgap;
use crate::http1::{Request, Response};
use crate::json::Json;
use crate::realm::{self, Realm, rep};
use crate::store::{self, Write};

/// How an update fails.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// `ModelException` / `ErrorResponse.error(..., BAD_REQUEST)`: 400 `{"errorMessage":...}`.
    BadRequest(String),
    /// `ModelDuplicateException`: 409 `Realm with same name exists`.
    Conflict,
    /// Any other exception inside the update: 500 `{"errorMessage":"Failed to update realm"}`. The exception as the log
    /// prints it (`<class>: <message>`, then `Caused by:` lines), or keycloak-rs's own failure text.
    Failed(String),
    /// Something keyclaw does not apply yet: 500 with the generic body.
    Unsupported(String),
}

/// `RequiredCredentialModel.BUILT_IN`: type, form label, input, secret.
pub(crate) const REQUIRED_CREDENTIALS: [(&str, &str, bool, bool); 5] = [
    ("password", "password", true, true),
    ("secret", "secret", false, true),
    ("otp", "authenticatorCode", true, false),
    ("cert", "clientCertificate", false, false),
    ("kerberos", "kerberos", false, false),
];

/// Password policy providers that take an integer (`parseInteger`), and those without configuration.
const INT_POLICIES: [&str; 11] = [
    "length",
    "digits",
    "lowerCase",
    "upperCase",
    "specialChars",
    "hashIterations",
    "passwordHistory",
    "passwordAge",
    "maxLength",
    "maxAuthAge",
    "recoveryCodesWarningThreshold",
];
const NO_CONFIG_POLICIES: [&str; 3] = ["notUsername", "notEmail", "notContainsUsername"];

/// The realm's stored state an update changes.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub name: String,
    pub columns: HashMap<String, Value>,
    /// `REALM_ATTRIBUTE` (name, value) in physical order.
    pub attributes: Vec<(String, Option<String>)>,
    pub events_listeners: Vec<String>,
    pub enabled_event_types: Vec<String>,
    pub supported_locales: Vec<String>,
    pub required_credentials: Vec<String>,
    pub smtp: Vec<(String, Option<String>)>,
    /// The `REALM` columns the update set, in the order it set them first.
    pub set_columns: Vec<&'static str>,
    /// `setSmtpConfig` was called: the rows are written anew.
    pub smtp_replaced: bool,
    /// `REALM_DEFAULT_GROUPS` group ids in physical order (loaded by [`load_groups`]).
    pub default_groups: Vec<String>,
    /// `setDefaultGroups` ran: the old rows are removed and the new ones inserted, one flush per group.
    pub default_groups_replaced: bool,
    /// The realm's groups, for `findGroupByPath` (read, never written).
    pub groups: Vec<Group>,
    /// `adminPermissionsEnabled` was turned on for a realm without its admin permissions client: `update` adds
    /// `AdminPermissionsSchema.init`'s rows.
    pub admin_permissions_init: bool,
}

/// A `KEYCLOAK_GROUP` row as `findGroupByPath` needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// `PARENT_GROUP`: `" "` for a top-level group (`GroupEntity.TOP_PARENT_ID`).
    pub parent: String,
    /// `TYPE`: 0 for realm groups, 1 for organization groups.
    pub kind: i64,
}

impl State {
    pub fn of(realm: &Realm) -> State {
        State {
            name: realm.name.clone(),
            columns: realm.columns.clone(),
            attributes: realm.rows.attributes.clone(),
            events_listeners: realm.rows.events_listeners.clone(),
            enabled_event_types: realm.rows.enabled_event_types.clone(),
            supported_locales: realm.rows.supported_locales.clone(),
            required_credentials: realm.rows.required_credentials.clone(),
            smtp: realm.rows.smtp.clone(),
            set_columns: Vec::new(),
            smtp_replaced: false,
            default_groups: Vec::new(),
            default_groups_replaced: false,
            groups: Vec::new(),
            admin_permissions_init: false,
        }
    }

    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_deref())
    }

    /// `getAttribute(name, int default)`: null or empty is the default.
    fn attribute_int(&self, name: &str, default: i64) -> Result<i64, Failure> {
        match self.attribute(name) {
            None | Some("") => Ok(default),
            Some(v) => v.parse().map_err(|_| {
                Failure::Failed(format!(
                    "java.lang.NumberFormatException: For input string: \"{v}\""
                ))
            }),
        }
    }

    /// `RealmAdapter.setAttribute`: the existing row's value, or a new row.
    fn set_attribute(&mut self, name: &str, value: Option<String>) {
        match self.attributes.iter_mut().find(|(k, _)| k == name) {
            Some(e) => e.1 = value,
            None => self.attributes.push((name.to_owned(), value)),
        }
    }

    fn set(&mut self, name: &str, value: impl ToString) {
        self.set_attribute(name, Some(value.to_string()));
    }

    fn remove_attribute(&mut self, name: &str) {
        self.attributes.retain(|(k, _)| k != name);
    }

    fn column(&mut self, name: &'static str, value: Value) {
        if !self.set_columns.contains(&name) {
            self.set_columns.push(name);
        }
        self.columns.insert(name.to_owned(), value);
    }

    fn column_bool(&self, name: &str) -> bool {
        self.columns
            .get(name)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn column_i64(&self, name: &str) -> i64 {
        self.columns.get(name).and_then(Value::as_i64).unwrap_or(0)
    }
}

/// `checkNonNegativeNumber`.
fn non_negative(n: i64, what: &str) -> Result<i64, Failure> {
    if n < 0 {
        Err(Failure::BadRequest(format!(
            "{what} may not be a negative value"
        )))
    } else {
        Ok(n)
    }
}

/// `PasswordPolicy.parse(session, policyString).toString()`: the stored form, or why it fails.
pub fn password_policy(policy: &str) -> Result<Option<String>, Failure> {
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    if !policy.trim().is_empty() {
        for part in policy.split(" and ") {
            let part = part.trim();
            let (key, config) = match part.find('(') {
                None => (part.trim().to_owned(), None),
                Some(i) => (
                    part[..i].trim().to_owned(),
                    Some(
                        part.get(i + 1..part.len().saturating_sub(1).max(i + 1))
                            .unwrap_or("")
                            .to_owned(),
                    ),
                ),
            };
            // `LinkedHashMap.put`: a repeated key keeps its place and takes the new value.
            match entries.iter_mut().find(|(k, _)| *k == key) {
                Some(e) => e.1 = config,
                None => entries.push((key, config)),
            }
        }
    }
    for (key, config) in &entries {
        let invalid = |m: &str| Failure::BadRequest(format!("Invalid config for {key}: {m}"));
        if INT_POLICIES.contains(&key.as_str()) {
            if let Some(c) = config
                && c.parse::<i32>().is_err()
            {
                return Err(invalid("Not a valid number"));
            }
        } else if NO_CONFIG_POLICIES.contains(&key.as_str()) {
        } else if key == "hashAlgorithm" {
            // `HashAlgorithmPasswordPolicyProviderFactory.parseConfig`.
            match config.as_deref() {
                None => return Err(invalid("Password hashing provider id must be set")),
                Some(c) if !crate::credential::hash_provider_exists(c) => {
                    return Err(invalid("Password hashing provider not found"));
                }
                Some(_) => {}
            }
        } else if key == "forceExpiredPasswordChange" {
            // `Integer.valueOf` outside the config-exception handling.
            if let Some(c) = config
                && c.parse::<i32>().is_err()
            {
                return Err(Failure::Failed(format!(
                    "java.lang.NumberFormatException: For input string: \"{c}\""
                )));
            }
        } else if key == "regexPattern" {
            match config.as_deref() {
                None => return Err(invalid("Config required")),
                Some(c) if c.trim().is_empty() => return Err(invalid("White space not acepted")),
                // `Pattern.compile` (`PatternSyntaxException` is "Not a valid regular expression").
                Some(c) => {
                    if java_compat::regex::Pattern::get(c, 0).is_err() {
                        return Err(invalid("Not a valid regular expression"));
                    }
                }
            }
        } else if key == "passwordBlacklist" {
            // `BlacklistPasswordPolicyProvider.parseConfig`: without a name there is no list (and no check when a
            // password is set). A name goes to `resolvePasswordBlacklist` (`FileBasedPasswordBlacklist`): a missing
            // file fails; an existing one keyclaw does not load yet.
            if let Some(c) = config {
                let name = c.trim();
                if name.is_empty() {
                    return Err(Failure::Failed("java.lang.IllegalArgumentException: Password blacklist name must not be empty!".into()));
                }
                if name.contains('/') {
                    return Err(Failure::Failed(format!(
                        "java.lang.IllegalArgumentException: {name} must not contain slashes!"
                    )));
                }
                let exists = crate::realm::features::password_blacklists()
                    .is_some_and(|d| d.join(name).exists());
                if !exists {
                    return Err(Failure::Failed(format!(
                        "java.lang.IllegalArgumentException: Password blacklist {name} not found!"
                    )));
                }
                // `resolvePasswordBlacklist` loads the list into its Bloom filter now.
                let dir = crate::realm::features::password_blacklists().unwrap_or_default();
                crate::credential::password_blacklist::resolve(
                    &dir,
                    name,
                    crate::realm::features::password_blacklist_fpp(),
                )
                .map_err(|e| Failure::Failed(format!("java.lang.RuntimeException: {e}")))?;
            }
        } else {
            return Err(Failure::BadRequest("Password policy not found".into()));
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        entries
            .iter()
            .map(|(k, c)| match c {
                Some(c) if !c.trim().is_empty() => format!("{k}({c})"),
                _ => k.clone(),
            })
            .collect::<Vec<_>>()
            .join(" and "),
    ))
}

/// The keys `stripRealmAttributesIncludedAsFields` keeps.
fn plain_attribute(name: &str) -> bool {
    !rep::excluded(name) && !name.starts_with("_browser_header")
}

/// `ReservedCharValidator` patterns.
fn reserved(s: &str, extra: &str) -> Option<char> {
    s.chars()
        .find(|c| ":/?#@!$&()*+,;=[]\\".contains(*c) || extra.contains(*c))
}

/// `WebAuthnPolicy` from the representation with the defaults, written as `RealmAdapter.setWebAuthnPolicy`.
fn webauthn(rep: &Typed, state: &mut State, passwordless: bool) {
    let field = |name: &str| {
        if passwordless {
            format!("webAuthnPolicyPasswordless{name}")
        } else {
            format!("webAuthnPolicy{name}")
        }
    };
    let attr = |name: &str| {
        if passwordless {
            format!("webAuthnPolicy{name}Passwordless")
        } else {
            format!("webAuthnPolicy{name}")
        }
    };
    let non_empty = |name: &str| rep.text(&field(name)).filter(|s| !s.is_empty());
    let list = |name: &str| rep.strings(&field(name));
    let rp_entity = non_empty("RpEntityName").unwrap_or_else(|| "keycloak".into());
    let algorithms = list("SignatureAlgorithms")
        .filter(|l| !l.is_empty())
        .map(|l| {
            l.into_iter()
                .map(|s| s.unwrap_or_else(|| "null".into()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| vec!["ES256".into(), "RS256".into()]);
    let not_specified = || "not specified".to_owned();
    state.set(&attr("RpEntityName"), rp_entity);
    state.set(&attr("SignatureAlgorithms"), algorithms.join(","));
    state.set(&attr("RpId"), non_empty("RpId").unwrap_or_default());
    state.set(
        &attr("AttestationConveyancePreference"),
        non_empty("AttestationConveyancePreference").unwrap_or_else(not_specified),
    );
    state.set(
        &attr("AuthenticatorAttachment"),
        non_empty("AuthenticatorAttachment").unwrap_or_else(not_specified),
    );
    state.set(
        &attr("RequireResidentKey"),
        non_empty("RequireResidentKey").unwrap_or_else(|| {
            if passwordless {
                "Yes".into()
            } else {
                not_specified()
            }
        }),
    );
    state.set(
        &attr("UserVerificationRequirement"),
        non_empty("UserVerificationRequirement").unwrap_or_else(|| {
            if passwordless {
                "required".into()
            } else {
                not_specified()
            }
        }),
    );
    state.set(
        &attr("CreateTimeout"),
        rep.int(&field("CreateTimeout")).unwrap_or(0),
    );
    state.set(
        &attr("AvoidSameAuthenticatorRegister"),
        rep.boolean(&field("AvoidSameAuthenticatorRegister"))
            .unwrap_or(false),
    );
    for name in ["AcceptableAaguids", "ExtraOrigins"] {
        match list(name).filter(|l| !l.is_empty()) {
            Some(l) => state.set(
                &attr(name),
                l.into_iter()
                    .map(|s| s.unwrap_or_else(|| "null".into()))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            None => state.remove_attribute(&attr(name)),
        }
    }
    let passkeys = if passwordless {
        rep.boolean("webAuthnPolicyPasswordlessPasskeysEnabled")
    } else {
        None
    };
    match passkeys {
        Some(b) => state.set(&attr("PasskeysEnabled"), b),
        None => state.remove_attribute(&attr("PasskeysEnabled")),
    }
}

/// `clientPolicy().updateRealmModelFromRepresentation`: the profiles, then the policies (checked against the profiles
/// just stored), each skipped when its `JsonNode` does not bind (`getParsedClientProfiles` logs and returns null).
fn client_policies(rep: &Typed, target: &Realm, state: &mut State) -> Result<(), Failure> {
    use crate::realm::client_policies as cp;
    let feature = |f: &str| crate::realm::features::enabled(f);
    let has_client_scope = |s: &str| target.client_scope_by_name(s).is_some();
    let ctx = cp::Context {
        feature: &feature,
        has_client_scope: &has_client_scope,
    };
    let failed = |f: cp::Failure, what: &str| {
        if let Some(e) = &f.error {
            warn(&format!(
                "VALIDATE SERIALIZE {what} FAILED :: error = {e}, error detail = NA"
            ));
            warn(&format!(
                "VALIDATE SERIALIZE IMPORTED REALM {what} FAILED :: error = {e}, error detail = NA"
            ));
        }
        // `RuntimeException("Failed to update client profiles", e)` around a `ClientPolicyException`; keycloak-rs's other
        // failures here are a `NullPointerException` or Jackson's `IllegalArgumentException`.
        Failure::Failed(match (&f.error, f.jackson) {
            (Some(e), _) => format!(
                "java.lang.RuntimeException: {}\nCaused by: org.keycloak.services.clientpolicy.ClientPolicyException: {e}",
                f.message
            ),
            (None, true) => format!("java.lang.IllegalArgumentException: {}", f.message),
            (None, false) => format!("java.lang.NullPointerException: {}", f.message),
        })
    };
    if let Some(node) = rep.get("clientProfiles") {
        match cp::parse_profiles(node) {
            Ok(profiles) => {
                let json =
                    cp::validated_profiles(&profiles, &ctx).map_err(|f| failed(f, "PROFILES"))?;
                state.set_attribute(cp::PROFILES_ATTRIBUTE, Some(json));
            }
            Err(e) => warn(&format!(
                "Failed to deserialize client profiles in the realm {}. Fallback to return empty profiles. Details: {e}",
                rep.text("realm").unwrap_or_else(|| "null".into())
            )),
        }
    }
    if let Some(node) = rep.get("clientPolicies") {
        match cp::parse_policies(node) {
            Ok(policies) => {
                let stored = cp::stored_profiles(state.attribute(cp::PROFILES_ATTRIBUTE));
                let json = cp::validated_policies(&policies, &stored, &ctx)
                    .map_err(|f| failed(f, "POLICIES"))?;
                state.set_attribute(cp::POLICIES_ATTRIBUTE, Some(json));
            }
            Err(e) => warn(&format!(
                "Failed to deserialize client policies in the realm {}. Fallback to return empty profiles. Details: {e}",
                rep.text("realm").unwrap_or_else(|| "null".into())
            )),
        }
    }
    Ok(())
}

/// What the update does to the stored rows, in `updateRealm`'s order.
pub fn apply(rep: &Typed, target: &Realm, state: &mut State) -> Result<(), Failure> {
    // `renameRealm`.
    if let Some(name) = rep.text("realm")
        && name != state.name
    {
        if name.trim().is_empty() {
            return Err(Failure::BadRequest("Realm name cannot be empty".into()));
        }
        if realm::realm(&name).is_some_and(|r| r.id != target.id) {
            return Err(Failure::Conflict);
        }
        state.name = name;
    }

    // Attributes first, so the fields set below win.
    if let Some(attributes) = rep.string_map("attributes") {
        let remove: Vec<String> = state
            .attributes
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| plain_attribute(k) && !attributes.iter().any(|(n, _)| n == k))
            .collect();
        for (k, v) in &attributes {
            state.set_attribute(k, v.clone());
        }
        for k in remove {
            state.remove_attribute(&k);
        }
    }

    // `KeycloakModelUtils.setDefaultGroups`: every default group removed, then each path's group added once.
    if let Some(paths) = rep.strings("defaultGroups") {
        let mut ids: Vec<String> = Vec::new();
        for path in paths {
            let id = path
                .as_deref()
                .and_then(|p| find_group_by_path(&state.groups, p))
                .ok_or_else(|| {
                    Failure::Failed(format!(
                        "java.lang.RuntimeException: default group in realm rep doesn't exist: {}",
                        path.as_deref().unwrap_or("null")
                    ))
                })?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        state.default_groups = ids;
        state.default_groups_replaced = true;
    }
    if let Some(v) = rep.text("displayName") {
        state.set("displayName", v);
    }
    if let Some(v) = rep.text("displayNameHtml") {
        state.set("displayNameHtml", v);
    }
    if let Some(v) = rep.boolean("enabled") {
        state.column("enabled", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("userManagedAccessAllowed") {
        state.column("allow_user_managed_access", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("bruteForceProtected") {
        state.set("bruteForceProtected", v);
    }
    if let Some(v) = rep.boolean("permanentLockout") {
        state.set("permanentLockout", v);
    }
    if let Some(v) = rep.int("maxTemporaryLockouts") {
        state.set(
            "maxTemporaryLockouts",
            non_negative(v, "Maximum temporary lockouts")?,
        );
    }
    if let Some(v) = rep.get("bruteForceStrategy") {
        let name = match v {
            Json::Number(n) => Some(if n == "0" { "LINEAR" } else { "MULTIPLE" }.to_owned()),
            other => realm_input::json_text(other).filter(|s| !s.is_empty()),
        };
        if let Some(name) = name {
            state.set("bruteForceStrategy", name);
        }
    }
    for (field, what) in [
        ("maxFailureWaitSeconds", "Maximum failure wait seconds"),
        (
            "minimumQuickLoginWaitSeconds",
            "Minimum quick login wait seconds",
        ),
        ("waitIncrementSeconds", "Wait increment seconds"),
    ] {
        if let Some(v) = rep.int(field) {
            state.set(field, non_negative(v, what)?);
        }
    }
    if let Some(v) = rep.int("quickLoginCheckMilliSeconds") {
        // `getQuickLoginCheckMilliSeconds().intValue()`.
        state.set(
            "quickLoginCheckMilliSeconds",
            non_negative(i64::from(v as i32), "Quick login check milliseconds")?,
        );
    }
    if let Some(v) = rep.int("maxDeltaTimeSeconds") {
        state.set(
            "maxDeltaTimeSeconds",
            non_negative(v, "Maximum delta time seconds")?,
        );
    }
    if let Some(v) = rep.int("failureFactor") {
        state.set("failureFactor", non_negative(v, "Failure factor")?);
    }
    if let Some(v) = rep.boolean("registrationAllowed") {
        state.column("registration_allowed", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("registrationEmailAsUsername") {
        state.column("reg_email_as_username", Value::Bool(v));
        if v {
            state.column("duplicate_emails_allowed", Value::Bool(false));
        }
    }
    if let Some(v) = rep.boolean("rememberMe") {
        state.column("remember_me", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("verifyEmail") {
        state.column("verify_email", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("loginWithEmailAllowed") {
        state.column("login_with_email_allowed", Value::Bool(v));
        if v {
            state.column("duplicate_emails_allowed", Value::Bool(false));
        }
    }
    if let Some(v) = rep.boolean("duplicateEmailsAllowed") {
        state.column("duplicate_emails_allowed", Value::Bool(v));
        if v {
            state.column("login_with_email_allowed", Value::Bool(false));
            state.column("reg_email_as_username", Value::Bool(false));
        }
    }
    if let Some(v) = rep.boolean("resetPasswordAllowed") {
        state.column("reset_password_allowed", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("editUsernameAllowed") {
        state.column("edit_username_allowed", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("organizationsEnabled") {
        state.set("organizationsEnabled", v);
    }
    if let Some(v) = rep.boolean("adminPermissionsEnabled") {
        // `setAdminPermissionsEnabled`: enabling a realm without its admin permissions client publishes the event
        // `AdminPermissionsSchema.init` answers (FGAP v2); `update` stages those rows after the attribute.
        let has_client = target
            .attribute(fgap::CLIENT_ATTRIBUTE)
            .is_some_and(|id| target.client_by_id(id).is_some());
        state.set(fgap::ENABLED_ATTRIBUTE, v);
        if v && !has_client && fgap::v2_enabled() {
            state.admin_permissions_init = true;
        }
    }
    if let Some(v) = rep.boolean("verifiableCredentialsEnabled") {
        state.set("verifiableCredentialsEnabled", v);
    }
    if let Some(v) = rep.text("sslRequired") {
        let upper = v.to_uppercase();
        if !matches!(upper.as_str(), "ALL" | "EXTERNAL" | "NONE") {
            return Err(Failure::Failed(format!(
                "java.lang.IllegalArgumentException: No enum constant org.keycloak.common.enums.SslRequired.{upper}"
            )));
        }
        state.column("ssl_required", Value::String(upper));
    }
    for (field, column) in [
        ("accessCodeLifespan", "access_code_lifespan"),
        ("accessCodeLifespanUserAction", "user_action_lifespan"),
        ("accessCodeLifespanLogin", "login_lifespan"),
    ] {
        if let Some(v) = rep.int(field) {
            state.column(column, Value::from(v));
        }
    }
    for field in [
        "actionTokenGeneratedByAdminLifespan",
        "actionTokenGeneratedByUserLifespan",
    ] {
        if let Some(v) = rep.int(field) {
            state.set(field, v);
        }
    }
    // `OAuth2DeviceConfig`: always written, the default for a null.
    state.set(
        "oauth2DeviceCodeLifespan",
        rep.int("oauth2DeviceCodeLifespan").unwrap_or(600),
    );
    state.set(
        "oauth2DevicePollingInterval",
        rep.int("oauth2DevicePollingInterval").unwrap_or(5),
    );

    if let Some(v) = rep.int("notBefore") {
        state.column("not_before", Value::from(v));
    }
    if let Some(v) = rep.text("defaultSignatureAlgorithm") {
        state.set("defaultSignatureAlgorithm", v);
    }
    if let Some(v) = rep.boolean("revokeRefreshToken") {
        state.column("revoke_refresh_token", Value::Bool(v));
    }
    for (field, column) in [
        ("refreshTokenMaxReuse", "refresh_token_max_reuse"),
        ("accessTokenLifespan", "access_token_lifespan"),
        (
            "accessTokenLifespanForImplicitFlow",
            "access_token_life_implicit",
        ),
        ("ssoSessionIdleTimeout", "sso_idle_timeout"),
        ("ssoSessionMaxLifespan", "sso_max_lifespan"),
        (
            "ssoSessionIdleTimeoutRememberMe",
            "sso_idle_timeout_remember_me",
        ),
        (
            "ssoSessionMaxLifespanRememberMe",
            "sso_max_lifespan_remember_me",
        ),
        ("offlineSessionIdleTimeout", "offline_session_idle_timeout"),
    ] {
        if let Some(v) = rep.int(field) {
            state.column(column, Value::from(v));
        }
    }
    if let Some(v) = rep.boolean("offlineSessionMaxLifespanEnabled") {
        state.set("offlineSessionMaxLifespanEnabled", v);
    }
    for field in [
        "offlineSessionMaxLifespan",
        "clientSessionIdleTimeout",
        "clientSessionMaxLifespan",
        "clientOfflineSessionIdleTimeout",
        "clientOfflineSessionMaxLifespan",
    ] {
        if let Some(v) = rep.int(field) {
            state.set(field, v);
        }
    }
    if let Some(types) = rep.strings("requiredCredentials") {
        let types: Vec<String> = types
            .into_iter()
            .map(|t| t.unwrap_or_else(|| "null".into()))
            .collect();
        state.required_credentials.retain(|t| types.contains(t));
        for t in distinct(&types) {
            if !REQUIRED_CREDENTIALS.iter().any(|(k, ..)| *k == t) {
                return Err(Failure::Failed(format!(
                    "java.lang.RuntimeException: Unknown credential type {t}"
                )));
            }
            if !state.required_credentials.contains(&t) {
                state.required_credentials.push(t);
            }
        }
    }
    for (field, column) in [
        ("loginTheme", "login_theme"),
        ("accountTheme", "account_theme"),
        ("adminTheme", "admin_theme"),
        ("emailTheme", "email_theme"),
    ] {
        if let Some(v) = rep.text(field) {
            state.column(column, Value::String(v));
        }
    }
    if let Some(v) = rep.boolean("eventsEnabled") {
        state.column("events_enabled", Value::Bool(v));
    }
    if let Some(v) = rep.int("eventsExpiration") {
        state.column("events_expiration", Value::from(v));
    }
    if let Some(v) = rep.strings("eventsListeners") {
        let v: Vec<String> = v
            .into_iter()
            .map(|s| s.unwrap_or_else(|| "null".into()))
            .collect();
        state.events_listeners = distinct(&v);
    }
    if let Some(v) = rep.strings("enabledEventTypes") {
        let v: Vec<String> = v
            .into_iter()
            .map(|s| s.unwrap_or_else(|| "null".into()))
            .collect();
        state.enabled_event_types = distinct(&v);
    }
    if let Some(v) = rep.boolean("adminEventsEnabled") {
        state.column("admin_events_enabled", Value::Bool(v));
    }
    if let Some(v) = rep.boolean("adminEventsDetailsEnabled") {
        state.column("admin_events_details_enabled", Value::Bool(v));
    }
    if let Some(v) = rep.text("passwordPolicy") {
        let stored = password_policy(&v)?;
        state.column("password_policy", stored.map_or(Value::Null, Value::String));
    }
    if rep.text("otpPolicyType").is_some() {
        // `toPolicy(rep)` over `new OTPPolicy()`.
        let text = |f: &str| rep.text(f).map_or(Value::Null, Value::String);
        let int = |f: &str| Value::from(rep.int(f).unwrap_or(0));
        state.column("otp_policy_type", text("otpPolicyType"));
        state.column("otp_policy_window", int("otpPolicyLookAheadWindow"));
        state.column("otp_policy_counter", int("otpPolicyInitialCounter"));
        state.column("otp_policy_alg", text("otpPolicyAlgorithm"));
        state.column("otp_policy_digits", int("otpPolicyDigits"));
        state.column("otp_policy_period", int("otpPolicyPeriod"));
        state.set(
            "realmReusableOtpCode",
            rep.boolean("otpPolicyCodeReusable").unwrap_or(false),
        );
    }
    if rep
        .text("webAuthnPolicyRpEntityName")
        .is_some_and(|s| !s.is_empty())
    {
        webauthn(rep, state, false);
    }
    if rep
        .text("webAuthnPolicyPasswordlessRpEntityName")
        .is_some_and(|s| !s.is_empty())
    {
        webauthn(rep, state, true);
    }

    // `updateCibaSettings` and `updateParSettings`: from the attributes map, defaults for what it lacks.
    let attributes = rep.string_map("attributes").unwrap_or_default();
    let attribute = |name: &str| {
        attributes
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.clone())
    };
    let int_attribute = |name: &str, default: i64| -> Result<i64, Failure> {
        match attribute(name) {
            None => Ok(default),
            Some(v) => v.parse::<i32>().map(i64::from).map_err(|_| {
                Failure::Failed(format!(
                    "java.lang.NumberFormatException: For input string: \"{v}\""
                ))
            }),
        }
    };
    let mode = attribute("cibaBackchannelTokenDeliveryMode")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "poll".into());
    state.set("cibaBackchannelTokenDeliveryMode", mode);
    state.set("cibaExpiresIn", int_attribute("cibaExpiresIn", 120)?);
    state.set("cibaInterval", int_attribute("cibaInterval", 5)?);
    state.set(
        "cibaAuthRequestedUserHint",
        attribute("cibaAuthRequestedUserHint").unwrap_or_else(|| "login_hint".into()),
    );
    state.set(
        "parRequestUriLifespan",
        int_attribute("parRequestUriLifespan", 60)?,
    );

    // `validateClientAndRealmTimeouts`.
    let client_idle = state.attribute_int("clientSessionIdleTimeout", 0)?;
    let client_max = state.attribute_int("clientSessionMaxLifespan", 0)?;
    let (idle, max) = (
        state.column_i64("sso_idle_timeout"),
        state.column_i64("sso_max_lifespan"),
    );
    if state.column_bool("remember_me") {
        if client_idle > idle.max(state.column_i64("sso_idle_timeout_remember_me")) {
            return Err(Failure::BadRequest(
                "Client session idle timeout cannot exceed realm SSO session idle timeout and RememberMe idle timeout."
                    .into(),
            ));
        }
        if client_max > max.max(state.column_i64("sso_max_lifespan_remember_me")) {
            return Err(Failure::BadRequest(
                "Client session max lifespan cannot exceed realm SSO session max lifespan and RememberMe Max span."
                    .into(),
            ));
        }
    } else {
        if client_idle > idle {
            return Err(Failure::BadRequest(
                "Client Session Idle Timeout cannot be greater than Realm SSO Idle Timeout.".into(),
            ));
        }
        if client_max > max {
            return Err(Failure::BadRequest(
                "Client session max lifespan cannot exceed realm SSO session max lifespan.".into(),
            ));
        }
    }

    // `clientPolicy().updateRealmModelFromRepresentation`.
    client_policies(rep, target, state)?;

    if let Some(smtp) = rep.string_map("smtpServer") {
        let mut config = smtp;
        let get = |c: &[(String, Option<String>)], k: &str| {
            c.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.clone())
        };
        let remove = |c: &mut Vec<(String, Option<String>)>, keys: &[&str]| {
            c.retain(|(k, _)| !keys.contains(&k.as_str()))
        };
        let token_keys = [
            "authTokenUrl",
            "authTokenScope",
            "authTokenClientId",
            "authTokenClientSecret",
        ];
        if get(&config, "auth")
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("true"))
            != Some(true)
        {
            remove(&mut config, &token_keys);
            remove(&mut config, &["password", "user", "authType"]);
        } else if get(&config, "authType").is_none_or(|t| t == "basic") {
            if get(&config, "password").as_deref() == Some("**********") {
                let old = state
                    .smtp
                    .iter()
                    .find(|(k, _)| k == "password")
                    .and_then(|(_, v)| v.clone());
                if let Some(e) = config.iter_mut().find(|(k, _)| k == "password") {
                    e.1 = old;
                }
            }
            remove(&mut config, &token_keys);
        } else if get(&config, "authType").as_deref() == Some("token") {
            if get(&config, "authTokenClientSecret").as_deref() == Some("**********") {
                let old = state
                    .smtp
                    .iter()
                    .find(|(k, _)| k == "authTokenClientSecret")
                    .and_then(|(_, v)| v.clone());
                if let Some(e) = config
                    .iter_mut()
                    .find(|(k, _)| k == "authTokenClientSecret")
                {
                    e.1 = old;
                }
            }
            remove(&mut config, &["password"]);
        }
        // `realm.setSmtpConfig(new HashMap<>(...))`: Hibernate recreates the collection (row order is not
        // contract) and does not store null values.
        state.smtp = config.into_iter().filter(|(_, v)| v.is_some()).collect();
        state.smtp_replaced = true;
    }
    if let Some(headers) = rep.string_map("browserSecurityHeaders") {
        for (k, v) in headers {
            state.set_attribute(&format!("_browser_header.{k}"), v);
        }
    }
    if let Some(v) = rep.boolean("internationalizationEnabled") {
        state.column("internationalization_enabled", Value::Bool(v));
    }
    if let Some(v) = rep.strings("supportedLocales") {
        let v: Vec<String> = v
            .into_iter()
            .map(|s| s.unwrap_or_else(|| "null".into()))
            .collect();
        state.supported_locales = distinct(&v);
    }
    if let Some(v) = rep.text("defaultLocale") {
        state.column("default_locale", Value::String(v));
    }
    let flow = |alias: String| -> Result<String, Failure> {
        target
            .rows
            .flow_aliases
            .iter()
            .find(|(_, a)| **a == alias)
            .map(|(id, _)| id.clone())
            // `realm.setBrowserFlow(realm.getFlowByAlias(alias))` of an unknown alias (oracle).
            .ok_or_else(|| {
                Failure::Failed(
                    "java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.AuthenticationFlowModel.getId()\" because \"flow\" is null"
                        .into(),
                )
            })
    };
    for (field, column) in [
        ("browserFlow", "browser_flow"),
        ("registrationFlow", "registration_flow"),
        ("directGrantFlow", "direct_grant_flow"),
        ("resetCredentialsFlow", "reset_credentials_flow"),
        ("clientAuthenticationFlow", "client_auth_flow"),
        ("dockerAuthenticationFlow", "docker_auth_flow"),
    ] {
        if let Some(alias) = rep.text(field) {
            state.column(column, Value::String(flow(alias)?));
        }
    }
    if let Some(alias) = rep.text("firstBrokerLoginFlow") {
        state.set("firstBrokerLoginFlowId", flow(alias)?);
    }
    Ok(())
}

/// Inserts and deletes turning the set `before` of `(realm_id, value)` rows into `after`.
fn value_rows(
    table: &'static str,
    realm_id: &str,
    before: &[String],
    after: &[String],
    out: &mut Vec<Write>,
) {
    for v in before.iter().filter(|v| !after.contains(v)) {
        out.push(Write::Delete {
            table,
            key: vec![
                ("realm_id", Value::from(realm_id)),
                ("value", Value::from(v.as_str())),
            ],
        });
    }
    for v in after.iter().filter(|v| !before.contains(v)) {
        out.push(Write::Insert {
            table,
            values: vec![
                ("realm_id", Value::from(realm_id)),
                ("value", Value::from(v.as_str())),
            ],
        });
    }
}

/// The writes that turn `before` into `after`.
pub fn writes(realm_id: &str, before: &State, after: &State) -> Vec<Write> {
    let mut out = Vec::new();
    let id = || Value::from(realm_id);
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    for name in &after.set_columns {
        let v = &after.columns[*name];
        if before.columns.get(*name).unwrap_or(&Value::Null) != v {
            set.push((name, v.clone()));
        }
    }
    if after.name != before.name {
        set.push(("name", Value::from(after.name.as_str())));
    }
    if !set.is_empty() {
        out.push(Write::Update {
            table: "realm",
            key: vec![("id", id())],
            set,
        });
    }
    let value = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
    for (k, _) in before
        .attributes
        .iter()
        .filter(|(k, _)| !after.attributes.iter().any(|(n, _)| n == k))
    {
        out.push(Write::Delete {
            table: "realm_attribute",
            key: vec![("realm_id", id()), ("name", Value::from(k.as_str()))],
        });
    }
    for (k, v) in &after.attributes {
        match before.attributes.iter().find(|(n, _)| n == k) {
            Some((_, old)) if old == v => {}
            Some(_) => out.push(Write::Update {
                table: "realm_attribute",
                key: vec![("realm_id", id()), ("name", Value::from(k.as_str()))],
                set: vec![("value", value(v))],
            }),
            None => out.push(Write::Insert {
                table: "realm_attribute",
                values: vec![
                    ("name", Value::from(k.as_str())),
                    ("realm_id", id()),
                    ("value", value(v)),
                ],
            }),
        }
    }
    value_rows(
        "realm_events_listeners",
        realm_id,
        &before.events_listeners,
        &after.events_listeners,
        &mut out,
    );
    value_rows(
        "realm_enabled_event_types",
        realm_id,
        &before.enabled_event_types,
        &after.enabled_event_types,
        &mut out,
    );
    value_rows(
        "realm_supported_locales",
        realm_id,
        &before.supported_locales,
        &after.supported_locales,
        &mut out,
    );
    for t in before
        .required_credentials
        .iter()
        .filter(|t| !after.required_credentials.contains(t))
    {
        out.push(Write::Delete {
            table: "realm_required_credential",
            key: vec![("realm_id", id()), ("type", Value::from(t.as_str()))],
        });
    }
    for t in after
        .required_credentials
        .iter()
        .filter(|t| !before.required_credentials.contains(t))
    {
        let (_, label, input, secret) = REQUIRED_CREDENTIALS
            .iter()
            .find(|(k, ..)| k == t)
            .copied()
            .unwrap_or(("", "", false, false));
        out.push(Write::Insert {
            table: "realm_required_credential",
            values: vec![
                ("type", Value::from(t.as_str())),
                ("form_label", Value::from(label)),
                ("input", Value::Bool(input)),
                ("secret", Value::Bool(secret)),
                ("realm_id", id()),
            ],
        });
    }
    if after.default_groups_replaced {
        for g in &before.default_groups {
            out.push(Write::Delete {
                table: "realm_default_groups",
                key: vec![("realm_id", id()), ("group_id", Value::from(g.as_str()))],
            });
        }
        for g in &after.default_groups {
            out.push(Write::Insert {
                table: "realm_default_groups",
                values: vec![("realm_id", id()), ("group_id", Value::from(g.as_str()))],
            });
        }
    }
    if after.smtp_replaced && before.smtp != after.smtp {
        out.push(Write::Delete {
            table: "realm_smtp_config",
            key: vec![("realm_id", id())],
        });
        for (k, v) in &after.smtp {
            out.push(Write::Insert {
                table: "realm_smtp_config",
                values: vec![
                    ("realm_id", id()),
                    ("value", value(v)),
                    ("name", Value::from(k.as_str())),
                ],
            });
        }
    }
    out
}

/// `renameRealm`'s client changes: the master admin client's `clientId`, and the console clients' base URL and
/// redirect URIs.
async fn rename_writes(target: &Realm, new_name: &str) -> Result<Vec<Write>, String> {
    let backend = store::backend();
    let old = &target.name;
    let mut out = Vec::new();
    if let Some(master_client) = target.column_str("master_admin_client") {
        out.push(Write::Update {
            table: "client",
            key: vec![("id", Value::from(master_client))],
            set: vec![("client_id", Value::from(format!("{new_name}-realm")))],
        });
    }
    for (client_id, from, to) in [
        (
            "security-admin-console",
            format!("/admin/{old}/"),
            format!("/admin/{new_name}/"),
        ),
        (
            "account",
            format!("/realms/{old}/"),
            format!("/realms/{new_name}/"),
        ),
        (
            "account-console",
            format!("/realms/{old}/"),
            format!("/realms/{new_name}/"),
        ),
    ] {
        let Some(client) = target.client_by_client_id(client_id) else {
            continue;
        };
        let rows = backend
            .select("client", &[("id", Value::from(client.id.as_str()))])
            .await?;
        if let Some(base) = rows
            .first()
            .and_then(|r| r.opt("base_url").map(str::to_owned))
        {
            let replaced = base.replace(&from, &to);
            if replaced != base {
                out.push(Write::Update {
                    table: "client",
                    key: vec![("id", Value::from(client.id.as_str()))],
                    set: vec![("base_url", Value::from(replaced))],
                });
            }
        }
        let uris = backend
            .select(
                "redirect_uris",
                &[("client_id", Value::from(client.id.as_str()))],
            )
            .await?;
        let before: Vec<String> = uris.iter().map(|r| r.str("value").to_owned()).collect();
        let after = distinct(
            &before
                .iter()
                .map(|u| u.replace(&from, &to))
                .collect::<Vec<_>>(),
        );
        for u in before.iter().filter(|u| !after.contains(u)) {
            out.push(Write::Delete {
                table: "redirect_uris",
                key: vec![
                    ("client_id", Value::from(client.id.as_str())),
                    ("value", Value::from(u.as_str())),
                ],
            });
        }
        for u in after.iter().filter(|u| !before.contains(u)) {
            out.push(Write::Insert {
                table: "redirect_uris",
                values: vec![
                    ("client_id", Value::from(client.id.as_str())),
                    ("value", Value::from(u.as_str())),
                ],
            });
        }
    }
    Ok(out)
}

fn failure(target: &Realm, f: Failure) -> Response {
    match f {
        Failure::BadRequest(m) => error_message_in(Some(target), 400, &m),
        Failure::Conflict => error_message_in(Some(target), 409, "Realm with same name exists"),
        Failure::Failed(m) => {
            // `logger.error(e.getMessage(), e)`.
            super::log_error_in(
                super::REALM_ADMIN_RESOURCE,
                &super::message_and_exception(&m),
            );
            error_message_in(Some(target), 500, "Failed to update realm")
        }
        Failure::Unsupported(property) => {
            warn(&format!(
                "keyclaw: updating the realm property '{property}' is not supported yet"
            ));
            super::error(Some(target), 500, super::SERVER_ERROR)
        }
    }
}

/// `PUT /admin/realms/{realm}`.
pub async fn update(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    // The body is bound before the method runs.
    let rep = match realm_input::bind(&request.body) {
        Ok(rep) => rep,
        // A null representation: `requireManageRealm()`, then `rep.getRealm()`.
        Err(crate::json::BindError::Null) => {
            let permissions = auth.on(target);
            if let Err(r) = permissions.require(permissions.can_manage_realm()) {
                return r;
            }
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.RealmRepresentation.getRealm()",
                "rep",
            );
        }
        Err(e) => return e.response("RealmRepresentation"),
    };
    let representation = rep.jackson();
    match prepare(request, auth, target, &rep, representation).await {
        Ok(prepared) => commit(request, target, prepared).await,
        Err(r) => r,
    }
}

/// A realm update that passed every check of `RealmAdminResource.updateRealm`: its writes, admin event included.
pub struct Prepared {
    writes: Vec<Write>,
    /// The realm is renamed: master's `<name>-realm` client changes too.
    renamed: bool,
    /// `updateRealm` fires `StoreSyncEvent` (the events configuration update does not).
    store_sync: bool,
}

/// `RealmAdminResource.updateRealm` up to the commit: the permission and every check, the writes, and the REALM
/// admin event with `representation` (the caller's serialized representation, `UIRealmRepresentation` for
/// `PUT ui-ext/`). `Err` is the method's answer; nothing is written.
pub async fn prepare(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rep: &Typed,
    representation: String,
) -> Result<Prepared, Response> {
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_manage_realm()) {
        return Err(r);
    }
    let events = AdminEventBuilder::new(target, auth, request).resource("REALM");
    let new_name = rep.text("realm");
    if target.name == realm::seed::ADMIN_REALM
        && new_name
            .as_deref()
            .is_some_and(|n| n != realm::seed::ADMIN_REALM)
    {
        return Err(error_message_in(
            Some(target),
            400,
            "Can't rename master realm",
        ));
    }
    if let Some(c) = new_name.as_deref().and_then(|n| reserved(n, "")) {
        return Err(error_message_in(
            Some(target),
            400,
            &format!("Character '{c}' not allowed."),
        ));
    }
    if let Some(locales) = rep.strings("supportedLocales") {
        for l in locales.into_iter().flatten() {
            if let Some(c) = reserved(&l, "{}%") {
                return Err(error_message_in(
                    Some(target),
                    400,
                    &format!("Character '{c}' not allowed."),
                ));
            }
        }
    }
    if let Some(headers) = rep.string_map("browserSecurityHeaders")
        && headers
            .iter()
            .any(|(k, v)| k.contains('\n') || v.as_deref().is_some_and(|v| v.contains('\n')))
    {
        return Err(error_message_in(Some(target), 400, "Newline not allowed."));
    }
    if let Some(smtp) = rep.string_map("smtpServer")
        && !smtp.is_empty()
        && smtp
            .iter()
            .find(|(k, _)| k == "from")
            .and_then(|(_, v)| v.as_ref())
            .is_none()
    {
        return Err(error_message_in(
            Some(target),
            400,
            "Invalid sender address 'null'. If the address contains UTF-8 characters in the local part please ensure \
             the SMTP server supports the SMTPUTF8 extension and enable 'Allow UTF-8' in the email realm configuration.",
        ));
    }
    let generate = rep.text("publicKey").as_deref() == Some("GENERATE");
    if !generate
        && let (Some(private_key), Some(public_key)) =
            (rep.text("privateKey"), rep.text("publicKey"))
        && let Err(m) = verify_key_pair(&private_key, &public_key)
    {
        return Err(error_message_in(Some(target), 400, m));
    }
    if !generate
        && let Some(cert) = rep.text("certificate")
        && crate::crypto::Certificate::from_stored(&cert).is_none()
    {
        return Err(error_message_in(
            Some(target),
            400,
            "Failed to decode certificate",
        ));
    }
    if let (Some(login), Some(user_action)) = (
        rep.int("accessCodeLifespanLogin"),
        rep.int("accessCodeLifespanUserAction"),
    ) && (login < 1 || user_action < 1)
    {
        return Err(error_message_in(
            Some(target),
            400,
            "AccessCodeLifespanLogin or AccessCodeLifespanUserAction cannot be 0",
        ));
    }

    let mut before = State::of(target);
    if rep.get("defaultGroups").is_some()
        && let Err(e) = load_groups(&target.id, &mut before).await
    {
        return Err(failure(target, Failure::Failed(e)));
    }
    let mut after = before.clone();
    if let Err(f) = apply(rep, target, &mut after) {
        return Err(failure(target, f));
    }
    let mut writes = writes(&target.id, &before, &after);
    if after.admin_permissions_init {
        match admin_permissions_writes(&target.id).await {
            Ok(w) => writes.extend(w),
            Err(e) => return Err(failure(target, Failure::Failed(e))),
        }
    }
    if after.name != before.name {
        match rename_writes(target, &after.name).await {
            Ok(w) => writes.extend(w),
            Err(e) => return Err(failure(target, Failure::Failed(e))),
        }
    }
    // `session.getContext().getUri()` right after `updateRealm`, so on the attributes as updated: a `frontendUrl`
    // that does not build lands in the method's `catch (Exception)`, "Failed to update realm", rolled back (oracle).
    let mut as_updated = target.clone();
    as_updated.attributes = after
        .attributes
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), v.clone()?)))
        .collect();
    if let Err(e) = super::location::context_uri(request, &as_updated) {
        return Err(failure(target, Failure::Failed(e.exception())));
    }
    let details = after.column_bool("admin_events_details_enabled");
    if let Some(event) = events
        .operation(Operation::Update)
        .representation(representation)
        .success(details)
    {
        writes.push(event);
    }
    Ok(Prepared {
        writes,
        renamed: after.name != before.name,
        store_sync: true,
    })
}

/// Commits a [`prepare`]d realm update: the writes in one transaction, the realm cache reloaded, `204`.
pub async fn commit(request: &Request, target: &Realm, prepared: Prepared) -> Response {
    let (writes, renamed, store_sync) = (prepared.writes, prepared.renamed, prepared.store_sync);
    if let Err(e) = store::backend().execute(&writes).await {
        if super::unique_violation(&e) {
            return failure(target, Failure::Conflict);
        }
        return failure(target, Failure::Failed(e));
    }
    let reloaded = if renamed {
        realm::reload_realms_and_master(&[&target.id]).await
    } else {
        // Rebuilds the realm keeping its roles when the update left them alone.
        realm::apply_writes(&target.id, &writes).await
    };
    if let Err(e) = reloaded {
        warn(&e);
    }
    // `RealmAdminResource.updateRealm`: `StoreSyncEvent`, the realm's providers rescheduled.
    if store_sync {
        crate::user_storage_sync::fire_realm(&target.id, false).await;
    }
    // The answer's headers come from the realm as the update left it.
    let updated = realm::realm_by_id(&target.id);
    if let Some(after) = updated.as_deref() {
        super::attack_detection::realm_updated(target, after);
    }
    no_content(request, updated.as_deref().or(Some(target)))
}

/// `AdminPermissionsSchema.init` over the realm's stored client, client scope and attribute rows.
async fn admin_permissions_writes(realm_id: &str) -> Result<Vec<Write>, String> {
    let realm = || vec![("realm_id", Value::from(realm_id))];
    let tables = super::clients::stored(&[
        ("realm_attribute", realm()),
        ("client", realm()),
        ("client_scope", realm()),
        ("default_client_scope", realm()),
    ])
    .await?;
    let mut st = realm::rows::Staging::stored(tables);
    fgap::init(&mut st, realm_id);
    Ok(st.finish().1)
}

/// The realm's groups and default group ids, for `setDefaultGroups`.
async fn load_groups(realm_id: &str, state: &mut State) -> Result<(), String> {
    let backend = store::backend();
    let key = [("realm_id", Value::from(realm_id))];
    state.default_groups = backend
        .select("realm_default_groups", &key)
        .await?
        .iter()
        .map(|r| r.str("group_id").to_owned())
        .collect();
    state.groups = backend
        .select("keycloak_group", &key)
        .await?
        .iter()
        .map(|r| Group {
            id: r.str("id").to_owned(),
            name: r.str("name").to_owned(),
            parent: r.str("parent_group").to_owned(),
            kind: r.value("type").as_i64().unwrap_or(0),
        })
        .collect();
    Ok(())
}

/// `KeycloakModelUtils.findGroupByPath` (`groups::find_id_by_path`, which follows
/// `spi-group--jpa--escape-slashes-in-group-path`); `getGroupByName`: realm groups, by name.
pub fn find_group_by_path(groups: &[Group], path: &str) -> Option<String> {
    crate::admin::groups::find_id_by_path(path, |parent, name| {
        let parent = parent.unwrap_or(" ");
        let mut found: Vec<&Group> = groups
            .iter()
            .filter(|g| g.kind == 0 && g.parent == parent && g.name == name)
            .collect();
        found.sort_by(|a, b| a.name.cmp(&b.name));
        found.first().map(|g| g.id.clone())
    })
}

/// `PemUtils.pemToDer` with BouncyCastle's provider: `removeBeginEnd` (the armour lines' regular expressions, line
/// breaks, `trim`), then `Base64.getMimeDecoder()`, which skips every character outside the alphabet and stops at
/// padding; a last unit of a single character does not decode.
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let mut text = String::new();
    for line in pem.split_inclusive('\n') {
        // `-----BEGIN (.*)-----` and `-----END (.*)----` (`.` stops at line ends).
        let body = line.trim_end_matches(['\r', '\n']);
        let armour = |prefix: &str, suffix: &str| {
            body.find(prefix).and_then(|i| {
                body[i + prefix.len()..]
                    .rfind(suffix)
                    .map(|j| (i, i + prefix.len() + j + suffix.len()))
            })
        };
        match armour("-----BEGIN ", "-----").or_else(|| armour("-----END ", "----")) {
            Some((from, to)) => {
                text.push_str(&body[..from]);
                text.push_str(&body[to..]);
            }
            None => text.push_str(body),
        }
    }
    let in_alphabet = |c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/';
    let mut alphabet = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '=' {
            // `xx==` or `xxx=`: the second `=` of a two-character unit must follow at once.
            match alphabet.len() % 4 {
                2 if chars.next() == Some('=') => {}
                3 => {}
                _ => return None,
            }
            // Anything but ignored characters after the padding is an error.
            if chars.any(|c| in_alphabet(c) || c == '=') {
                return None;
            }
            break;
        }
        if in_alphabet(c) {
            alphabet.push(c);
        }
    }
    if alphabet.len() % 4 == 1 {
        return None;
    }
    let lenient = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    lenient.decode(alphabet).ok()
}

/// `KeyPairVerifier.verify`: the private key as PKCS#8 (RSA, RSA-PSS or EC) or PKCS#1 RSA, the public key as a
/// `SubjectPublicKeyInfo` of any algorithm BouncyCastle's key factory decodes (RSA, RSA-PSS, EC, EdDSA, XDH, DSA),
/// and an RS256 signature by the one verified by the other (`KeyPairVerifier.java:49-56`); the messages are the
/// `VerificationException`s Keycloak answers with 400. Only an RSA modulus and exponent pair can verify, whatever
/// the OID of either half (an RSA-PSS key's verifies an RS256 signature of an `rsaEncryption` key): every other
/// public key decodes and then answers `Keys don't match`.
fn verify_key_pair(private_pem: &str, public_pem: &str) -> Result<(), &'static str> {
    let private = pem_to_der(private_pem)
        .and_then(|der| private_rsa_public(&der))
        .ok_or("Failed to decode private key")?;
    let public = pem_to_der(public_pem)
        .and_then(|der| decode_public_key(&der))
        .ok_or("Failed to decode public key")?;
    match (private, public) {
        (Some(private), Some(public)) if private == public => Ok(()),
        _ => Err("Keys don't match"),
    }
}

const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_X448: &[u8] = &[0x2b, 0x65, 0x6f];

/// `PemUtils.decodePrivateKey` (`DerUtils.decodePrivateKey`: RSA, then EC): the RSA public half of the key (`Some`),
/// `None` inside for an EC key, which decodes but cannot sign RS256; the outer `None` when neither factory takes it.
/// BouncyCastle's RSA factory also takes an RSA-PSS PKCS#8 key.
fn private_rsa_public(der: &[u8]) -> Option<Option<rsa::RsaPublicKey>> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    if let Some(key) = crate::crypto::RsaKey::from_stored(&crate::crypto::b64(der)) {
        return Some(Some(key.public()));
    }
    let info = crate::crypto::keystore::ber::parse(der)?.sequence()?;
    let algorithm = info.get(1)?.sequence()?;
    if algorithm.first()?.oid()? == OID_RSA_PSS {
        let octets = info.get(2).and_then(|n| n.octets())?;
        return rsa::RsaPrivateKey::from_pkcs1_der(&octets)
            .ok()
            .map(|k| Some(k.to_public_key()));
    }
    crate::crypto::ec::EcKey::from_pkcs8(der).map(|_| None)
}

/// `PemUtils.decodePublicKey` (`KeyFactory.getInstance("RSA")` of BouncyCastle, which takes the algorithm from the
/// `SubjectPublicKeyInfo`): the RSA public key (`Some`), `None` inside for another algorithm whose key is well
/// formed; the outer `None` for an unknown algorithm or a malformed key.
fn decode_public_key(der: &[u8]) -> Option<Option<rsa::RsaPublicKey>> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    if let Ok(key) = <rsa::RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(der) {
        return Some(Some(key));
    }
    if crate::crypto::ec::from_spki(der).is_some() {
        return Some(None);
    }
    let info = crate::crypto::keystore::ber::parse(der)?.sequence()?;
    let oid = info.first()?.sequence()?.first()?.oid()?;
    let bits = info
        .get(1)
        .filter(|n| n.tag == 0x03 && n.body.first() == Some(&0))?;
    let key = &bits.body[1..];
    match oid {
        OID_RSA_PSS => rsa::RsaPublicKey::from_pkcs1_der(key).ok().map(Some),
        OID_X25519 => (key.len() == 32).then_some(None),
        OID_X448 => (key.len() == 56).then_some(None),
        // BouncyCastle reads `Dss-Parms` (p, q, g) and y as integers and checks nothing else.
        OID_DSA => {
            let params = info.first()?.sequence()?.get(1)?.sequence()?;
            let y = crate::crypto::keystore::ber::parse(key)?;
            (params.len() == 3 && params.iter().chain([&y]).all(|n| n.tag == 0x02)).then_some(None)
        }
        _ => match crate::crypto::eddsa::from_spki(der)? {
            ("Ed25519", x) => (x.len() == 32).then_some(None),
            (_, x) => (x.len() == 57).then_some(None),
        },
    }
}

/// The elements of a Java `Set<String>` in the given order, each once (a set's order is not contract).
static EVENTS_CONFIG_STRINGS: crate::json::Shape =
    crate::json::Shape::List(&crate::json::Shape::Str);

/// `RealmEventsConfigRepresentation` as Jackson binds it (`eventsEnabled` is a primitive `boolean`).
static EVENTS_CONFIG: crate::json::Class = crate::json::Class {
    name: "RealmEventsConfigRepresentation",
    properties: &[
        ("eventsEnabled", crate::json::Shape::Bool),
        ("eventsExpiration", crate::json::Shape::Long),
        ("eventsListeners", EVENTS_CONFIG_STRINGS),
        ("enabledEventTypes", EVENTS_CONFIG_STRINGS),
        ("adminEventsEnabled", crate::json::Shape::Bool),
        ("adminEventsDetailsEnabled", crate::json::Shape::Bool),
    ],
};

/// The `EventListenerProvider` factories (server info's `eventsListener` SPI); none of them is global.
const EVENT_LISTENERS: [&str; 2] = ["jboss-logging", "email"];

/// `PUT /admin/realms/{realm}/events/config` (`RealmAdminResource.updateRealmEventsConfig`,
/// `RealmManager.updateRealmEventsConfig`): `eventsEnabled` (a primitive, false when absent) and `eventsExpiration`
/// (0 when absent) always set, the listener and type sets replaced when given (an unknown listener refuses the whole
/// request), the admin flags when given. The REALM admin event on `events/config` is stored when admin events were on
/// before or are on after (`refreshRealmEventsConfig`), with the representation when details are on after.
pub async fn events_config(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let root = match crate::json::bind(&request.body, &EVENTS_CONFIG) {
        Ok(root) => Some(root),
        Err((crate::json::BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_manage_events()) {
        return r;
    }
    // `rep.isEventsEnabled()` of a JSON `null`.
    let Some(root) = root else {
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.RealmEventsConfigRepresentation.isEventsEnabled()",
            "rep",
        );
    };
    let members = root.members().unwrap_or(&[]);
    // Jackson sets a repeated property again: the last occurrence wins.
    let get = |name: &str| {
        members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .filter(|v| !matches!(v, Json::Null))
    };
    let strings = |name: &str| -> Option<Vec<Option<String>>> {
        match get(name)? {
            Json::Array(items) => Some(items.iter().map(realm_input::json_text).collect()),
            _ => None,
        }
    };
    let events_enabled = get("eventsEnabled")
        .and_then(realm_input::json_bool)
        .unwrap_or(false);
    let expiration = get("eventsExpiration").and_then(realm_input::json_int);
    let listeners = strings("eventsListeners");
    let types = strings("enabledEventTypes");
    let admin_enabled = get("adminEventsEnabled").and_then(realm_input::json_bool);
    let admin_details = get("adminEventsDetailsEnabled").and_then(realm_input::json_bool);

    let before = State::of(target);
    let mut after = before.clone();
    after.column("events_enabled", Value::Bool(events_enabled));
    after.column("events_expiration", Value::from(expiration.unwrap_or(0)));
    if let Some(listeners) = &listeners {
        if listeners.iter().any(|l| {
            l.as_deref().is_none_or(|l| {
                !EVENT_LISTENERS.contains(&l) && !crate::providers::testsuite::known_listener(l)
            })
        }) {
            return super::error(Some(target), 400, r#"{"error":"Unknown event listener"}"#);
        }
        let named: Vec<String> = listeners.iter().flatten().cloned().collect();
        after.events_listeners = distinct(&named);
    }
    if let Some(types) = &types {
        // A null element is not stored (the oracle answers 204 and lists the others).
        let named: Vec<String> = types.iter().flatten().cloned().collect();
        after.enabled_event_types = distinct(&named);
    }
    if let Some(v) = admin_enabled {
        after.column("admin_events_enabled", Value::Bool(v));
    }
    if let Some(v) = admin_details {
        after.column("admin_events_details_enabled", Value::Bool(v));
    }

    // The representation as `JsonSerialization` writes the bound object: declared order, nulls left out.
    let list = |items: &Vec<Option<String>>| -> String {
        let quoted: Vec<String> = items
            .iter()
            .map(|i| {
                i.as_deref()
                    .map_or("null".to_owned(), crate::json::json_string)
            })
            .collect();
        format!("[{}]", quoted.join(","))
    };
    let mut parts = vec![format!(r#""eventsEnabled":{events_enabled}"#)];
    if let Some(e) = expiration {
        parts.push(format!(r#""eventsExpiration":{e}"#));
    }
    if let Some(l) = &listeners {
        parts.push(format!(r#""eventsListeners":{}"#, list(l)));
    }
    if let Some(t) = &types {
        parts.push(format!(r#""enabledEventTypes":{}"#, list(t)));
    }
    if let Some(v) = admin_enabled {
        parts.push(format!(r#""adminEventsEnabled":{v}"#));
    }
    if let Some(v) = admin_details {
        parts.push(format!(r#""adminEventsDetailsEnabled":{v}"#));
    }
    let representation = format!("{{{}}}", parts.join(","));

    let event = AdminEventBuilder::new(target, auth, request)
        .operation(Operation::Update)
        .resource("REALM")
        .resource_path(&["events", "config"])
        .representation(representation)
        .refresh_store(after.column_bool("admin_events_enabled"))
        .refresh_listeners(&after.events_listeners);
    if let Some(r) = event.uri_failure() {
        return r;
    }
    let mut writes = writes(&target.id, &before, &after);
    if let Some(row) = event.success(after.column_bool("admin_events_details_enabled")) {
        writes.push(row);
    }
    commit(
        request,
        target,
        Prepared {
            writes,
            renamed: false,
            store_sync: false,
        },
    )
    .await
}

fn distinct(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for i in items {
        if !out.contains(i) {
            out.push(i.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_found_by_path_as_keycloak_finds_them() {
        let g = |id: &str, name: &str, parent: &str, kind: i64| Group {
            id: id.into(),
            name: name.into(),
            parent: parent.into(),
            kind,
        };
        let groups = [
            g("a", "a", " ", 0),
            g("ab", "b", "a", 0),
            g("slash", "x/y", " ", 0),
            g("z", "z", "slash", 0),
            g("org", "o", " ", 1),
        ];
        assert_eq!(find_group_by_path(&groups, "/a").as_deref(), Some("a"));
        assert_eq!(find_group_by_path(&groups, "a/b/").as_deref(), Some("ab"));
        assert_eq!(find_group_by_path(&groups, "/x/y/z").as_deref(), Some("z"));
        assert_eq!(
            find_group_by_path(&groups, "/x/y").as_deref(),
            Some("slash")
        );
        assert_eq!(find_group_by_path(&groups, "/o"), None);
        assert_eq!(find_group_by_path(&groups, "/b"), None);
        assert_eq!(find_group_by_path(&groups, ""), None);
        assert_eq!(find_group_by_path(&groups, "/a//b"), None);
    }

    #[test]
    fn pem_bodies_decode_as_the_mime_decoder_reads_them() {
        assert_eq!(
            pem_to_der("-----BEGIN X-----\nAAEC\r\n-----END X-----\n").unwrap(),
            [0, 1, 2]
        );
        assert_eq!(pem_to_der(" AA!E\u{e9}C ").unwrap(), [0, 1, 2]);
        assert_eq!(pem_to_der("AAE=").unwrap(), [0, 1]);
        assert_eq!(pem_to_der("AA==").unwrap(), [0]);
        assert_eq!(pem_to_der("AA").unwrap(), [0]);
        assert!(pem_to_der("AAECA").is_none());
        assert!(pem_to_der("AA=").is_none());
        assert!(pem_to_der("AAE=AA").is_none());
        assert_eq!(pem_to_der("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn key_pairs_are_verified_as_keycloak_verifies_them() {
        use rsa::pkcs8::EncodePublicKey;
        let k1 = crate::crypto::RsaKey::generate(1024).unwrap();
        let k2 = crate::crypto::RsaKey::generate(1024).unwrap();
        let private = k1.stored_private_key();
        let public = |k: &crate::crypto::RsaKey| {
            crate::crypto::b64(k.public().to_public_key_der().unwrap().as_bytes())
        };
        assert_eq!(verify_key_pair(&private, &public(&k1)), Ok(()));
        assert_eq!(
            verify_key_pair(&private, &public(&k2)),
            Err("Keys don't match")
        );
        assert_eq!(
            verify_key_pair("garbage", &public(&k1)),
            Err("Failed to decode private key")
        );
        assert_eq!(
            verify_key_pair(&private, ""),
            Err("Failed to decode public key")
        );
    }

    /// `KeyPairVerifierTest` (`core/src/test/java/org/keycloak/KeyPairVerifierTest.java:70-155`): the 1024-bit pair
    /// verifies and does not verify against the 2048-bit public key. The other algorithms (Keycloak 26.5.3's answers,
    /// scenario `admin_realm_update_key_pairs`): any well-formed `SubjectPublicKeyInfo` decodes and never matches.
    #[test]
    fn upstream_key_pair_verifier_cases() {
        const PRIVATE_1024: &str = "MIICXAIBAAKBgQCrVrCuTtArbgaZzL1hvh0xtL5mc7o0NqPVnYXkLvgcwiC3BjLGw1tGEGoJaXDuSaRllobm53JBhjx33UNv+5z/UMG4kytBWxheNVKnL6GgqlNabMaFfPLPCF8kAgKnsi79NMo+n6KnSY8YeUmec/p2vjO2NjsSAVcWEQMVhJ31LwIDAQABAoGAfmO8gVhyBxdqlxmIuglbz8bcjQbhXJLR2EoS8ngTXmN1bo2L90M0mUKSdc7qF10LgETBzqL8jYlQIbt+e6TH8fcEpKCjUlyq0Mf/vVbfZSNaVycY13nTzo27iPyWQHK5NLuJzn1xvxxrUeXI6A2WFpGEBLbHjwpx5WQG9A+2scECQQDvdn9NE75HPTVPxBqsEd2z10TKkl9CZxu10Qby3iQQmWLEJ9LNmy3acvKrE3gMiYNWb6xHPKiIqOR1as7L24aTAkEAtyvQOlCvr5kAjVqrEKXalj0Tzewjweuxc0pskvArTI2Oo070h65GpoIKLc9jf+UA69cRtquwP93aZKtW06U8dQJAF2Y44ks/mK5+eyDqik3koCI08qaC8HYq2wVl7G2QkJ6sbAaILtcvD92ToOvyGyeE0flvmDZxMYlvaZnaQ0lcSQJBAKZU6umJi3/xeEbkJqMfeLclD27XGEFoPeNrmdx0q10Azp4NfJAY+Z8KRyQCR2BEG+oNitBOZ+YXF9KCpH3cdmECQHEigJhYg+ykOvr1aiZUMFT72HU0jnmQe2FVekuG+LJUt2Tm7GtMjTFoGpf0JwrVuZN39fOYAlo+nTixgeW7X8Y=";
        const PUBLIC_1024: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCrVrCuTtArbgaZzL1hvh0xtL5mc7o0NqPVnYXkLvgcwiC3BjLGw1tGEGoJaXDuSaRllobm53JBhjx33UNv+5z/UMG4kytBWxheNVKnL6GgqlNabMaFfPLPCF8kAgKnsi79NMo+n6KnSY8YeUmec/p2vjO2NjsSAVcWEQMVhJ31LwIDAQAB";
        const PUBLIC_2048: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4V3MpOnuKsdBbR1UzNjK9o5meEMQ4s5Vpykhv1DpqTilKOiEH7VQ/XtjNxw0yjnFBilCnpK6yN9mDEHbBEzaRjtdrgVhkIejiaXFBP5MBhUQ5l9u8E3IZC3E8pwDjVF0Z9u0R4lGeUg2k6O+NKumqIvxoLCTuG0zf53bctGsRd57LuFipgCkNyxvscOhulsbEMYrLwlb5bMGgx9v+RCnwvunNEb7RK+5pzP+iH1MRejRsX+U7h9zHRn2gQhIl7SzG9GXebuPWr4KKwfMHWy0PEuQrsfWRXm9/dTEavbfNkv5E53zWXjWyf93ezkVhBX0YoXmf6UO7PAlvsrjno3TuwIDAQAB";
        assert_eq!(verify_key_pair(PRIVATE_1024, PUBLIC_1024), Ok(()));
        assert_eq!(
            verify_key_pair(PRIVATE_1024, PUBLIC_2048),
            Err("Keys don't match")
        );
        // Ed25519, Ed448, X25519, X448, DSA and EC public keys.
        for key in [
            "MCowBQYDK2VwAyEANf5GkqbkTm8Z0tX88jLAbFE4NQiVqdnTTMW5zYxIUxo=",
            "MEMwBQYDK2VxAzoAP1YFLPbeaMatl5FMfsBFRo9KJ5XZFl/CrDQIFP5O+Qp+8ffZhLqh0vKhw/iHJQH7Ifk5Z1WCMX+A",
            "MCowBQYDK2VuAyEAioKqqtWVWKi3FdXeaxbBlmayYNO57cWIx8aZ9y2oqSo=",
            "MEIwBQYDK2VvAzkA3ahVg7b8lwxROCn8WEs/WVxfQ5DxcgKju3mD8MCZUaLViI0YVdO0ID2+ZX42qioXtVcIuXuMlX8=",
            "MIIBvjCCATMGByqGSM44BAEwggEmAoGBAOQ1TaQ4Sp/poEh8bkDkxpjiYPIKOD+O1TO7ObnFBs5M46m3J6lWO7ig94Unvt66Y3RfKPaIGPZgfzE5uOW+XAv+lmaWnNeFhldZmej736VihuevsMdvyHev9WSSd8w29gy4jDNtJuxSW0oVHSaD2v96D1IFHolNLSlPGv4xe8PpAh0Amfyt0e0EWuRZipoH6Gxkd6Y7NlXdRHcbgtZCkwKBgCWohRiSV+jyU44eumEY4S5E8VRO9+nqucvEM6ogGMz8YxZIlSXSlcKDo/cEQVIU0VefQr+vDxpEi2z0WZoJ8IwdiVUfltVxajT9pLQT3W2NYxshsusRTiY6Z/B6GsZfnurqt7xH2x0VUqx9Xt2Rg0gEClVBF7VBZCNepfCogEF/A4GEAAKBgAJINOQ3EMg3OYUkElejQa7D1QZWEzWBUtbpkSw/h4cA6MiThQVl5hvAnvoys6x3FvwpxBQXgTHQLvl8Octy4f7mCuiDsBKPQYtD8IIPDwzcU8s8KELNb3NSx4KZMVT1VklhrjNm0zW4wzQuXCzMY2W9pHfUTZPBbnDhbRE9qnyA",
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEShXtyXxJnVgEOjK2kFc5BFMXBEoxM0FYh8L8TAvsGUueY2NR8H+Vk9FWV/cOSLo5iPMILukJEyvKLvY7hvfhMQ==",
        ] {
            assert_eq!(
                verify_key_pair(PRIVATE_1024, key),
                Err("Keys don't match"),
                "{key}"
            );
        }
        // An Ed25519 key one byte short: not decoded.
        assert_eq!(
            verify_key_pair(
                PRIVATE_1024,
                "MCkwBQYDK2VwAyAANf5GkqbkTm8Z0tX88jLAbFE4NQiVqdnTTMW5zYxIUw=="
            ),
            Err("Failed to decode public key")
        );
        // An Ed25519 private key is taken by neither the RSA nor the EC factory.
        assert_eq!(
            verify_key_pair(
                "MC4CAQAwBQYDK2VwBCIEILRMCeQs7SUW0VzEcaymtsZEFh9YKO7JRSj1ERY3AjT+",
                PUBLIC_1024
            ),
            Err("Failed to decode private key")
        );
    }

    fn master() -> Realm {
        let tables = realm::seed::master_realm(None, &HashMap::new()).unwrap();
        Realm::from_tables(&tables, "master").unwrap()
    }

    fn updated(body: &str) -> Result<State, Failure> {
        let target = master();
        let rep = realm_input::bind(body.as_bytes()).unwrap();
        let mut state = State::of(&target);
        apply(&rep, &target, &mut state).map(|()| state)
    }

    #[test]
    fn scalars_land_in_columns_and_attributes_with_the_adapters_side_effects() {
        let s = updated(
            r#"{"accessTokenLifespan":"120","registrationEmailAsUsername":true,"duplicateEmailsAllowed":false,"displayName":"X","failureFactor":5}"#,
        )
        .unwrap();
        assert_eq!(s.columns["access_token_lifespan"], 120);
        assert_eq!(s.columns["reg_email_as_username"], true);
        assert_eq!(s.columns["duplicate_emails_allowed"], false);
        assert_eq!(s.attribute("displayName"), Some("X"));
        assert_eq!(s.attribute("failureFactor"), Some("5"));
        let s = updated(r#"{"duplicateEmailsAllowed":true}"#).unwrap();
        assert_eq!(s.columns["login_with_email_allowed"], false);
    }

    #[test]
    fn errors_come_in_update_order_with_keycloaks_messages() {
        assert_eq!(
            updated(r#"{"failureFactor":-1,"sslRequired":"bogus"}"#).unwrap_err(),
            Failure::BadRequest("Failure factor may not be a negative value".into())
        );
        assert!(matches!(
            updated(r#"{"sslRequired":"bogus"}"#),
            Err(Failure::Failed(_))
        ));
        assert!(matches!(
            updated(r#"{"browserFlow":"nope"}"#),
            Err(Failure::Failed(_))
        ));
        assert!(matches!(
            updated(r#"{"requiredCredentials":["nope"]}"#),
            Err(Failure::Failed(_))
        ));
        assert_eq!(
            updated(r#"{"realm":" "}"#).unwrap_err(),
            Failure::BadRequest("Realm name cannot be empty".into())
        );
        assert_eq!(
            updated(r#"{"clientSessionIdleTimeout":999999}"#).unwrap_err(),
            Failure::BadRequest(
                "Client Session Idle Timeout cannot be greater than Realm SSO Idle Timeout.".into()
            )
        );
        assert!(matches!(
            updated(r#"{"attributes":{"cibaExpiresIn":"x"}}"#),
            Err(Failure::Failed(_))
        ));
    }

    #[test]
    fn the_attributes_map_replaces_plain_attributes_and_ciba_defaults_return() {
        let s = updated(r#"{"attributes":{"custom":"1","nulled":null}}"#).unwrap();
        assert_eq!(s.attribute("custom"), Some("1"));
        assert!(
            s.attributes
                .iter()
                .any(|(k, v)| k == "nulled" && v.is_none())
        );
        // Fields stored as attributes survive; the CIBA, PAR and device settings are written back with defaults.
        assert_eq!(s.attribute("bruteForceProtected"), Some("false"));
        assert_eq!(s.attribute("cibaExpiresIn"), Some("120"));
        assert_eq!(s.attribute("parRequestUriLifespan"), Some("60"));
        assert_eq!(s.attribute("oauth2DeviceCodeLifespan"), Some("600"));
        assert!(s.attribute("realmReusableOtpCode").is_none());
    }

    #[test]
    fn a_get_representation_put_back_changes_nothing_but_the_always_written_settings() {
        let target = master();
        let rep = realm_input::bind(rep::full(&target).as_bytes()).unwrap();
        let before = State::of(&target);
        let mut after = before.clone();
        apply(&rep, &target, &mut after).unwrap();
        let w = writes(&target.id, &before, &after);
        let tables: Vec<&str> = w
            .iter()
            .map(|w| match w {
                Write::Insert { table, .. }
                | Write::Update { table, .. }
                | Write::Delete { table, .. } => *table,
                Write::DeleteIn { table, .. } => *table,
            })
            .collect();
        assert!(tables.iter().all(|t| *t == "realm_attribute"), "{w:?}");
    }

    #[test]
    fn password_policies_parse_and_print_as_keycloak_does() {
        assert_eq!(password_policy("length").unwrap(), Some("length".into()));
        assert_eq!(
            password_policy(" length(8)  and digits(2) ").unwrap(),
            Some("length(8) and digits(2)".into())
        );
        assert_eq!(password_policy("").unwrap(), None);
        assert_eq!(
            password_policy("length()").unwrap_err(),
            Failure::BadRequest("Invalid config for length: Not a valid number".into())
        );
        assert_eq!(
            password_policy("length( 9 )").unwrap_err(),
            Failure::BadRequest("Invalid config for length: Not a valid number".into())
        );
        assert_eq!(
            password_policy("bogus(1)").unwrap_err(),
            Failure::BadRequest("Password policy not found".into())
        );
        assert_eq!(
            password_policy("notUsername(x)").unwrap(),
            Some("notUsername(x)".into())
        );
        assert_eq!(
            password_policy("length(8)and digits").unwrap_err(),
            Failure::BadRequest("Invalid config for length: Not a valid number".into())
        );
        assert!(matches!(
            password_policy("forceExpiredPasswordChange(x)"),
            Err(Failure::Failed(_))
        ));
    }
}
