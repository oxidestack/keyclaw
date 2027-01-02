//! Authentication context class references as Keycloak 26.5.3 resolves them: `AcrUtils` (the `acr_values` and `claims`
//! parameters, the client's default and minimum ACR, the client's then the realm's `acr.loa.map`) and
//! `AcrProtocolMapper.getAcr` (the level reached, `0` for an SSO authentication, mapped back to an ACR).

use serde_json::Value;
use std::collections::HashMap;

use crate::realm::Realm;
use crate::realm::model::Client;

/// `Constants.NO_LOA`.
pub const NO_LOA: i64 = -1;
/// `Constants.MINIMUM_LOA`.
pub const MINIMUM_LOA: i64 = 0;
/// `Constants.LEVEL_OF_AUTHENTICATION`: the client session's (and authentication session's) level note.
pub const LEVEL_OF_AUTHENTICATION: &str = "level-of-authentication";
/// `Constants.REQUESTED_AUTHENTICATION_FLOW` and `AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION`, the auth notes the
/// `auth-flow-enforcer` client policy executor sets.
pub const REQUESTED_AUTHENTICATION_FLOW: &str = "requested-authentication-flow";
pub const AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION: &str =
    "authentication-flow-level-of-authentication";
/// `Constants.REQUESTED_LEVEL_OF_AUTHENTICATION`.
pub const REQUESTED_LEVEL_OF_AUTHENTICATION: &str = "requested-level-of-authentication";
/// `Constants.FORCE_LEVEL_OF_AUTHENTICATION`.
pub const FORCE_LEVEL_OF_AUTHENTICATION: &str = "force-level-of-authentication";
/// `AuthenticationManager.SSO_AUTH`: the client session of a login by the identity cookie alone.
pub const SSO_AUTH: &str = "SSO_AUTH";

/// The user of a single sign-on is not the flow's (`USER_CONFLICT`).
#[derive(Debug, PartialEq, Eq)]
pub struct UserConflict;

/// `AuthenticatorUtil.isSSOAuthentication` of the authentication session: its `SSO_AUTH` auth note names the user the
/// identity cookie authenticated, who has to be the flow's (`user_id`), as Keycloak 26.8.4 checks it.
pub fn sso_authentication(note: Option<&str>, user_id: &str) -> Result<bool, UserConflict> {
    match note.map(str::trim).filter(|n| !n.is_empty()) {
        None => Ok(false),
        Some(id) if id == user_id => Ok(true),
        Some(_) => Err(UserConflict),
    }
}

/// An `acr.loa.map` in its JSON order (Jackson reads a `Map` into a `LinkedHashMap`, and `mapLoaToAcr` keeps the first
/// of equal levels).
pub type LoaMap = Vec<(String, i64)>;

/// `getAcrLoaMap(client)`: the client's map, else the realm's; an unreadable map is empty.
pub fn loa_map(client: &Client, realm: &Realm) -> LoaMap {
    let client_map = parse_loa_map(client.attribute("acr.loa.map"));
    if client_map.is_empty() {
        parse_loa_map(realm.attribute("acr.loa.map"))
    } else {
        client_map
    }
}

/// `JsonSerialization.readValue(map, Map<String, Integer>)`: integers, or strings Jackson coerces to one; anything
/// else makes the whole map unreadable (empty). The entries keep the text's key order (`LinkedHashMap`).
fn parse_loa_map(text: Option<&str>) -> LoaMap {
    let Some(text) = text.filter(|t| !t.is_empty()) else {
        return LoaMap::new();
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return LoaMap::new();
    };
    let mut out: Vec<(usize, String, i64)> = Vec::new();
    for (key, value) in &map {
        let level = match value {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        };
        let Some(level) = level else {
            return LoaMap::new();
        };
        out.push((key_position(text, key), key.clone(), level));
    }
    out.sort_by_key(|(position, _, _)| *position);
    out.into_iter().map(|(_, k, v)| (k, v)).collect()
}

/// Where `key` first appears as an object member name in `text` (its JSON string followed by `:`).
fn key_position(text: &str, key: &str) -> usize {
    let quoted = Value::String(key.to_owned()).to_string();
    let mut from = 0;
    while let Some(found) = text[from..].find(&quoted) {
        let at = from + found;
        let rest = text[at + quoted.len()..].trim_start();
        if rest.starts_with(':') {
            return at;
        }
        from = at + quoted.len();
    }
    usize::MAX
}

/// The `acr` claim request of the `claims` parameter's `id_token` member (`ClaimsRepresentation.getClaimValue`).
fn acr_claim(claims: &str) -> Option<(bool, Vec<String>)> {
    let parsed: Value = serde_json::from_str(claims).ok()?;
    let acr = parsed.get("id_token")?.get("acr")?.as_object()?;
    let essential = acr
        .get("essential")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let values = match (acr.get("values"), acr.get("value")) {
        (Some(Value::Array(values)), _) => values
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        (_, Some(Value::String(v))) => vec![v.clone()],
        _ => Vec::new(),
    };
    Some((essential, values))
}

/// `getAcrValues(claimsParam, acrValuesParam, essential)`.
fn requested(claims: Option<&str>, acr_values: Option<&str>, essential: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(param) = acr_values.filter(|_| !essential) {
        out.extend(param.split(' ').map(str::to_owned));
    }
    if let Some((is_essential, values)) = claims.and_then(acr_claim)
        && (!essential || is_essential)
    {
        out.extend(values);
    }
    out
}

/// `getRequiredAcrValues`: the essential `acr` values of the `claims` parameter.
pub fn required_values(claims: Option<&str>) -> Vec<String> {
    requested(claims, None, true)
}

/// `getAcrValues(claims, acrValues, client)`: the requested values, else the client's `default.acr.values`, with the
/// client's minimum enforced.
pub fn values(
    claims: Option<&str>,
    acr_values: Option<&str>,
    client: &Client,
    realm: &Realm,
) -> Vec<String> {
    let mut values = requested(claims, acr_values, false);
    if values.is_empty() {
        values = client
            .attribute("default.acr.values")
            .filter(|v| !v.is_empty())
            .map(|v| v.split("##").map(str::to_owned).collect())
            .unwrap_or_default();
    }
    enforce_minimum(values, client, realm)
}

/// `enforceMinimumAcr`: values below the client's `minimum.acr.value` (or unmapped) dropped, the minimum when none is
/// left. `getLoaForAcr` maps an ACR missing from the map to the realm browser flow's level of the same text
/// ([`browser_flow_levels`], read once and only when the map misses).
pub fn enforce_minimum(values: Vec<String>, client: &Client, realm: &Realm) -> Vec<String> {
    let Some(minimum) = client
        .attribute("minimum.acr.value")
        .filter(|v| !v.is_empty())
    else {
        return values;
    };
    let map = loa_map(client, realm);
    let levels = std::cell::OnceCell::new();
    let loa_for = |acr: &str| {
        map.iter()
            .find(|(k, _)| k == acr)
            .map(|(_, v)| *v)
            .or_else(|| {
                levels
                    .get_or_init(|| browser_flow_levels_blocking(realm))
                    .iter()
                    .find(|l: &&i64| l.to_string() == acr)
                    .copied()
            })
    };
    let Some(minimum_loa) = loa_for(minimum) else {
        warn(&format!(
            "ACR '{minimum}' can not be mapped to a LoA value."
        ));
        return values;
    };
    let mut kept: Vec<String> = values
        .into_iter()
        .filter(|acr| match loa_for(acr) {
            None => {
                warn(&format!("ACR '{acr}' can not be mapped to a LoA value."));
                false
            }
            Some(loa) => loa >= minimum_loa,
        })
        .collect();
    if kept.is_empty() {
        kept.push(minimum.to_owned());
    }
    kept
}

/// `getAcrLoaMap(realm)`: the realm's `acr.loa.map`, in its JSON order; an unreadable map is empty.
pub fn realm_loa_map(realm: &Realm) -> LoaMap {
    parse_loa_map(realm.attribute("acr.loa.map"))
}

/// `LoAUtil.getLoAConfiguredInRealmBrowserFlow`: `0` (the SSO cookie's level), then the levels of the browser flow's
/// LoA conditions; `0`, `1` without any. The levels come from a Java `HashMap<Integer, Integer>`'s key set, whose
/// order for the small non-negative levels flows use is ascending.
pub async fn browser_flow_levels(realm: &Realm) -> Result<Vec<i64>, String> {
    let flow = crate::oidc::browser::browser_flow(realm).await?;
    let configs = crate::oidc::browser::execution_configs(realm).await?;
    Ok(levels_of(&flow_max_ages(&flow, &configs)))
}

fn levels_of(max_ages: &HashMap<i64, i64>) -> Vec<i64> {
    if max_ages.is_empty() {
        return vec![MINIMUM_LOA, 1];
    }
    let mut levels: Vec<i64> = max_ages.keys().copied().collect();
    levels.sort_unstable();
    levels.insert(0, MINIMUM_LOA);
    levels
}

/// [`browser_flow_levels`] from synchronous code: blocks the worker (`block_in_place`) on the multi-thread runtime;
/// without one, or when the store fails, the answer without LoA conditions (`0`, `1`).
pub fn browser_flow_levels_blocking(realm: &Realm) -> Vec<i64> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| h.block_on(browser_flow_levels(realm)))
                .unwrap_or_else(|_| levels_of(&HashMap::new()))
        }
        _ => levels_of(&HashMap::new()),
    }
}

/// `AcrUtils`' `LOGGER.warnf`.
fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.oidc.utils.AcrUtils",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `mapLoaToAcr`: the requested value of the highest level not above `loa`.
pub fn map_loa_to_acr<'a>(
    loa: i64,
    map: &LoaMap,
    values: impl IntoIterator<Item = &'a String>,
) -> Option<String> {
    if map.is_empty() {
        return None;
    }
    let mut acr = None;
    let mut max = -1;
    for value in values {
        let mapped = map
            .iter()
            .find(|(k, _)| k == value)
            .map(|(_, v)| *v)
            .or_else(|| value.parse::<i64>().ok());
        if let Some(mapped) = mapped
            && mapped > max
            && loa >= mapped
        {
            acr = Some(value.clone());
            max = mapped;
        }
    }
    acr
}

/// `AcrProtocolMapper.getAcr` from the client session's notes.
pub fn of_client_session(
    notes: &HashMap<String, String>,
    client: &Client,
    realm: &Realm,
) -> String {
    let mut loa = notes
        .get(LEVEL_OF_AUTHENTICATION)
        .and_then(|n| n.parse().ok())
        .unwrap_or(NO_LOA);
    if loa < MINIMUM_LOA {
        let sso = notes
            .get(SSO_AUTH)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        loa = if sso { 0 } else { 1 };
    }
    let map = loa_map(client, realm);
    let claims = notes.get("claims").map(String::as_str);
    map_loa_to_acr(loa, &map, &required_values(claims))
        .or_else(|| {
            let requested = values(
                claims,
                notes.get("acr_values").map(String::as_str),
                client,
                realm,
            );
            map_loa_to_acr(loa, &map, &requested)
        })
        .or_else(|| map_loa_to_acr(loa, &map, map.iter().map(|(k, _)| k)))
        .unwrap_or_else(|| loa.to_string())
}

// ---------------------------------------------------------------------------------------------------------------
// Step-up: `AcrStore`, `LoAUtil` and `ConditionalLoaAuthenticator`
// ---------------------------------------------------------------------------------------------------------------

/// `Constants.LOA_MAP`: the levels authenticated in the user session and when (an auth note, then a user session note).
pub const LOA_MAP: &str = "loa-map";
/// `AuthenticationManager.FORCED_REAUTHENTICATION`: the auth note of a re-authentication (`prompt=login`, `max_age`).
pub const FORCED_REAUTHENTICATION: &str = "FORCED_REAUTHENTICATION";
/// `ConditionalLoaAuthenticatorFactory.PROVIDER_ID`.
pub const LOA_CONDITION: &str = "conditional-level-of-authentication";
/// `ConditionalLoaAuthenticator.LEVEL`, `MAX_AGE`, `STORE_IN_USER_SESSION` and `DEFAULT_MAX_AGE`.
const LEVEL: &str = "loa-condition-level";
const MAX_AGE: &str = "loa-max-age";
const STORE_IN_USER_SESSION: &str = "loa-store-in-user-session";
const DEFAULT_MAX_AGE: i64 = 36000;

/// The tab-state note with the sub-flows whose `onParentFlowSuccess` callbacks ran (Keycloak's execution status
/// `SUCCESS` of a sub-flow, after which `isProcessed` skips it); no auth note name starts with a NUL.
const LOA_FLOWS_DONE: &str = "\u{0}loa-flows-succeeded";
/// The `loa-map` `onTopFlowSuccess` sets as a user session note (`setUserSessionNote`), under the tab state's prefix
/// for those (`broker::user_session_notes` hands them to the user session).
const USER_SESSION_LOA_MAP: &str = "\u{0}user-session-note:loa-map";

/// `LoAUtil.getLevelFromLoaConditionConfiguration`: the condition's level, `None` when it is not a number.
pub fn condition_level(config: Option<&HashMap<String, String>>) -> Option<i64> {
    config?.get(LEVEL)?.trim().parse().ok()
}

/// `LoAUtil.getMaxAgeFromLoaConditionConfiguration`: the condition's max age, else Keycloak 17's
/// `loa-store-in-user-session` (`true`: 10 hours, else 0), else 0.
pub fn condition_max_age(config: Option<&HashMap<String, String>>) -> i64 {
    let Some(config) = config else {
        return 0;
    };
    if let Some(max_age) = config.get(MAX_AGE).and_then(|m| m.trim().parse().ok()) {
        return max_age;
    }
    match config.get(STORE_IN_USER_SESSION) {
        Some(store) if store.eq_ignore_ascii_case("true") => DEFAULT_MAX_AGE,
        _ => 0,
    }
}

/// `LoAUtil.getLoaMaxAgesConfiguredInRealmFlow`: the level and max age of every LoA condition in the flow, sub-flows
/// included (disabled ones too: `AuthenticatorUtil.getExecutionsByType`), the last condition of a level winning.
pub fn flow_max_ages(
    flow: &[crate::realm::model::Execution],
    configs: &HashMap<String, HashMap<String, String>>,
) -> HashMap<i64, i64> {
    let mut out = HashMap::new();
    fn visit(
        flow: &[crate::realm::model::Execution],
        configs: &HashMap<String, HashMap<String, String>>,
        out: &mut HashMap<i64, i64>,
    ) {
        for e in flow {
            if e.authenticator.as_deref() == Some(LOA_CONDITION) {
                let config = configs.get(&e.id);
                if let Some(level) = condition_level(config) {
                    out.insert(level, condition_max_age(config));
                }
            } else {
                visit(&e.children, configs, out);
            }
        }
    }
    visit(flow, configs, &mut out);
    out
}

/// `AuthenticatorFactory.getReferenceCategory` of the authenticators whose category is a credential provider's type
/// (`AuthenticatorUtil.getCredentialProviders`: password, otp, webauthn, webauthn-passwordless, recovery-authn-codes).
fn credential_category(authenticator: &str) -> Option<&'static str> {
    Some(match authenticator {
        "auth-username-password-form" | "auth-username-form" | "auth-password-form" => "password",
        "auth-otp-form" | "auth-conditional-otp-form" => "otp",
        "webauthn-authenticator" => "webauthn",
        "webauthn-authenticator-passwordless" => "webauthn-passwordless",
        "auth-recovery-authn-code-form" => "recovery-authn-codes",
        _ => return None,
    })
}

/// `LoAUtil.getCredentialTypesToLoAMap`: each credential type the flow's authenticators use, to the level of the LoA
/// condition before it on the way through the flow (`NO_LOA` before any; a sub-flow's conditions end with it; disabled
/// executions too; a later execution of a type wins).
pub fn credential_types_to_loa(
    flow: &[crate::realm::model::Execution],
    configs: &HashMap<String, HashMap<String, String>>,
) -> HashMap<String, i64> {
    fn fill(
        flow: &[crate::realm::model::Execution],
        configs: &HashMap<String, HashMap<String, String>>,
        current: &mut i64,
        out: &mut HashMap<String, i64>,
    ) {
        for e in flow {
            match e.authenticator.as_deref() {
                None => {
                    let when_executed = *current;
                    fill(&e.children, configs, current, out);
                    *current = when_executed;
                }
                Some(LOA_CONDITION) => {
                    if let Some(level) = condition_level(configs.get(&e.id)) {
                        *current = level;
                    }
                }
                Some(authenticator) => {
                    if let Some(category) = credential_category(authenticator) {
                        out.insert(category.to_owned(), *current);
                    }
                }
            }
        }
    }
    let mut out = HashMap::new();
    let mut current = NO_LOA;
    fill(flow, configs, &mut current, &mut out);
    out
}

/// `CredentialAction.getCredentialType` of the required action `action` (`kc_action`) for `user`: the registrators'
/// fixed types; `delete_credential`'s from its parameter, a credential id of the user (else an id ending in `-id`
/// names the type before it).
fn kc_action_credential_type(
    action: &str,
    parameter: Option<&str>,
    user: &crate::users::User,
) -> Option<String> {
    Some(match action {
        "CONFIGURE_TOTP" => "otp".to_owned(),
        "webauthn-register" => "webauthn".to_owned(),
        "webauthn-register-passwordless" => "webauthn-passwordless".to_owned(),
        "CONFIGURE_RECOVERY_AUTHN_CODES" => "recovery-authn-codes".to_owned(),
        "delete_credential" => {
            let id = parameter?;
            match user.credentials.iter().find(|c| c.id == id) {
                Some(c) => c.kind.clone(),
                None => id.strip_suffix("-id")?.to_owned(),
            }
        }
        _ => return None,
    })
}

/// `AcrStore.getRequestedLevelOfAuthenticationByKcAction`: for the authenticated `user` and the tab's `kc_action`, the
/// level of the action's credential type in the flow (`credential_types_to_loa`), lowered to the highest level the
/// user has a stored credential for (`getHighestLevelAvailableForUser`; a level without credential types needs none);
/// `NO_LOA` otherwise.
pub fn kc_action_level(
    tab: &crate::oidc::auth_session::AuthSession,
    user: &crate::users::User,
    flow: &[crate::realm::model::Execution],
    configs: &HashMap<String, HashMap<String, String>>,
) -> i64 {
    use crate::oidc::login_actions::required_actions::{KC_ACTION, KC_ACTION_PARAMETER};
    let Some(action) = tab.note(KC_ACTION) else {
        return NO_LOA;
    };
    let Some(kind) = kc_action_credential_type(action, tab.note(KC_ACTION_PARAMETER), user) else {
        return NO_LOA;
    };
    let types = credential_types_to_loa(flow, configs);
    let Some(&level) = types.get(&kind) else {
        return NO_LOA;
    };
    highest_level_available(user, &types, level)
}

/// `AcrStore.getHighestLevelAvailableForUser`.
fn highest_level_available(
    user: &crate::users::User,
    types: &HashMap<String, i64>,
    level: i64,
) -> i64 {
    let mut level = level;
    while level > NO_LOA {
        let at_level: Vec<&str> = types
            .iter()
            .filter(|(_, l)| **l == level)
            .map(|(t, _)| t.as_str())
            .collect();
        if at_level.is_empty()
            || user
                .credentials
                .iter()
                .any(|c| at_level.contains(&c.kind.as_str()))
        {
            return level;
        }
        level -= 1;
    }
    level
}

/// `AcrStore`: the step-up state of one authentication session. `level` and `map` are its auth notes
/// `level-of-authentication` and `loa-map` (level to the time it was authenticated); `requested` and `forced` come
/// from the client notes the authorization endpoint set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcrStore {
    pub level: Option<i64>,
    pub map: Option<std::collections::BTreeMap<i64, i64>>,
    pub forced_reauthentication: bool,
    pub requested: i64,
    /// `getRequestedLevelOfAuthenticationByKcAction` for the authentication's user ([`kc_action_level`]); `None`
    /// without a user (`NO_LOA`).
    pub kc_action: Option<i64>,
    pub forced: bool,
    pub now: i64,
    flows_done: Vec<String>,
    user_session_map: Option<String>,
}

impl AcrStore {
    /// The store of the tab: its auth notes (kept in the tab's state) and client notes, at `now`.
    pub fn load(
        state: &crate::oidc::login_actions::required_actions::TabState,
        tab: &crate::oidc::auth_session::AuthSession,
        now: i64,
    ) -> AcrStore {
        AcrStore {
            level: state
                .note(LEVEL_OF_AUTHENTICATION)
                .and_then(|l| l.parse().ok()),
            map: state.note(LOA_MAP).map(parse_levels),
            forced_reauthentication: state.note(FORCED_REAUTHENTICATION) == Some("true"),
            requested: tab
                .note(REQUESTED_LEVEL_OF_AUTHENTICATION)
                .and_then(|l| l.parse().ok())
                .unwrap_or(NO_LOA),
            kc_action: None,
            forced: tab
                .note(FORCE_LEVEL_OF_AUTHENTICATION)
                .is_some_and(|f| f.eq_ignore_ascii_case("true")),
            now,
            flows_done: state
                .note(LOA_FLOWS_DONE)
                .filter(|s| !s.is_empty())
                .map(|s| s.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            user_session_map: state.note(USER_SESSION_LOA_MAP).map(str::to_owned),
        }
    }

    /// Writes the auth notes back into the tab's state (only the ones that are set).
    pub fn save(&self, state: &mut crate::oidc::login_actions::required_actions::TabState) {
        if let Some(level) = self.level {
            state.set_note(LEVEL_OF_AUTHENTICATION, &level.to_string());
        }
        match &self.map {
            Some(map) => state.set_note(LOA_MAP, &write_levels(map)),
            None => state.remove_note(LOA_MAP),
        }
        if self.forced_reauthentication {
            state.set_note(FORCED_REAUTHENTICATION, "true");
        }
        if !self.flows_done.is_empty() {
            state.set_note(LOA_FLOWS_DONE, &self.flows_done.join(","));
        }
        if let Some(map) = &self.user_session_map {
            state.set_note(USER_SESSION_LOA_MAP, map);
        }
    }

    /// `CookieAuthenticator`: `authSession.setAuthNote(LOA_MAP, userSession.getNote(LOA_MAP))`.
    pub fn set_map_from_user_session(&mut self, note: Option<&str>) {
        self.map = note.map(parse_levels);
    }

    /// `getRequestedLevelOfAuthentication`: the higher of the level the client requested and the one `kc_action` does.
    pub fn requested_level(&self) -> i64 {
        self.requested.max(self.kc_action.unwrap_or(NO_LOA))
    }

    /// `getLevelOfAuthenticationFromCurrentAuthentication`.
    pub fn current(&self) -> i64 {
        self.level.unwrap_or(NO_LOA)
    }

    /// `setLevelAuthenticatedToCurrentRequest`.
    pub fn set_current(&mut self, level: i64) {
        self.level = Some(level);
    }

    /// `setLevelAuthenticated`: the level for this authentication and, at `now`, in the map.
    pub fn set_authenticated(&mut self, level: i64) {
        self.set_current(level);
        self.map
            .get_or_insert_with(Default::default)
            .insert(level, self.now);
    }

    /// `isLevelAuthenticatedInPreviousAuth`: the level is in the map and younger than `max_age` (never on a forced
    /// re-authentication).
    pub fn previously_authenticated(&self, level: i64, max_age: i64) -> bool {
        if self.forced_reauthentication {
            return false;
        }
        self.map
            .as_ref()
            .and_then(|m| m.get(&level))
            .is_some_and(|time| time + max_age >= self.now)
    }

    /// `getHighestAuthenticatedLevelFromPreviousAuthentication`: no map, no level; else `0` at least, and each level
    /// in ascending order while it is valid by its condition's max age (`max_ages`; a level without a condition has
    /// max age 0).
    pub fn highest_previous(&self, max_ages: &HashMap<i64, i64>) -> i64 {
        let Some(map) = self.map.as_ref().filter(|m| !m.is_empty()) else {
            return NO_LOA;
        };
        let mut max = MINIMUM_LOA;
        for (level, time) in map {
            let max_age = max_ages.get(level).copied().unwrap_or(0);
            if self.now <= time + max_age {
                max = *level;
            } else {
                break;
            }
        }
        max
    }

    /// `ConditionalLoaAuthenticator.matchCondition` of a condition of `configured` level (`MINIMUM_LOA` when unset).
    pub fn match_condition(&mut self, configured: Option<i64>, max_age: i64) -> bool {
        let configured = configured.unwrap_or(MINIMUM_LOA);
        let current = self.current();
        if current < MINIMUM_LOA {
            return true;
        }
        if self.requested_level() < configured {
            return false;
        }
        let previously = self.previously_authenticated(configured, max_age);
        if previously && current < configured {
            self.set_current(configured);
        }
        !previously
    }

    /// `ConditionalLoaAuthenticator.onParentFlowSuccess` for the conditions of the sub-flow `flow_id`, once per
    /// sub-flow: each condition's level authenticated (only for this authentication with max age 0).
    pub fn on_parent_flow_success(&mut self, flow_id: &str, conditions: &[(Option<i64>, i64)]) {
        if conditions.is_empty() || self.flows_done.iter().any(|f| f == flow_id) {
            return;
        }
        self.flows_done.push(flow_id.to_owned());
        for (level, max_age) in conditions {
            let Some(level) = *level else {
                continue;
            };
            if *max_age == 0 {
                self.set_current(level);
            } else {
                self.set_authenticated(level);
            }
        }
    }

    /// Whether a LoA condition's `onParentFlowSuccess` ran in this authentication (its factory id in
    /// `AuthenticatorUtil.getAuthCallbacksFactoryIds`, so `onTopFlowSuccess` runs).
    pub fn callbacks_registered(&self) -> bool {
        !self.flows_done.is_empty()
    }

    /// `ConditionalLoaAuthenticator.onTopFlowSuccess`: a forced level not reached is `ACR_NOT_FULFILLED` (the
    /// `Err` holds the event details); else the map becomes the user session's `loa-map` note.
    pub fn on_top_flow_success(&mut self) -> Result<(), String> {
        if !self.callbacks_registered() {
            return Ok(());
        }
        if self.forced && self.requested_level() > self.current() {
            return Err(format!(
                "Forced level of authentication did not meet the requirements. Requested level: {}, Fulfilled level: {}",
                self.requested_level(),
                self.current()
            ));
        }
        if let Some(map) = &self.map {
            self.user_session_map = Some(write_levels(map));
        }
        Ok(())
    }
}

/// The `loa-map` note read as `Map<Integer, Integer>`; an unreadable note is no map entries.
fn parse_levels(note: &str) -> std::collections::BTreeMap<i64, i64> {
    serde_json::from_str::<HashMap<String, i64>>(note)
        .map(|m| {
            m.into_iter()
                .filter_map(|(k, v)| Some((k.parse().ok()?, v)))
                .collect()
        })
        .unwrap_or_default()
}

/// The `loa-map` note as Jackson writes a `HashMap<Integer, Integer>` (small integer keys in ascending order).
fn write_levels(map: &std::collections::BTreeMap<i64, i64>) -> String {
    let members: Vec<String> = map.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{{}}}", members.join(","))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_single_sign_on_is_of_the_user_it_names() {
        use super::{UserConflict, sso_authentication};
        assert_eq!(sso_authentication(None, "alice"), Ok(false));
        assert_eq!(sso_authentication(Some(" "), "alice"), Ok(false));
        assert_eq!(sso_authentication(Some("alice"), "alice"), Ok(true));
        assert_eq!(
            sso_authentication(Some("alice"), "bruno"),
            Err(UserConflict)
        );
        assert_eq!(sso_authentication(Some("true"), "alice"), Err(UserConflict));
    }

    use super::*;

    fn store(now: i64, requested: i64) -> AcrStore {
        AcrStore {
            requested,
            now,
            ..AcrStore::default()
        }
    }

    #[test]
    fn browser_flow_levels_are_zero_then_the_conditions_levels_or_zero_one() {
        assert_eq!(levels_of(&HashMap::new()), vec![0, 1]);
        assert_eq!(
            levels_of(&HashMap::from([(3, 0), (1, 36000), (2, 0)])),
            vec![0, 1, 2, 3]
        );
    }

    #[test]
    fn a_first_authentication_runs_every_condition_up_to_the_requested_level() {
        let mut s = store(100, 1);
        assert!(s.match_condition(Some(1), 36000));
        s.on_parent_flow_success("l1", &[(Some(1), 36000)]);
        s.on_parent_flow_success("l1", &[(Some(1), 36000)]);
        assert_eq!(s.current(), 1);
        assert!(!s.match_condition(Some(2), 36000));
        assert_eq!(s.on_top_flow_success(), Ok(()));
        assert_eq!(s.user_session_map.as_deref(), Some(r#"{"1":100}"#));
    }

    #[test]
    fn a_step_up_skips_valid_levels_and_expired_ones_count_no_more() {
        let mut s = store(200, 2);
        s.set_map_from_user_session(Some(r#"{"1":100,"2":150}"#));
        let ages = HashMap::from([(1, 36000), (2, 30)]);
        assert_eq!(s.highest_previous(&ages), 1);
        s.set_current(1);
        assert!(!s.match_condition(Some(1), 36000));
        assert!(s.match_condition(Some(2), 30));
        s.on_parent_flow_success("l2", &[(Some(2), 30)]);
        assert_eq!(s.current(), 2);
        assert_eq!(s.highest_previous(&ages), 2);
        assert_eq!(store(1, 0).highest_previous(&ages), NO_LOA);
    }

    #[test]
    fn a_forced_level_not_reached_is_not_fulfilled() {
        let mut s = store(100, 3);
        s.forced = true;
        s.on_parent_flow_success("l1", &[(Some(1), 36000)]);
        s.on_parent_flow_success("l2", &[(Some(2), 0)]);
        assert_eq!(s.map.as_ref().map(|m| m.len()), Some(1));
        assert_eq!(
            s.on_top_flow_success(),
            Err("Forced level of authentication did not meet the requirements. Requested level: 3, Fulfilled level: 2".into())
        );
    }

    #[test]
    fn a_kc_action_requests_its_credential_level_or_the_highest_the_user_can_reach() {
        use crate::realm::model::Execution;
        let exec = |id: &str, authenticator: Option<&str>, children: Vec<Execution>| Execution {
            id: id.into(),
            authenticator: authenticator.map(Into::into),
            requirement: 0,
            priority: 0,
            children,
            flow_id: None,
        };
        let flow = vec![
            exec("cookie", Some("auth-cookie"), vec![]),
            exec(
                "forms",
                None,
                vec![
                    exec(
                        "l1",
                        None,
                        vec![
                            exec("c1", Some(LOA_CONDITION), vec![]),
                            exec("pw", Some("auth-username-password-form"), vec![]),
                        ],
                    ),
                    exec(
                        "l2",
                        None,
                        vec![
                            exec("c2", Some(LOA_CONDITION), vec![]),
                            exec("otp", Some("auth-otp-form"), vec![]),
                        ],
                    ),
                ],
            ),
            exec("after", Some("webauthn-authenticator"), vec![]),
        ];
        let level = |l: &str| HashMap::from([(LEVEL.to_owned(), l.to_owned())]);
        let configs = HashMap::from([("c1".to_owned(), level("1")), ("c2".to_owned(), level("2"))]);
        let types = credential_types_to_loa(&flow, &configs);
        assert_eq!(
            types,
            HashMap::from([
                ("password".into(), 1),
                ("otp".into(), 2),
                ("webauthn".into(), NO_LOA)
            ])
        );
        let credential = |kind: &str| crate::users::Credential {
            id: format!("{kind}-1"),
            kind: kind.into(),
            secret_data: String::new(),
            credential_data: String::new(),
            priority: 0,
            created_date: None,
            version: 0,
            user_label: None,
        };
        let mut user = crate::users::User {
            credentials: vec![credential("password")],
            ..Default::default()
        };
        assert_eq!(highest_level_available(&user, &types, 2), 1);
        user.credentials.push(credential("otp"));
        assert_eq!(highest_level_available(&user, &types, 2), 2);
        assert_eq!(highest_level_available(&user, &types, 3), 3);
        assert_eq!(
            kc_action_credential_type("delete_credential", Some("otp-1"), &user).as_deref(),
            Some("otp")
        );
        assert_eq!(
            kc_action_credential_type("delete_credential", Some("webauthn-id"), &user).as_deref(),
            Some("webauthn")
        );
        assert_eq!(
            kc_action_credential_type("CONFIGURE_RECOVERY_AUTHN_CODES", None, &user).as_deref(),
            Some("recovery-authn-codes")
        );
        assert_eq!(
            kc_action_credential_type("UPDATE_PASSWORD", None, &user),
            None
        );
    }

    #[test]
    fn max_ages_fall_back_to_the_keycloak_17_option() {
        let config = |k: &str, v: &str| HashMap::from([(k.to_owned(), v.to_owned())]);
        assert_eq!(condition_max_age(Some(&config(MAX_AGE, "5"))), 5);
        assert_eq!(
            condition_max_age(Some(&config(STORE_IN_USER_SESSION, "true"))),
            36000
        );
        assert_eq!(condition_max_age(Some(&config(MAX_AGE, "x"))), 0);
        assert_eq!(condition_level(Some(&config(LEVEL, "2"))), Some(2));
        assert_eq!(condition_level(Some(&config(LEVEL, "two"))), None);
    }

    #[test]
    fn loa_maps_keep_json_order_and_reject_non_integers() {
        assert_eq!(
            parse_loa_map(Some(r#"{"silver":1,"gold":"2","bronze":1}"#)),
            vec![
                ("silver".into(), 1),
                ("gold".into(), 2),
                ("bronze".into(), 1)
            ]
        );
        assert!(parse_loa_map(Some(r#"{"silver":"x"}"#)).is_empty());
        assert!(parse_loa_map(Some("[]")).is_empty());
        assert!(parse_loa_map(None).is_empty());
    }

    #[test]
    fn map_loa_to_acr_takes_the_highest_reachable_level_first_on_ties() {
        let map: LoaMap = vec![
            ("silver".into(), 1),
            ("bronze".into(), 1),
            ("gold".into(), 2),
        ];
        let all: Vec<String> = map.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(map_loa_to_acr(1, &map, &all).as_deref(), Some("silver"));
        assert_eq!(map_loa_to_acr(2, &map, &all).as_deref(), Some("gold"));
        assert_eq!(map_loa_to_acr(0, &map, &all), None);
        let numeric = vec!["3".to_owned(), "1".to_owned()];
        assert_eq!(map_loa_to_acr(5, &map, &numeric).as_deref(), Some("3"));
        assert_eq!(map_loa_to_acr(5, &Vec::new(), &numeric), None);
    }

    #[test]
    fn claims_acr_values_by_essential_flag() {
        let claims = r#"{"id_token":{"acr":{"essential":true,"values":["gold","silver"]}}}"#;
        assert_eq!(required_values(Some(claims)), vec!["gold", "silver"]);
        let soft = r#"{"id_token":{"acr":{"value":"gold"}}}"#;
        assert!(required_values(Some(soft)).is_empty());
        assert_eq!(
            requested(Some(soft), Some("a b"), false),
            vec!["a", "b", "gold"]
        );
        assert!(required_values(Some("not json")).is_empty());
    }
}
