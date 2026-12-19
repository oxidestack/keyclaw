//! User and client events (`EventBuilder`, `JpaEventStoreProvider.onEvent(Event)`, the `jboss-logging` listener).
//!
//! As in Keycloak, whether events are stored is decided when the builder is made, from the realm's `eventsEnabled`;
//! which types are stored from `enabledEventTypes` (empty: the types `EventType.isSaveByDefault` names). Each
//! `success()` / `error()` freezes a copy of the event with a new id and time; the request handler writes the frozen
//! events with [`EventBuilder::flush`] before it answers, so `GET .../events` sees them as soon as the answer arrives.
//! Keycloak stores errors in a transaction of their own and successes with the request's; both are committed by the
//! time the answer is sent, which is all a client can observe.

use serde_json::Value;

use crate::http1::Request;
use crate::realm::Realm;
use crate::store::{self, Write};

/// `EventType` values whose `saveByDefault` is false (server-spi-private/.../events/EventType.java).
const NOT_SAVED_BY_DEFAULT: &[&str] = &[
    "REFRESH_TOKEN",
    "REFRESH_TOKEN_ERROR",
    "VALIDATE_ACCESS_TOKEN",
    "VALIDATE_ACCESS_TOKEN_ERROR",
    "INTROSPECT_TOKEN",
    "INTROSPECT_TOKEN_ERROR",
    "INVALID_SIGNATURE",
    "INVALID_SIGNATURE_ERROR",
    "REGISTER_NODE",
    "REGISTER_NODE_ERROR",
    "UNREGISTER_NODE",
    "UNREGISTER_NODE_ERROR",
    "USER_INFO_REQUEST",
    "USER_INFO_REQUEST_ERROR",
    "IDENTITY_PROVIDER_RESPONSE",
    "IDENTITY_PROVIDER_RESPONSE_ERROR",
    "IDENTITY_PROVIDER_RETRIEVE_TOKEN",
    "IDENTITY_PROVIDER_RETRIEVE_TOKEN_ERROR",
    "CLIENT_INFO",
    "CLIENT_INFO_ERROR",
    "PERMISSION_TOKEN_ERROR",
    "PUSHED_AUTHORIZATION_REQUEST",
    "PUSHED_AUTHORIZATION_REQUEST_ERROR",
    "USER_DISABLED_BY_PERMANENT_LOCKOUT_ERROR",
    "USER_DISABLED_BY_TEMPORARY_LOCKOUT_ERROR",
    "USER_SESSION_DELETED",
    "USER_SESSION_DELETED_ERROR",
];

/// `EventType.isSaveByDefault`.
pub fn save_by_default(event_type: &str) -> bool {
    !NOT_SAVED_BY_DEFAULT.contains(&event_type)
}

/// Every `EventType` in declaration order (`EventType.values()`, server-spi-private/.../events/EventType.java).
pub const EVENT_TYPES: [&str; 120] = [
    "LOGIN",
    "LOGIN_ERROR",
    "REGISTER",
    "REGISTER_ERROR",
    "LOGOUT",
    "LOGOUT_ERROR",
    "CODE_TO_TOKEN",
    "CODE_TO_TOKEN_ERROR",
    "CLIENT_LOGIN",
    "CLIENT_LOGIN_ERROR",
    "REFRESH_TOKEN",
    "REFRESH_TOKEN_ERROR",
    "VALIDATE_ACCESS_TOKEN",
    "VALIDATE_ACCESS_TOKEN_ERROR",
    "INTROSPECT_TOKEN",
    "INTROSPECT_TOKEN_ERROR",
    "FEDERATED_IDENTITY_LINK",
    "FEDERATED_IDENTITY_LINK_ERROR",
    "REMOVE_FEDERATED_IDENTITY",
    "REMOVE_FEDERATED_IDENTITY_ERROR",
    "UPDATE_EMAIL",
    "UPDATE_EMAIL_ERROR",
    "UPDATE_PROFILE",
    "UPDATE_PROFILE_ERROR",
    "UPDATE_PASSWORD",
    "UPDATE_PASSWORD_ERROR",
    "UPDATE_TOTP",
    "UPDATE_TOTP_ERROR",
    "VERIFY_EMAIL",
    "VERIFY_EMAIL_ERROR",
    "VERIFY_PROFILE",
    "VERIFY_PROFILE_ERROR",
    "REMOVE_TOTP",
    "REMOVE_TOTP_ERROR",
    "GRANT_CONSENT",
    "GRANT_CONSENT_ERROR",
    "UPDATE_CONSENT",
    "UPDATE_CONSENT_ERROR",
    "REVOKE_GRANT",
    "REVOKE_GRANT_ERROR",
    "SEND_VERIFY_EMAIL",
    "SEND_VERIFY_EMAIL_ERROR",
    "SEND_RESET_PASSWORD",
    "SEND_RESET_PASSWORD_ERROR",
    "SEND_IDENTITY_PROVIDER_LINK",
    "SEND_IDENTITY_PROVIDER_LINK_ERROR",
    "RESET_PASSWORD",
    "RESET_PASSWORD_ERROR",
    "RESTART_AUTHENTICATION",
    "RESTART_AUTHENTICATION_ERROR",
    "INVALID_SIGNATURE",
    "INVALID_SIGNATURE_ERROR",
    "REGISTER_NODE",
    "REGISTER_NODE_ERROR",
    "UNREGISTER_NODE",
    "UNREGISTER_NODE_ERROR",
    "USER_INFO_REQUEST",
    "USER_INFO_REQUEST_ERROR",
    "IDENTITY_PROVIDER_LINK_ACCOUNT",
    "IDENTITY_PROVIDER_LINK_ACCOUNT_ERROR",
    "IDENTITY_PROVIDER_LOGIN",
    "IDENTITY_PROVIDER_LOGIN_ERROR",
    "IDENTITY_PROVIDER_FIRST_LOGIN",
    "IDENTITY_PROVIDER_FIRST_LOGIN_ERROR",
    "IDENTITY_PROVIDER_POST_LOGIN",
    "IDENTITY_PROVIDER_POST_LOGIN_ERROR",
    "IDENTITY_PROVIDER_RESPONSE",
    "IDENTITY_PROVIDER_RESPONSE_ERROR",
    "IDENTITY_PROVIDER_RETRIEVE_TOKEN",
    "IDENTITY_PROVIDER_RETRIEVE_TOKEN_ERROR",
    "IMPERSONATE",
    "IMPERSONATE_ERROR",
    "CUSTOM_REQUIRED_ACTION",
    "CUSTOM_REQUIRED_ACTION_ERROR",
    "EXECUTE_ACTIONS",
    "EXECUTE_ACTIONS_ERROR",
    "EXECUTE_ACTION_TOKEN",
    "EXECUTE_ACTION_TOKEN_ERROR",
    "CLIENT_INFO",
    "CLIENT_INFO_ERROR",
    "CLIENT_REGISTER",
    "CLIENT_REGISTER_ERROR",
    "CLIENT_UPDATE",
    "CLIENT_UPDATE_ERROR",
    "CLIENT_DELETE",
    "CLIENT_DELETE_ERROR",
    "CLIENT_INITIATED_ACCOUNT_LINKING",
    "CLIENT_INITIATED_ACCOUNT_LINKING_ERROR",
    "TOKEN_EXCHANGE",
    "TOKEN_EXCHANGE_ERROR",
    "OAUTH2_DEVICE_AUTH",
    "OAUTH2_DEVICE_AUTH_ERROR",
    "OAUTH2_DEVICE_VERIFY_USER_CODE",
    "OAUTH2_DEVICE_VERIFY_USER_CODE_ERROR",
    "OAUTH2_DEVICE_CODE_TO_TOKEN",
    "OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR",
    "AUTHREQID_TO_TOKEN",
    "AUTHREQID_TO_TOKEN_ERROR",
    "PERMISSION_TOKEN",
    "PERMISSION_TOKEN_ERROR",
    "DELETE_ACCOUNT",
    "DELETE_ACCOUNT_ERROR",
    "PUSHED_AUTHORIZATION_REQUEST",
    "PUSHED_AUTHORIZATION_REQUEST_ERROR",
    "USER_DISABLED_BY_PERMANENT_LOCKOUT",
    "USER_DISABLED_BY_PERMANENT_LOCKOUT_ERROR",
    "USER_DISABLED_BY_TEMPORARY_LOCKOUT",
    "USER_DISABLED_BY_TEMPORARY_LOCKOUT_ERROR",
    "OAUTH2_EXTENSION_GRANT",
    "OAUTH2_EXTENSION_GRANT_ERROR",
    "FEDERATED_IDENTITY_OVERRIDE_LINK",
    "FEDERATED_IDENTITY_OVERRIDE_LINK_ERROR",
    "UPDATE_CREDENTIAL",
    "UPDATE_CREDENTIAL_ERROR",
    "REMOVE_CREDENTIAL",
    "REMOVE_CREDENTIAL_ERROR",
    "INVITE_ORG",
    "INVITE_ORG_ERROR",
    "USER_SESSION_DELETED",
    "USER_SESSION_DELETED_ERROR",
];

/// The types `RealmAdminResource.getRealmEventsConfig` names when the realm has no `enabledEventTypes`:
/// `EventType.values()` filtered by `isSaveByDefault`, in declaration order.
pub fn saved_by_default() -> impl Iterator<Item = &'static str> {
    EVENT_TYPES.into_iter().filter(|t| save_by_default(t))
}

/// `Details` keys the token endpoint and its siblings use.
pub mod details {
    pub const AUTH_METHOD: &str = "auth_method";
    pub const CLIENT_AUTH_METHOD: &str = "client_auth_method";
    pub const CLIENT_ASSERTION_ID: &str = "client_assertion_id";
    pub const CLIENT_ASSERTION_ISSUER: &str = "client_assertion_issuer";
    pub const CLIENT_ASSERTION_SUB: &str = "client_assertion_sub";
    pub const GRANT_TYPE: &str = "grant_type";
    pub const USERNAME: &str = "username";
    pub const REASON: &str = "reason";
    pub const CLIENT_POLICY_ERROR: &str = "client_policy_error";
    pub const CLIENT_POLICY_ERROR_DETAIL: &str = "client_policy_error_detail";
    pub const TOKEN_ID: &str = "token_id";
    pub const TOKEN_TYPE: &str = "token_type";
    pub const TOKEN_ISSUED_FOR: &str = "token_issued_for";
    pub const REFRESH_TOKEN_ID: &str = "refresh_token_id";
    pub const UPDATED_REFRESH_TOKEN_ID: &str = "updated_refresh_token_id";
    pub const REFRESH_TOKEN_TYPE: &str = "refresh_token_type";
    pub const REFRESH_TOKEN_SUB: &str = "refresh_token_sub";
    pub const SCOPE: &str = "scope";
    pub const ACCESS_TOKEN_EXPIRATION_TIME: &str = "access_token_expiration_time";
    pub const AGE_OF_REFRESH_TOKEN: &str = "age_of_refresh_token";
    pub const REVOKED_CLIENT: &str = "revoked_client";
    pub const SIGNATURE_REQUIRED: &str = "signature_required";
    pub const SIGNATURE_ALGORITHM: &str = "signature_algorithm";
    pub const VALIDATE_ACCESS_TOKEN: &str = "validate_access_token";
}

/// `Event`: what is stored or handed to the listeners.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Event {
    pub id: String,
    pub time: i64,
    pub event_type: Option<String>,
    pub realm_id: String,
    pub realm_name: String,
    pub client_id: Option<String>,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub ip_address: Option<String>,
    pub error: Option<String>,
    /// `HashMap<String, String>` (null until the first detail); kept in insertion order, which is not contract
    pub details: Option<Vec<(String, String)>>,
}

impl Event {
    /// `JsonSerialization.writeValueAsString(details)`, or `None` without details.
    pub fn details_json(&self) -> Option<String> {
        let details = self.details.as_ref()?;
        let members: Vec<String> = details
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}:{}",
                    crate::json::json_string(k),
                    crate::json::json_string(v)
                )
            })
            .collect();
        Some(format!("{{{}}}", members.join(",")))
    }

    /// `JpaEventStoreProvider.convertEvent`: the `EVENT_ENTITY` row; `setDetailsJson` writes the long-value column.
    pub fn row(&self) -> Write {
        let text = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
        Write::Insert {
            table: "event_entity",
            values: vec![
                ("id", Value::String(self.id.clone())),
                ("client_id", text(&self.client_id)),
                ("details_json", Value::Null),
                ("error", text(&self.error)),
                ("ip_address", text(&self.ip_address)),
                ("realm_id", Value::String(self.realm_id.clone())),
                ("session_id", text(&self.session_id)),
                ("event_time", Value::from(self.time)),
                ("type", text(&self.event_type)),
                ("user_id", text(&self.user_id)),
                ("details_json_long_value", text(&self.details_json())),
            ],
        }
    }

    /// `EventBuilder.traceEvent`: the event on the request's current span, its null values left out.
    fn trace(&self) {
        use crate::tracing_provider::attributes as a;
        let Some(event_type) = self.event_type.as_deref() else {
            return;
        };
        let mut attributes: Vec<(String, String)> = Vec::new();
        let mut put = |key: &str, value: Option<&str>| {
            if let Some(v) = value {
                attributes.push((key.to_owned(), v.to_owned()));
            }
        };
        put(a::EVENT_ID, Some(&self.id));
        put(a::REALM_ID, Some(&self.realm_id));
        put(a::REALM_NAME, Some(&self.realm_name));
        put(a::CLIENT_ID, self.client_id.as_deref());
        put(a::USER_ID, self.user_id.as_deref());
        put(a::SESSION_ID, self.session_id.as_deref());
        put("ipAddress", self.ip_address.as_deref());
        put(a::EVENT_ERROR, self.error.as_deref());
        for (k, v) in self.details.iter().flatten() {
            put(&format!("{}{k}", a::DETAILS_PREFIX), Some(v));
        }
        crate::tracing_provider::trace_event(event_type, self.time, attributes);
    }

    /// `JBossLoggingEventListenerProvider.logEvent`'s line: each value formatted by the listener's `sanitize` and
    /// `quotes` options, a missing one as `null`; detail keys sanitized without quotes.
    fn log_line(&self, options: &crate::logging::event_listener::Options) -> String {
        let mut line = String::from("type=");
        options.value(&mut line, self.event_type.as_deref());
        let field = |line: &mut String, key: &str, value: Option<&str>| {
            line.push_str(", ");
            line.push_str(key);
            line.push('=');
            options.value(line, value);
        };
        field(&mut line, "realmId", Some(&self.realm_id));
        field(&mut line, "realmName", Some(&self.realm_name));
        field(&mut line, "clientId", self.client_id.as_deref());
        field(&mut line, "userId", self.user_id.as_deref());
        if let Some(s) = &self.session_id {
            field(&mut line, "sessionId", Some(s));
        }
        field(&mut line, "ipAddress", self.ip_address.as_deref());
        if let Some(e) = &self.error {
            field(&mut line, "error", Some(e));
        }
        for (k, v) in self.details.iter().flatten() {
            field(
                &mut line,
                &crate::logging::event_listener::sanitize_spaces_and_quotes(k, None),
                Some(v),
            );
        }
        line
    }
}

/// `EventBuilder` for one request: the realm's event configuration when it was made, the event being built, and the
/// events sent so far.
#[derive(Debug, Clone)]
pub struct EventBuilder {
    /// `store != null`: the realm had events enabled when the builder was made.
    store: bool,
    enabled_types: Vec<String>,
    /// `jboss-logging` among the realm's listeners.
    logging: bool,
    /// `email` among the realm's listeners: the realm's SMTP settings.
    email: Option<crate::email::SmtpConfig>,
    /// With `email`: the request's `Cookie` and `Accept-Language` headers, which `EmailEventListenerProvider` hands
    /// to the mail's session (`context.setHttpRequest(request)`) for `resolveLocale(user)`.
    locale_headers: Vec<(String, String)>,
    /// `event-queue` (the old suite's provider JAR, `crate::providers::testsuite`) among the realm's listeners.
    queue: bool,
    /// `session.getContext().getAuthenticationSession()`: the root id and tab id of the request's authentication
    /// session, once the flow has one (`authSessionParentId`, `authSessionTabId` of a success line).
    auth_session: Option<(String, String)>,
    /// The request's URI and cookies for the `jboss-logging` TRACE branch (`setKeycloakContext`), when it is taken.
    trace: Option<crate::logging::event_listener::TraceContext>,
    /// The request's transaction rolled back: transactional listeners (`EventListenerTransaction`) drop their events.
    rolled_back: bool,
    /// An exception escaped the endpoint ([`Self::uncaught`]): the JPA event store, which persists a success event
    /// through the request's own `EntityManager`, drops its success events too.
    store_rolled_back: bool,
    /// The endpoint sends its success event before it builds the answer (`LoginActionsService.processConsent`:
    /// `event.success()`, then `redirectAfterSuccessfulFlow`): what the answer's building adds to the event is not on
    /// the stored one ([`Self::sends_success_early`]).
    success_early: bool,
    /// A workflow task the flushed events started outlived `executor-task-timeout`: the request's commit throws.
    workflow_timed_out: bool,
    event: Event,
    sent: Vec<Event>,
    /// Ids of the error events whose `jboss-logging` line [`Self::log_errors_now`] already wrote.
    logged: Vec<String>,
    /// Per error event id, the trace context its `jboss-logging` record carries: the span of its job's listener
    /// (`crate::tracing_provider::trace_error_event_job`).
    error_mdc: Vec<(String, Vec<(&'static str, String)>)>,
}

impl EventBuilder {
    /// `new EventBuilder(realm, session, clientConnection)`.
    pub fn new(realm: &Realm, request: &Request) -> EventBuilder {
        EventBuilder {
            store: realm.column_bool("events_enabled"),
            enabled_types: realm.rows.enabled_event_types.clone(),
            logging: realm
                .rows
                .events_listeners
                .iter()
                .any(|l| l == "jboss-logging"),
            email: realm
                .rows
                .events_listeners
                .iter()
                .any(|l| l == "email")
                .then(|| {
                    crate::email::SmtpConfig::from_pairs(
                        realm.rows.smtp.iter().map(|(k, v)| (k, v)),
                    )
                }),
            locale_headers: if realm.rows.events_listeners.iter().any(|l| l == "email") {
                request
                    .headers
                    .iter()
                    .filter(|(k, _)| {
                        k.eq_ignore_ascii_case("Cookie")
                            || k.eq_ignore_ascii_case("Accept-Language")
                    })
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            },
            queue: crate::providers::testsuite::listening(&realm.rows.events_listeners),
            auth_session: None,
            trace: crate::logging::event_listener::TraceContext::of(request),
            rolled_back: false,
            store_rolled_back: false,
            success_early: false,
            workflow_timed_out: false,
            event: Event {
                realm_id: realm.id.clone(),
                realm_name: realm.name.clone(),
                ip_address: request.remote_host(),
                ..Event::default()
            },
            sent: Vec::new(),
            logged: Vec::new(),
            error_mdc: Vec::new(),
        }
    }

    /// The request's context now holds the authentication session `root_id` / `tab_id`
    /// (`session.getContext().setAuthenticationSession`).
    pub fn auth_session(&mut self, root_id: &str, tab_id: &str) -> &mut Self {
        self.auth_session = Some((root_id.to_owned(), tab_id.to_owned()));
        self
    }

    /// `event(EventType)`.
    pub fn event(&mut self, event_type: &str) -> &mut Self {
        self.event.event_type = Some(event_type.to_owned());
        self
    }

    pub fn event_type(&self) -> Option<&str> {
        self.event.event_type.as_deref()
    }

    /// `client(String)` / `client(ClientModel)`.
    pub fn client(&mut self, client_id: Option<&str>) -> &mut Self {
        self.event.client_id = client_id.map(str::to_owned);
        self
    }

    /// `ipAddress(String)`.
    pub fn ip_address(&mut self, ip_address: Option<&str>) -> &mut Self {
        self.event.ip_address = ip_address.map(str::to_owned);
        self
    }

    /// `user(String)` / `user(UserModel)`.
    pub fn user(&mut self, user_id: Option<&str>) -> &mut Self {
        self.event.user_id = user_id.map(str::to_owned);
        self
    }

    /// `session(String)` / `session(UserSessionModel)`.
    pub fn session(&mut self, session_id: Option<&str>) -> &mut Self {
        self.event.session_id = session_id.map(str::to_owned);
        self
    }

    /// `detail(key, value)`: ignored for a null or empty value.
    pub fn detail(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            return self;
        };
        let details = self.event.details.get_or_insert_with(Vec::new);
        match details.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.to_owned(),
            None => details.push((key.to_owned(), value.to_owned())),
        }
        self
    }

    /// `getEvent().getDetails().containsKey(key)`.
    pub fn has_detail(&self, key: &str) -> bool {
        self.event
            .details
            .as_ref()
            .is_some_and(|d| d.iter().any(|(k, _)| k == key))
    }

    /// `success()`.
    pub fn success(&mut self) {
        self.send();
    }

    /// `event.clone()...success()` (or `error(...)`): `f` builds and sends from a copy of the event as it stands;
    /// what the copy sends joins this builder's events, and this builder's event stays as it was.
    pub fn send_copy(&mut self, f: impl FnOnce(&mut EventBuilder)) {
        let mut copy = self.clone();
        let before = copy.sent.len();
        f(&mut copy);
        self.sent.extend(copy.sent.drain(before..));
    }

    /// `error(error)`: the type gains `_ERROR`; ignored without a type (Keycloak throws, which none of the callers
    /// here can reach).
    pub fn error(&mut self, error: &str) {
        let Some(t) = self.event.event_type.clone() else {
            return;
        };
        if !t.ends_with("_ERROR") {
            self.event.event_type = Some(format!("{t}_ERROR"));
        }
        self.event.error = Some(error.to_owned());
        // Sent at once through `runJobInTransaction(factory, session.getContext(), ...)`, whose
        // `cloneContextToSession` sets the request's realm on the new session's context: `DefaultKeycloakContext`
        // traces it on the current span (oracle: `kc.realmName` on the method span of a `LOGIN_ERROR`, not of a
        // `LOGIN`).
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::REALM_NAME,
            &self.event.realm_name,
        );
        let mdc = crate::tracing_provider::trace_error_event_job(&self.event.realm_name);
        self.send();
        if let Some(e) = self.sent.last() {
            self.error_mdc.push((e.id.clone(), mdc));
        }
    }

    fn send(&mut self) {
        let mut event = self.event.clone();
        event.time = crate::clock::current_time_millis();
        event.id = crate::crypto::uuid_v4();
        event.trace();
        self.sent.push(event);
    }

    /// The request's transaction rolls back (an exception escapes the endpoint in Keycloak, where a returned
    /// response commits): `EventListenerTransaction.rollbackImpl` drops the success events the transactional listeners
    /// (`email`, user event metrics, `event-queue`, `jboss-logging`) collected. Errors were sent in a transaction of
    /// their own and stay delivered ([`Self::delivered`]); the store has seen everything already.
    pub fn rollback(&mut self) {
        self.rolled_back = true;
    }

    /// An exception escapes the endpoint (the 500 `unknown_error`): the request's transaction rolls back, and with it
    /// what the request's session persisted. [`Self::rollback`] covers the transactional listeners; the JPA event store
    /// (`JpaEventStoreProvider.onEvent` is `em.persist` on the request's `EntityManager`; a success is stored through
    /// it, `EventBuilder.send` upstream) loses the success events as well, while an error went through
    /// `runJobInTransaction` and stays stored (recorded: `ldap_no_import_sso`, no `UPDATE_PROFILE` after the refused
    /// trigger).
    pub fn uncaught(&mut self) {
        self.rolled_back = true;
        self.store_rolled_back = true;
    }

    /// The endpoint sends the success event before the answer is built, so the answer's building (the implicit and
    /// hybrid flows' `token_id` and `scope` details) is not part of it, and an exception the building throws finds the
    /// event stored already ([`Self::uncaught`] drops it).
    pub fn send_success_early(&mut self) {
        self.success_early = true;
    }

    /// An exception escaped the endpoint ([`Self::uncaught`]).
    pub fn was_uncaught(&self) -> bool {
        self.store_rolled_back
    }

    /// [`Self::send_success_early`] was asked for.
    pub fn sends_success_early(&self) -> bool {
        self.success_early
    }

    /// The events sent so far.
    pub fn sent(&self) -> &[Event] {
        &self.sent
    }

    /// `sendNow`: the stored ones go to the event store, then each to the listeners.
    fn stored(&self, event: &Event) -> bool {
        let Some(t) = event.event_type.as_deref() else {
            return false;
        };
        self.store
            && (event.error.is_some() || !self.store_rolled_back)
            && if self.enabled_types.is_empty() {
                save_by_default(t)
            } else {
                self.enabled_types.iter().any(|e| e == t)
            }
    }

    /// Writes the events sent since the last flush and logs them through `jboss-logging` ([`Self::log_event`]). A
    /// failing store write is logged, as Keycloak's listener failures are, and does not change the answer.
    pub async fn flush(&mut self) {
        let events = std::mem::take(&mut self.sent);
        let writes: Vec<Write> = events
            .iter()
            .filter(|e| self.stored(e))
            .map(Event::row)
            .collect();
        if !writes.is_empty()
            && let Err(e) = store::backend().execute(&writes).await
        {
            log(
                crate::logging::Level::Error,
                "org.keycloak.events.EventBuilder",
                &format!("Failed to store events: {e}"),
            );
        }
        if self.logging {
            for e in &events {
                if !self.logged.contains(&e.id) {
                    self.log_event(e);
                }
            }
        }
        self.logged.clear();
        // The transactional listeners below (`EventListenerTransaction`, enlisted after completion) see an error
        // whatever becomes of the request and a success only when it commits ([`Self::delivered`]).
        let delivered: Vec<Event> = events
            .iter()
            .filter(|e| self.delivered(e))
            .cloned()
            .collect();
        if let Some(smtp) = &self.email {
            for e in &delivered {
                send_event_mail(smtp, &self.locale_headers, e).await;
            }
        }
        // `micrometer-user-event-metrics`, a global transactional listener (`keycloak_user_events_total`).
        for e in &delivered {
            if let Some(t) = e.event_type.as_deref() {
                let idp = e.details.as_ref().and_then(|d| {
                    d.iter()
                        .find(|(k, _)| k == "identity_provider")
                        .map(|(_, v)| v.as_str())
                });
                crate::metrics::user_event(
                    t,
                    e.error.as_deref(),
                    &e.realm_name,
                    idp,
                    e.client_id.as_deref(),
                );
            }
        }
        // `TestEventsListenerProvider`, transactional too.
        if self.queue && !delivered.is_empty() {
            crate::providers::testsuite::on_events(&delivered);
        }
        // The workflows' global listener (`WorkflowEventListener`).
        if crate::workflows::engine::on_user_events_or_timeout(&events)
            .await
            .is_err()
        {
            self.workflow_timed_out = true;
            let _ = WORKFLOW_TIMED_OUT.try_with(|flag| flag.set(true));
        }
    }

    /// Logs the error events sent so far through `jboss-logging` now. `EventBuilder.error` sends at once in a session of
    /// its own that commits before it returns, so its line precedes whatever the caller logs next (the oracle's
    /// `SEND_RESET_PASSWORD_ERROR` comes before `KC-SERVICES0026`); [`Self::flush`] skips the ones written here.
    pub async fn log_errors_now(&mut self) {
        if !self.logging {
            return;
        }
        let pending: Vec<Event> = self
            .sent
            .iter()
            .filter(|e| e.error.is_some() && !self.logged.contains(&e.id))
            .cloned()
            .collect();
        for mut e in pending {
            self.logged.push(e.id.clone());
            self.log_event(&e);
        }
    }

    /// `JBossLoggingEventListenerProvider.logEvent` at `error-level` or `success-level`, for one sent event. An error
    /// is sent at once in a transaction of its own (`EventBuilder.error` sends immediately through
    /// `runJobInTransaction`), so its line is logged whatever becomes of the request; a success goes through the
    /// request's `EventListenerTransaction`, logged once the request commits and dropped when it rolls back.
    fn log_event(&self, e: &Event) {
        if !self.logs(e) {
            return;
        }
        let options = crate::logging::event_listener::options();
        let level = if e.error.is_some() {
            options.error_level
        } else {
            options.success_level
        };
        // `logger.isEnabled(level)` first: the line is built only when `org.keycloak.events` logs it; at TRACE it
        // ends with the request's URI and cookies and is logged at TRACE.
        let Some(level) = crate::logging::event_listener::line_level(level) else {
            return;
        };
        let line = self.line(e, options, level == crate::logging::Level::Trace);
        // Logged from its `EventListenerTransaction`'s commit: that span is current. An error's is in
        // its own job, a success's in the request session's commit.
        let mdc = if e.error.is_some() {
            self.error_mdc
                .iter()
                .find(|(id, _)| *id == e.id)
                .map(|(_, m)| m.clone())
                .unwrap_or_default()
        } else {
            crate::tracing_provider::session_event_log_mdc()
        };
        crate::logging::with_span_mdc(mdc, || {
            log(level, crate::logging::event_listener::CATEGORY, &line)
        });
    }

    /// `logEvent`'s line for `e`: the event's fields, the request context's authentication session, and with `trace`
    /// the request's URI and cookies.
    fn line(
        &self,
        e: &Event,
        options: &crate::logging::event_listener::Options,
        trace: bool,
    ) -> String {
        let mut line = e.log_line(options);
        // An error's line is logged from a session of its own, whose context has the realm and client but no
        // authentication session (`runJobInTransaction` -> `cloneContextRealmClientToSession`).
        let context = if self.auth_session.is_none() {
            context_auth_session()
        } else {
            None
        };
        if e.error.is_none()
            && let Some((root, tab)) = self.auth_session.as_ref().or(context.as_ref())
        {
            line.push_str(", authSessionParentId=");
            options.value(&mut line, Some(root));
            line.push_str(", authSessionTabId=");
            options.value(&mut line, Some(tab));
        }
        if trace && let Some(t) = &self.trace {
            t.append(options, &mut line);
        }
        line
    }

    /// Whether `jboss-logging` logs `e`: as every listener, [`Self::delivered`].
    fn logs(&self, e: &Event) -> bool {
        self.delivered(e)
    }

    /// Whether the listeners see `e`: an error always, a success unless the request rolled back. `EventBuilder.error`
    /// sends at once (`send(true)`: no caller sets `storeImmediately`) through `runJobInTransaction`, to the listeners
    /// of an inner session that commits on its own; a success goes through the request's `EventListenerTransaction`s,
    /// which its rollback clears (`rollbackImpl`).
    fn delivered(&self, e: &Event) -> bool {
        e.error.is_some() || !self.rolled_back
    }

    /// Whether a workflow task started by the flushed events outlived `executor-task-timeout`: on 26.5.3 the
    /// `CompletionException` escapes the request's commit and `KeycloakErrorHandler` answers 500 `unknown_error`.
    pub fn workflow_timed_out(&self) -> bool {
        self.workflow_timed_out
    }
}

tokio::task_local! {
    /// Set by any [`EventBuilder::flush`] of the request [`within_request`] runs whose workflow task outlived
    /// `executor-task-timeout` (the browser endpoints flush several builders deep in their flows).
    static WORKFLOW_TIMED_OUT: std::cell::Cell<bool>;
    /// `session.getContext().getAuthenticationSession()` of the request [`within_request`] runs: the root id and tab
    /// id the flow last made the context's ([`set_context_auth_session`]).
    static CONTEXT_AUTH_SESSION: std::cell::RefCell<Option<(String, String)>>;
}

/// `DefaultKeycloakContext.setAuthenticationSession` for the request [`within_request`] runs: its success lines carry
/// `root_id` / `tab_id` from now on, whichever builder logs them. Outside such a request it does nothing.
pub fn set_context_auth_session(root_id: &str, tab_id: &str) {
    // `DefaultKeycloakContext.trace(AuthenticationSessionModel)`.
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::AUTH_SESSION_ID,
        root_id,
    );
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::AUTH_TAB_ID,
        tab_id,
    );
    let _ = CONTEXT_AUTH_SESSION
        .try_with(|c| *c.borrow_mut() = Some((root_id.to_owned(), tab_id.to_owned())));
}

/// The request context's authentication session ([`set_context_auth_session`]), if any.
fn context_auth_session() -> Option<(String, String)> {
    CONTEXT_AUTH_SESSION
        .try_with(|c| c.borrow().clone())
        .ok()
        .flatten()
}

/// Runs a request's handling and tells whether any event flush in it saw a workflow task outlive
/// `executor-task-timeout`: on 26.5.3 the `CompletionException` escapes the request's commit, after the endpoint built
/// its answer, and `KeycloakErrorHandler` answers instead.
pub async fn within_request<F: std::future::Future>(handling: F) -> (F::Output, bool) {
    CONTEXT_AUTH_SESSION
        .scope(
            std::cell::RefCell::new(None),
            WORKFLOW_TIMED_OUT.scope(std::cell::Cell::new(false), async {
                let output = handling.await;
                (output, WORKFLOW_TIMED_OUT.with(std::cell::Cell::get))
            }),
        )
        .await
}

/// `EmailEventListenerProvider.onEvent` + `sendEmail` after the commit: an included type with a realm and a user, to a
/// user who has an email address and has verified it; a failure is logged and changes nothing else.
async fn send_event_mail(
    smtp: &crate::email::SmtpConfig,
    locale_headers: &[(String, String)],
    e: &Event,
) {
    let (Some(event_type), Some(user_id)) = (e.event_type.as_deref(), e.user_id.as_deref()) else {
        return;
    };
    if !crate::email::event::configured()
        .iter()
        .any(|t| t == event_type)
    {
        return;
    }
    let user = match crate::users::by_id_in(&e.realm_id, user_id).await {
        Ok(Some(u)) => u,
        Ok(_) => return,
        Err(err) => {
            log(
                crate::logging::Level::Error,
                "org.keycloak.events.email.EmailEventListenerProvider",
                &err,
            );
            return;
        }
    };
    let Some(address) = user.email.as_deref().filter(|_| user.email_verified) else {
        return;
    };
    // `session.realms().getRealm(event.getRealmId())` in the mail's own session.
    let Some(cached) = crate::realm::realm_by_id(&e.realm_id) else {
        return;
    };
    let view = match crate::email::templates::realm_view(&cached).await {
        Ok(v) => v,
        Err(err) => {
            log(
                crate::logging::Level::Error,
                "org.keycloak.events.email.EmailEventListenerProvider",
                &err,
            );
            return;
        }
    };
    // `session.getContext().resolveLocale(user)` with the event's request.
    let request = crate::http1::Request {
        method: String::new(),
        target: String::new(),
        headers: locale_headers.to_vec(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    let locale = crate::email::templates::Locale::for_language_tag(
        &crate::admin::console::resolve_locale(&cached, &user, &request),
    );
    let event = crate::email::templates::EmailEvent {
        event_type: event_type.to_owned(),
        time: e.time,
        client_id: e.client_id.clone(),
        ip_address: e.ip_address.clone(),
        details: e.details.clone(),
    };
    let mail = match crate::email::event::render_for(
        view,
        crate::email::templates::EmailUser::of(&user),
        locale,
        &event,
    ) {
        Ok(m) => m,
        Err(f) => {
            // `EmailException("Failed to template email", cause)`.
            log(
                crate::logging::Level::Error,
                "org.keycloak.events.email.EmailEventListenerProvider",
                &format!("Failed to send type mail: {}", f.message),
            );
            return;
        }
    };
    let realm = crate::email::RealmContext {
        id: &e.realm_id,
        name: &e.realm_name,
    };
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            smtp,
            &realm,
            address,
            &mail.subject,
            Some(&mail.text),
            Some(&mail.html),
        )
    });
    if let Err(failure) = sent {
        // The `EmailException` and the exception chain the provider wrapped, as `Caused by:` lines.
        let mut detail = failure.error.message().to_owned();
        if let crate::email::Error::Email(_) = failure.error {
            detail = format!("org.keycloak.email.EmailException: {detail}");
        }
        if let Some(cause) = &failure.cause {
            detail = format!("{detail}\nCaused by: {}", crate::email::chain_text(cause));
        }
        log(
            crate::logging::Level::Error,
            "org.keycloak.events.email.EmailEventListenerProvider",
            &format!("Failed to send type mail: {detail}"),
        );
    }
}

fn log(level: crate::logging::Level, category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder(store: bool, types: &[&str]) -> EventBuilder {
        EventBuilder {
            store,
            enabled_types: types.iter().map(|t| (*t).to_owned()).collect(),
            logging: false,
            email: None,
            locale_headers: Vec::new(),
            queue: false,
            auth_session: None,
            trace: None,
            rolled_back: false,
            store_rolled_back: false,
            success_early: false,
            workflow_timed_out: false,
            event: Event {
                realm_id: "r".into(),
                realm_name: "realm".into(),
                ip_address: Some("127.0.0.1".into()),
                ..Event::default()
            },
            sent: Vec::new(),
            logged: Vec::new(),
            error_mdc: Vec::new(),
        }
    }

    fn column<'a>(w: &'a Write, name: &str) -> &'a Value {
        match w {
            Write::Insert { values, .. } => &values.iter().find(|(c, _)| *c == name).unwrap().1,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn errors_gain_the_error_suffix_once_and_successes_keep_the_type() {
        let mut b = builder(true, &[]);
        b.event("CLIENT_LOGIN")
            .detail("grant_type", Some("client_credentials"));
        b.error("invalid_client_credentials");
        b.error("client_not_found");
        assert_eq!(b.sent[0].event_type.as_deref(), Some("CLIENT_LOGIN_ERROR"));
        assert_eq!(b.sent[1].event_type.as_deref(), Some("CLIENT_LOGIN_ERROR"));
        assert_eq!(b.sent[1].error.as_deref(), Some("client_not_found"));
        assert_ne!(b.sent[0].id, b.sent[1].id);
        let mut s = builder(true, &[]);
        s.event("LOGIN").success();
        assert_eq!(s.sent[0].event_type.as_deref(), Some("LOGIN"));
        assert!(s.sent[0].error.is_none());
        let mut none = builder(true, &[]);
        none.error("x");
        assert!(none.sent.is_empty());
    }

    #[test]
    fn details_skip_empty_values_and_keep_one_entry_per_key() {
        let mut b = builder(true, &[]);
        b.detail("a", None).detail("b", Some(""));
        assert!(b.event.details.is_none());
        b.detail("a", Some("1"))
            .detail("a", Some("2"))
            .detail("c", Some("x\"y"));
        assert!(b.has_detail("a"));
        assert_eq!(b.event.details_json().unwrap(), r#"{"a":"2","c":"x\"y"}"#);
    }

    #[test]
    fn storing_follows_events_enabled_and_the_enabled_types() {
        let mut b = builder(true, &[]);
        b.event("REFRESH_TOKEN").success();
        b.event("LOGIN").success();
        assert!(!b.stored(&b.sent[0].clone()));
        assert!(b.stored(&b.sent[1].clone()));
        let mut only = builder(true, &["REFRESH_TOKEN"]);
        only.event("REFRESH_TOKEN").success();
        only.event("LOGIN").success();
        assert!(only.stored(&only.sent[0].clone()));
        assert!(!only.stored(&only.sent[1].clone()));
        let mut off = builder(false, &[]);
        off.event("LOGIN").success();
        assert!(!off.stored(&off.sent[0].clone()));
    }

    #[test]
    fn an_uncaught_exception_drops_the_stored_successes_but_not_the_stored_errors() {
        let mut b = builder(true, &[]);
        b.event("UPDATE_PROFILE").success();
        b.event("LOGIN").error("invalid_user_credentials");
        b.rollback();
        assert!(b.stored(&b.sent[0].clone()));
        b.uncaught();
        assert!(!b.stored(&b.sent[0].clone()));
        assert!(b.stored(&b.sent[1].clone()));
    }

    #[test]
    fn the_row_uses_the_long_value_column_for_details() {
        let mut b = builder(true, &[]);
        b.event("LOGIN")
            .client(Some("app"))
            .user(Some("u"))
            .session(Some("s"));
        b.detail("username", Some("alice"));
        b.success();
        let w = b.sent[0].row();
        assert!(column(&w, "details_json").is_null());
        assert_eq!(
            column(&w, "details_json_long_value"),
            r#"{"username":"alice"}"#
        );
        assert_eq!(column(&w, "type"), "LOGIN");
        assert_eq!(column(&w, "client_id"), "app");
        assert_eq!(column(&w, "ip_address"), "127.0.0.1");
        let mut bare = builder(true, &[]);
        bare.event("LOGOUT").success();
        assert!(column(&bare.sent[0].row(), "details_json_long_value").is_null());
    }
    #[test]
    fn the_jboss_logging_line_follows_the_listener_options() {
        let mut b = builder(false, &[]);
        b.event("LOGIN")
            .client(Some("app"))
            .user(None)
            .session(Some("s"));
        b.detail("user\nname", Some("it's \"x\"\ty"));
        b.error("invalid_user_credentials");
        let e = &b.sent[0];
        let defaults = crate::logging::event_listener::Options::default();
        assert_eq!(
            e.log_line(&defaults),
            "type=\"LOGIN_ERROR\", realmId=\"r\", realmName=\"realm\", clientId=\"app\", userId=\"null\", \
             sessionId=\"s\", ipAddress=\"127.0.0.1\", error=\"invalid_user_credentials\", \
             user name=\"it's \\\"x\\\" y\""
        );
        let raw = crate::logging::event_listener::Options {
            quotes: None,
            sanitize: false,
            ..defaults
        };
        assert_eq!(
            e.log_line(&raw),
            "type=LOGIN_ERROR, realmId=r, realmName=realm, clientId=app, userId=null, sessionId=s, \
             ipAddress=127.0.0.1, error=invalid_user_credentials, user name=it's \"x\"\ty"
        );
    }

    #[test]
    fn a_rolled_back_request_drops_its_success_lines_but_not_its_error_lines() {
        let mut b = builder(false, &[]);
        b.event("LOGIN").success();
        b.event("LOGIN").error("resolve_required_actions");
        assert!(b.logs(&b.sent[0]) && b.logs(&b.sent[1]));
        b.rollback();
        assert!(!b.logs(&b.sent[0]));
        assert!(b.logs(&b.sent[1]));
    }
    #[test]
    fn a_rolled_back_request_delivers_its_errors_but_not_its_successes_to_the_listeners() {
        let mut b = builder(false, &[]);
        b.event("LOGIN").success();
        b.event("LOGIN").error("resolve_required_actions");
        b.rollback();
        assert!(!b.delivered(&b.sent[0]));
        assert!(b.delivered(&b.sent[1]));
    }

    #[test]
    fn success_lines_carry_the_context_authentication_session_and_error_lines_do_not() {
        let mut b = builder(false, &[]);
        b.auth_session("root", "tab");
        b.event("LOGIN").success();
        b.event("LOGIN").error("invalid_user_credentials");
        let o = crate::logging::event_listener::Options {
            quotes: None,
            ..Default::default()
        };
        assert!(
            b.line(&b.sent[0], &o, true)
                .ends_with(", ipAddress=127.0.0.1, authSessionParentId=root, authSessionTabId=tab")
        );
        assert!(
            b.line(&b.sent[1], &o, false)
                .ends_with(", error=invalid_user_credentials")
        );
    }

    #[tokio::test]
    async fn success_lines_of_a_browser_request_carry_the_session_its_flow_made_the_contexts() {
        let o = crate::logging::event_listener::Options {
            quotes: None,
            ..Default::default()
        };
        let (lines, _) = within_request(async {
            let mut b = builder(false, &[]);
            b.event("LOGIN").success();
            let before = b.line(&b.sent[0], &o, false);
            set_context_auth_session("root", "tab");
            b.event("LOGIN").error("invalid_user_credentials");
            (
                before,
                b.line(&b.sent[0], &o, false),
                b.line(&b.sent[1], &o, false),
            )
        })
        .await;
        assert!(lines.0.ends_with(", ipAddress=127.0.0.1"));
        assert!(
            lines
                .1
                .ends_with(", authSessionParentId=root, authSessionTabId=tab")
        );
        assert!(lines.2.ends_with(", error=invalid_user_credentials"));
        // Outside a browser request nothing is recorded.
        set_context_auth_session("root", "tab");
        assert_eq!(context_auth_session(), None);
    }
}
