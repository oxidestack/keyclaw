//! `org.keycloak.testsuite:integration-arquillian-testsuite-providers` 26.5.3, the provider JAR upstream's old
//! Arquillian suite deploys into every server it starts (`testsuite/integration-arquillian/servers/auth-server/
//! services/testsuite-providers`; not on Maven Central, built from the submodule). Its realm resource `testing`
//! (`TestingResourceProvider`) is what `testingClient.testing()` calls; keyclaw serves the base class's lifecycle
//! endpoints of it:
//!
//! - `time-offset` (`GET`, `PUT`): `Time.getOffset` / `Time.setOffset`, the clock [`crate::clock`] that
//!   `testing-timeoffset` moves too; the map is `Map<String, String>`, so both values are strings.
//! - `remove-user-session`, `remove-user-sessions` (`POST`): `UserSessionProvider.removeUserSession(s)` in the realm
//!   the `realm` query parameter names.
//! - `poll-event-queue`, `poll-admin-event-queue`, `clear-event-queue`, `clear-admin-event-queue` (`POST`): the static
//!   queues of the JAR's `event-queue` event listener (`TestEventsListenerProvider`), which every realm listing that
//!   listener feeds after its transaction commits ([`on_events`], [`on_admin_event`]).
//!
//! Also served: the event store endpoints ([`event_store`]), the session and Infinispan time service ones
//! ([`sessions`]), the `export-import` sub-resource ([`export_import`]), `run-on-server` ([`run_on_server`]),
//! `run-model-test-on-server` ([`model_test`]), the `ldap/{realm}` sub-resource's `create-ldap-provider` ([`ldap`],
//! with its own method matching), the `event-queue-context-details` listener ([`CONTEXT_DETAILS_LISTENER`]) and
//! `get-provider-implementation-class` (the wire view of the JAR's built-in overrides), the `cache/{cache}`
//! sub-resource ([`cache`]) for the public key cache, the feature endpoints ([`features`]) and
//! `update-pass-through-auth-state` ([`passthrough`]). The resource's other endpoints (truststore, ...) are not served: they answer as an unknown
//! path.
//!
//! RESTEasy Reactive routes by method first (oracle): the class has `GET`,
//! `POST` and `PUT` methods, so any other method is 405 on every path below `testing`, `HEAD` is served only where a
//! `GET` is (405 elsewhere), `OPTIONS` answers every path with the class's methods, and a `GET`, `POST` or `PUT` that
//! matches no path of its method is 404.

mod cache;
mod event_store;
mod export_import;
mod features;
mod federation;
mod ldap;
mod model_test;
mod organization_cache;
mod passthrough;
mod run_on_server;
mod sessions;
mod simulate_post;
pub(crate) mod sync_dummy;
mod sync_federation;
mod user_queries;

use std::collections::VecDeque;
use std::sync::Mutex;

use super::boxed;
use super::timeoffset::json;
pub(super) use super::timeoffset::{json as json_answer, uncaught};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self as rest_json, BindError, Json, Shape};
use crate::oidc::event::Event;
use crate::realm::Realm;
use crate::realm::http::security_headers;

pub const ID: &str = "testing";

/// `TestEventsListenerProviderFactory.PROVIDER_ID`.
pub const LISTENER: &str = "event-queue";

/// `TestEventsListenerContextDetailsProviderFactory.PROVIDER_ID`: the `event-queue` listener that adds the session
/// context's realm name and client id to each event's details.
pub const CONTEXT_DETAILS_LISTENER: &str = "event-queue-context-details";

/// The evidence for the JAR (`super::identify`): the services files of the factories served here, and the Maven
/// coordinates. Two builds from the submodule give the same entries.
pub const EVIDENCE: &[(&str, u64, u32)] = &[
    // org.keycloak.testsuite.rest.TestingResourceProviderFactory and five other realm resources.
    (
        "META-INF/services/org.keycloak.services.resource.RealmResourceProviderFactory",
        1095,
        0xc920_f79f,
    ),
    // org.keycloak.testsuite.events.TestEventsListenerProviderFactory (`event-queue`) and
    // TestEventsListenerContextDetailsProviderFactory (`event-queue-context-details`).
    (
        "META-INF/services/org.keycloak.events.EventListenerProviderFactory",
        1460,
        0xda28_ec8c,
    ),
    (
        "META-INF/maven/org.keycloak.testsuite/integration-arquillian-testsuite-providers/pom.properties",
        100,
        0x2263_a898,
    ),
];

/// The evidence for `org.keycloak:keycloak-client-testsuite-providers` 26.0.12, which keycloak-client's own test suite
/// (`testsuite/providers` of keycloak/keycloak-client at tag 26.0.12; not on Maven Central, built by the suite) deploys
/// into every server it starts (`KeycloakContainersServerProvider`). Its factories are this module's
/// `event-queue` listener and its context-details variant, the same classes and the same services file as the old
/// suite's JAR; its other content is deployed script policies (`super::scripts`) and the suite's TLS stores.
pub const KEYCLOAK_CLIENT_EVIDENCE: &[(&str, u64, u32)] = &[
    (
        "META-INF/services/org.keycloak.events.EventListenerProviderFactory",
        1460,
        0xda28_ec8c,
    ),
    (super::scripts::DESCRIPTOR, 3290, 0xad7e_07cd),
    (
        "META-INF/maven/org.keycloak/keycloak-client-testsuite-providers/pom.properties",
        84,
        0x2bd8_5b99,
    ),
];

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const NOT_ACCEPTABLE: &str = r#"{"error":"HTTP 406 Not Acceptable"}"#;
/// `MediaType.APPLICATION_JSON` and `MediaType.TEXT_PLAIN_UTF_8` as `@Produces` names them (the charset plays no part
/// in matching an `Accept` range).
pub(super) const JSON: &str = "application/json";
const TEXT_PLAIN: &str = "text/plain";
/// `ErrorResponse.error("Realm not found", NOT_FOUND)`.
const REALM_NOT_FOUND_ERROR_MESSAGE: &str = r#"{"errorMessage":"Realm not found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const REALM_DOES_NOT_EXIST: &str = r#"{"error":"Realm does not exist"}"#;
const REALM_NOT_FOUND: &str = r#"{"error":"Realm not found"}"#;
const SESSION_NOT_FOUND: &str = r#"{"error":"Session not found"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

/// `TestEventsListenerProvider.events` / `adminEvents`: static, so one queue per server for every realm. Each entry is
/// the representation `ModelToRepresentation.toRepresentation` makes of the event when it is polled.
static EVENTS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static ADMIN_EVENTS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

fn queue(admin: bool) -> std::sync::MutexGuard<'static, VecDeque<String>> {
    let q = if admin { &ADMIN_EVENTS } else { &EVENTS };
    q.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `id` names an event listener of a JAR keyclaw serves (accepted by `PUT events/config` when the old
/// suite's JAR or keycloak-client's is deployed: both declare the two listeners with the same services file).
pub fn known_listener(id: &str) -> bool {
    (id == LISTENER || id == CONTEXT_DETAILS_LISTENER)
        && (super::enabled(super::Known::TestsuiteProviders)
            || super::enabled(super::Known::KeycloakClientProviders))
}

/// Whether a realm with these listeners feeds the queues.
pub fn listening(listeners: &[String]) -> bool {
    listeners.iter().any(|l| known_listener(l))
}

/// The queue listeners of the realm `realm_id` lists, as the realm's listener set iterates them: the
/// context-details one first (the oracle queues its copy first whatever order `events/config` named them in). A
/// realm that is gone by the commit counts as listing `event-queue` alone: the caller saw a queue listener.
fn queue_listeners(realm_id: &str) -> (Option<std::sync::Arc<Realm>>, bool, bool) {
    let Some(realm) = crate::realm::realm_by_id(realm_id) else {
        return (None, false, true);
    };
    let listed = |id: &str| realm.rows.events_listeners.iter().any(|l| l == id);
    let (details, plain) = (listed(CONTEXT_DETAILS_LISTENER), listed(LISTENER));
    (Some(realm), details, plain)
}

/// `TestEventsListenerContextDetailsProvider.onEvent`: a clone of the event with `context.realmName` (the session
/// context's realm, the event's) and `context.clientId` (the context's client: set once the request resolved an
/// enabled client, so none for an unknown or disabled one) among its details, created when it had none.
fn with_context_details(event: &Event, realm: &Realm) -> Event {
    let mut event = event.clone();
    let details = event.details.get_or_insert_with(Vec::new);
    let mut put = |k: &str, v: &str| match details.iter_mut().find(|(key, _)| key == k) {
        Some(entry) => entry.1 = v.to_owned(),
        None => details.push((k.to_owned(), v.to_owned())),
    };
    put("context.realmName", &realm.name);
    if let Some(client) = event
        .client_id
        .as_deref()
        .and_then(|id| realm.client_by_client_id(id))
        .filter(|c| c.enabled)
    {
        let client_id = client.client_id.clone();
        put("context.clientId", &client_id);
    }
    event
}

/// `TestEventsListenerProvider.onEvent(Event)` for the events a request sent, once its transaction committed: once
/// per queue listener the event's realm lists.
pub fn on_events(events: &[Event]) {
    let mut q = queue(false);
    for e in events {
        let (realm, details, plain) = queue_listeners(&e.realm_id);
        if let Some(realm) = realm.as_deref().filter(|_| details) {
            q.push_back(event_representation(&with_context_details(e, realm)));
        }
        if plain {
            q.push_back(event_representation(e));
        }
    }
}

/// `TestEventsListenerProvider.onEvent(AdminEvent, boolean)` once the request's transaction committed, once per queue
/// listener the event's realm lists (the context-details listener does not change admin events): the representation
/// is kept whatever `includeRepresentation` says.
pub fn on_admin_event(representation: String) {
    // `AdminEventRepresentation` starts with `id`, `time` and the event's `realmId` (`admin_event_representation`).
    let realm_id = representation
        .split_once(r#""realmId":""#)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map_or("", |(id, _)| id);
    let (_, details, plain) = queue_listeners(realm_id);
    let mut q = queue(true);
    if details && plain {
        q.push_back(representation.clone());
    }
    q.push_back(representation);
}

/// An object of the given members (values as JSON text), null ones left out (`NON_NULL`).
fn object(members: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = members
        .iter()
        .filter_map(|(k, v)| Some(format!("{}:{}", json_string(k), v.as_ref()?)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn text(s: Option<&str>) -> Option<String> {
    s.map(json_string)
}

/// A `Map<String, String>` as JSON, in the given order (a `HashMap` upstream; its order is not contract).
pub fn string_map(entries: &[(String, String)]) -> String {
    let members: Vec<String> = entries
        .iter()
        .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// `ModelToRepresentation.toRepresentation(Event)`: `EventRepresentation`.
pub fn event_representation(e: &Event) -> String {
    object(&[
        ("id", text(Some(&e.id))),
        ("time", Some(e.time.to_string())),
        ("type", text(e.event_type.as_deref())),
        ("realmId", text(Some(&e.realm_id))),
        ("clientId", text(e.client_id.as_deref())),
        ("userId", text(e.user_id.as_deref())),
        ("sessionId", text(e.session_id.as_deref())),
        ("ipAddress", text(e.ip_address.as_deref())),
        ("error", text(e.error.as_deref())),
        ("details", e.details.as_deref().map(string_map)),
    ])
}

/// An admin event as `AdminEventBuilder` sends it to the listeners.
pub struct AdminEvent<'a> {
    pub id: &'a str,
    pub time: i64,
    pub realm_id: &'a str,
    pub auth_realm_id: &'a str,
    pub auth_client_id: &'a str,
    pub auth_user_id: &'a str,
    pub ip_address: &'a str,
    pub operation_type: Option<&'a str>,
    pub resource_type: Option<&'a str>,
    pub resource_path: Option<&'a str>,
    pub representation: Option<&'a str>,
    pub details: &'a [(String, String)],
}

/// `ModelToRepresentation.toRepresentation(AdminEvent)`: `AdminEventRepresentation`.
pub fn admin_event_representation(e: &AdminEvent<'_>) -> String {
    let auth = object(&[
        ("realmId", text(Some(e.auth_realm_id))),
        ("clientId", text(Some(e.auth_client_id))),
        ("userId", text(Some(e.auth_user_id))),
        ("ipAddress", text(Some(e.ip_address))),
    ]);
    object(&[
        ("id", text(Some(e.id))),
        ("time", Some(e.time.to_string())),
        ("realmId", text(Some(e.realm_id))),
        ("authDetails", Some(auth)),
        ("operationType", text(e.operation_type)),
        ("resourceType", text(e.resource_type)),
        ("resourcePath", text(e.resource_path)),
        ("representation", text(e.representation)),
        (
            "details",
            (!e.details.is_empty()).then(|| string_map(e.details)),
        ),
    ])
}

/// `/realms/{realm}/testing[/{sub}]`.
pub async fn handle(request: &Request, realm: &str, sub: &str) -> Response {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        // `KeycloakErrorHandler` renders the `NotFoundException` of an HTML request as the error page of the admin
        // realm (`resolveRealm`: the path's realm does not exist; `testsuite_providers_accept_html`).
        if let Some(page) = crate::realm::realm("master")
            .and_then(|master| crate::theme::resources::error_handler_page(request, &master, 404))
        {
            return head_without_body(request, page).reason("Not Found");
        }
        return json(None, 404, REALM_DOES_NOT_EXIST);
    };
    let realm = &*realm;
    if let Some(rest) = sub.strip_prefix("export-import") {
        if rest.is_empty() || rest.starts_with('/') {
            return boxed(|| export_import::handle(request, realm, rest.trim_start_matches('/')))
                .await;
        }
    }
    if let Some(rest) = sub.strip_prefix("ldap/") {
        return boxed(|| ldap::handle(request, realm, rest)).await;
    }
    if let Some(answer) = sub
        .strip_prefix("cache/")
        .filter(|rest| !rest.is_empty())
        .and_then(|rest| cache::handle(request, realm, rest))
    {
        return answer;
    }
    let answer = match features::handle(request, realm, sub) {
        Some(answer) => answer,
        None => boxed(|| answer(request, realm, sub)).await,
    };
    // RESTEasy picks the entity writer after the method ran, so a method returning an entity type (null included)
    // whose `@Produces` type no `Accept` range admits has done its work and answers 406; one that threw keeps its
    // error, and routing errors (415) come first (`tests/scenarios/testsuite_providers_present_accept.json`).
    match produces(request.method.as_str(), sub)
        .or_else(|| features::produces(request.method.as_str(), sub))
    {
        Some(produced) if answer.status < 300 && !admits(request, produced) => {
            not_acceptable(request, realm)
        }
        _ => answer,
    }
}

/// The `@Produces` type of the `TestingResourceProvider` method `(method, sub)` routes to, when it returns an entity
/// type: `getLastSessionRefresh` :187, `getClientSessionsCountInUserSession` :229, `getTimeOffset` :245,
/// `setTimeOffset` :256, `getEvent` :272, `getAdminEvent` :284, `queryEvents` :353, `getAdminEvents` :477,
/// `validCredentials` :630, `getUserByFederatedIdentity` :641, `getUserByUsernameFromFedProviderFactory` :654,
/// `getClientAuthFlow` :666, `getResetCredFlow` :676, `getUserByServiceAccountClient` :686, `runOnServer` :769,
/// `runModelTestOnServer` :792, `getProviderClassName` :1034 (upstream/keycloak/testsuite/integration-arquillian/
/// servers/auth-server/services/testsuite-providers/src/main/java/org/keycloak/testsuite/rest/
/// TestingResourceProvider.java). The methods returning `Response` or `void` never answer 406.
fn produces(method: &str, sub: &str) -> Option<&'static str> {
    match (method, sub) {
        (
            "GET" | "HEAD",
            "time-offset"
            | "query-events"
            | "query-admin-events"
            | "get-last-session-refresh"
            | "get-client-sessions-count"
            | "token-context"
            | "get-provider-implementation-class"
            | "valid-credentials"
            | "user-by-federated-identity"
            | "user-by-username-from-fed-factory"
            | "get-client-auth-flow"
            | "get-reset-cred-flow"
            | "get-user-by-service-account-client",
        )
        | ("PUT", "time-offset")
        | (
            "POST",
            "poll-event-queue" | "poll-admin-event-queue" | "update-pass-through-auth-state",
        ) => Some(JSON),
        ("POST", "run-on-server" | "run-model-test-on-server") => Some(TEXT_PLAIN),
        _ => None,
    }
}

/// The `Accept` header admits the produced type `produced` (`type/subtype`): absent, or one range is `*/*`,
/// `type/*` or the type itself. The oracle ignores `q`: `application/json;q=0` and `text/plain,
/// application/json;q=0.1` get the JSON entity (`testsuite_providers_present_accept`,
/// `testsuite_providers_present_test_dir`).
pub(super) fn admits(request: &Request, produced: &str) -> bool {
    let Some(accept) = request.header("Accept") else {
        return true;
    };
    let family = produced.split_once('/').map_or(produced, |(t, _)| t);
    accept.split(',').any(|range| {
        let essence = range
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        essence.is_empty()
            || essence == "*/*"
            || essence == produced
            || essence.strip_suffix("/*").is_some_and(|t| t == family)
    })
}

/// RESTEasy's `NotAcceptableException` as `KeycloakErrorHandler` answers it: the login theme's error page of `realm`
/// to an HTML request (`MediaTypeMatcher.isHtmlRequest`: a `text/html` or `text/*` range, `q` ignored), else the JSON
/// error; a `HEAD` gets the head alone, without a `content-length` (`testsuite_providers_accept_html`).
pub(super) fn not_acceptable(request: &Request, realm: &Realm) -> Response {
    if let Some(page) = crate::theme::resources::error_handler_page(request, realm, 406) {
        return head_without_body(request, page).reason("Not Acceptable");
    }
    if request.method == "HEAD" {
        return security_headers(
            Response::new(406).header("Content-Type", "application/json"),
            Some(realm),
            true,
        )
        .reason("Not Acceptable");
    }
    json(Some(realm), 406, NOT_ACCEPTABLE).reason("Not Acceptable")
}

/// `page` as a `HEAD` answers it: the head alone, without a `content-length`.
fn head_without_body(request: &Request, mut page: Response) -> Response {
    if request.method == "HEAD" {
        page.headers.retain(|(k, _)| *k != "content-length");
        page.body.clear();
    }
    page
}

/// The method `(method, sub)` routes to, run.
async fn answer(request: &Request, realm: &Realm, sub: &str) -> Response {
    match (request.method.as_str(), sub) {
        ("OPTIONS", _) => {
            crate::admin::automatic_options(request, Some(realm), "HEAD, POST, GET, OPTIONS, PUT")
        }
        ("GET", "time-offset") => time_offset(realm),
        ("HEAD", "time-offset") => security_headers(
            Response::new(200).header("Content-Type", "application/json;charset=UTF-8"),
            Some(realm),
            true,
        ),
        ("PUT", "time-offset") => set_time_offset(request, realm),
        ("POST", "run-on-server") => boxed(|| run_on_server::handle(request, realm)).await,
        ("POST", "run-model-test-on-server") => boxed(|| model_test::handle(request, realm)).await,
        ("POST", "remove-user-session") => boxed(|| remove_user_session(request, realm)).await,
        ("POST", "remove-user-sessions") => boxed(|| remove_user_sessions(request, realm)).await,
        ("POST", "poll-event-queue") => poll(request, realm, false),
        ("POST", "email-event-listener-provide/add-events") => {
            email_events(request, realm, crate::email::event::add)
        }
        ("POST", "email-event-listener-provide/remove-events") => {
            email_events(request, realm, crate::email::event::remove)
        }
        ("POST", "poll-admin-event-queue") => poll(request, realm, true),
        ("POST", "clear-event-queue") => {
            queue(false).clear();
            crate::admin::no_content(request, Some(realm))
        }
        ("POST", "clear-admin-event-queue") => {
            queue(true).clear();
            crate::admin::no_content(request, Some(realm))
        }
        ("GET" | "HEAD", "clear-event-store-for-realm") => {
            boxed(|| event_store::clear(request, realm, false)).await
        }
        ("GET" | "HEAD", "clear-admin-event-store-for-realm") => {
            boxed(|| event_store::clear(request, realm, true)).await
        }
        ("GET" | "HEAD", "clear-admin-event-store-older-than") => {
            boxed(|| event_store::clear_admin_older_than(request, realm)).await
        }
        ("GET" | "HEAD", "no-cache-annotated-endpoint") => no_cache_annotated(request, realm),
        ("GET" | "HEAD", "modify-truststore-spi-hostname-policy") => {
            modify_truststore_hostname_policy(request, realm)
        }
        ("GET" | "HEAD", "disable-truststore-spi") => {
            crate::outgoing::disable_truststore();
            crate::admin::no_content_with(request, Some(realm), true)
        }
        ("GET" | "HEAD", "reenable-truststore-spi") => reenable_truststore(request, realm),
        ("GET" | "HEAD", "set-system-property") => set_system_property(request, realm),
        ("GET" | "HEAD", "reinitialize-provider-factory-with-system-properties-scope") => {
            reinitialize_provider_factory(request, realm)
        }
        ("PUT", "set-krb5-conf-file") => set_krb5_conf_file(request, realm),
        ("GET" | "HEAD", "clear-expired-events") => {
            boxed(|| event_store::clear_expired(request, realm)).await
        }
        ("GET" | "HEAD", "query-events") => {
            boxed(|| event_store::query_events(request, realm)).await
        }
        ("GET" | "HEAD", "query-admin-events") => {
            boxed(|| event_store::query_admin_events(request, realm)).await
        }
        ("PUT", "on-event") => boxed(|| event_store::on_event(request, realm)).await,
        ("POST", "on-admin-event") => boxed(|| event_store::on_admin_event(request, realm)).await,
        ("GET" | "HEAD", "get-last-session-refresh") => {
            boxed(|| sessions::last_session_refresh(request, realm)).await
        }
        ("GET" | "HEAD", "token-context") => sessions::token_context(request, realm),
        ("GET" | "HEAD", "pre-authorized-code") => {
            boxed(|| sessions::pre_authorized_code(request, realm)).await
        }
        ("GET" | "HEAD", "get-client-sessions-count") => {
            boxed(|| sessions::client_sessions_count(request, realm)).await
        }
        ("GET" | "HEAD", "get-authentication-session-tabs-count") => {
            sessions::authentication_session_tabs_count(request, realm)
        }
        ("GET" | "HEAD", "get-provider-implementation-class") => provider_class(request, realm),
        ("GET" | "HEAD", "valid-credentials") => {
            boxed(|| user_queries::valid_credentials(request, realm)).await
        }
        ("GET" | "HEAD", "user-by-federated-identity") => {
            boxed(|| user_queries::user_by_federated_identity(request, realm)).await
        }
        ("GET" | "HEAD", "user-by-username-from-fed-factory") => {
            boxed(|| user_queries::user_from_dummy_factory(request, realm)).await
        }
        ("GET" | "HEAD", "get-client-auth-flow") => {
            boxed(|| user_queries::flow(request, realm, false)).await
        }
        ("GET" | "HEAD", "get-reset-cred-flow") => {
            boxed(|| user_queries::flow(request, realm, true)).await
        }
        ("GET" | "HEAD", "get-user-by-service-account-client") => {
            boxed(|| user_queries::service_account_user(request, realm)).await
        }
        ("GET" | "HEAD", "uncaught-error") => uncaught_error(request, realm),
        ("GET" | "HEAD", "simulate-post-request") => simulate_post::handle(request, realm),
        ("POST", "remove-expired") => boxed(|| sessions::remove_expired(request, realm)).await,
        ("POST", "update-pass-through-auth-state") => passthrough::update(request, realm),
        ("POST", "set-testing-infinispan-time-service") => {
            sessions::set_time_service(request, realm)
        }
        ("POST", "revert-testing-infinispan-time-service") => {
            sessions::revert_time_service(request, realm)
        }
        ("HEAD", _) => security_headers(
            Response::new(405).header("Content-Type", "application/json"),
            Some(realm),
            true,
        ),
        ("GET" | "POST" | "PUT", _) => json(Some(realm), 404, NOT_FOUND),
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    }
}

/// `addEventsToEmailEventListenerProvider` / `removeEventsToEmailEventListenerProvider`: change the `email`
/// listener's included events; a null or empty list does nothing (204 all the same).
fn email_events(request: &Request, realm: &Realm, change: fn(&[String])) -> Response {
    match event_store::bind_event_types(request, realm) {
        Ok(types) => {
            if let Some(types) = types.filter(|t| !t.is_empty()) {
                change(&types);
            }
            crate::admin::no_content(request, Some(realm))
        }
        Err(answer) => answer,
    }
}

/// `uncaughtError()` (`testing/uncaught-error`): `throw new RuntimeException("Uncaught error")`, which
/// `KeycloakErrorHandler` answers as the login theme's error page to an HTML request, else the JSON error.
fn uncaught_error(request: &Request, realm: &Realm) -> Response {
    const EXCEPTION: &str = "java.lang.RuntimeException: Uncaught error";
    if let Some(page) = crate::theme::resources::error_handler_page(request, realm, 500) {
        super::timeoffset::log_uncaught(EXCEPTION);
        return head_without_body(request, page).reason("Internal Server Error");
    }
    uncaught(realm, EXCEPTION)
}

/// `getTimeOffset()`: a `HashMap<String, String>` of `currentTime` and `offset`, in the oracle's order.
fn time_offset(realm: &Realm) -> Response {
    let body = string_map(&[
        (
            "currentTime".into(),
            crate::clock::current_time().to_string(),
        ),
        ("offset".into(), crate::clock::offset().to_string()),
    ]);
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}

/// What `session.getProvider(providerClass[, providerId]).getClass().getName()` names with this JAR deployed, for the
/// SPIs its built-in overrides replace (`org.keycloak.examples.providersoverride`): the factory with the highest
/// `order()` wins an id, a custom one a tie with the built-in (`ProvidersOverrideTest`), and the SPI's default
/// provider (no id) is the highest-ordered factory (oracle).
const PROVIDER_CLASSES: &[(&str, Option<&str>, &str)] = &[
    (
        "org.keycloak.authentication.Authenticator",
        Some("direct-grant-validate-username"),
        "org.keycloak.examples.providersoverride.CustomValidateUsername",
    ),
    (
        "org.keycloak.authentication.Authenticator",
        Some("direct-grant-validate-password"),
        "org.keycloak.examples.providersoverride.CustomValidatePassword2",
    ),
    // `CustomValidateOTP` keeps the default order 0, below the built-in's.
    (
        "org.keycloak.authentication.Authenticator",
        Some("direct-grant-validate-otp"),
        "org.keycloak.authentication.authenticators.directgrant.ValidateOTP",
    ),
    (
        "org.keycloak.authentication.Authenticator",
        Some("auth-cookie"),
        "org.keycloak.authentication.authenticators.browser.CookieAuthenticator",
    ),
    (
        "org.keycloak.authentication.Authenticator",
        None,
        "org.keycloak.examples.providersoverride.CustomValidatePassword2",
    ),
    (
        "org.keycloak.forms.login.LoginFormsProvider",
        Some("freemarker"),
        "org.keycloak.examples.providersoverride.CustomLoginFormsProvider",
    ),
    (
        "org.keycloak.forms.login.LoginFormsProvider",
        None,
        "org.keycloak.examples.providersoverride.CustomLoginFormsProvider",
    ),
    (
        "org.keycloak.email.EmailSenderProvider",
        Some("default"),
        "org.keycloak.examples.providersoverride.CustomDefaultEmailSenderProvider2",
    ),
    (
        "org.keycloak.email.EmailSenderProvider",
        None,
        "org.keycloak.examples.providersoverride.CustomDefaultEmailSenderProvider2",
    ),
];

/// `getProviderClassName` (`get-provider-implementation-class`): the implementation class of the provider, as text.
/// An empty `providerId` is none. A class that is not one, or an id with no factory, throws (an uncaught 500).
/// keyclaw knows the classes of [`PROVIDER_CLASSES`] only; any other pair answers as an id with no factory.
fn provider_class(request: &Request, realm: &Realm) -> Response {
    let class = crate::admin::realms::query_param(request, "providerClass");
    let id = crate::admin::realms::query_param(request, "providerId").filter(|id| !id.is_empty());
    let Some(class) = class.filter(|c| PROVIDER_CLASSES.iter().any(|(k, _, _)| k == c)) else {
        return match crate::admin::realms::query_param(request, "providerClass") {
            None => uncaught(realm, "java.lang.NullPointerException"),
            Some(c) => uncaught(
                realm,
                &format!("java.lang.RuntimeException: Cannot find provider class: {c}"),
            ),
        };
    };
    let Some((_, _, implementation)) = PROVIDER_CLASSES
        .iter()
        .find(|(k, i, _)| *k == class && *i == id.as_deref())
    else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    let r = Response::new(200)
        .header("content-length", implementation.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(*implementation)
}

/// `@Consumes(APPLICATION_JSON)`: no content type is taken as JSON; parameters and case do not matter.
fn consumes_json(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("application/json")
    })
}

/// `415` for a body whose content type `@Consumes(APPLICATION_JSON)` refuses.
fn unsupported(realm: &Realm) -> Response {
    json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type")
}

/// A `GET`/`POST`/`PUT` with a parameter the method's conversion refuses (`@QueryParam Integer` and the like): 404.
fn not_found(realm: &Realm) -> Response {
    json(Some(realm), 404, NOT_FOUND)
}

/// `Response.noContent()` or a `void` method's 204.
fn no_content(request: &Request, realm: &Realm) -> Response {
    crate::admin::no_content(request, Some(realm))
}

/// The query parameters as JAX-RS hands them to `@QueryParam`: decoded, an empty value read as absent.
struct Params(Vec<(String, String)>);

impl Params {
    fn of(request: &Request) -> Params {
        let query = request.target.split_once('?').map_or("", |(_, q)| q);
        let decode = |s: &str| crate::realm::http::percent_decode(&s.replace('+', " "));
        Params(
            query
                .split(crate::realm::http::QUERY_SEPARATORS)
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (decode(k), decode(v))
                })
                .filter(|(_, v)| !v.is_empty())
                .collect(),
        )
    }

    /// A single-valued parameter: its first value.
    fn one(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }

    /// A `List<String>` parameter: every value.
    fn all(&self, name: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

/// What a body binds to as `Map<String, String>`: the members (`None` for a null value), `Ok(None)` for a null map, or
/// the 400 body for one that does not bind. Jackson coerces scalars to their text.
fn bind(body: &[u8]) -> Result<Option<Vec<(String, Option<String>)>>, &'static str> {
    const MAPPING: &str =
        r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#;
    const SYNTAX: &str =
        r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#;
    match rest_json::bind_shape(body, Shape::Map(&Shape::Str), "Map") {
        Err((BindError::Null, _)) => Ok(None),
        Err((BindError::Syntax, _)) => Err(SYNTAX),
        Err(_) => Err(MAPPING),
        Ok(Json::Object(members)) => members
            .into_iter()
            .map(|(k, v)| match v {
                Json::Null => Ok((k, None)),
                Json::Bool(b) => Ok((k, Some(b.to_string()))),
                Json::Number(n) | Json::String(n) => Ok((k, Some(n))),
                Json::Array(_) | Json::Object(_) => Err(MAPPING),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Ok(_) => Err(MAPPING),
    }
}

/// `Integer.parseInt(s)`, or the `NumberFormatException` message.
fn parse_int(s: Option<&str>) -> Result<i32, String> {
    let Some(s) = s else {
        return Err("Cannot parse null string".to_owned());
    };
    // `parseInt` takes one optional sign and ASCII digits; Rust's `i32` parser accepts the same strings.
    s.parse::<i32>()
        .map_err(|_| format!("For input string: \"{s}\""))
}

/// `setTimeOffset(Map<String, String> time)`: `Time.setOffset(Integer.parseInt(time.get("offset")))`, then the map
/// `getTimeOffset` answers. A reset to 0 publishes `ResetTimeOffsetEvent`, which only Infinispan's and the testing
/// timers' state listens to.
fn set_time_offset(request: &Request, realm: &Realm) -> Response {
    if !consumes_json(request) {
        return unsupported(realm);
    }
    let time = match bind(&request.body) {
        Err(body) => return json(Some(realm), 400, body),
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "java.util.Map.get(Object)" because "time" is null"#,
            );
        }
        Ok(Some(time)) => time,
    };
    // A `HashMap`: a repeated key keeps its last value.
    let offset = time
        .iter()
        .rev()
        .find(|(k, _)| k == "offset")
        .and_then(|(_, v)| v.as_deref());
    match parse_int(offset) {
        Ok(offset) => {
            crate::clock::set_offset(offset);
            time_offset(realm)
        }
        Err(message) => uncaught(
            realm,
            &format!("java.lang.NumberFormatException: {message}"),
        ),
    }
}

/// `getRealmByName(@QueryParam("realm"))`: `NotFoundException("Realm not found")` when absent.
fn realm_param(request: &Request) -> Option<std::sync::Arc<Realm>> {
    crate::admin::realms::query_param(request, "realm").and_then(|name| crate::realm::realm(&name))
}

/// `removeUserSession`: the realm's online session of that id as `getUserSession` serves it (through the session
/// cache, [`crate::oidc::session_cache::get`]: the timeouts alone, so a remember-me session after the realm turns
/// remember me off too), or 404 `Session not found`.
async fn remove_user_session(request: &Request, realm: &Realm) -> Response {
    let Some(target) = realm_param(request) else {
        return json(Some(realm), 404, REALM_NOT_FOUND);
    };
    // A null id fails in the cache (scenario `testsuite_remove_user_session_remember_me_off`).
    let Some(id) = crate::admin::realms::query_param(request, "session") else {
        return uncaught(
            realm,
            "java.lang.NullPointerException: Null keys are not supported!",
        );
    };
    let stored = match crate::oidc::session::load(&id, false, "").await {
        Ok(row) => crate::oidc::session_cache::get(&target, &id, false, row).map(|c| c.session),
        Err(e) => return uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    };
    let Some(stored) = stored else {
        return json(Some(realm), 404, SESSION_NOT_FOUND);
    };
    let writes = crate::oidc::session::remove_user_session_writes(&stored.id, false);
    if let Err(e) = crate::store::backend().execute(&writes).await {
        return uncaught(realm, &format!("java.lang.RuntimeException: {e}"));
    }
    crate::admin::no_content(request, Some(realm))
}

/// The JVM system properties the suite sets through `set-system-property`, read back by whoever reads them
/// (`CustomOIDCWellKnownProviderFactory` reads `oidc.wellknown.include.client.scopes` at init only).
static SYSTEM_PROPERTIES: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

/// `setSystemPropertyOnServer` (`GET`, `void`, `@NoCache`): a null value removes the property, a null name is the
/// `NullPointerException` of `Hashtable.remove(null)` / `System.setProperty(null, ..)` (scenario
/// `testsuite_providers_set_system_property`).
/// `getNoCacheAnnotatedEndpointResponse`: `204` whose programmatic `CacheControl` (`max-age`) the `@NoCache`
/// annotation overrides with `Cache-Control: no-cache`; the parameter is required (`requireNonNull`).
fn no_cache_annotated(request: &Request, realm: &Realm) -> Response {
    let age = crate::admin::realms::query_param(request, "programmatic_max_age_value");
    match age {
        None => uncaught(realm, "java.lang.NullPointerException"),
        Some(v) if v.parse::<i32>().is_err() => json(Some(realm), 404, NOT_FOUND),
        Some(_) => crate::admin::no_content_with(request, Some(realm), true),
    }
}

/// `modifyTruststoreSpiHostnamePolicy`: the truststore provider replaced by one with the query's
/// `HostnameVerificationPolicy` (`ANY`, `WILDCARD`, `STRICT`, `DEFAULT`; another value does not bind: 404).
fn modify_truststore_hostname_policy(request: &Request, realm: &Realm) -> Response {
    let policy = crate::admin::realms::query_param(request, "hostnamePolicy");
    match policy.as_deref() {
        Some(p @ ("ANY" | "WILDCARD" | "STRICT" | "DEFAULT")) => {
            crate::outgoing::override_hostname_policy(p == "ANY");
            crate::admin::no_content_with(request, Some(realm), true)
        }
        Some(_) => json(Some(realm), 404, NOT_FOUND),
        None => uncaught(realm, "java.lang.NullPointerException"),
    }
}

/// `reenableTruststoreSpi`: the provider `modify` or `disable` replaced, back; an `IllegalStateException` when none was.
fn reenable_truststore(request: &Request, realm: &Realm) -> Response {
    if crate::outgoing::reenable_hostname_policy() {
        crate::admin::no_content_with(request, Some(realm), true)
    } else {
        uncaught(
            realm,
            "java.lang.IllegalStateException: Cannot reenable provider as it was not disabled",
        )
    }
}

/// `reinitializeProviderFactoryWithSystemPropertiesScope` (`GET`, `void`): `factory.init(new
/// Config.SystemPropertiesScope(prefix))` of the provider factory the query names. Only the OIDC login protocol's
/// factory (`org.keycloak.protocol.LoginProtocol`, `openid-connect`) is modelled, and of its options the one
/// the suite flips, `allow-multiple-audiences-for-jwt-client-authentication`; a class or provider id the server does
/// not know is the `ClassNotFoundException` / `NullPointerException` of the lookup.
fn reinitialize_provider_factory(request: &Request, realm: &Realm) -> Response {
    let query = |name: &str| crate::admin::realms::query_param(request, name);
    let (Some(kind), Some(id), Some(prefix)) = (
        query("provider-type"),
        query("provider-id"),
        query("system-properties-prefix"),
    ) else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    if kind != "org.keycloak.protocol.LoginProtocol" || id != "openid-connect" {
        return uncaught(realm, &format!("java.lang.ClassNotFoundException: {kind}"));
    }
    let key = format!("{prefix}allow-multiple-audiences-for-jwt-client-authentication");
    let allowed = SYSTEM_PROPERTIES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|(k, v)| *k == key && v.eq_ignore_ascii_case("true"));
    crate::oidc::client_auth::set_multiple_audiences_allowed(allowed);
    crate::admin::no_content_with(request, Some(realm), false)
}

fn set_system_property(request: &Request, realm: &Realm) -> Response {
    let Some(name) = crate::admin::realms::query_param(request, "property-name") else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    let value = crate::admin::realms::query_param(request, "property-value");
    let mut properties = SYSTEM_PROPERTIES.lock().unwrap_or_else(|e| e.into_inner());
    properties.retain(|(k, _)| *k != name);
    if let Some(value) = value {
        properties.push((name, value));
    }
    crate::admin::no_content_with(request, Some(realm), true)
}

/// `setKrb5ConfFile` (`PUT /testing/set-krb5-conf-file?krb5-conf-file=`, void; the oracle takes any content type): sets the
/// `java.security.krb5.conf` system property; `KerberosRule.setKrb5ConfPath` calls it in the setup of every Kerberos
/// class (TestingResourceProvider.java:721). The path is read by the Kerberos federation, not by anything here.
fn set_krb5_conf_file(request: &Request, realm: &Realm) -> Response {
    let Some(path) = crate::admin::realms::query_param(request, "krb5-conf-file") else {
        // `System.setProperty(key, null)`: `Hashtable.put` refuses a null value.
        return uncaught(realm, "java.lang.NullPointerException");
    };
    *KRB5_CONF.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    crate::admin::no_content(request, Some(realm))
}

/// The `java.security.krb5.conf` system property as `set-krb5-conf-file` left it.
static KRB5_CONF: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// `removeUserSessions`: every user session of the named realm, online and offline.
async fn remove_user_sessions(request: &Request, realm: &Realm) -> Response {
    let Some(target) = realm_param(request) else {
        return json(Some(realm), 404, REALM_NOT_FOUND);
    };
    let writes = match crate::oidc::session::remove_realm_sessions_writes(&target.id).await {
        Ok(w) => w,
        Err(e) => return uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    };
    if let Err(e) = crate::store::backend().execute(&writes).await {
        return uncaught(realm, &format!("java.lang.RuntimeException: {e}"));
    }
    crate::admin::no_content(request, Some(realm))
}

/// `poll-event-queue` / `poll-admin-event-queue`: the oldest event, or a null entity (204).
fn poll(request: &Request, realm: &Realm, admin: bool) -> Response {
    let Some(body) = queue(admin).pop_front() else {
        return crate::admin::no_content(request, Some(realm));
    };
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_matches_ranges_and_ignores_q() {
        let with = |accept: Option<&str>, produced: &str| {
            let r = Request {
                method: "POST".to_owned(),
                target: "/x".to_owned(),
                headers: accept
                    .map(|a| ("Accept".to_owned(), a.to_owned()))
                    .into_iter()
                    .collect(),
                body: Vec::new(),
                peer: None,
                forwarded_for: None,
            };
            admits(&r, produced)
        };
        assert!(with(None, JSON));
        assert!(with(Some("application/json"), JSON));
        assert!(with(Some("text/plain, */*;q=0.1"), JSON));
        assert!(with(Some("APPLICATION/*"), JSON));
        assert!(with(Some("application/json;q=0"), JSON));
        assert!(!with(Some("text/plain"), JSON));
        assert!(!with(Some("application/xml"), JSON));
        assert!(with(Some("text/plain;charset=UTF-8"), TEXT_PLAIN));
        assert!(with(Some("text/*"), TEXT_PLAIN));
        assert!(!with(Some("application/json"), TEXT_PLAIN));
    }

    #[test]
    fn binds_as_jackson_map_of_string() {
        assert_eq!(
            bind(br#"{"offset":"10"}"#),
            Ok(Some(vec![("offset".into(), Some("10".into()))]))
        );
        assert_eq!(
            bind(br#"{"offset":20}"#),
            Ok(Some(vec![("offset".into(), Some("20".into()))]))
        );
        assert_eq!(
            bind(br#"{"offset":true}"#),
            Ok(Some(vec![("offset".into(), Some("true".into()))]))
        );
        assert_eq!(
            bind(br#"{"offset":null}"#),
            Ok(Some(vec![("offset".into(), None)]))
        );
        assert_eq!(bind(b""), Ok(None));
        assert_eq!(bind(b"null"), Ok(None));
        assert!(bind(b"[]").unwrap_err().contains("unknown_error"));
        assert!(
            bind(br#"{"offset":{}}"#)
                .unwrap_err()
                .contains("unknown_error")
        );
        assert!(bind(b"{").unwrap_err().contains("invalid_request"));
    }

    #[test]
    fn parses_as_integer_parse_int() {
        assert_eq!(parse_int(Some("-15")), Ok(-15));
        assert_eq!(parse_int(Some("+3")), Ok(3));
        assert_eq!(parse_int(None), Err("Cannot parse null string".into()));
        assert_eq!(parse_int(Some("x")), Err(r#"For input string: "x""#.into()));
        assert_eq!(
            parse_int(Some("2147483648")),
            Err(r#"For input string: "2147483648""#.into())
        );
        assert_eq!(
            parse_int(Some(" 1")),
            Err(r#"For input string: " 1""#.into())
        );
    }

    #[test]
    fn representations_follow_model_to_representation() {
        let e = Event {
            id: "i".into(),
            time: 5,
            event_type: Some("LOGIN_ERROR".into()),
            realm_id: "r".into(),
            realm_name: "master".into(),
            client_id: Some("admin-cli".into()),
            user_id: None,
            session_id: None,
            ip_address: Some("127.0.0.1".into()),
            error: Some("invalid_user_credentials".into()),
            details: Some(vec![("username".into(), "admin".into())]),
        };
        assert_eq!(
            event_representation(&e),
            r#"{"id":"i","time":5,"type":"LOGIN_ERROR","realmId":"r","clientId":"admin-cli","ipAddress":"127.0.0.1","error":"invalid_user_credentials","details":{"username":"admin"}}"#
        );
        let a = AdminEvent {
            id: "i",
            time: 6,
            realm_id: "r",
            auth_realm_id: "m",
            auth_client_id: "c",
            auth_user_id: "u",
            ip_address: "127.0.0.1",
            operation_type: Some("CREATE"),
            resource_type: Some("USER"),
            resource_path: Some("users/x"),
            representation: Some(r#"{"username":"u186"}"#),
            details: &[],
        };
        assert_eq!(
            admin_event_representation(&a),
            r#"{"id":"i","time":6,"realmId":"r","authDetails":{"realmId":"m","clientId":"c","userId":"u","ipAddress":"127.0.0.1"},"operationType":"CREATE","resourceType":"USER","resourcePath":"users/x","representation":"{\"username\":\"u186\"}"}"#
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// push-button-authenticator
// ---------------------------------------------------------------------------------------------------------------

/// `org.keycloak.testsuite.authentication.PushButtonAuthenticatorFactory.PROVIDER_ID`
/// (`integration-arquillian-testsuite-providers` 26.5.3): an authenticator that needs no user and has no
/// configuration; `authenticate` challenges with a hand-written page and `action` always succeeds.
pub const PUSH_BUTTON_ID: &str = "push-button-authenticator";

/// Whether `authenticator` names the push-button authenticator and the JAR that declares its factory is deployed.
pub fn is_push_button(authenticator: Option<&str>) -> bool {
    authenticator == Some(PUSH_BUTTON_ID) && super::enabled(super::Known::TestsuiteProviders)
}

/// `PushButtonAuthenticator.authenticate`'s page: `user` is `context.getUser()`, `action_url` the action URL of a
/// fresh access code.
pub fn push_button_page(user: Option<&str>, action_url: &str) -> String {
    let who = match user {
        None => "No authenticated user<br>".to_owned(),
        Some(name) => format!("Authenticated user: {name}<br>"),
    };
    format!(
        "<html><head><title>PushTheButton</title></head><body>{who}<form method='POST' action='{action_url}'> This is the Test Approver. Press login to continue.<br> <input type='submit' name='submit1' value='Submit' /></form></body></html>"
    )
}
