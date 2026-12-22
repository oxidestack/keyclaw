//! Admin events (`AdminEventBuilder`, `JpaEventStoreProvider.onEvent(AdminEvent, boolean)`): one
//! `ADMIN_EVENT_ENTITY` row written in the request's transaction.
//!
//! As in Keycloak, whether the event is stored is decided when the builder is made, from the event realm's
//! `adminEventsEnabled` at that moment (so the `PUT` that enables admin events is not itself recorded), while whether
//! the representation is kept is decided when the event is sent, from the realm's `adminEventsDetailsEnabled` then.
//! The `jboss-logging` listener, where the event realm lists it, logs each sent admin event under `org.keycloak.events`
//! at its `success-level` (DEBUG by default; `JBossLoggingEventListenerProvider.logAdminEvent`), whether or not the
//! event is stored, once the request has committed ([`within_request`]). Admin events carry no error in 26.5.3
//! (`AdminEventBuilder` has no `error()`), so a failing write logs nothing.
//!
//! Almost every admin event takes `resourcePath(session.getContext().getUri())`, evaluated whether or not the event is
//! stored; where the event realm's `frontendUrl` does not build that call throws, the request answers 500 and nothing
//! is written ([`AdminEventBuilder::uri_failure`], checked by `clients::commit`).

use serde_json::Value;

use super::auth::AdminAuth;
use crate::http1::Request;
use crate::realm::Realm;
use crate::store::Write;

/// `OperationType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Update,
    Delete,
    Action,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Operation::Create => "CREATE",
            Operation::Update => "UPDATE",
            Operation::Delete => "DELETE",
            Operation::Action => "ACTION",
        }
    }
}

/// `AdminEventBuilder`: the event realm, the caller, and what happened.
#[derive(Debug, Clone)]
pub struct AdminEventBuilder {
    realm_id: String,
    /// `store != null`: the event realm had admin events enabled when the builder was made.
    store: bool,
    auth_realm_id: String,
    auth_realm_name: String,
    auth_client_id: String,
    auth_user_id: String,
    ip_address: String,
    operation: Option<Operation>,
    resource_type: Option<String>,
    resource_path: Option<String>,
    representation: Option<String>,
    /// `detail(key, value)`: blank values skipped; a `HashMap` written as JSON.
    details: Vec<(String, String)>,
    /// `session.getContext().getUri()` with the event realm as the context realm (`location::context_uri`).
    context_uri: Result<(), crate::hostname::BaseError>,
    /// `event-queue` (the old suite's provider JAR, `crate::providers::testsuite`) among the event realm's listeners.
    queue: bool,
    /// `jboss-logging` among the event realm's listeners (`addListeners`).
    logging: bool,
    /// The request's URI and cookies for the listener's TRACE branch (`setKeycloakContext`), when it is taken.
    trace: Option<crate::logging::event_listener::TraceContext>,
}

impl AdminEventBuilder {
    /// `new AdminEventBuilder(realm, auth, session, clientConnection)`.
    pub fn new(realm: &Realm, auth: &AdminAuth, request: &Request) -> AdminEventBuilder {
        Self::of(
            realm,
            (&auth.realm.id, &auth.realm.name),
            &auth.client.id,
            &auth.user.id,
            request,
        )
    }

    /// `new AdminEventBuilder(realm, new AdminAuth(authRealm, token, user, client), ...)` for a caller that is not an
    /// admin: the UMA protection API's resource server and its service account (`ProtectionService`).
    pub fn of(
        realm: &Realm,
        auth_realm: (&str, &str),
        auth_client_id: &str,
        auth_user_id: &str,
        request: &Request,
    ) -> AdminEventBuilder {
        AdminEventBuilder {
            realm_id: realm.id.clone(),
            store: realm.column_bool("admin_events_enabled"),
            auth_realm_id: auth_realm.0.to_owned(),
            auth_realm_name: auth_realm.1.to_owned(),
            auth_client_id: auth_client_id.to_owned(),
            auth_user_id: auth_user_id.to_owned(),
            ip_address: request.remote_host().unwrap_or_default(),
            operation: None,
            resource_type: None,
            resource_path: None,
            representation: None,
            details: Vec::new(),
            context_uri: super::location::context_uri(request, realm),
            queue: crate::providers::testsuite::listening(&realm.rows.events_listeners),
            logging: jboss_logging(&realm.rows.events_listeners),
            trace: crate::logging::event_listener::TraceContext::of(request),
        }
    }

    /// `resourcePath(session.getContext().getUri())` throwing: the 500 answer when the event realm's base does not
    /// build (for events whose upstream path is built from strings, such as partial import, nobody asks).
    pub fn uri_failure(&self) -> Option<crate::http1::Response> {
        self.context_uri
            .as_ref()
            .err()
            .map(super::location::uncaught)
    }

    pub fn operation(mut self, operation: Operation) -> Self {
        self.operation = Some(operation);
        self
    }

    /// `resource(ResourceType)`: the enum's name, e.g. `REALM`, `USER`, `CLIENT`.
    pub fn resource(mut self, resource_type: &str) -> Self {
        self.resource_type = Some(resource_type.to_owned());
        self
    }

    /// `refreshRealmEventsConfig(session)`'s `updateStore`: a builder made while admin events were off stores the
    /// event once the realm has them on (`enabled`, the realm's `adminEventsEnabled` after the change); one made
    /// while they were on keeps storing.
    pub fn refresh_store(mut self, enabled: bool) -> Self {
        self.store |= enabled;
        self
    }

    /// `refreshRealmEventsConfig(session)`'s `addListeners`: the event realm's listeners after the change join the
    /// ones the builder already has (`jboss-logging` removed by the change still logs this event).
    pub fn refresh_listeners(mut self, listeners: &[String]) -> Self {
        self.queue = crate::providers::testsuite::listening(listeners);
        self.logging |= jboss_logging(listeners);
        self
    }

    /// `resourcePath(String...)`: the elements joined with `/`.
    pub fn resource_path(mut self, elements: &[&str]) -> Self {
        self.resource_path = Some(elements.join("/"));
        self
    }

    /// `representation(Object)`: the JSON as `JsonSerialization` wrote it, secrets already stripped by the caller;
    /// an empty string is ignored.
    pub fn representation(mut self, json: String) -> Self {
        if !json.is_empty() {
            self.representation = Some(json);
        }
        self
    }

    /// `detail(key, value)`: ignored when the value is blank.
    pub fn detail(mut self, key: &str, value: Option<&str>) -> Self {
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            self.details.retain(|(k, _)| k != key);
            self.details.push((key.to_owned(), v.to_owned()));
        }
        self
    }

    /// `success()`: the row to write when the event is stored; `details` is the event realm's
    /// `adminEventsDetailsEnabled` at send time.
    ///
    /// The `event-queue` listener gets the event here, with its representation whatever `details` says.
    pub fn success(&self, details: bool) -> Option<Write> {
        let time = crate::clock::current_time_millis();
        let id = crate::crypto::uuid_v4();
        if self.logging {
            // `EventListenerTransaction.addAdminEvent`: logged after the request's commit ([`within_request`]).
            let options = crate::logging::event_listener::options();
            // `logger.isEnabled(level)` first: the line is built only when `org.keycloak.events` logs it; at TRACE it
            // ends with the request's URI and cookies and is logged at TRACE.
            if let Some(level) = crate::logging::event_listener::line_level(options.success_level) {
                let mut line = self.log_line(options, details);
                if level == crate::logging::Level::Trace
                    && let Some(trace) = &self.trace
                {
                    trace.append(options, &mut line);
                }
                after_commit(level, line);
            }
        }
        if self.queue {
            crate::providers::testsuite::on_admin_event(
                crate::providers::testsuite::admin_event_representation(
                    &crate::providers::testsuite::AdminEvent {
                        id: &id,
                        time,
                        realm_id: &self.realm_id,
                        auth_realm_id: &self.auth_realm_id,
                        auth_client_id: &self.auth_client_id,
                        auth_user_id: &self.auth_user_id,
                        ip_address: &self.ip_address,
                        operation_type: self.operation.map(Operation::name),
                        resource_type: self.resource_type.as_deref(),
                        resource_path: self.resource_path.as_deref(),
                        representation: self.representation.as_deref(),
                        details: &self.details,
                    },
                ),
            );
        }
        if !self.store {
            return None;
        }
        let text = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
        Some(Write::Insert {
            table: "admin_event_entity",
            values: vec![
                ("id", Value::String(id)),
                ("admin_event_time", Value::from(time)),
                ("realm_id", Value::String(self.realm_id.clone())),
                (
                    "operation_type",
                    self.operation
                        .map_or(Value::Null, |o| Value::String(o.name().into())),
                ),
                ("auth_realm_id", Value::String(self.auth_realm_id.clone())),
                ("auth_client_id", Value::String(self.auth_client_id.clone())),
                ("auth_user_id", Value::String(self.auth_user_id.clone())),
                ("ip_address", Value::String(self.ip_address.clone())),
                ("resource_path", text(&self.resource_path)),
                (
                    "representation",
                    if details {
                        text(&self.representation)
                    } else {
                        Value::Null
                    },
                ),
                ("error", Value::Null),
                ("resource_type", text(&self.resource_type)),
                ("details_json", self.details_json()),
            ],
        })
    }
}

tokio::task_local! {
    /// The admin event lines of the request [`within_request`] runs, waiting for its commit
    /// (`JBossLoggingEventListenerProvider`'s `EventListenerTransaction`, enlisted after completion).
    static AFTER_COMMIT: std::cell::RefCell<Vec<(crate::logging::Level, String)>>;
}

/// Queues an admin event line for the request's commit; outside a request scope (unit tests, startup imports) it is
/// logged at once.
fn after_commit(level: crate::logging::Level, line: String) {
    let mut line = Some(line);
    let _ = AFTER_COMMIT.try_with(|q| {
        q.borrow_mut()
            .push((level, line.take().unwrap_or_default()))
    });
    if let Some(line) = line {
        log_line(level, &line);
    }
}

fn log_line(level: crate::logging::Level, line: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: "org.keycloak.events",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: line,
    });
}

/// Runs an admin request and logs the admin event lines it sent once it has committed. An error answer is what an
/// exception becomes (`KeycloakErrorHandler` marks the transaction rollback-only), and in keyclaw a write that
/// fails after the event was sent answers one, so the lines of an error answer are dropped
/// (`EventListenerTransaction.rollbackImpl`).
pub async fn within_request<F>(handling: F) -> crate::http1::Response
where
    F: std::future::Future<Output = crate::http1::Response>,
{
    AFTER_COMMIT
        .scope(std::cell::RefCell::new(Vec::new()), async {
            let response = handling.await;
            let lines = committed_lines(response.status);
            if !lines.is_empty() {
                // Logged from the `EventListenerTransaction.commit` of the builder's `jboss-logging`: that span's
                // trace context, not the request's.
                crate::logging::with_span_mdc(
                    crate::tracing_provider::admin_event_log_mdc(),
                    || {
                        for (level, line) in &lines {
                            log_line(*level, line);
                        }
                    },
                );
            }
            response
        })
        .await
}

/// The queued lines of the request [`within_request`] runs, emptied: all of them when its answer `status` means it
/// committed, none when it rolled back.
fn committed_lines(status: u16) -> Vec<(crate::logging::Level, String)> {
    let lines = AFTER_COMMIT.with(|q| std::mem::take(&mut *q.borrow_mut()));
    if status < 400 { lines } else { Vec::new() }
}

/// `jboss-logging` among a realm's event listeners.
fn jboss_logging(listeners: &[String]) -> bool {
    listeners.iter().any(|l| l == "jboss-logging")
}

impl AdminEventBuilder {
    /// `JBossLoggingEventListenerProvider.logAdminEvent`'s line: the auth details, then the resource and the details,
    /// each value formatted by the listener's `sanitize` and `quotes` options; the representation last, when the
    /// realm keeps it (`details`, `adminEventsDetailsEnabled`) and the listener's `include-representation` is on.
    fn log_line(&self, options: &crate::logging::event_listener::Options, details: bool) -> String {
        let mut line = String::from("operationType=");
        options.value(&mut line, self.operation.map(Operation::name));
        for (key, value) in [
            ("realmId", Some(self.auth_realm_id.as_str())),
            ("realmName", Some(&self.auth_realm_name)),
            ("clientId", Some(&self.auth_client_id)),
            ("userId", Some(&self.auth_user_id)),
            ("ipAddress", Some(&self.ip_address)),
            ("resourceType", self.resource_type.as_deref()),
            ("resourcePath", self.resource_path.as_deref()),
        ] {
            line.push_str(", ");
            line.push_str(key);
            line.push('=');
            options.value(&mut line, value);
        }
        for (k, v) in &self.details {
            line.push_str(", ");
            line.push_str(&crate::logging::event_listener::sanitize_spaces_and_quotes(
                k, None,
            ));
            line.push('=');
            options.value(&mut line, Some(v));
        }
        if details
            && options.include_representation
            && let Some(r) = &self.representation
        {
            line.push_str(", representation=");
            options.value(&mut line, Some(r));
        }
        line
    }

    /// `JsonSerialization.writeValueAsString(details)`, or NULL without details.
    fn details_json(&self) -> Value {
        if self.details.is_empty() {
            return Value::Null;
        }
        let mut map = crate::user_profile::LinkedMap::new();
        for (k, v) in &self.details {
            map.insert(k.clone(), v.clone());
        }
        let members: Vec<String> = map
            .into_vec()
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}:{}",
                    crate::json::json_string(k),
                    crate::json::json_string(v)
                )
            })
            .collect();
        Value::String(format!("{{{}}}", members.join(",")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::java::ip::java_ip;

    fn builder(store: bool) -> AdminEventBuilder {
        AdminEventBuilder {
            realm_id: "r".into(),
            store,
            auth_realm_id: "m".into(),
            auth_realm_name: "master".into(),
            auth_client_id: "c".into(),
            auth_user_id: "u".into(),
            ip_address: "127.0.0.1".into(),
            operation: None,
            resource_type: None,
            resource_path: None,
            representation: None,
            details: Vec::new(),
            context_uri: Ok(()),
            queue: false,
            logging: false,
            trace: None,
        }
    }

    fn column<'a>(w: &'a Write, name: &str) -> &'a Value {
        match w {
            Write::Insert { values, .. } => &values.iter().find(|(c, _)| *c == name).unwrap().1,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn events_are_stored_only_when_enabled_and_carry_the_representation_only_with_details() {
        assert!(
            builder(false)
                .operation(Operation::Create)
                .success(true)
                .is_none()
        );
        let b = builder(true)
            .operation(Operation::Delete)
            .resource("REALM")
            .resource_path(&["gone"])
            .representation("{\"a\":1}".into());
        let w = b.success(false).unwrap();
        assert_eq!(column(&w, "operation_type"), "DELETE");
        assert_eq!(column(&w, "resource_path"), "gone");
        assert_eq!(column(&w, "resource_type"), "REALM");
        assert!(column(&w, "representation").is_null());
        assert_eq!(
            column(&b.success(true).unwrap(), "representation"),
            "{\"a\":1}"
        );
        assert!(
            builder(true)
                .representation(String::new())
                .representation
                .is_none()
        );
        assert_eq!(java_ip("::ffff:10.0.0.1".parse().unwrap()), "10.0.0.1");
        assert_eq!(java_ip("::1".parse().unwrap()), "0:0:0:0:0:0:0:1");
    }

    #[tokio::test]
    async fn lines_wait_for_the_commit_and_a_rolled_back_request_drops_them() {
        let level = crate::logging::Level::Debug;
        let committed = AFTER_COMMIT
            .scope(std::cell::RefCell::new(Vec::new()), async {
                after_commit(level, "one".into());
                // Queued, not logged, until the request has its answer.
                assert_eq!(AFTER_COMMIT.with(|q| q.borrow().len()), 1);
                committed_lines(204)
            })
            .await;
        assert_eq!(committed, vec![(level, "one".to_owned())]);
        let rolled_back = AFTER_COMMIT
            .scope(std::cell::RefCell::new(Vec::new()), async {
                after_commit(level, "two".into());
                committed_lines(500)
            })
            .await;
        assert!(rolled_back.is_empty());
    }

    #[test]
    fn the_jboss_logging_line_carries_the_auth_details_and_the_resource() {
        let b = builder(false)
            .operation(Operation::Create)
            .resource("CLIENT")
            .resource_path(&["clients", "x"])
            .detail("k", Some("v"));
        let defaults = crate::logging::event_listener::Options::default();
        assert_eq!(
            b.log_line(&defaults, true),
            "operationType=\"CREATE\", realmId=\"m\", realmName=\"master\", clientId=\"c\", userId=\"u\", \
             ipAddress=\"127.0.0.1\", resourceType=\"CLIENT\", resourcePath=\"clients/x\", k=\"v\""
        );
        // `include-representation` needs the realm's details too; `quotes=none`, `sanitize=false` print values as is.
        let b = b.representation("{\"a\":\"x\ny\"}".into());
        let with_rep = crate::logging::event_listener::Options {
            include_representation: true,
            ..defaults.clone()
        };
        assert!(!b.log_line(&with_rep, false).contains("representation"));
        assert!(
            b.log_line(&with_rep, true)
                .ends_with(", k=\"v\", representation=\"{\\\"a\\\":\\\"x y\\\"}\"")
        );
        let raw = crate::logging::event_listener::Options {
            quotes: None,
            sanitize: false,
            ..with_rep
        };
        assert!(
            b.log_line(&raw, true)
                .ends_with(", k=v, representation={\"a\":\"x\ny\"}")
        );
        let listeners = vec!["jboss-logging".to_owned()];
        assert!(
            builder(false)
                .refresh_listeners(&listeners)
                .refresh_listeners(&[])
                .logging
        );
    }
}
