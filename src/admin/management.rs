//! Admin requests to a client's management URL (`ResourceAdminManager`): the revocation policy push
//! (`k_push_not_before`, `PushNotBeforeAction`), the node availability test (`k_test_available`,
//! `TestAvailabilityAction`) and the realm `logout-all` push (`k_logout`, `LogoutAction`), sent to the client's management URL or, for a client with registered cluster nodes, to
//! that URL on each node's host; the answers are collected into a `GlobalRequestResult`.
//!
//! Checked against the oracle (dispatch item 102-2): one request at a
//! time, in node order; 200 and 204 count as success; a refused connection or an unknown host is a failure with
//! `KC-SERVICES0058` / `KC-SERVICES0059`. A logout push always counts as a success (`sendLogoutRequest` answers a
//! response even when the request fails, after the `KC-SERVICES0057` line).

use serde_json::Value;

use crate::http1::Request;
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::Write;

/// `AdapterConstants.K_PUSH_NOT_BEFORE` / `K_TEST_AVAILABLE` / `K_LOGOUT`, with the action token they carry.
pub enum Action {
    /// `PushNotBeforeAction` with the not-before time to push.
    PushNotBefore(i64),
    TestAvailability,
    /// `LogoutAction` without session ids (`logoutClient`), with the not-before time.
    Logout(i64),
}

/// `GlobalRequestResult`: the management URLs that answered 200/204 and the ones that did not.
#[derive(Debug, Default)]
pub struct GlobalRequestResult {
    pub success: Vec<String>,
    pub failed: Vec<String>,
}

impl GlobalRequestResult {
    /// `addAll`.
    pub fn add_all(&mut self, other: GlobalRequestResult) {
        self.success.extend(other.success);
        self.failed.extend(other.failed);
    }

    /// Jackson's form: the lists in declaration order, a list never added to left out.
    pub fn to_json(&self) -> String {
        let list = |l: &[String]| {
            format!(
                "[{}]",
                l.iter()
                    .map(|u| json_string(u))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let mut members = Vec::new();
        if !self.success.is_empty() {
            members.push(format!("\"successRequests\":{}", list(&self.success)));
        }
        if !self.failed.is_empty() {
            members.push(format!("\"failedRequests\":{}", list(&self.failed)));
        }
        format!("{{{}}}", members.join(","))
    }
}

/// `pushRevocationPolicy` / `testNodesAvailability` / `logoutClient` for one client: every management URL of
/// [`all_management_urls`] gets the action, in order. `nodes` are the client's registered nodes (name, registration
/// time); the answer carries the removals of nodes whose re-registration timed out, for the caller's transaction.
pub async fn send(
    request: &Request,
    target: &Realm,
    client: &Client,
    nodes: &[(String, i64)],
    action: &Action,
) -> Result<(GlobalRequestResult, Vec<Write>), String> {
    let mut result = GlobalRequestResult::default();
    let base = try_management_url(request, target, client).map_err(|e| e.exception())?;
    let Some(base) = base else {
        return Ok((result, Vec::new()));
    };
    let (hosts, writes) = validate_registered_nodes(client, nodes, crate::clock::current_time());
    let urls = if hosts.is_empty() {
        vec![base]
    } else {
        hosts.iter().map(|h| with_host(&base, h)).collect()
    };
    for url in urls {
        let ok = match action {
            Action::PushNotBefore(not_before) => {
                push_not_before(target, client, *not_before, &url).await?
            }
            Action::TestAvailability => test_availability(target, client, &url).await?,
            Action::Logout(not_before) => {
                logout(target, client, *not_before, &url).await?;
                true
            }
        };
        if ok {
            result.success.push(url);
        } else {
            result.failed.push(url);
        }
    }
    Ok((result, writes))
}

/// `LoginProtocol.sendPushRevocationPolicyRequest`: OIDC (also a client without a protocol) posts the
/// `PushNotBeforeAction`; every other protocol (SAML) answers `false` without a request.
async fn push_not_before(
    target: &Realm,
    client: &Client,
    not_before: i64,
    url: &str,
) -> Result<bool, String> {
    if client
        .protocol
        .as_deref()
        .is_some_and(|p| p != "openid-connect")
    {
        return Ok(false);
    }
    let payload = action_payload(&client.client_id, "PUSH_NOT_BEFORE", Some(not_before));
    let token = encode(target, &payload).await?;
    let target_url = action_url(url, "k_push_not_before");
    Ok(
        match crate::outgoing::blocking(|| crate::outgoing::post_text(&target_url, &token)) {
            Ok(status) => status == 200 || status == 204,
            Err(e) => {
                log_warn(&format!(
                    "KC-SERVICES0058: Failed to send revocation request: {e}"
                ));
                false
            }
        },
    )
}

/// `ResourceAdminManager.sendTestNodeAvailabilityRequest`.
async fn test_availability(target: &Realm, client: &Client, url: &str) -> Result<bool, String> {
    let payload = action_payload(&client.client_id, "TEST_AVAILABILITY", None);
    let token = encode(target, &payload).await?;
    let target_url = action_url(url, "k_test_available");
    Ok(
        match crate::outgoing::blocking(|| crate::outgoing::post_text(&target_url, &token)) {
            Ok(status) => status == 200 || status == 204,
            Err(_) => {
                log_warn(&format!(
                    "KC-SERVICES0059: Availability test failed for uri '{url}'"
                ));
                false
            }
        },
    )
}

/// `ResourceAdminManager.sendLogoutRequest` without session ids: the `LogoutAction` (the null `adapterSessionIds`
/// and `keycloakSessionIds` left out) posted to `{url}/k_logout`; the answer's status is not looked at, and a failed
/// request is only the `KC-SERVICES0057` line. Any protocol gets it (no `LoginProtocol` dispatch, unlike the
/// revocation push).
async fn logout(target: &Realm, client: &Client, not_before: i64, url: &str) -> Result<(), String> {
    let payload = logout_action_payload(&client.client_id, None, not_before, None);
    let token = encode(target, &payload).await?;
    let target_url = action_url(url, "k_logout");
    if let Err(e) = crate::outgoing::blocking(|| crate::outgoing::post_text(&target_url, &token)) {
        log_warn(&format!(
            "KC-SERVICES0057: Logout for client '{}' failed: {e}",
            client.client_id
        ));
    }
    Ok(())
}

fn log_warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// An `AdminAction` in Jackson's order (`id`, `expiration`, `resource`, `action`, then the subclass's `notBefore`):
/// `TokenIdGenerator.generateId()` (secure id, `-`, milliseconds) and an expiry 30 s ahead.
fn action_payload(resource: &str, action: &str, not_before: Option<i64>) -> String {
    let id = format!(
        "{}-{}",
        crate::crypto::secure_uuid(),
        crate::clock::current_time_millis()
    );
    let mut json = format!(
        r#"{{"id":{},"expiration":{},"resource":{},"action":{}"#,
        json_string(&id),
        crate::clock::current_time() + 30,
        json_string(resource),
        json_string(action)
    );
    if let Some(n) = not_before {
        json.push_str(&format!(r#","notBefore":{n}"#));
    }
    json.push('}');
    json
}

/// A `LogoutAction` in Jackson's order: the `AdminAction` members, then `adapterSessionIds`, `notBefore`,
/// `keycloakSessionIds`, a null list left out (oracle capture).
pub(crate) fn logout_action_payload(
    resource: &str,
    adapter_session_ids: Option<&[String]>,
    not_before: i64,
    keycloak_session_ids: Option<&[String]>,
) -> String {
    let list = |l: &[String]| {
        format!(
            "[{}]",
            l.iter()
                .map(|i| json_string(i))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let mut json = action_payload(resource, "LOGOUT", None);
    json.pop();
    if let Some(ids) = adapter_session_ids {
        json.push_str(&format!(r#","adapterSessionIds":{}"#, list(ids)));
    }
    json.push_str(&format!(r#","notBefore":{not_before}"#));
    if let Some(ids) = keycloak_session_ids {
        json.push_str(&format!(r#","keycloakSessionIds":{}"#, list(ids)));
    }
    json.push('}');
    json
}

/// `DefaultTokenManager.encode` for `TokenCategory.ADMIN`: the realm's default signature algorithm (RS256 without
/// one; no client attribute applies), its active key, header type `JWT`.
pub(crate) async fn encode(target: &Realm, payload: &str) -> Result<String, String> {
    let alg = target
        .attribute("defaultSignatureAlgorithm")
        .filter(|a| !a.is_empty())
        .unwrap_or("RS256")
        .to_owned();
    let key = crate::realm::keys::active_or_fallback(target, "SIG", &alg).await?;
    crate::oidc::jose::sign(&key, &alg, "JWT", payload).ok_or_else(|| format!("cannot sign {alg}"))
}

/// `ResourceAdminManager.getManagementUrl`: the client's admin URL when not empty, resolved as
/// `ResolveRelative.resolveRelativeUri` does against the client's root URL and the request's frontend URL; or the
/// exception `getUri(FRONTEND)` / `getUri(ADMIN)` throws (both are read first).
pub fn try_management_url(
    request: &Request,
    target: &Realm,
    client: &Client,
) -> Result<Option<String>, crate::hostname::BaseError> {
    let Some(url) = management_column(client) else {
        return Ok(None);
    };
    try_resolve_relative(request, target, client, url).map(Some)
}

/// `ResolveRelative.resolveRelativeUri(session, client.getRootUrl(), url)` for any URL of the client (the management
/// URL, `ResourceAdminManager.getBackchannelLogoutUrl`'s backchannel logout URL); or the exception `getUri(FRONTEND)` /
/// `getUri(ADMIN)` throws (both are read first).
pub fn try_resolve_relative(
    request: &Request,
    target: &Realm,
    client: &Client,
    url: &str,
) -> Result<String, crate::hostname::BaseError> {
    use crate::hostname::UrlType;
    let frontend_uri = crate::hostname::try_base_uri(request, Some(target), UrlType::Frontend)?;
    let admin_uri = crate::hostname::try_base_uri(request, Some(target), UrlType::Admin)?;
    let frontend = crate::hostname::try_base(request, Some(target), UrlType::Frontend)?;
    // `resolveRootUrl`: the base URI string, one trailing slash taken off.
    let strip = |u: &str| u.strip_suffix('/').unwrap_or(u).to_owned();
    Ok(resolve_relative(
        client,
        url,
        &strip(&frontend_uri),
        &strip(&admin_uri),
        &frontend,
    ))
}

fn management_column(client: &Client) -> Option<&str> {
    client
        .columns
        .get("management_url")
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty())
}

/// `resolveRelativeUri(frontendUrl, adminUrl, rootUrl, url)` with `${authBaseUrl}` / `${authAdminUrl}` already
/// stripped of their trailing slash, and the frontend base for `replacePath`.
fn resolve_relative(
    client: &Client,
    url: &str,
    auth_base_url: &str,
    auth_admin_url: &str,
    frontend: &crate::hostname::Base,
) -> String {
    let root = client
        .columns
        .get("root_url")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty());
    let resolved = if !url.starts_with('/') {
        url.to_owned()
    } else if let Some(root) = root {
        let root = match root {
            "${authBaseUrl}" => auth_base_url,
            "${authAdminUrl}" => auth_admin_url,
            r => r,
        };
        format!("{root}{url}")
    } else {
        // `UriBuilder.fromUri(frontendUrl).replacePath(url)`: the whole value is the path, so `?` and `#` are
        // encoded (oracle: `/k_admin?a=b#f` became `/k_admin%3Fa=b%23f`); the base's own query and fragment stay.
        format!(
            "{}{}{}",
            origin(&frontend.prefix),
            encode_path(url),
            frontend.suffix
        )
    };
    crate::validation::replace_properties(&resolved)
}

/// RESTEasy's `Encode.encodePath`: unreserved characters, sub-delimiters, `:`, `@`, `/` and existing `%XX` escapes
/// kept, every other byte of the UTF-8 form percent-encoded in upper case.
fn encode_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    for (i, &b) in bytes.iter().enumerate() {
        let escape = b == b'%'
            && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b) || escape {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `scheme://authority` of an absolute URL.
fn origin(url: &str) -> &str {
    match url.find("://") {
        Some(i) => match url[i + 3..].find('/') {
            Some(j) => &url[..i + 3 + j],
            None => url,
        },
        None => url,
    }
}

/// `ClientManager.validateRegisteredNodes`: the node hosts in `TreeSet` order; with a re-registration timeout, the
/// nodes registered longer ago are unregistered (removal writes) and left out.
fn validate_registered_nodes(
    client: &Client,
    nodes: &[(String, i64)],
    now: i64,
) -> (Vec<String>, Vec<Write>) {
    let timeout = client
        .columns
        .get("node_rereg_timeout")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut hosts = Vec::new();
    let mut writes = Vec::new();
    for (name, time) in nodes {
        if timeout > 0 && time + timeout < now {
            writes.push(Write::Delete {
                table: "client_node_registrations",
                key: vec![
                    ("client_id", Value::from(client.id.as_str())),
                    ("name", Value::from(name.as_str())),
                ],
            });
        } else {
            hosts.push(name.clone());
        }
    }
    // `String.compareTo`: UTF-16 code units.
    hosts.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    hosts.dedup();
    (hosts, writes)
}

/// `KeycloakUriBuilder.fromUri(url).host(host).build()`: the URL with its host replaced, the rest kept.
fn with_host(url: &str, host: &str) -> String {
    let Ok(uri) = crate::java::uri::parse(url) else {
        return url.to_owned();
    };
    let (Some(scheme), Some(_)) = (uri.scheme.as_deref(), uri.host.as_deref()) else {
        return url.to_owned();
    };
    let mut out = format!("{scheme}://");
    if let Some(u) = &uri.user_info {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(host);
    if uri.port != -1 {
        out.push_str(&format!(":{}", uri.port));
    }
    out.push_str(uri.path.as_deref().unwrap_or(""));
    if let Some(q) = &uri.query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = &uri.fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// `UriBuilder.fromUri(url).path(segment)`: the segment appended to the path with one slash between, the query kept
/// after it; the fragment is not sent.
pub(crate) fn action_url(url: &str, segment: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let (path, query) = match url.find('?') {
        Some(i) => url.split_at(i),
        None => (url, ""),
    };
    let slash = if path.ends_with('/') { "" } else { "/" };
    format!("{path}{slash}{segment}{query}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The members and their order as the oracle sent them.
    #[test]
    fn logout_actions_serialise_as_the_oracle_sends_them() {
        let payload = logout_action_payload(
            "app",
            Some(&["abc".into()]),
            0,
            Some(&["CTluZ6rFpLYZuzoS8kSZZSAN".into()]),
        );
        let tail = payload.split_once(r#","resource""#).unwrap().1;
        assert_eq!(
            tail,
            r#":"app","action":"LOGOUT","adapterSessionIds":["abc"],"notBefore":0,"keycloakSessionIds":["CTluZ6rFpLYZuzoS8kSZZSAN"]}"#
        );
        assert!(payload.starts_with(r#"{"id":""#) && payload.contains(r#"","expiration":"#));
        let all = logout_action_payload("app", None, 7, None);
        assert!(
            all.ends_with(r#""resource":"app","action":"LOGOUT","notBefore":7}"#),
            "{all}"
        );
    }

    #[test]
    fn action_urls_append_one_segment_before_the_query() {
        assert_eq!(
            action_url("http://h:8080/k_admin", "k_test_available"),
            "http://h:8080/k_admin/k_test_available"
        );
        assert_eq!(
            action_url("http://h/a/b/", "k_push_not_before"),
            "http://h/a/b/k_push_not_before"
        );
        assert_eq!(
            action_url("http://h/x/y?a=b#f", "k_push_not_before"),
            "http://h/x/y/k_push_not_before?a=b"
        );
    }

    #[test]
    fn node_hosts_replace_the_host_only() {
        assert_eq!(
            with_host("http://127.0.0.1:8500/k_admin", "localhost"),
            "http://localhost:8500/k_admin"
        );
        assert_eq!(
            with_host("https://u@h/p?q#f", "node1"),
            "https://u@node1/p?q#f"
        );
    }

    #[test]
    fn results_leave_out_empty_lists() {
        let mut r = GlobalRequestResult::default();
        assert_eq!(r.to_json(), "{}");
        r.failed.push("http://invalid/k".into());
        r.add_all(GlobalRequestResult {
            success: vec!["http://a/k".into()],
            failed: Vec::new(),
        });
        assert_eq!(
            r.to_json(),
            r#"{"successRequests":["http://a/k"],"failedRequests":["http://invalid/k"]}"#
        );
    }

    #[test]
    fn replaced_paths_are_encoded() {
        assert_eq!(encode_path("/k_admin?a=b#f"), "/k_admin%3Fa=b%23f");
        assert_eq!(encode_path("/a b/%2F/é"), "/a%20b/%2F/%C3%A9");
    }

    #[test]
    fn origins() {
        assert_eq!(origin("http://127.0.0.1:33993"), "http://127.0.0.1:33993");
        assert_eq!(origin("https://h/auth"), "https://h");
    }
}
