//! A browser logout of a brokered session, started on one node and finished on another, or after the node it started
//! on restarted: the user session is `LOGGING_OUT` while the browser is at the identity provider, and the provider's
//! return (`broker/{alias}/endpoint/logout_response`) is answered only for such a session.
//!
//! Realm `provider` is the identity provider of realm `consumer`, both on the same server. The browser is this module:
//! it keeps each realm's cookies and follows the redirects by hand.

use super::{Cluster, HOSTNAME, Kind, Node, Reply, send};
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const CALLBACK: &str = "http%3A%2F%2F127.0.0.1%3A8500%2Fcallback";
const PROVIDER_LOGOUT: &str =
    "http://127.0.0.1:8500/realms/provider/protocol/openid-connect/logout";

/// One realm's cookies.
#[derive(Default)]
pub(super) struct Jar(BTreeMap<String, String>);

impl Jar {
    pub(super) fn get(&mut self, node: &Node, url: &str) -> Reply {
        self.request(node, "GET", url, &[], "")
    }

    pub(super) fn post_form(&mut self, node: &Node, url: &str, body: &str) -> Reply {
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        self.request(node, "POST", url, &form, body)
    }

    pub(super) fn request(
        &mut self,
        node: &Node,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let path = url
            .strip_prefix(HOSTNAME)
            .or_else(|| url.strip_prefix("http://127.0.0.1:8500"))
            .unwrap_or(url);
        let cookie = self
            .0
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut headers = headers.to_vec();
        if !cookie.is_empty() {
            headers.push(("Cookie", &cookie));
        }
        let reply = send(node.http_port, method, path, &headers, body);
        for (name, value) in &reply.headers {
            if name != "set-cookie" {
                continue;
            }
            let pair = value.split(';').next().unwrap_or_default();
            if let Some((n, v)) = pair.split_once('=') {
                if v.is_empty() || value.contains("Max-Age=0") {
                    self.0.remove(n);
                } else {
                    self.0.insert(n.to_owned(), v.to_owned());
                }
            }
        }
        reply
    }
}

pub(super) fn location(reply: &Reply) -> &str {
    reply
        .headers
        .iter()
        .find(|(n, _)| n == "location")
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no Location in a {}: {}", reply.status, reply.body))
}

/// The value of query parameter `name` in a URL or in a page's links.
fn param(text: &str, name: &str) -> String {
    let marker = format!("{name}=");
    let from = text
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name} in {text}"))
        + marker.len();
    text[from..]
        .split(['&', '"', '\'', '<', ';'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The text of the first element whose start tag carries `marker`, tags removed and spaces collapsed.
pub(super) fn element_text(page: &str, marker: &str) -> Option<String> {
    let rest = &page[page.find(marker)?..];
    let rest = &rest[rest.find('>')? + 1..];
    let end = rest
        .find("</h1>")
        .into_iter()
        .chain(rest.find("</p>"))
        .min()?;
    let mut text = String::new();
    let mut tag = false;
    for c in rest[..end].chars() {
        match c {
            '<' => tag = true,
            '>' => tag = false,
            c if !tag => text.push(c),
            _ => {}
        }
    }
    Some(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// What of a browser answer is contract: the status, where it redirects to (ids replaced by `{sid}`) and the page's
/// title and text.
fn browser_answer(reply: &Reply, sid: &str) -> Value {
    let mut entry = json!({ "status": reply.status });
    if let Some((_, to)) = reply.headers.iter().find(|(n, _)| n == "location") {
        let to = match to.split_once("id_token_hint=") {
            Some((head, tail)) => {
                let after = tail.find('&').map_or("", |i| &tail[i..]);
                format!("{head}id_token_hint={{idt}}{after}")
            }
            None => to.clone(),
        };
        entry["location"] = to.replace(sid, "{sid}").into();
    }
    if let Some(title) = element_text(&reply.body, "id=\"kc-page-title\"") {
        entry["title"] = title.into();
    }
    if let Some(text) = element_text(&reply.body, "class=\"instruction\"") {
        entry["text"] = text.into();
    }
    entry
}

pub(super) struct Admin {
    token: String,
}

impl Admin {
    /// A fresh token each time: a restart outlives master's access token.
    pub(super) fn on(node: &Node) -> Admin {
        let reply = node.request(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            &[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "admin"),
                ("password", "admin"),
            ],
        );
        let token = reply.json().expect("token")["access_token"]
            .as_str()
            .expect("access token")
            .to_owned();
        Admin { token }
    }

    pub(super) fn call(&self, node: &Node, method: &str, path: &str, body: &str) -> Reply {
        let bearer = format!("Bearer {}", self.token);
        let headers = [
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        send(node.http_port, method, path, &headers, body)
    }

    pub(super) fn json(&self, node: &Node, path: &str) -> Value {
        let reply = self.call(node, "GET", path, "");
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
        reply.json().expect("json")
    }
}

fn create_realms(node: &Node) {
    let own = match node.kind {
        Kind::Oracle | Kind::Member => "http://localhost:8080".to_owned(),
        Kind::Rs => format!("http://127.0.0.1:{}", node.http_port),
    };
    let provider = json!({
        "realm": "provider", "enabled": true,
        "clients": [{"clientId": "brokerapp", "secret": "clientsecret", "redirectUris": ["*"]}],
        "users": [{
            "username": "pat", "enabled": true, "email": "pat@example.com", "emailVerified": true,
            "firstName": "Pat", "lastName": "User",
            "credentials": [{"type": "password", "value": "pw", "temporary": false}]
        }]
    });
    let consumer = json!({
        "realm": "consumer", "enabled": true, "eventsEnabled": true,
        "clients": [{
            "clientId": "app", "publicClient": true, "redirectUris": ["http://127.0.0.1:8500/callback"],
            "attributes": {"post.logout.redirect.uris": "http://127.0.0.1:8500/callback"}
        }],
        "identityProviders": [{
            "alias": "idp", "providerId": "keycloak-oidc", "enabled": true,
            "config": {
                "clientId": "brokerapp", "clientSecret": "clientsecret",
                "clientAuthMethod": "client_secret_post",
                "authorizationUrl": "http://127.0.0.1:8500/realms/provider/protocol/openid-connect/auth",
                "tokenUrl": format!("{own}/realms/provider/protocol/openid-connect/token"),
                "logoutUrl": PROVIDER_LOGOUT,
                "backchannelSupported": "false", "validateSignature": "false", "syncMode": "IMPORT"
            }
        }]
    });
    let admin = Admin::on(node);
    for realm in [provider, consumer] {
        let reply = admin.call(node, "POST", "/admin/realms", &realm.to_string());
        assert_eq!(reply.status, 201, "{}", reply.body);
    }
}

/// A browser logged in to `consumer` through the provider: the consumer's cookies and the ID token.
fn login(node: &Node) -> (Jar, String) {
    let (mut consumer, mut provider) = (Jar::default(), Jar::default());
    let page = consumer.get(
        node,
        &format!(
            "/realms/consumer/protocol/openid-connect/auth?response_type=code&client_id=app&redirect_uri={CALLBACK}&scope=openid&state=st1"
        ),
    );
    let broker = consumer.get(
        node,
        &format!(
            "/realms/consumer/broker/idp/login?client_id=app&tab_id={}&client_data={}&session_code={}",
            param(&page.body, "tab_id"),
            param(&page.body, "client_data"),
            param(&page.body, "session_code"),
        ),
    );
    let page = provider.get(node, location(&broker));
    let authenticated = provider.post_form(
        node,
        &format!(
            "/realms/provider/login-actions/authenticate?session_code={}&execution={}&client_id=brokerapp&tab_id={}&client_data={}",
            param(&page.body, "session_code"),
            param(&page.body, "execution"),
            param(&page.body, "tab_id"),
            param(&page.body, "client_data"),
        ),
        "username=pat&password=pw&credentialId=",
    );
    let mut next = consumer.get(node, location(&authenticated));
    for _ in 0..4 {
        let to = location(&next).to_owned();
        if to.starts_with("http://127.0.0.1:8500/callback") {
            let code = param(&to, "code");
            let tokens = consumer.post_form(
                node,
                "/realms/consumer/protocol/openid-connect/token",
                &format!(
                    "grant_type=authorization_code&code={code}&client_id=app&redirect_uri={CALLBACK}"
                ),
            );
            let id_token = tokens.json().expect("tokens")["id_token"]
                .as_str()
                .expect("id token")
                .to_owned();
            return (consumer, id_token);
        }
        next = consumer.get(node, &to);
    }
    panic!("the login did not reach the client: {}", location(&next));
}

/// The stored `state` of the consumer's user session and how many sessions the admin API lists for the user.
fn session_state(cluster: &Cluster, node: &Node, user: &str, sid: &str) -> Value {
    let admin = Admin::on(node);
    let listed = admin.json(
        node,
        &format!("/admin/realms/consumer/users/{user}/sessions"),
    );
    let stored = cluster.sql(&format!(
        "SELECT coalesce(data::json->>'state', 'null') FROM offline_user_session WHERE user_session_id = '{sid}'"
    ));
    json!({
        "sessions": listed.as_array().map(Vec::len),
        "stored_state": stored.first(),
    })
}

/// What happens to the server between the logout's two halves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Between {
    /// The second half goes to node 1.
    OtherNode,
    /// Node 0 restarts and answers the second half.
    Restart,
}

/// A browser whose logout is at the identity provider.
struct Away {
    jar: Jar,
    sid: String,
    logout: String,
    started: Value,
}

/// Logs a new browser in on `node` and starts its logout there.
fn start_logout(node: &Node, user: &mut String) -> Away {
    let (mut jar, id_token) = login(node);
    let sid = claim(&id_token, "sid");
    *user = claim(&id_token, "sub");
    let logout = format!(
        "/realms/consumer/protocol/openid-connect/logout?id_token_hint={id_token}&post_logout_redirect_uri={CALLBACK}&state=st-out"
    );
    let reply = jar.get(node, &logout);
    let started = browser_answer(&reply, &sid);
    Away {
        jar,
        sid,
        logout,
        started,
    }
}

/// A string claim of a compact JWT.
fn claim(token: &str, name: &str) -> String {
    let payload = token.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let claims: Value = serde_json::from_slice(&bytes).expect("claims");
    claims[name].as_str().expect("claim").to_owned()
}

/// Two browsers log in and start their logouts on node 0; then (on node 1, or on node 0 restarted) the first comes
/// back from the provider, twice, and a second logout of the other's session arrives by `id_token_hint` without
/// cookies before that one comes back too. The two are separate because the logout by hint alone joins the browser's
/// logout session (its root is the user session's id) and replaces it.
pub fn flow(cluster: &mut Cluster, between: Between) -> Value {
    create_realms(&cluster.nodes[0]);
    let mut user = String::new();
    let mut first = start_logout(&cluster.nodes[0], &mut user);
    let mut second = start_logout(&cluster.nodes[0], &mut user);
    let a = &cluster.nodes[0];

    let mut steps = BTreeMap::new();
    steps.insert("01 logout started", first.started.clone());
    steps.insert("02 stored", session_state(cluster, a, &user, &first.sid));

    let node = match between {
        Between::OtherNode => {
            // A keycloak-rs node knows only the realms of its start (the local caches' invalidation across
            // nodes is 1667's): node 1 starts again to see the two created on node 0.
            if cluster.nodes[1].kind == Kind::Rs {
                cluster.restart(1);
            }
            1
        }
        Between::Restart => {
            cluster.restart(0);
            0
        }
    };
    let b = &cluster.nodes[node];
    let back =
        |sid: &str| format!("/realms/consumer/broker/idp/endpoint/logout_response?state={sid}");
    let finished = first.jar.get(b, &back(&first.sid));
    steps.insert(
        "03 provider's return",
        browser_answer(&finished, &first.sid),
    );
    steps.insert("04 stored", session_state(cluster, b, &user, &first.sid));
    let repeated = first.jar.get(b, &back(&first.sid));
    steps.insert(
        "05 provider's return again",
        browser_answer(&repeated, &first.sid),
    );

    let again = Jar::default().get(b, &second.logout);
    steps.insert(
        "06 second logout by hint alone",
        browser_answer(&again, &second.sid),
    );
    steps.insert("07 stored", session_state(cluster, b, &user, &second.sid));
    let finished = second.jar.get(b, &back(&second.sid));
    steps.insert("08 second's return", browser_answer(&finished, &second.sid));
    steps.insert("09 stored", session_state(cluster, b, &user, &second.sid));

    let events = Admin::on(b).json(b, "/admin/realms/consumer/events?max=100");
    let mut logouts: Vec<String> = events
        .as_array()
        .expect("events")
        .iter()
        .filter(|e| e["type"].as_str().is_some_and(|t| t.starts_with("LOGOUT")))
        .map(|e| {
            format!(
                "{} {}",
                e["type"].as_str().unwrap_or_default(),
                e["error"].as_str().unwrap_or("-")
            )
        })
        .collect();
    // Two events can share a millisecond, and their order then is the database's.
    logouts.sort();
    steps.insert("10 logout events", json!(logouts));
    json!(steps)
}
