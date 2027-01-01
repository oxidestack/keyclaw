//! SAML browser logouts cut in the middle by a restart, or carried to another node: a front-channel logout that waits
//! for a second service provider's `LogoutResponse`, a logout answered over the artifact binding, a front-channel
//! `LogoutRequest` sent as an artifact, and the logout of a session brokered by a SAML identity provider.
//!
//! Realm `samlidp` is the identity provider of realm `saml`. The service providers are this module: it posts their
//! messages over the POST binding and reads the server's from its auto-post pages. Besides the answers, each stage
//! records what the logout keeps in the database.

use super::broker_logout::{Admin, Between, Jar, element_text, location};
use super::{Cluster, HOSTNAME, Kind, Node, Reply};
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const REALM: &str = "saml";
const IDP_REALM: &str = "samlidp";
const SP: &str = "http://127.0.0.1:8500";

fn saml_url(realm: &str) -> String {
    format!("{HOSTNAME}/realms/{realm}/protocol/saml")
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn unb64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|_| format!("not base64: {text}"))
}

fn form_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The value of the first attribute `name`, in either case (the server's own pages write `ACTION`, the theme's
/// `action`).
fn attribute(text: &str, name: &str) -> Option<String> {
    let marker = format!("{}=\"", name.to_ascii_lowercase());
    let rest = &text[text.to_ascii_lowercase().find(&marker)? + marker.len()..];
    Some(rest[..rest.find('"')?].replace("&amp;", "&"))
}

/// The hidden inputs of an auto-post page.
fn inputs(page: &str) -> BTreeMap<String, String> {
    let lower = page.to_ascii_lowercase();
    lower
        .match_indices("<input ")
        .filter_map(|(from, _)| {
            let i = &page[from..];
            let i = &i[..i.find('>')?];
            Some((attribute(i, "name")?, attribute(i, "value")?))
        })
        .collect()
}

/// `text` with every uuid named.
fn mask_uuids(text: &str) -> String {
    let uuid = |w: &[u8]| {
        w.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    };
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut copied) = (0, 0);
    while i + 36 <= bytes.len() {
        if uuid(&bytes[i..i + 36]) {
            out.push_str(&text[copied..i]);
            out.push_str("{uuid}");
            i += 36;
            copied = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// `text` with what differs from run to run named: message ids, instants, the session id, artifacts.
fn mask(text: &str, sid: &str) -> String {
    let mut out = mask_uuids(&text.replace(sid, "{sid}"));
    let mut masked = String::new();
    let mut rest = out.as_str();
    while let Some(i) = rest.find("SAMLart=") {
        masked.push_str(&rest[..i]);
        masked.push_str("SAMLart={art}");
        let after = &rest[i + "SAMLart=".len()..];
        rest = &after[after.find(['&', '"', '<', ' ']).unwrap_or(after.len())..];
    }
    masked.push_str(rest);
    out = masked;
    // A `SessionIndex` of the provider's session starts with its id, which is no uuid.
    if let Some(from) = out.find("SessionIndex>").map(|i| i + "SessionIndex>".len())
        && let Some(len) = out[from..].find("::")
        && &out[from..from + len] != "{sid}"
    {
        out.replace_range(from..from + len, "{session}");
    }
    // Instants: `2026-01-02T03:04:05.678Z`.
    let bytes = out.as_bytes();
    let mut masked = String::with_capacity(out.len());
    let mut i = 0;
    let mut copied = 0;
    while i + 20 <= bytes.len() {
        let instant = bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 4] == b'-'
            && bytes[i + 7] == b'-'
            && bytes[i + 10] == b'T'
            && bytes[i + 13] == b':';
        if instant {
            let end = i + out[i..].find('Z').unwrap_or(0) + 1;
            masked.push_str(&out[copied..i]);
            masked.push_str("{instant}");
            copied = end;
            i = end;
        } else {
            i += 1;
        }
    }
    masked.push_str(&out[copied..]);
    masked
}

/// What of an answer to the browser is contract: the status, a redirect's target, an auto-post page's target and
/// messages, an error page's texts.
fn answer(reply: &Reply, sid: &str) -> Value {
    let mut entry = json!({ "status": reply.status });
    if let Some((_, to)) = reply.headers.iter().find(|(n, _)| n == "location") {
        entry["location"] = mask(to, sid).into();
    }
    if let Some(action) = attribute(&reply.body, "ACTION") {
        entry["action"] = mask(&action, sid).into();
        for (name, value) in inputs(&reply.body) {
            entry[&name] = match name.as_str() {
                "SAMLRequest" | "SAMLResponse" => mask(&unb64(&value), sid),
                "SAMLart" => "{art}".to_owned(),
                _ => mask(&value, sid),
            }
            .into();
        }
    }
    if let Some(title) = element_text(&reply.body, "id=\"kc-page-title\"") {
        entry["title"] = title.into();
    }
    if let Some(text) = element_text(&reply.body, "class=\"instruction\"") {
        entry["text"] = text.into();
    }
    if reply.body.contains("Envelope") {
        entry["soap"] = mask(&reply.body, sid).into();
    }
    entry
}

/// The artifact an answer sends the browser with.
fn artifact(reply: &Reply) -> String {
    if let Some(art) = inputs(&reply.body).remove("SAMLart") {
        return art;
    }
    let to = location(reply);
    let (_, art) = to
        .split_once("SAMLart=")
        .unwrap_or_else(|| panic!("no artifact: {to}"));
    let art = art.split('&').next().unwrap_or_default();
    art.replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=")
}

fn login_form(page: &Reply) -> &str {
    let from = page.body.find("id=\"kc-form-login\"").unwrap_or_else(|| {
        panic!(
            "no login form: {} {:?} {}",
            page.status, page.headers, page.body
        )
    });
    &page.body[from..]
}

/// A browser at one realm.
struct Browser {
    jar: Jar,
    sid: String,
}

impl Browser {
    fn new() -> Browser {
        Browser {
            jar: Jar::default(),
            sid: "no-session".to_owned(),
        }
    }

    fn post(&mut self, node: &Node, url: &str, fields: &[(&str, &str)]) -> Reply {
        let body = fields
            .iter()
            .map(|(k, v)| format!("{k}={}", form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.jar.post_form(node, url, &body)
    }

    /// `reply`, or the login page it redirects to.
    fn page(&mut self, node: &Node, reply: Reply) -> Reply {
        if reply.status == 302 && location(&reply).contains("/login-actions/") {
            let to = location(&reply).to_owned();
            return self.jar.get(node, &to);
        }
        reply
    }

    /// An `AuthnRequest` of a logged-in browser.
    fn sso(&mut self, node: &Node, sp: &str) -> Reply {
        let first = self.authn_request(node, sp);
        self.page(node, first)
    }

    fn authn_request(&mut self, node: &Node, sp: &str) -> Reply {
        let to = saml_url(REALM);
        let request = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_login-{sp}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{to}"><saml:Issuer>{sp}</saml:Issuer></samlp:AuthnRequest>"#
        );
        self.post(node, &to, &[("SAMLRequest", &b64(&request))])
    }

    /// Logs `user` in to `sp` at the realm's own form.
    fn login(&mut self, node: &Node, sp: &str, user: &str) -> Reply {
        let first = self.authn_request(node, sp);
        let page = self.page(node, first);
        let form = login_form(&page);
        let action = attribute(form, "action").expect("the form's action");
        self.post(
            node,
            &action,
            &[("username", user), ("password", "pw"), ("credentialId", "")],
        )
    }

    fn logout_request(&mut self, node: &Node, sp: &str, user: &str) -> Reply {
        let to = saml_url(REALM);
        let request = format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_logout-{sp}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{to}"><saml:Issuer>{sp}</saml:Issuer><saml:NameID>{user}</saml:NameID></samlp:LogoutRequest>"#
        );
        self.post(
            node,
            &to,
            &[
                ("SAMLRequest", &b64(&request)),
                ("RelayState", &format!("relay-{sp}")),
            ],
        )
    }
}

/// A `LogoutResponse` of `issuer` to `to`.
fn logout_response(issuer: &str, to: &str, in_response_to: &str) -> String {
    b64(&format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_answer" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{to}" InResponseTo="{in_response_to}"><saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"#
    ))
}

fn resolve(node: &Node, sp: &str, artifact: &str) -> Reply {
    let body = format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="ID_resolve" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{sp}</saml:Issuer><samlp:Artifact>{artifact}</samlp:Artifact></samlp:ArtifactResolve></soap:Body></soap:Envelope>"#
    );
    super::send(
        node.http_port,
        "POST",
        &format!("/realms/{REALM}/protocol/saml/resolve"),
        &[("Content-Type", "text/xml")],
        &body,
    )
}

fn client(id: &str, extra: &[(&str, &str)]) -> Value {
    let short = id.rsplit('/').next().unwrap_or(id);
    let mut attributes = json!({
        "saml.client.signature": "false",
        "saml.server.signature": "false",
        "saml.assertion.signature": "false",
        "saml.authnstatement": "true",
        "saml.force.post.binding": "true",
        "saml_force_name_id_format": "true",
        "saml_name_id_format": "username",
        "saml_assertion_consumer_url_post": format!("{SP}/{short}/acs"),
        "saml_single_logout_service_url_post": format!("{SP}/{short}/slo"),
    });
    for (name, value) in extra {
        attributes[*name] = (*value).into();
    }
    json!({
        "clientId": id, "protocol": "saml", "enabled": true, "frontchannelLogout": true,
        "redirectUris": ["*"], "attributes": attributes
    })
}

fn user(name: &str) -> Value {
    json!({
        "username": name, "enabled": true, "email": format!("{name}@example.com"), "emailVerified": true,
        "firstName": name, "lastName": "User",
        "credentials": [{"type": "password", "value": "pw", "temporary": false}]
    })
}

/// A user already linked to the identity provider's user of the same name: no first broker login.
fn linked(name: &str) -> Value {
    let mut user = user(name);
    user["federatedIdentities"] =
        json!([{"identityProvider": "idp", "userId": name, "userName": name}]);
    user
}

fn create_realms(node: &Node) {
    let consumer_id = format!("{HOSTNAME}/realms/{REALM}");
    let endpoint = format!("{consumer_id}/broker/idp/endpoint");
    let provider = json!({
        "realm": IDP_REALM, "enabled": true, "sslRequired": "none",
        "clients": [client(&consumer_id, &[
            ("saml_assertion_consumer_url_post", &endpoint),
            ("saml_single_logout_service_url_post", &endpoint),
        ])],
        "users": [user("pat")]
    });
    let consumer = json!({
        "realm": REALM, "enabled": true, "eventsEnabled": true, "sslRequired": "none",
        "clients": [
            client("spa", &[]),
            client("spb", &[]),
            client("spart", &[
                ("saml.artifact.binding", "true"),
                ("saml.force.post.binding", "false"),
                ("saml_artifact_binding_url", &format!("{SP}/spart/acs")),
                ("saml_single_logout_service_url_artifact", &format!("{SP}/spart/slo")),
            ]),
        ],
        "users": [user("kim"), user("lee"), user("ann"), linked("pat")],
        "identityProviders": [{
            "alias": "idp", "providerId": "saml", "enabled": true,
            "config": {
                "entityId": consumer_id, "singleSignOnServiceUrl": saml_url(IDP_REALM),
                "singleLogoutServiceUrl": saml_url(IDP_REALM), "postBindingResponse": "true",
                "postBindingAuthnRequest": "true", "postBindingLogout": "true", "backchannelSupported": "false",
                "validateSignature": "false", "wantAuthnRequestsSigned": "false", "syncMode": "IMPORT"
            }
        }]
    });
    let admin = Admin::on(node);
    for realm in [provider, consumer] {
        let reply = admin.call(node, "POST", "/admin/realms", &realm.to_string());
        assert_eq!(reply.status, 201, "{}", reply.body);
    }
}

/// `pat` logged in to `spa` through the SAML identity provider.
fn brokered_login(node: &Node) -> Browser {
    let mut browser = Browser::new();
    let mut provider = Browser::new();
    let first = browser.authn_request(node, "spa");
    let page = browser.page(node, first);
    let marker = format!("/realms/{REALM}/broker/idp/login?");
    let from = page.body.find(&marker).expect("the provider's link");
    let link = page.body[from..]
        .split('"')
        .next()
        .unwrap_or_default()
        .replace("&amp;", "&");
    let to_provider = browser.jar.get(node, &link);
    let action = attribute(&to_provider.body, "ACTION").expect("an auto-post page");
    let fields = inputs(&to_provider.body);
    let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (&**k, &**v)).collect();
    let first = provider.post(node, &action, &fields);
    let page = provider.page(node, first);
    let form = login_form(&page);
    let action = attribute(form, "action").expect("the form's action");
    let from_provider = provider.post(
        node,
        &action,
        &[
            ("username", "pat"),
            ("password", "pw"),
            ("credentialId", ""),
        ],
    );
    let action = attribute(&from_provider.body, "ACTION").expect("an auto-post page");
    let fields = inputs(&from_provider.body);
    let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (&**k, &**v)).collect();
    let mut next = browser.post(node, &action, &fields);
    for _ in 0..4 {
        if next.status == 200 {
            assert!(
                inputs(&next.body).contains_key("SAMLResponse"),
                "the login did not reach the client: {}",
                next.body
            );
            return browser;
        }
        let to = location(&next).to_owned();
        next = browser.jar.get(node, &to);
    }
    panic!("the login did not reach the client: {}", next.body);
}

/// The id of the one user session of `user`.
fn session_of(cluster: &Cluster, user: &str) -> String {
    let rows = cluster.sql(&format!(
        "SELECT s.user_session_id FROM offline_user_session s JOIN user_entity u ON u.id = s.user_id \
         JOIN realm r ON r.id = s.realm_id WHERE u.username = '{user}' AND r.name = '{REALM}'"
    ));
    assert_eq!(rows.len(), 1, "{user}: {rows:?}");
    rows[0].clone()
}

/// The members of `notes` the SAML protocol and its logout write.
fn saml_notes(data: &Value, sid: &str) -> Value {
    let mut out = serde_json::Map::new();
    for (name, value) in data["notes"].as_object().into_iter().flatten() {
        if ["SAML", "saml", "urn:", "KEYCLOAK_LOGOUT_PROTOCOL"]
            .iter()
            .any(|p| name.starts_with(p))
            && !name.starts_with("SAML_FEDERATED")
        {
            let value = value.as_str().unwrap_or_default();
            // The initiator is named by its uuid.
            let value = if name == "SAML_LOGOUT_INITIATOR_CLIENT_ID" {
                "{client}".to_owned()
            } else {
                mask(value, sid)
            };
            // An artifact's note is named by the message it holds: a session can keep several.
            let mut name = mask(name, sid);
            if name.starts_with("SAMLart=") {
                let kind = ["LogoutRequest ", "LogoutResponse ", "Response "]
                    .iter()
                    .find(|k| value.contains(&format!("<samlp:{k}")));
                name = format!("{name} {}", kind.map_or("?", |k| k.trim_end()));
            }
            out.insert(name, value.into());
        }
    }
    Value::Object(out)
}

/// What the database keeps of the session.
fn stored(cluster: &Cluster, sid: &str) -> Value {
    let row = cluster.sql(&format!(
        "SELECT data FROM offline_user_session WHERE user_session_id = '{sid}'"
    ));
    let Some(data) = row.first() else {
        return Value::Null;
    };
    let data: Value = serde_json::from_str(data).expect("user session data");
    let mut clients = BTreeMap::new();
    for line in cluster.sql(&format!(
        "SELECT c.client_id, s.data FROM offline_client_session s JOIN client c ON c.id = s.client_id \
         WHERE s.user_session_id = '{sid}'"
    )) {
        let (client, data) = line.split_once('|').expect("row");
        let data: Value = serde_json::from_str(data).expect("client session data");
        clients.insert(
            client.to_owned(),
            json!({ "action": data["action"], "notes": saml_notes(&data, sid) }),
        );
    }
    json!({ "state": data["state"], "notes": saml_notes(&data, sid), "clients": clients })
}

/// Starts four logouts on node 0, then finishes each on node 1 or on node 0 restarted.
pub fn flow(cluster: &mut Cluster, between: Between) -> Value {
    create_realms(&cluster.nodes[0]);
    let mut steps = BTreeMap::new();
    let a = &cluster.nodes[0];

    // 1: `spa` asks, the server sends `spb` its `LogoutRequest`.
    let mut front = Browser::new();
    front.login(a, "spa", "kim");
    front.sso(a, "spb");
    front.sid = session_of(cluster, "kim");
    let sent = front.logout_request(a, "spa", "kim");
    steps.insert("front 1 spa asks", answer(&sent, &front.sid));
    steps.insert("front 2 stored", stored(cluster, &front.sid));

    // 2: `spart` asks over the artifact binding, the answer is an artifact.
    let mut art = Browser::new();
    let login = art.login(a, "spart", "lee");
    art.sid = session_of(cluster, "lee");
    let resolved = resolve(a, "spart", &artifact(&login));
    steps.insert("art 0 login resolved", answer(&resolved, &art.sid));
    let sent = art.logout_request(a, "spart", "lee");
    let final_response = artifact(&sent);
    steps.insert("art 1 spart asks", answer_without_artifact(&sent, &art.sid));
    steps.insert("art 2 stored", stored(cluster, &art.sid));

    // 3: `spa` asks, the server sends `spart` its `LogoutRequest` as an artifact.
    let mut mixed = Browser::new();
    mixed.login(a, "spa", "ann");
    let login = mixed.sso(a, "spart");
    mixed.sid = session_of(cluster, "ann");
    resolve(a, "spart", &artifact(&login));
    let sent = mixed.logout_request(a, "spa", "ann");
    let request_artifact = artifact(&sent);
    steps.insert(
        "mixed 1 spa asks",
        answer_without_artifact(&sent, &mixed.sid),
    );
    steps.insert("mixed 2 stored", stored(cluster, &mixed.sid));

    // 4: the session of a SAML identity provider's user.
    let mut brokered = brokered_login(a);
    brokered.sid = session_of(cluster, "pat");
    let sent = brokered.logout_request(a, "spa", "pat");
    steps.insert("broker 1 spa asks", answer(&sent, &brokered.sid));
    steps.insert("broker 2 stored", stored(cluster, &brokered.sid));

    let node = match between {
        Between::OtherNode => {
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
    let to = saml_url(REALM);

    let response = logout_response("spb", &to, "ID_any");
    let finished = front.post(b, &to, &[("SAMLResponse", &response)]);
    steps.insert("front 3 spb answers", answer(&finished, &front.sid));
    steps.insert("front 4 stored", stored(cluster, &front.sid));

    let resolved = resolve(b, "spart", &final_response);
    steps.insert("art 3 spart resolves", answer(&resolved, &art.sid));
    steps.insert("art 4 stored", stored(cluster, &art.sid));

    let resolved = resolve(b, "spart", &request_artifact);
    steps.insert("mixed 3 spart resolves", answer(&resolved, &mixed.sid));
    steps.insert("mixed 4 stored", stored(cluster, &mixed.sid));
    let response = logout_response("spart", &to, "ID_any");
    let finished = mixed.post(b, &to, &[("SAMLResponse", &response)]);
    steps.insert("mixed 5 spart answers", answer(&finished, &mixed.sid));
    steps.insert("mixed 6 stored", stored(cluster, &mixed.sid));

    let endpoint = format!("{HOSTNAME}/realms/{REALM}/broker/idp/endpoint");
    let response = logout_response(
        &format!("{HOSTNAME}/realms/{IDP_REALM}"),
        &endpoint,
        "ID_any",
    );
    let finished = brokered.post(
        b,
        &endpoint,
        &[
            ("SAMLResponse", &response),
            ("RelayState", &brokered.sid.clone()),
        ],
    );
    steps.insert(
        "broker 3 provider answers",
        answer(&finished, &brokered.sid),
    );
    steps.insert("broker 4 stored", stored(cluster, &brokered.sid));

    let events = Admin::on(b).json(b, &format!("/admin/realms/{REALM}/events?max=100"));
    let mut logouts: Vec<String> = events
        .as_array()
        .expect("events")
        .iter()
        .filter(|e| e["type"].as_str().is_some_and(|t| t.starts_with("LOGOUT")))
        .map(|e| {
            format!(
                "{} {} {}",
                e["type"].as_str().unwrap_or_default(),
                e["clientId"].as_str().unwrap_or("-"),
                e["error"].as_str().unwrap_or("-")
            )
        })
        .collect();
    logouts.sort();
    steps.insert("zz logout events", json!(logouts));
    json!(steps)
}

/// [`answer`] for a redirect or page that carries an artifact.
fn answer_without_artifact(reply: &Reply, sid: &str) -> Value {
    let mut entry = answer(reply, sid);
    if let Some(to) = entry["location"].as_str() {
        entry["location"] = mask(to, sid).into();
    }
    entry
}
