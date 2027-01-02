//! Redirect URI checks that follow a Keycloak release later than 26.5.3, so no golden of the 26.5.3 image holds their
//! answers (`docs/divergences.md`, the redirect URI rows): keyclaw is started on an empty development store and asked
//! over HTTP. The tables of single URIs are unit tests beside `src/admin/redirect_uri.rs`.

mod common;

use base64::Engine;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    home: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
        let _ = std::fs::remove_file(common::BoundPorts::file(&self.home));
    }
}

/// An answer: the status, the `Location` header and the body.
#[derive(Debug)]
struct Answer {
    status: u16,
    location: String,
    body: String,
}

impl Server {
    fn start() -> Server {
        let home = std::env::temp_dir().join(format!(
            "keyclaw-redirect-uri-checks-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join("conf")).unwrap();
        let ports_file = common::BoundPorts::file(&home);
        let _ = std::fs::remove_file(&ports_file);
        common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
        let mut command = Command::new(home.join("bin/kc.sh"));
        command
            .args(["start-dev", "--db=dev-mem"])
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .env("KEYCLOAK_RS_BIND_PORTS", common::BIND_EPHEMERAL)
            .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
            .stdout(std::fs::File::create(home.join("server.log")).unwrap());
        let child = common::keyclaw_home::spawn_retrying(&mut command).expect("spawn keyclaw");
        let mut server = Server {
            child,
            home,
            port: 0,
        };
        let started = Instant::now();
        loop {
            if server.port == 0
                && let Some(ports) = common::BoundPorts::read(&ports_file)
            {
                server.port = ports.http;
            }
            if server.port != 0
                && server
                    .get("/realms/master")
                    .is_some_and(|a| a.status == 200)
            {
                return server;
            }
            assert!(
                started.elapsed() < common::scaled(Duration::from_secs(180)),
                "keyclaw did not start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn get(&self, path: &str) -> Option<Answer> {
        self.send("GET", path, &[], "")
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Option<Answer> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).ok()?;
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.port,
            body.len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        stream
            .write_all(format!("{head}\r\n{body}").as_bytes())
            .ok()?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).ok()?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n")?;
        Some(Answer {
            status: head.split(' ').nth(1)?.parse().ok()?,
            location: head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("location")
                        .then(|| value.trim().to_owned())
                })
                .unwrap_or_default(),
            body: body.to_owned(),
        })
    }

    /// The authorization endpoint of the test realm for `client` and an OpenID Connect code request.
    fn authorize(&self, client: &str, redirect_uri: &str, more: &str) -> Answer {
        self.get(&format!(
            "/realms/checks/protocol/openid-connect/auth?client_id={client}&response_type=code&scope=openid&state=s1{more}&redirect_uri={}",
            encode(redirect_uri)
        ))
        .expect("an answer")
    }

    fn logout(&self, query: &str) -> Answer {
        self.get(&format!(
            "/realms/checks/protocol/openid-connect/logout?{query}"
        ))
        .expect("an answer")
    }
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn realm() -> Value {
    json!({
        "realm": "checks",
        "enabled": true,
        "clients": [
            {
                "clientId": "app",
                "publicClient": true,
                "redirectUris": [
                    "https://app.example.com/cb/*",
                    "https://my_app.example.com/*",
                    "https://exact.example.com/cb?tenant=a",
                    "http://127.0.0.1/native",
                    "com.example.app:/cb"
                ]
            },
            {
                "clientId": "sole",
                "publicClient": true,
                "redirectUris": ["https://sole.example.com/cb?code=registered&tenant=a"]
            },
            {
                "clientId": "off",
                "publicClient": true,
                "enabled": false,
                "redirectUris": ["*"]
            },
            {
                "clientId": "sp",
                "protocol": "saml",
                "redirectUris": ["https://sp.example.com/acs*"],
                "attributes": {
                    "saml.client.signature": "false",
                    "saml.force.post.binding": "true"
                }
            }
        ]
    })
}

const INVALID: &str = "Invalid parameter: redirect_uri";

#[test]
fn redirect_uris_are_checked_as_later_keycloak_checks_them() {
    let server = Server::start();
    let token = server
        .send(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            "grant_type=password&client_id=admin-cli&username=admin&password=admin",
        )
        .expect("a token");
    let token: Value = serde_json::from_str(&token.body).unwrap();
    let bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
    let created = server
        .send(
            "POST",
            "/admin/realms",
            &[
                ("Authorization", &bearer),
                ("Content-Type", "application/json"),
            ],
            &realm().to_string(),
        )
        .unwrap();
    assert_eq!(created.status, 201, "{}", created.body);

    let mut wrong = Vec::new();
    let mut check = |what: &str, ok: bool, answer: &Answer| {
        if !ok {
            wrong.push(format!("{what}: {} {:?}", answer.status, answer.location));
        }
    };

    for accepted in [
        "https://app.example.com/cb/x",
        "https://app.example.com/cb/x?tenant=a",
        "https://my_app.example.com/x",
        "https://exact.example.com/cb?tenant=a",
        "http://127.0.0.1:49152/native",
        "com.example.app:/cb",
    ] {
        let a = server.authorize("app", accepted, "");
        check(accepted, a.status == 200 && !a.body.contains(INVALID), &a);
    }
    for refused in [
        "https://app.example.com/cb/..;/x",
        "https://app.example.com/cb/..%3B/x",
        "https://app.example.com/cb/%252E%252E/x",
        "https://app.example.com/cb/x?state=a",
        "https://app.example.com/cb/x?st%61te=a",
        "https://app.example.com/cb/x#code=a",
        "https://app.example.com/cb/x??code=a",
        "https://app.example.com/cb/x#?code=a",
    ] {
        let a = server.authorize("app", refused, "");
        check(refused, a.status == 400 && a.body.contains(INVALID), &a);
    }

    // The answer's parameters stand in the query, before a fragment of the redirect URI.
    let a = server.authorize(
        "app",
        "https://app.example.com/cb/x?tenant=a#part",
        "&prompt=none",
    );
    check(
        "query mode keeps the fragment last",
        a.status == 302
            && a.location.starts_with(
                "https://app.example.com/cb/x?tenant=a&error=login_required&state=s1&iss=",
            )
            && a.location.ends_with("#part"),
        &a,
    );
    // A request that is not OpenID Connect may leave redirect_uri out: the only registered one is taken.
    for (mode, start) in [
        (
            "query",
            "https://sole.example.com/cb?tenant=a&error=login_required",
        ),
        (
            "fragment",
            "https://sole.example.com/cb?tenant=a#error=login_required",
        ),
    ] {
        let a = server
            .get(&format!(
                "/realms/checks/protocol/openid-connect/auth?client_id=sole&response_type=code&prompt=none&response_mode={mode}"
            ))
            .unwrap();
        check(
            &format!("registered response parameter, {mode}"),
            a.status == 302 && a.location.starts_with(start),
            &a,
        );
    }
    let a = server
        .get("/realms/checks/protocol/openid-connect/auth?client_id=sole&response_type=code&prompt=none&response_mode=form_post")
        .unwrap();
    check(
        "registered response parameter, form_post",
        a.status == 200
            && a.body
                .contains("ACTION=\"https://sole.example.com/cb?tenant=a\""),
        &a,
    );

    let a = server.authorize(
        "app",
        "https://app.example.com/cb/x#part",
        "&prompt=none&response_mode=fragment.jwt",
    );
    check(
        "the JWT in place of the fragment",
        a.status == 302
            && a.location
                .starts_with("https://app.example.com/cb/x#response="),
        &a,
    );

    // The logout endpoint.
    let a = server.logout(&format!(
        "client_id=app&state=s2&post_logout_redirect_uri={}",
        encode("https://app.example.com/cb/bye")
    ));
    check(
        "logout of an enabled client",
        a.status == 302 && a.location == "https://app.example.com/cb/bye?state=s2",
        &a,
    );
    let a = server.logout(&format!(
        "client_id=app&state=s2&post_logout_redirect_uri={}",
        encode("https://app.example.com/cb/bye?state=a")
    ));
    check(
        "logout with a response parameter",
        a.status == 400 && a.body.contains("Invalid redirect uri"),
        &a,
    );
    // The endpoint adds `state` whatever the client's protocol.
    let a = server.logout(&format!(
        "client_id=sp&state=s2&post_logout_redirect_uri={}",
        encode("https://sp.example.com/acs?state=a")
    ));
    check(
        "logout of a SAML client with a response parameter",
        a.status == 400 && a.body.contains("Invalid redirect uri"),
        &a,
    );
    for (nth, query) in [
        "client_id=off".to_owned(),
        format!(
            "client_id=off&post_logout_redirect_uri={}",
            encode("https://app.example.com/")
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let a = server.logout(&query);
        check(
            &format!("logout of a disabled client, {query}"),
            a.status == 400 && a.location.is_empty() && a.body.contains("Client disabled."),
            &a,
        );
        let event = |line: &str| {
            line.contains(r#"type="LOGOUT_ERROR""#)
                && line.contains(r#"clientId="off""#)
                && line.contains(r#"error="client_disabled""#)
        };
        let log = server.home.join("server.log");
        let asked = Instant::now();
        let logged = loop {
            let log = std::fs::read_to_string(&log).unwrap();
            let events = log.lines().filter(|line| event(line)).count();
            if events > nth || asked.elapsed() > common::scaled(Duration::from_secs(5)) {
                break events > nth;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        check("the event of that logout", logged, &a);
    }

    // A SAML assertion consumer service URL is not held against the OpenID Connect names.
    for (acs, ok) in [
        ("https://sp.example.com/acs?state=a", true),
        ("https://other.example.com/acs?state=a", false),
    ] {
        let request = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_1" Version="2.0" IssueInstant="2027-01-01T00:00:00Z" AssertionConsumerServiceURL="{acs}"><saml:Issuer>sp</saml:Issuer></samlp:AuthnRequest>"#
        );
        let body = format!(
            "SAMLRequest={}",
            encode(&base64::engine::general_purpose::STANDARD.encode(request))
        );
        let a = server
            .send(
                "POST",
                "/realms/checks/protocol/saml",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                &body,
            )
            .unwrap();
        check(
            acs,
            a.body.contains("Invalid redirect uri") != ok && (a.status < 400) == ok,
            &a,
        );
    }

    // The account console drops an answer it did not ask for before it signs in with its own address.
    let console = "/realms/checks/account/";
    let a = server
        .get(&format!(
            "{console}?session_state=a&iss=b&code=c&referrer=app"
        ))
        .unwrap();
    check(
        "account console, an answer without state",
        a.status == 302 && a.location.ends_with("/realms/checks/account/?referrer=app"),
        &a,
    );
    for kept in ["?code=c&state=d", "?referrer=app", ""] {
        let a = server.get(&format!("{console}{kept}")).unwrap();
        check(&format!("account console {kept:?}"), a.status == 200, &a);
    }

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
