//! Checks of the authorization code grant and of encrypted request objects that follow a Keycloak release later than
//! 26.5.3, so no golden of the 26.5.3 image holds their answers (`docs/divergences.md`): keyclaw is started on an
//! empty development store and asked over HTTP.

mod common;

use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use common::capture::form_encode;
use serde_json::{Value, json};

const CALLBACK: &str = "http://127.0.0.1:8500/callback/oauth";
const VERIFIER: &str = "1234567890123456789012345678901234567890123";
/// The `S256` challenge of [`VERIFIER`].
const CHALLENGE: &str = "WWHTYIjNclXxS69q1gerQ-eTlW5ab1YCpKTorurQ3zw";

struct Server {
    port: u16,
    token: String,
    home: PathBuf,
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
        let _ = std::fs::remove_file(common::BoundPorts::file(&self.home));
    }
}

/// An answer: the status, the `Location` header, the cookies it sets and the body.
#[derive(Debug)]
struct Answer {
    status: u64,
    location: String,
    cookies: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }

    /// The authorization code of an answer that returns to the application.
    #[track_caller]
    fn code(&self) -> String {
        assert!(self.location.starts_with(CALLBACK), "{self:?}");
        find(&self.location, "[?&]code=([^&]+)").unwrap_or_else(|| panic!("no code: {self:?}"))
    }

    #[track_caller]
    fn refused(&self, description: &str) {
        assert_eq!(self.status, 400, "{self:?}");
        assert_eq!(
            self.json(),
            json!({"error": "invalid_grant", "error_description": description})
        );
    }
}

fn find(text: &str, pattern: &str) -> Option<String> {
    regex::Regex::new(pattern)
        .unwrap()
        .captures(text)
        .map(|c| c[1].replace("&amp;", "&"))
}

/// The path and query of an address of the server.
fn local(url: &str) -> String {
    match url.split_once("://") {
        Some((_, rest)) => rest[rest.find('/').unwrap()..].to_owned(),
        None => url.to_owned(),
    }
}

impl Server {
    async fn start(name: &str) -> Server {
        let home = std::env::temp_dir().join(format!(
            "keyclaw-code-and-request-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join("conf")).unwrap();
        let ports_file = common::BoundPorts::file(&home);
        let _ = std::fs::remove_file(&ports_file);
        common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
        let mut command = std::process::Command::new(home.join("bin/kc.sh"));
        command
            .args(["start-dev", "--db=dev-mem"])
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .env("KEYCLOAK_RS_BIND_PORTS", common::BIND_EPHEMERAL)
            .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
            .stdout(Stdio::from(
                std::fs::File::create(home.join("server.log")).unwrap(),
            ));
        let child = common::keyclaw_home::spawn_retrying(&mut command).expect("spawn keyclaw");
        let mut server = Server {
            port: 0,
            token: String::new(),
            home,
            child,
        };
        let started = Instant::now();
        while server.port == 0
            || server.send("GET", "/realms/master", &[], None).await.status != 200
        {
            assert!(
                started.elapsed() < common::scaled(Duration::from_secs(180)),
                "keyclaw did not start"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(ports) = common::BoundPorts::read(&ports_file) {
                server.port = ports.http;
            }
        }
        let login = server
            .form(
                "/realms/master/protocol/openid-connect/token",
                &[
                    ("grant_type", "password"),
                    ("client_id", "admin-cli"),
                    ("username", "admin"),
                    ("password", "admin"),
                ],
            )
            .await;
        server.token = login.json()["access_token"].as_str().unwrap().to_owned();
        server
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Answer {
        let mut step = json!({"method": method, "path": path, "headers": {}});
        for (name, value) in headers {
            step["headers"][*name] = json!(value);
        }
        if let Some(body) = body {
            step["body"] = json!(body);
        }
        let answer = common::send(self.port, &step).await;
        let mut location = String::new();
        let mut cookies = Vec::new();
        for header in answer["headers"].as_array().unwrap_or(&Vec::new()) {
            let value = header[1].as_str().unwrap();
            match header[0].as_str().unwrap().to_ascii_lowercase().as_str() {
                "location" => location = value.to_owned(),
                "set-cookie" => {
                    let (name, rest) = value.split_once('=').unwrap();
                    let content = rest.split(';').next().unwrap();
                    cookies.push((name.to_owned(), content.to_owned()));
                }
                _ => {}
            }
        }
        Answer {
            status: answer["status"].as_u64().unwrap_or(0),
            location,
            cookies,
            body: answer["body"].as_str().unwrap_or("").to_owned(),
        }
    }

    async fn form(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        let body = form
            .iter()
            .map(|(k, v)| format!("{k}={}", form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        self.send("POST", path, &headers, Some(&body)).await
    }

    async fn admin(&self, method: &str, path: &str, body: Option<&Value>) -> Value {
        let bearer = format!("Bearer {}", self.token);
        let headers = [
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let body = body.map(Value::to_string);
        let path = format!("/admin/realms{path}");
        let answer = self.send(method, &path, &headers, body.as_deref()).await;
        assert!(
            (200..300).contains(&answer.status),
            "{method} {path}: {answer:?}"
        );
        serde_json::from_str(&answer.body).unwrap_or(Value::Null)
    }

    async fn client(&self, client_id: &str) -> Value {
        self.admin(
            "GET",
            &format!("/checks/clients?clientId={client_id}"),
            None,
        )
        .await[0]
            .clone()
    }

    async fn set_attribute(&self, client_id: &str, name: &str, value: &str) {
        let mut client = self.client(client_id).await;
        client["attributes"][name] = json!(value);
        let path = format!("/checks/clients/{}", client["id"].as_str().unwrap());
        self.admin("PUT", &path, Some(&client)).await;
    }

    /// The newest `CODE_TO_TOKEN_ERROR` event: its client, error and reason.
    async fn refusal(&self) -> Value {
        let events = self
            .admin("GET", "/checks/events?type=CODE_TO_TOKEN_ERROR", None)
            .await;
        let event = &events[0];
        json!([
            event["clientId"],
            event["error"],
            event["details"]["reason"]
        ])
    }

    async fn token(&self, client_id: &str, more: &[(&str, &str)]) -> Answer {
        let mut form = vec![("client_id", client_id), ("client_secret", "secret")];
        form.extend(more);
        self.form("/realms/checks/protocol/openid-connect/token", &form)
            .await
    }

    async fn redeem(&self, client_id: &str, code: &str, more: &[(&str, &str)]) -> Answer {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("redirect_uri", CALLBACK),
            ("code", code),
        ];
        form.extend(more);
        self.token(client_id, &form).await
    }

    async fn refresh(&self, client_id: &str, tokens: &Answer) -> u64 {
        assert_eq!(tokens.status, 200, "{tokens:?}");
        let tokens = tokens.json();
        let token = tokens["refresh_token"].as_str().unwrap();
        self.token(
            client_id,
            &[("grant_type", "refresh_token"), ("refresh_token", token)],
        )
        .await
        .status
    }
}

/// A browser with one cookie jar.
struct Browser<'a> {
    server: &'a Server,
    cookies: Vec<(String, String)>,
}

impl<'a> Browser<'a> {
    fn new(server: &'a Server) -> Self {
        Browser {
            server,
            cookies: Vec::new(),
        }
    }

    /// One request, and the redirects that stay on the server.
    async fn open(&mut self, method: &str, path: &str, body: Option<&str>) -> Answer {
        let (mut method, mut path, mut body) = (method, path.to_owned(), body);
        loop {
            let cookies = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let mut headers = vec![("Cookie", cookies.as_str())];
            if body.is_some() {
                headers.push(("Content-Type", "application/x-www-form-urlencoded"));
            }
            let answer = self.server.send(method, &path, &headers, body).await;
            for (name, value) in &answer.cookies {
                self.cookies.retain(|(n, _)| n != name);
                if !value.is_empty() {
                    self.cookies.push((name.clone(), value.clone()));
                }
            }
            if !answer
                .location
                .starts_with(&format!("http://localhost:{}/", self.server.port))
            {
                return answer;
            }
            (method, path, body) = ("GET", local(&answer.location), None);
        }
    }

    /// The authorization request of `client_id`; `more` is appended to the query.
    async fn authorize(&mut self, client_id: &str, more: &str) -> Answer {
        let path = format!(
            "/realms/checks/protocol/openid-connect/auth?response_type=code&client_id={client_id}&redirect_uri={}&scope=openid&state=s{more}",
            form_encode(CALLBACK)
        );
        self.open("GET", &path, None).await
    }

    /// Gives the login page alice's password.
    async fn sign_in(&mut self, page: &Answer) -> Answer {
        let action = find(&page.body, r#"(?s)<form[^>]*\saction="([^"]+)""#)
            .unwrap_or_else(|| panic!("no form: {page:?}"));
        self.open(
            "POST",
            &local(&action),
            Some("username=alice&password=pw&credentialId="),
        )
        .await
    }

    async fn login(&mut self, client_id: &str, more: &str) -> Answer {
        let page = self.authorize(client_id, more).await;
        self.sign_in(&page).await
    }

    /// A login that starts at the client's reset-credentials link and goes back from there to the login page.
    async fn login_from_reset_link(&mut self, client_id: &str) -> Answer {
        let path = format!(
            "/realms/checks/login-actions/reset-credentials?client_id={client_id}&redirect_uri={}",
            form_encode(CALLBACK)
        );
        let page = self.open("GET", &path, None).await;
        let back = find(
            &page.body,
            r#"href="([^"]*/login-actions/authenticate[^"]*)""#,
        )
        .unwrap_or_else(|| panic!("no way back: {page:?}"));
        let page = self.open("GET", &local(&back), None).await;
        self.sign_in(&page).await
    }
}

fn client(client_id: &str, attributes: Value) -> Value {
    json!({
        "clientId": client_id,
        "secret": "secret",
        "redirectUris": [CALLBACK],
        "attributes": attributes,
    })
}

async fn server(name: &str, clients: Value) -> Server {
    let server = Server::start(name).await;
    let realm = json!({
        "realm": "checks",
        "enabled": true,
        "eventsEnabled": true,
        "resetPasswordAllowed": true,
        "clients": clients,
        "users": [{
            "username": "alice",
            "enabled": true,
            "email": "alice@example.org",
            "emailVerified": true,
            "firstName": "Alice",
            "lastName": "User",
            "credentials": [{"type": "password", "value": "pw"}],
        }],
    });
    server.admin("POST", "", Some(&realm)).await;
    server
}

/// Keycloak 26.6.7 and 26.8.0 (`AuthorizationCodeTest.authorizationCodeCanBeRedeemedAfterClientUuidRetargeting`).
#[tokio::test]
async fn a_code_is_redeemed_by_the_client_it_was_issued_for() {
    let server = server(
        "client",
        json!([client("app", json!({})), client("other", json!({}))]),
    )
    .await;
    let app = server.client("app").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = server.client("other").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut browser = Browser::new(&server);
    let others = browser.login("other", "").await.code();
    let others = server.redeem("other", &others, &[]).await;
    assert_eq!(server.refresh("other", &others).await, 200);

    let code = browser.authorize("app", "").await.code();
    let answer = server
        .redeem("other", &code.replace(&app, &other), &[])
        .await;
    answer.refused("Code not valid");
    assert_eq!(
        server.refusal().await,
        json!(["other", "invalid_code", null])
    );
    // The code was taken with that request, and the client that sent it has lost its own client session.
    server
        .redeem("app", &code, &[])
        .await
        .refused("Code not valid");
    assert_eq!(server.refresh("other", &others).await, 400);

    // A code as it was issued, sent by another client: the answer of 26.5.3.
    let code = browser.authorize("app", "").await.code();
    server
        .redeem("other", &code, &[])
        .await
        .refused("Auth error: Found different client_id in clientSession");
    let code = browser.authorize("app", "").await.code();
    assert_eq!(server.redeem("app", &code, &[]).await.status, 200);
}

/// Keycloak 26.6.10 and 26.8.3 (`AuthorizationCodeTest.forgedCodeDoesNotDetachClientSessionOfAnotherClient`,
/// `reusedCodeStillDetachesOwnClientSession`).
#[tokio::test]
async fn an_invalid_code_ends_only_the_senders_client_session() {
    let server = server(
        "detach",
        json!([client("app", json!({})), client("other", json!({}))]),
    )
    .await;
    let mut browser = Browser::new(&server);
    let code = browser.login("app", "").await.code();
    let tokens = server.redeem("app", &code, &[]).await;
    let (_, rest) = code.split_once('.').unwrap();

    for sent in [code.clone(), format!("unknown.{rest}")] {
        server
            .redeem("other", &sent, &[])
            .await
            .refused("Code not valid");
        assert_eq!(
            server.refusal().await,
            json!(["other", "invalid_code", null])
        );
        assert_eq!(server.refresh("app", &tokens).await, 200, "{sent}");
    }
    server
        .redeem("app", &code, &[])
        .await
        .refused("Code not valid");
    assert_eq!(server.refresh("app", &tokens).await, 400);

    // A code of another user session of the client is as invalid as a used one.
    let code = browser.authorize("app", "").await.code();
    let tokens = server.redeem("app", &code, &[]).await;
    let (_, rest) = code.split_once('.').unwrap();
    let second = Browser::new(&server).login("app", "").await.code();
    let (id, _) = second.split_once('.').unwrap();
    server
        .redeem("app", &format!("{id}.{rest}"), &[])
        .await
        .refused("Code not valid");
    assert_eq!(server.refresh("app", &tokens).await, 400);
}

/// Keycloak 26.8.4 (`PkceEnforcedClientTest`).
#[tokio::test]
async fn the_clients_pkce_method_is_required_at_the_token_endpoint() {
    let method = "pkce.code.challenge.method";
    let server = server(
        "pkce",
        json!([
            client("pkce", json!({method: "S256"})),
            client("app", json!({}))
        ]),
    )
    .await;
    let s256 = format!("&code_challenge={CHALLENGE}&code_challenge_method=S256");
    let plain = format!("&code_challenge={VERIFIER}&code_challenge_method=plain");
    let verifier = [("code_verifier", VERIFIER)];

    let code = Browser::new(&server).login("pkce", &s256).await.code();
    assert_eq!(server.redeem("pkce", &code, &verifier).await.status, 200);

    // The reset-credentials link carries no challenge.
    let missing = "Missing parameter: code_challenge_method";
    for more in [&[][..], &verifier[..]] {
        let code = Browser::new(&server)
            .login_from_reset_link("pkce")
            .await
            .code();
        server.redeem("pkce", &code, more).await.refused(missing);
        assert_eq!(
            server.refusal().await,
            json!(["pkce", "pkce_verification_failed", missing])
        );
    }
    let code = Browser::new(&server)
        .login_from_reset_link("app")
        .await
        .code();
    assert_eq!(server.redeem("app", &code, &[]).await.status, 200);

    // The client's setting is the one of the time of the token request.
    server.set_attribute("pkce", method, "plain").await;
    let code = Browser::new(&server).login("pkce", &plain).await.code();
    assert_eq!(server.redeem("pkce", &code, &verifier).await.status, 200);
    let code = Browser::new(&server).login("pkce", &plain).await.code();
    server.set_attribute("pkce", method, "S256").await;
    let mismatch = "Invalid parameter: code challenge method is not matching the configured one";
    server
        .redeem("pkce", &code, &verifier)
        .await
        .refused(mismatch);
    assert_eq!(
        server.refusal().await,
        json!(["pkce", "pkce_verification_failed", mismatch])
    );
}

/// Serves `body` to every request, for a `request_uri`.
async fn serve(body: String) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = [0; 4096];
            let _ = stream.read(&mut head).await;
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    port
}

/// Keycloak 26.7.1 and 26.8.0 (`OIDCAdvancedRequestParamsTest.testJweWithUnsignedJsonShouldBeRejectedWhenSignatureRequired`),
/// with the objects and the realm key of the scenario `request_object_jwe`.
#[tokio::test]
async fn an_encrypted_request_object_is_signed_when_the_client_names_an_algorithm() {
    let scenario: Value = serde_json::from_str(include_str!("scenarios/request_object_jwe.json"))
        .expect("the scenario");
    let object = |step: usize| {
        find(
            scenario["steps"][step]["path"].as_str().unwrap(),
            "[?&]request=([^&]+)",
        )
        .unwrap()
    };
    // JSON claims and an HS256 JWS, each encrypted for the realm key.
    let (unsigned, signed) = (object(5), object(9));
    let server = server("request", json!([client("test-app", json!({}))])).await;
    let realm = server.admin("GET", "/checks", None).await;
    let key = scenario["steps"][3]["body"]
        .as_str()
        .unwrap()
        .replace("{{realmid}}", realm["id"].as_str().unwrap())
        // The algorithm of both objects: later releases take a key for its own algorithm only.
        .replace(r#"["RSA-OAEP"]"#, r#"["RSA-OAEP-256"]"#);
    let key = serde_json::from_str(&key).unwrap();
    server.admin("POST", "/checks/components", Some(&key)).await;

    for algorithm in [None, Some("HS256"), Some("none")] {
        if let Some(algorithm) = algorithm {
            server
                .set_attribute("test-app", "request.object.signature.alg", algorithm)
                .await;
        }
        for (object, kind) in [(&unsigned, "unsigned"), (&signed, "signed")] {
            let accepted = match algorithm {
                None => true,
                Some("HS256") => kind == "signed",
                // No signature is asked for, and a signed object is of another algorithm.
                Some(_) => kind == "unsigned",
            };
            let case = format!("{kind}, {algorithm:?}");

            // By value.
            let auth =
                "/realms/checks/protocol/openid-connect/auth?client_id=test-app&response_type=code";
            let page = Browser::new(&server)
                .open("GET", &format!("{auth}&request={object}"), None)
                .await;
            assert_eq!(page.status, if accepted { 200 } else { 400 }, "{case}");
            assert_eq!(page.body.contains("Invalid Request"), !accepted, "{case}");

            // By reference.
            let port = serve(object.clone()).await;
            let uri = format!("http://127.0.0.1:{port}/object");
            server.set_attribute("test-app", "request.uris", &uri).await;
            let path = format!("{auth}&request_uri={}", form_encode(&uri));
            let page = Browser::new(&server).open("GET", &path, None).await;
            assert_eq!(page.status, if accepted { 200 } else { 400 }, "{case}");

            // Pushed.
            let pushed = server
                .form(
                    "/realms/checks/protocol/openid-connect/ext/par/request",
                    &[
                        ("client_id", "test-app"),
                        ("client_secret", "secret"),
                        ("request", object),
                    ],
                )
                .await;
            assert_eq!(pushed.status, if accepted { 201 } else { 400 }, "{case}");
            if !accepted {
                assert_eq!(pushed.json()["error"], "invalid_request_object", "{case}");
            }
        }
    }
}
