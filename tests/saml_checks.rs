//! The SAML checks that follow a Keycloak later than 26.5.3 (26.8.4, and where that has none the SAML 2.0
//! specification; `docs/divergences.md`): what the oracle of the scenarios, the 26.5.3 image, cannot record. The
//! messages are built and signed here and sent to keyclaw as an identity provider (the broker's endpoint) or a client
//! (`protocol/saml`) would send them.
//!
//! One server for every check; each failed expectation is collected, and the test names them all.

mod common;

use std::process::Stdio;

use base64::Engine;
use keyclaw::saml::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

const KEY: &str = include_str!("fixtures/saml/sp-enc.key");
const CERTIFICATE: &str = include_str!("fixtures/saml/sp-enc.crt");
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

const INVALID_REQUEST: &str = "Invalid Request";
const INVALID_REQUESTER: &str = "Invalid requester";
const INVALID_SIGNATURE: &str = "Invalid signature in response from identity provider.";
const INVALID_RESPONSE: &str = "Invalid response from identity provider.";
/// A date whose zone is no zone, with a character of two bytes in it.
const UNREADABLE_INSTANT: &str = "2126-01-01T00:00:00+a\u{e9}bc";
const EXPIRED: &str = "Login timeout. Please sign in again.";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn certificate() -> String {
    CERTIFICATE
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect()
}

fn now() -> i64 {
    keyclaw::clock::system_millis()
}

/// `seconds` from now as an `xs:dateTime`.
fn at(seconds: i64) -> String {
    let s = now() / 1000 + seconds;
    let (days, rest) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn unique(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn sign_bytes(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    rsa::PrivateKey::from_pkcs8_pem(KEY)
        .expect("the fixture key")
        .sign(
            rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
            &sha2::Sha256::digest(data),
        )
        .expect("a signature")
}

/// The element with its enveloped signature (`SAML2Signature.signSAMLDocument`).
fn signed(mut e: El) -> El {
    use sha2::Digest;
    let digest = |data: &[u8]| sha2::Sha256::digest(data).to_vec();
    let sign = |data: &[u8]| Some(sign_bytes(data));
    let signer = xml::Signer {
        method: RSA_SHA256,
        digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
        digest: &digest,
        sign: &sign,
        key_name: None,
        certificate: base64::engine::general_purpose::STANDARD
            .decode(certificate())
            .expect("the fixture certificate"),
    };
    xml::sign(&mut e, &signer).expect("signed");
    e
}

/// A bearer `SubjectConfirmation`.
struct Confirmation {
    method: &'static str,
    /// The `SubjectConfirmationData`'s attributes; `None` for no such element.
    data: Option<Vec<(&'static str, String)>>,
}

impl Confirmation {
    fn bearer(data: &[(&'static str, String)]) -> Confirmation {
        Confirmation {
            method: BEARER,
            data: Some(data.to_vec()),
        }
    }
}

struct Assertion {
    id: String,
    name: String,
    issued: Option<String>,
    confirmations: Vec<Confirmation>,
    conditions: Vec<El>,
}

impl Assertion {
    fn of(name: &str) -> Assertion {
        Assertion {
            id: unique("A"),
            name: name.to_owned(),
            issued: Some(at(0)),
            confirmations: vec![Confirmation::bearer(&[("NotOnOrAfter", at(60))])],
            conditions: Vec::new(),
        }
    }

    fn element(&self) -> El {
        let mut subject = el("saml", "Subject").child(el("saml", "NameID").text(self.name.clone()));
        for c in &self.confirmations {
            let mut confirmation = el("saml", "SubjectConfirmation").attr("Method", c.method);
            if let Some(data) = &c.data {
                let mut e = el("saml", "SubjectConfirmationData");
                for (name, value) in data {
                    e = e.attr(name, value.clone());
                }
                confirmation = confirmation.child(e);
            }
            subject = subject.child(confirmation);
        }
        let mut conditions = el("saml", "Conditions").attr("NotOnOrAfter", at(60));
        conditions.children = self.conditions.clone();
        let mut e = el("saml", "Assertion")
            .declare("saml", ASSERTION_NS)
            .attr("ID", self.id.clone())
            .attr("Version", "2.0");
        if let Some(issued) = &self.issued {
            e = e.attr("IssueInstant", issued.clone());
        }
        e.child(el("saml", "Issuer").text("http://idp.example"))
            .child(subject)
            .child(conditions)
            .child(el("saml", "AuthnStatement").attr("SessionIndex", unique("S")))
    }
}

/// A successful `Response` to `destination` holding `content` after its status.
fn response(destination: &str, content: Vec<El>) -> El {
    let mut e = el("samlp", "Response")
        .declare("samlp", PROTOCOL_NS)
        .declare("saml", ASSERTION_NS)
        .attr("Destination", destination)
        .attr("ID", unique("R"))
        .attr("IssueInstant", at(0))
        .attr("Version", "2.0")
        .child(el("saml", "Issuer").text("http://idp.example"))
        .child(el("samlp", "Status").child(
            el("samlp", "StatusCode").attr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"),
        ));
    e.children.extend(content);
    e
}

fn deflate(xml: &str) -> String {
    use std::io::Write;
    let mut out = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    out.write_all(xml.as_bytes()).unwrap();
    b64(&out.finish().unwrap())
}

fn encode(value: &str) -> String {
    common::capture::form_encode(value)
}

/// The signed query of the redirect binding.
fn signed_query(param: &str, xml: &str, relay_state: Option<&str>) -> String {
    let mut query = format!("{param}={}", encode(&deflate(xml)));
    if let Some(r) = relay_state {
        query.push_str(&format!("&RelayState={}", encode(r)));
    }
    query.push_str(&format!("&SigAlg={}", encode(RSA_SHA256)));
    let signature = encode(&b64(&sign_bytes(query.as_bytes())));
    format!("{query}&Signature={signature}")
}

struct Answer {
    status: u64,
    location: String,
    body: String,
    headers: Vec<String>,
}

impl Answer {
    fn of(v: &Value) -> Answer {
        let headers: Vec<(String, String)> = v["headers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|h| {
                        (
                            h[0].as_str().unwrap_or_default().to_owned(),
                            h[1].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Answer {
            status: v["status"].as_u64().unwrap_or(0),
            location: headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            body: v["body"].as_str().unwrap_or_default().to_owned(),
            headers: headers.into_iter().map(|(k, _)| k).collect(),
        }
    }

    /// The login goes on with the brokered identity.
    fn accepted(&self) -> bool {
        self.status == 302 && self.location.contains("first-broker-login")
    }

    fn refused(&self, message: &str) -> bool {
        self.status == 400 && self.body.contains(message)
    }

    /// The page without the identifiers of its authentication session.
    fn comparable(&self) -> (u64, Vec<String>, String) {
        let ids = regex::Regex::new(
            r#"(tab_id=)[^&"]*|(checkAuthSession\(\s*")[^"]*|(client_data=)[^&"]*|(session_code=)[^&"]*"#,
        )
        .unwrap();
        (
            self.status,
            self.headers.clone(),
            ids.replace_all(&self.body, "$1$2$3$4").into_owned(),
        )
    }

    fn brief(&self) -> String {
        let page = regex::Regex::new(r#"(?s)class="instruction">\s*(.*?)</p>"#).unwrap();
        let text = page.captures(&self.body).map_or_else(
            || self.body.chars().take(200).collect(),
            |c| c[1].to_owned(),
        );
        format!("{} {} {text}", self.status, self.location)
    }
}

struct Server {
    child: tokio::process::Child,
    home: std::path::PathBuf,
    port: u16,
    token: String,
    failures: Vec<String>,
    /// What the artifact resolution service of the provider `artifact` answers.
    resolved: Resolved,
}

type Resolved = std::sync::Arc<std::sync::Mutex<String>>;

/// The artifact resolution service of an identity provider: it answers every request with the document it is given. Its
/// port is the result.
async fn resolution_service(resolved: Resolved) -> u16 {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(&mut stream);
            let (mut line, mut length) = (String::new(), 0);
            while reader.read_line(&mut line).await.is_ok_and(|n| n > 2) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut request = vec![0; length];
            reader.read_exact(&mut request).await.unwrap();
            let body = resolved.lock().unwrap().clone();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all((head + &body).as_bytes()).await.unwrap();
        }
    });
    port
}

impl Server {
    async fn start() -> Server {
        let home = std::env::temp_dir().join(format!("keyclaw-saml-checks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join("conf")).unwrap();
        common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
        let ports_file = common::BoundPorts::file(&home);
        let mut command = tokio::process::Command::new(home.join("bin/kc.sh"));
        command
            .args(["start-dev", "--db=dev-mem"])
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .env("KEYCLOAK_RS_BIND_PORTS", common::BIND_EPHEMERAL)
            .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let mut child =
            common::keyclaw_home::spawn_retrying_tokio(&mut command).expect("spawn keyclaw");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let started = tokio::time::timeout(std::time::Duration::from_secs(180), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(" started in ") {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(started, "keyclaw did not print its started line");
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("ERROR") || line.contains("WARN") {
                    eprintln!("{line}");
                }
            }
        });
        let port = common::BoundPorts::read(&ports_file)
            .expect("keyclaw reports its bound ports")
            .http;
        let mut server = Server {
            child,
            home,
            port,
            token: String::new(),
            failures: Vec::new(),
            resolved: Resolved::default(),
        };
        let answer = server
            .form(
                "/realms/master/protocol/openid-connect/token",
                "grant_type=password&client_id=admin-cli&username=admin&password=admin",
            )
            .await;
        let token: Value = serde_json::from_str(&answer.body).expect("a token answer");
        server.token = token["access_token"].as_str().expect("a token").to_owned();
        server.realms().await;
        server
    }

    async fn realms(&self) {
        let resolution = resolution_service(self.resolved.clone()).await;
        let providers: Vec<Value> = [
            ("open", json!({})),
            ("checked", json!({"validateSignature": "true"})),
            (
                "asserted",
                json!({"validateSignature": "true", "wantAssertionsSigned": "true"}),
            ),
            ("proxied", json!({"proxyRestrictionValidation": " False "})),
            ("aged", json!({"oneTimeUseMaxAgeSeconds": "30"})),
            ("skewed", json!({"allowedClockSkew": "30"})),
            (
                "artifact",
                json!({
                    "validateSignature": "true",
                    "artifactBindingResponse": "true",
                    "artifactResolutionServiceUrl": format!("http://127.0.0.1:{resolution}/"),
                }),
            ),
        ]
        .into_iter()
        .map(|(alias, extra)| {
            let mut config = json!({
                "singleSignOnServiceUrl": "http://idp.example/sso",
                "singleLogoutServiceUrl": "http://idp.example/slo",
                "entityId": "consumer-sp",
                "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                "principalType": "SUBJECT",
                "signingCertificate": certificate(),
            });
            for (k, v) in extra.as_object().unwrap() {
                config[k] = v.clone();
            }
            json!({"alias": alias, "providerId": "saml", "enabled": true, "config": config})
        })
        .collect();
        let events = [
            "LOGIN",
            "LOGIN_ERROR",
            "LOGOUT",
            "LOGOUT_ERROR",
            "IDENTITY_PROVIDER_RESPONSE",
            "IDENTITY_PROVIDER_RESPONSE_ERROR",
        ];
        for realm in [
            json!({
                "realm": "consumer", "enabled": true, "sslRequired": "none", "eventsEnabled": true,
                "enabledEventTypes": events,
                "identityProviders": providers,
                "clients": [
                    {"clientId": "app", "publicClient": true, "redirectUris": ["http://127.0.0.1:8500/callback"]},
                    {"clientId": "http://sso.example", "protocol": "saml", "baseUrl": "http://sso.example",
                     "attributes": {"saml_idp_initiated_sso_url_name": "sso",
                                    "saml_assertion_consumer_url_post": "http://sso.example/acs"}}
                ]
            }),
            json!({
                "realm": "provider", "enabled": true, "sslRequired": "none", "eventsEnabled": true, "enabledEventTypes": events,
                "clients": [
                    {"clientId": "sp", "protocol": "saml", "enabled": true, "redirectUris": ["*"],
                     "attributes": {"saml.client.signature": "true",
                                    "saml.artifact.binding": "true",
                                    "saml.signing.certificate": certificate()}}
                ]
            }),
        ] {
            let answer = self.admin("POST", "/admin/realms", Some(&realm)).await;
            assert_eq!(answer.status, 201, "{}", answer.body);
        }
    }

    async fn send(&self, step: Value) -> Answer {
        Answer::of(&common::send(self.port, &step).await)
    }

    async fn admin(&self, method: &str, path: &str, body: Option<&Value>) -> Answer {
        let mut step = json!({
            "method": method, "path": path,
            "headers": {"Authorization": format!("Bearer {}", self.token), "Content-Type": "application/json"},
        });
        if let Some(b) = body {
            step["body"] = json!(b.to_string());
        }
        self.send(step).await
    }

    async fn get(&self, path: &str) -> Answer {
        self.send(json!({"method": "GET", "path": path})).await
    }

    async fn form(&self, path: &str, body: &str) -> Answer {
        self.send(json!({
            "method": "POST", "path": path, "body": body,
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        }))
        .await
    }

    /// The endpoint of `provider` for a login it starts itself, as a response's `Destination` names it.
    fn endpoint(&self, provider: &str) -> String {
        format!("http://localhost:{}{}", self.port, endpoint_path(provider))
    }

    /// `content` in a response the provider posts.
    async fn post(&self, provider: &str, content: Vec<El>) -> Answer {
        self.post_document(
            provider,
            &xml::to_string(&response(&self.endpoint(provider), content)),
        )
        .await
    }

    async fn post_document(&self, provider: &str, xml: &str) -> Answer {
        self.form(
            &endpoint_path(provider),
            &format!("SAMLResponse={}", encode(&b64(xml.as_bytes()))),
        )
        .await
    }

    /// The last event of `realm`: its type, error and `reason`.
    async fn last_event(&self, realm: &str) -> (String, String, String) {
        let answer = self
            .admin("GET", &format!("/admin/realms/{realm}/events?max=1"), None)
            .await;
        let events: Value = serde_json::from_str(&answer.body).unwrap_or_default();
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        (
            text(&events[0]["type"]),
            text(&events[0]["error"]),
            text(&events[0]["details"]["reason"]),
        )
    }

    fn expect(&mut self, what: &str, holds: bool, answer: &Answer) {
        if !holds {
            self.failures.push(format!("{what}: {}", answer.brief()));
        }
    }

    async fn expect_event(&mut self, what: &str, realm: &str, expected: (&str, &str, &str)) {
        let (kind, error, reason) = self.last_event(realm).await;
        if (kind.as_str(), error.as_str()) != (expected.0, expected.1)
            || !reason.starts_with(expected.2)
        {
            self.failures
                .push(format!("{what}: event {kind} {error} {reason:?}"));
        }
    }

    async fn finish(mut self) {
        let _ = self.child.kill().await;
        let _ = std::fs::remove_dir_all(&self.home);
        assert!(
            self.failures.is_empty(),
            "{} expectations failed:\n{}",
            self.failures.len(),
            self.failures.join("\n")
        );
    }
}

fn endpoint_path(provider: &str) -> String {
    format!("/realms/consumer/broker/{provider}/endpoint/clients/sso")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saml_messages_are_checked_as_the_later_keycloak_checks_them() {
    let mut server = Server::start().await;
    redirect_parameters(&mut server).await;
    the_processed_assertion_is_the_signed_one(&mut server).await;
    a_certificate_without_use_turns_validation_on(&mut server).await;
    a_request_is_signed_as_a_whole(&mut server).await;
    encrypted_assertions_are_refused_alike(&mut server).await;
    subject_confirmations(&mut server).await;
    resolved_artifacts(&mut server).await;
    proxy_restrictions(&mut server).await;
    one_time_use(&mut server).await;
    server.finish().await;
}

/// Keycloak 26.8.4: each parameter the redirect binding signs is present at most once, whatever the spelling of its
/// name, with or without a signature (`SamlProtocolUtils.rejectRepeatedRedirectParameters`).
async fn redirect_parameters(server: &mut Server) {
    let path = endpoint_path("checked");
    let message = |server: &Server, name: &str| {
        xml::to_string(&response(
            &server.endpoint("checked"),
            vec![Assertion::of(name).element()],
        ))
    };
    let query = signed_query("SAMLResponse", &message(server, "redirect-ok"), None);
    let answer = server.get(&format!("{path}?{query}")).await;
    server.expect("a signed redirect response", answer.accepted(), &answer);

    let other = encode(&deflate(&message(server, "redirect-other")));
    for (what, query) in [
        ("before", format!("SAMLResponse={other}&{query}")),
        ("after", format!("{query}&SAMLResponse={other}")),
        ("encoded name", format!("%53AMLResponse={other}&{query}")),
        ("semicolon", format!("SAMLResponse={other};{query}")),
        ("relay states", format!("{query}&RelayState=a&RelayState=b")),
        ("algorithms", format!("{query}&SigAlg=x")),
        ("signatures", format!("{query}&Signature=x")),
        ("requests", format!("{query}&SAMLRequest=x&SAMLRequest=x")),
    ] {
        let answer = server.get(&format!("{path}?{query}")).await;
        server.expect(
            &format!("repeated parameter, {what}"),
            answer.refused(INVALID_REQUEST),
            &answer,
        );
        server
            .expect_event(
                what,
                "consumer",
                ("IDENTITY_PROVIDER_RESPONSE_ERROR", "invalid_request", ""),
            )
            .await;
    }
    // A name that is percent-encoded and present once is the parameter it decodes to, processed and verified.
    let encoded = query.replacen("SAMLResponse=", "%53AMLResponse=", 1);
    let answer = server.get(&format!("{path}?{encoded}")).await;
    server.expect("an encoded name, once", answer.accepted(), &answer);
    // A relay state beside the signed query is not covered by its signature.
    let answer = server.get(&format!("{path}?{query}&%52elayState=x")).await;
    server.expect(
        "a relay state the signature does not cover",
        answer.refused(INVALID_SIGNATURE),
        &answer,
    );

    let request = |name: &str| {
        xml::to_string(
            &el("samlp", "AuthnRequest")
                .declare("samlp", PROTOCOL_NS)
                .declare("saml", ASSERTION_NS)
                .attr("AssertionConsumerServiceURL", "http://sp.example/acs")
                .attr("ID", unique(name))
                .attr("IssueInstant", at(0))
                .attr("Version", "2.0")
                .attr(
                    "Destination",
                    format!(
                        "http://localhost:{}/realms/provider/protocol/saml",
                        server.port
                    ),
                )
                .child(el("saml", "Issuer").text("sp")),
        )
    };
    let path = "/realms/provider/protocol/saml";
    let query = signed_query("SAMLRequest", &request("Q"), Some("rs"));
    let other = encode(&deflate(&request("Q")));
    let answer = server.get(&format!("{path}?{query}")).await;
    server.expect("a signed redirect request", answer.status == 200, &answer);
    for query in [
        format!("SAMLRequest={other}&{query}"),
        format!("%53AMLRequest={other}&{query}"),
        format!("RelayState=x&{query}"),
    ] {
        let answer = server.get(&format!("{path}?{query}")).await;
        server.expect(
            "a client's repeated parameter",
            answer.refused(INVALID_REQUEST),
            &answer,
        );
        server
            .expect_event(
                "a client's repeated parameter",
                "provider",
                ("LOGIN_ERROR", "invalid_request", ""),
            )
            .await;
    }
}

/// Keycloak 26.8.4: the assertion that is read is the response's first one, and it is that one whose signature counts
/// (`AssertionUtil.getAssertionElement`, `isMessageFullySigned`).
async fn the_processed_assertion_is_the_signed_one(server: &mut Server) {
    let plain = || Assertion::of("plain-user").element();
    let good = || signed(Assertion::of("signed-user").element());
    let answer = server.post("checked", vec![good()]).await;
    server.expect("a signed assertion", answer.accepted(), &answer);
    let whole = |server: &Server, content| {
        xml::to_string(&signed(response(&server.endpoint("checked"), content)))
    };
    let document = whole(server, vec![plain()]);
    let answer = server.post_document("checked", &document).await;
    server.expect("a signed response", answer.accepted(), &answer);

    let extensions = |content: El| el("samlp", "Extensions").child(content);
    for (what, content) in [
        ("unsigned", vec![plain()]),
        ("unsigned, then signed", vec![plain(), good()]),
        ("signed, then unsigned", vec![good(), plain()]),
        (
            "signed in the extensions",
            vec![extensions(good()), plain()],
        ),
        (
            "unsigned in the extensions",
            vec![extensions(plain()), good()],
        ),
    ] {
        let answer = server.post("checked", content).await;
        server.expect(
            &format!("assertions: {what}"),
            answer.refused(INVALID_SIGNATURE),
            &answer,
        );
    }
    // The first assertion encrypted and without a signature, beside a signed one.
    let encrypted = server.encrypted(&xml::to_string(&plain())).await;
    let document = xml::to_string(&response(&server.endpoint("checked"), vec![good()])).replacen(
        "<saml:Assertion",
        &format!("{encrypted}<saml:Assertion"),
        1,
    );
    let answer = server.post_document("checked", &document).await;
    server.expect(
        "an encrypted unsigned assertion, then a signed one",
        answer.status == 400,
        &answer,
    );
    // The same identifier twice.
    let mut twin = Assertion::of("plain-user");
    twin.id = "A-twin".into();
    let mut original = Assertion::of("signed-user");
    original.id = "A-twin".into();
    let answer = server
        .post("checked", vec![twin.element(), signed(original.element())])
        .await;
    server.expect(
        "two assertions of one ID",
        answer.refused(INVALID_SIGNATURE),
        &answer,
    );
    // `wantAssertionsSigned`: a signed response does not stand in for the assertion's own signature.
    let document = xml::to_string(&signed(response(
        &server.endpoint("asserted"),
        vec![extensions(good()), plain()],
    )));
    let answer = server.post_document("asserted", &document).await;
    server.expect(
        "an assertion's own signature is wanted",
        answer.refused(INVALID_SIGNATURE),
        &answer,
    );
}

/// Keycloak 26.8.0: the certificate of a `KeyDescriptor` without `use` that becomes the signing certificate turns the
/// signature validation on (`SAMLIdentityProviderFactory.parseConfig`).
async fn a_certificate_without_use_turns_validation_on(server: &mut Server) {
    let descriptor = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="idp"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://idp.example/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        certificate()
    );
    let body = format!(
        "--b\r\nContent-Disposition: form-data; name=\"providerId\"\r\n\r\nsaml\r\n--b\r\nContent-Disposition: \
         form-data; name=\"file\"; filename=\"d.xml\"\r\nContent-Type: text/xml\r\n\r\n{descriptor}\r\n--b--\r\n"
    );
    let answer = server
        .send(json!({
            "method": "POST", "path": "/admin/realms/consumer/identity-provider/import-config", "body": body,
            "headers": {"Authorization": format!("Bearer {}", server.token),
                        "Content-Type": "multipart/form-data; boundary=b"},
        }))
        .await;
    let config: Value = serde_json::from_str(&answer.body).unwrap_or_default();
    server.expect(
        "the imported configuration",
        config["validateSignature"] == "true"
            && config["wantAuthnRequestsSigned"] == "false"
            && config["signingCertificate"] == json!(certificate()),
        &answer,
    );
}

/// SAML 2.0 core 5.4.1 and 5.4.2: a request is covered by the signature of its own element; a signed assertion inside
/// it does not sign it.
async fn a_request_is_signed_as_a_whole(server: &mut Server) {
    let logout = |destination: String, issuer: &str, extensions: bool| {
        let mut e = el("samlp", "LogoutRequest")
            .declare("samlp", PROTOCOL_NS)
            .declare("saml", ASSERTION_NS)
            .attr("Destination", destination)
            .attr("ID", unique("L"))
            .attr("IssueInstant", at(0))
            .attr("Version", "2.0")
            .child(el("saml", "Issuer").text(issuer));
        if extensions {
            e = e.child(
                el("samlp", "Extensions").child(signed(Assertion::of("signed-user").element())),
            );
        }
        e.child(el("saml", "NameID").text("somebody"))
    };
    let form =
        |param: &str, e: &El| format!("{param}={}", encode(&b64(xml::to_string(e).as_bytes())));
    let broker = "/realms/consumer/broker/checked/endpoint";
    let here = format!("http://localhost:{}{broker}", server.port);
    let answer = server
        .form(
            broker,
            &form(
                "SAMLRequest",
                &signed(logout(here.clone(), "http://idp.example", false)),
            ),
        )
        .await;
    server.expect("a signed logout request", answer.status < 400, &answer);
    let answer = server
        .form(
            broker,
            &form(
                "SAMLRequest",
                &logout(here.clone(), "http://idp.example", true),
            ),
        )
        .await;
    server.expect(
        "a logout request around a signed assertion",
        answer.refused(INVALID_REQUESTER),
        &answer,
    );
    let mut reply = logout(here.clone(), "http://idp.example", true);
    reply.name = "LogoutResponse";
    let answer = server.form(broker, &form("SAMLResponse", &reply)).await;
    server.expect(
        "a logout response around a signed assertion",
        answer.refused(INVALID_SIGNATURE),
        &answer,
    );
    let plain = || response(&here, vec![]);
    let asserted = || {
        let assertion = signed(Assertion::of("signed-user").element());
        response(&here, vec![assertion])
    };
    let mut answered = logout(here.clone(), "http://idp.example", false);
    answered.name = "LogoutResponse";
    for (what, content, whole) in [
        ("a signed assertion", asserted(), false),
        ("a signed response", signed(asserted()), false),
        ("a signed logout response", signed(answered), false),
        ("a response, itself signed", plain(), true),
    ] {
        let mut outer = response(&here, vec![content]);
        outer.name = "ArtifactResponse";
        if whole {
            outer = signed(outer);
        }
        let answer = server.form(broker, &form("SAMLResponse", &outer)).await;
        server.expect(
            &format!("a posted artifact response around {what}"),
            answer.refused(INVALID_SIGNATURE) != whole,
            &answer,
        );
        if !whole {
            server
                .expect_event(
                    what,
                    "consumer",
                    ("IDENTITY_PROVIDER_RESPONSE_ERROR", "invalid_signature", ""),
                )
                .await;
        }
    }

    let path = "/realms/provider/protocol/saml";
    let here = format!("http://localhost:{}{path}", server.port);
    let answer = server
        .form(
            path,
            &form("SAMLRequest", &signed(logout(here.clone(), "sp", false))),
        )
        .await;
    server.expect(
        "a client's signed logout request",
        !answer.refused(INVALID_REQUESTER),
        &answer,
    );
    let answer = server
        .form(
            path,
            &form("SAMLRequest", &logout(here.clone(), "sp", true)),
        )
        .await;
    server.expect(
        "a client's logout request around a signed assertion",
        answer.refused(INVALID_REQUESTER),
        &answer,
    );
    let mut login = logout(here, "sp", true);
    login.name = "AuthnRequest";
    login.children.pop();
    let answer = server.form(path, &form("SAMLRequest", &login)).await;
    server.expect(
        "a client's login request around a signed assertion",
        answer.refused(INVALID_REQUESTER),
        &answer,
    );
}

impl Server {
    /// The consumer realm's RSA-OAEP key.
    async fn encryption_key(&self) -> rsa::PublicKey {
        let answer = self.admin("GET", "/admin/realms/consumer/keys", None).await;
        let keys: Value = serde_json::from_str(&answer.body).expect("the realm's keys");
        let key = keys["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["algorithm"] == "RSA-OAEP" && k["status"] == "ACTIVE")
            .and_then(|k| k["publicKey"].as_str())
            .expect("an encryption key");
        rsa::PublicKey::from_public_key_der(
            &base64::engine::general_purpose::STANDARD
                .decode(key)
                .unwrap(),
        )
        .expect("an RSA key")
    }

    async fn encrypted(&self, plain: &str) -> String {
        encrypt(&self.encryption_key().await, plain, "Assertion", |c| c)
    }
}

/// `plain` as an `EncryptedAssertion` or `EncryptedID` (aes256-cbc, rsa-oaep-mgf1p); `change` is applied to the
/// ciphertext.
fn encrypt(
    key: &rsa::PublicKey,
    plain: &str,
    what: &'static str,
    change: impl Fn(Vec<u8>) -> Vec<u8>,
) -> String {
    xml::to_string(&encrypted_element(key, plain, what, change))
}

fn encrypted_element(
    key: &rsa::PublicKey,
    plain: &str,
    what: &'static str,
    change: impl Fn(Vec<u8>) -> Vec<u8>,
) -> El {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    let (content_key, iv) = ([7u8; 32], [9u8; 16]);
    let sealed = cbc::Encryptor::<aes::Aes256>::new_from_slices(&content_key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
    let sealed = change([&iv[..], &sealed].concat());
    let wrapped = key
        .encrypt(
            &mut rand_0_10::rngs::SysRng,
            rsa::Oaep::<sha1_0_11::Sha1, sha1_0_11::Sha1>::new_with_mgf_hash(),
            &content_key,
        )
        .unwrap();
    let method = |algorithm: &str| el("xenc", "EncryptionMethod").attr("Algorithm", algorithm);
    let cipher =
        |value: &[u8]| el("xenc", "CipherData").child(el("xenc", "CipherValue").text(b64(value)));
    let name = match what {
        "Assertion" => "EncryptedAssertion",
        _ => "EncryptedID",
    };
    el("saml", name).declare("saml", ASSERTION_NS).child(
        el("xenc", "EncryptedData")
            .declare("xenc", "http://www.w3.org/2001/04/xmlenc#")
            .child(method("http://www.w3.org/2001/04/xmlenc#aes256-cbc"))
            .child(
                el("ds", "KeyInfo")
                    .declare("ds", "http://www.w3.org/2000/09/xmldsig#")
                    .child(
                        el("xenc", "EncryptedKey")
                            .child(method("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"))
                            .child(cipher(&wrapped)),
                    ),
            )
            .child(cipher(&sealed)),
    )
}

/// Every refusal of a response whose assertion is encrypted is one answer, whether the assertion could not be decrypted
/// or a later check refused what it holds; the reason is in the log and the event.
async fn encrypted_assertions_are_refused_alike(server: &mut Server) {
    let key = server.encryption_key().await;
    let other = rsa::PublicKey::from(&rsa::PrivateKey::from_pkcs8_pem(KEY).unwrap());
    let carrying = |server: &Server, encrypted: &str| {
        xml::to_string(&response(
            &server.endpoint("checked"),
            vec![el("saml", "Advice")],
        ))
        .replace("<saml:Advice/>", encrypted)
    };
    let good = xml::to_string(&signed(Assertion::of("encrypted-user").element()));
    let document = carrying(server, &encrypt(&key, &good, "Assertion", |c| c));
    let answer = server.post_document("checked", &document).await;
    server.expect(
        "a signed and encrypted assertion",
        answer.accepted(),
        &answer,
    );

    let same = |c: Vec<u8>| c;
    let mut expired = Assertion::of("encrypted-user");
    expired.confirmations = vec![Confirmation::bearer(&[("NotOnOrAfter", at(-60))])];
    let mut unreadable = Assertion::of("encrypted-user");
    unreadable.confirmations = vec![Confirmation::bearer(&[(
        "NotOnOrAfter",
        UNREADABLE_INSTANT.to_owned(),
    )])];
    let mut proxied = Assertion::of("encrypted-user");
    proxied.conditions = vec![el("saml", "ProxyRestriction")];
    // An `EncryptedID` in the subject that no key of the realm opens.
    let mut hidden = Assertion::of("encrypted-user").element();
    hidden.children[1].children[0] = el("saml", "BaseID");
    let hidden = xml::to_string(&hidden).replace(
        "<saml:BaseID/>",
        &encrypt(&other, "<saml:NameID/>", "ID", same),
    );
    let mut anonymous = Assertion::of("encrypted-user").element();
    anonymous.children.remove(1);
    let cases = [
        (
            "changed after signing",
            encrypt(
                &key,
                &good.replace("encrypted-user", "another-user"),
                "Assertion",
                same,
            ),
        ),
        (
            "not signed",
            encrypt(
                &key,
                &xml::to_string(&Assertion::of("x").element()),
                "Assertion",
                same,
            ),
        ),
        ("for another key", encrypt(&other, &good, "Assertion", same)),
        (
            "cut",
            encrypt(&key, &good, "Assertion", |mut c| {
                c.pop();
                c
            }),
        ),
        (
            "changed padding",
            encrypt(&key, &good, "Assertion", |mut c| {
                let n = c.len();
                c[n - 17] ^= 0x7f;
                c
            }),
        ),
        (
            "changed content",
            encrypt(&key, &good, "Assertion", |mut c| {
                c[40] ^= 1;
                c
            }),
        ),
        ("not XML", encrypt(&key, "no element", "Assertion", same)),
        ("another element", encrypt(&key, "<a/>", "Assertion", same)),
        (
            "two assertions",
            encrypt(
                &key,
                &format!("{}{good}", xml::to_string(&Assertion::of("x").element())),
                "Assertion",
                same,
            ),
        ),
        (
            "expired",
            encrypt(
                &key,
                &xml::to_string(&signed(expired.element())),
                "Assertion",
                same,
            ),
        ),
        (
            "a refused condition",
            encrypt(
                &key,
                &xml::to_string(&signed(proxied.element())),
                "Assertion",
                same,
            ),
        ),
        (
            "no subject",
            encrypt(&key, &xml::to_string(&signed(anonymous)), "Assertion", same),
        ),
        (
            "an unreadable identifier",
            encrypt(&key, &hidden, "Assertion", same),
        ),
        (
            "a key transport that is not supported",
            encrypt(&key, &good, "Assertion", same).replace("#rsa-oaep-mgf1p", "#kw-aes128"),
        ),
        (
            "an unreadable instant",
            encrypt(
                &key,
                &xml::to_string(&signed(unreadable.element())),
                "Assertion",
                same,
            ),
        ),
        (
            "no encrypted data",
            format!(r#"<saml:EncryptedAssertion xmlns:saml="{ASSERTION_NS}"/>"#),
        ),
    ];
    let mut first = None;
    for (what, encrypted) in cases {
        let document = carrying(server, &encrypted);
        let answer = server.post_document("checked", &document).await;
        server.expect(
            &format!("encrypted assertion, {what}"),
            answer.refused(INVALID_RESPONSE),
            &answer,
        );
        let page = answer.comparable();
        if *first.get_or_insert_with(|| page.clone()) != page {
            server
                .failures
                .push(format!("encrypted assertion, {what}: not the same answer"));
        }
        let (kind, error, _) = server.last_event("consumer").await;
        if kind != "IDENTITY_PROVIDER_RESPONSE_ERROR" || error.is_empty() {
            server
                .failures
                .push(format!("encrypted assertion, {what}: event {kind} {error}"));
        }
    }
}

/// Keycloak 26.8.4: at least one bearer `SubjectConfirmation` whose data is valid now, for this endpoint and this
/// request (`SubjectConfirmationDataValidator`).
async fn subject_confirmations(server: &mut Server) {
    let recipient = |r: String| ("Recipient", r);
    let until = |s: i64| ("NotOnOrAfter", at(s));
    let from = |s: i64| ("NotBefore", at(s));
    let here = server.endpoint("open");
    let other = || Confirmation {
        method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches",
        data: Some(vec![until(60)]),
    };
    for (what, provider, confirmations, valid) in [
        (
            "valid",
            "open",
            vec![Confirmation::bearer(&[until(60), recipient(here.clone())])],
            true,
        ),
        ("no window", "open", vec![Confirmation::bearer(&[])], true),
        (
            "an unreadable end",
            "open",
            vec![Confirmation::bearer(&[(
                "NotOnOrAfter",
                UNREADABLE_INSTANT.to_owned(),
            )])],
            false,
        ),
        (
            "an unreadable start",
            "checked",
            vec![Confirmation::bearer(&[
                ("NotBefore", UNREADABLE_INSTANT.to_owned()),
                until(60),
            ])],
            false,
        ),
        (
            "past",
            "open",
            vec![Confirmation::bearer(&[until(-10)])],
            false,
        ),
        (
            "past within the skew",
            "skewed",
            vec![Confirmation::bearer(&[until(-10)])],
            true,
        ),
        (
            "past the skew",
            "skewed",
            vec![Confirmation::bearer(&[until(-50)])],
            false,
        ),
        (
            "not yet",
            "open",
            vec![Confirmation::bearer(&[from(30), until(60)])],
            false,
        ),
        (
            "another recipient",
            "open",
            vec![Confirmation::bearer(&[
                until(60),
                recipient("http://other.example/acs".into()),
            ])],
            false,
        ),
        ("none", "open", vec![], false),
        ("another method", "open", vec![other()], false),
        (
            "no data",
            "open",
            vec![Confirmation {
                method: BEARER,
                data: None,
            }],
            false,
        ),
        (
            "the second is valid",
            "open",
            vec![
                other(),
                Confirmation::bearer(&[until(-10)]),
                Confirmation::bearer(&[until(60)]),
            ],
            true,
        ),
    ] {
        let mut assertion = Assertion::of(&unique("confirmed"));
        assertion.confirmations = confirmations;
        let answer = server.post(provider, vec![assertion.element()]).await;
        server.expect(
            &format!("subject confirmation: {what}"),
            if valid {
                answer.accepted()
            } else {
                answer.refused(INVALID_REQUESTER)
            },
            &answer,
        );
        if !valid {
            server
                .expect_event(
                    what,
                    "consumer",
                    (
                        "IDENTITY_PROVIDER_RESPONSE_ERROR",
                        "invalid_saml_response",
                        "",
                    ),
                )
                .await;
        }
    }

    // A response that names no `Destination`: the recipient is still this endpoint.
    for (what, recipient, valid) in [
        ("this endpoint", here, true),
        (
            "another endpoint",
            "http://other.example/acs".to_owned(),
            false,
        ),
    ] {
        let mut assertion = Assertion::of(&unique("confirmed"));
        assertion.confirmations =
            vec![Confirmation::bearer(&[until(60), ("Recipient", recipient)])];
        let mut document = response("", vec![assertion.element()]);
        document.attrs.retain(|a| a.name != "Destination");
        let answer = server
            .post_document("open", &xml::to_string(&document))
            .await;
        server.expect(
            &format!("no destination, the recipient is {what}"),
            if valid {
                answer.accepted()
            } else {
                answer.refused(INVALID_REQUESTER)
            },
            &answer,
        );
    }
}

impl Server {
    /// The browser comes back with an artifact that the provider's service resolves to `message`.
    async fn artifact(&self, message: &El, relay_state: &str, cookie: &str) -> Answer {
        self.artifact_text(&xml::to_string(message), relay_state, cookie)
            .await
    }

    async fn artifact_text(&self, message: &str, relay_state: &str, cookie: &str) -> Answer {
        *self.resolved.lock().unwrap() = format!(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>{message}</soap:Body></soap:Envelope>"#
        );
        let path = format!(
            "/realms/consumer/broker/artifact/endpoint?SAMLart=AAQAAFNTU1NTU1NTU1NTU1NTU1NTU1NTSEhISEhISEhISEhISEhISEhISEg%3D&RelayState={relay_state}"
        );
        self.send(json!({"method": "GET", "path": path, "headers": {"Cookie": cookie}}))
            .await
    }

    /// A login the browser starts at the provider `artifact`: the identifier of the `AuthnRequest` it is sent with, and
    /// the relay state and the cookie to come back with.
    async fn started_login(&self) -> (String, String, String) {
        let capture = |text: &str, pattern: &str| {
            regex::Regex::new(pattern)
                .unwrap()
                .captures(text)
                .unwrap_or_else(|| panic!("no {pattern} in {text}"))[1]
                .to_owned()
        };
        let page = common::send(
            self.port,
            &json!({"method": "GET", "path": "/realms/consumer/protocol/openid-connect/auth?response_type=code&client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A8500%2Fcallback&scope=openid&state=s"}),
        )
        .await;
        let cookie = capture(&page["headers"].to_string(), r#""(AUTH_SESSION_ID=[^;]+);"#);
        let body = page["body"].as_str().unwrap();
        let path = format!(
            "/realms/consumer/broker/artifact/login?client_id=app&tab_id={}&client_data={}&session_code={}",
            capture(body, "tab_id=([A-Za-z0-9_-]+)"),
            capture(body, "client_data=([A-Za-z0-9_-]+)"),
            capture(body, "session_code=([A-Za-z0-9_-]+)"),
        );
        let answer = self
            .send(json!({"method": "GET", "path": path, "headers": {"Cookie": cookie}}))
            .await;
        let query = answer.location.split_once('?').expect("a query").1;
        let message = capture(query, "SAMLRequest=([^&]+)")
            .replace("%2B", "+")
            .replace("%2F", "/")
            .replace("%3D", "=");
        let mut request = String::new();
        std::io::Read::read_to_string(
            &mut flate2::read::DeflateDecoder::new(
                &base64::engine::general_purpose::STANDARD
                    .decode(message)
                    .unwrap()[..],
            ),
            &mut request,
        )
        .unwrap();
        (
            capture(&request, r#" ID="([^"]+)""#),
            capture(query, "RelayState=([^&]+)"),
            cookie,
        )
    }
}

/// Keycloak 26.8.4: the response of an artifact is held to the request and to its subject confirmation as one the browser
/// carries is, and only an `ArtifactResponse` that is signed itself stands in for the signature of its assertion.
async fn resolved_artifacts(server: &mut Server) {
    let here = format!(
        "http://localhost:{}/realms/consumer/broker/artifact/endpoint",
        server.port
    );
    for (what, answered, confirmation, whole, refusal) in [
        ("valid", true, 60, true, None),
        ("for no request", false, 60, true, Some(INVALID_REQUESTER)),
        ("past", true, -10, true, Some(INVALID_REQUESTER)),
        (
            "with a later signed assertion",
            true,
            60,
            false,
            Some(INVALID_SIGNATURE),
        ),
    ] {
        let (request, relay_state, cookie) = server.started_login().await;
        let mut assertion = Assertion::of(&unique("artifact"));
        assertion.confirmations = vec![Confirmation::bearer(&[
            ("NotOnOrAfter", at(confirmation)),
            ("InResponseTo", request.clone()),
            ("Recipient", here.clone()),
        ])];
        let mut content = vec![assertion.element()];
        if !whole {
            content.push(signed(Assertion::of("signed-user").element()));
        }
        let mut inner = response(&here, content);
        if answered {
            inner = inner.attr("InResponseTo", request);
        }
        let mut outer = response(&here, vec![inner]);
        outer.name = "ArtifactResponse";
        outer.attrs.retain(|a| a.name != "Destination");
        if whole {
            outer = signed(outer);
        }
        let answer = server.artifact(&outer, &relay_state, &cookie).await;
        server.expect(
            &format!("a resolved response: {what}"),
            match refusal {
                None => answer.accepted(),
                Some(message) => answer.refused(message),
            },
            &answer,
        );
    }

    // The namespaces of a resolved message are its own, whatever their text and wherever they are declared. A declaration
    // that nothing uses is no part of what is signed.
    for (what, start, rewritten) in [
        (
            "a namespace of any text",
            "<samlp:ArtifactResponse",
            r#"<samlp:ArtifactResponse xmlns:any="urn:a&quot;b&lt;c&gt;d&amp;e'f&#xA;g""#,
        ),
        (
            "declarations on lines of their own",
            "<samlp:Response xmlns:samlp=",
            "<samlp:Response\n\t\txmlns:samlp=",
        ),
    ] {
        for (signature, whole, response_signed) in [
            ("as a whole", true, false),
            ("in its response", false, true),
            ("in its assertion", false, false),
        ] {
            let (request, relay_state, cookie) = server.started_login().await;
            let mut assertion = Assertion::of(&unique("artifact"));
            assertion.confirmations = vec![Confirmation::bearer(&[
                ("NotOnOrAfter", at(60)),
                ("InResponseTo", request.clone()),
                ("Recipient", here.clone()),
            ])];
            let mut inner =
                response(&here, vec![signed(assertion.element())]).attr("InResponseTo", request);
            if response_signed {
                inner = signed(inner);
            }
            let mut outer = response(&here, vec![inner]);
            outer.name = "ArtifactResponse";
            outer.attrs.retain(|a| a.name != "Destination");
            if whole {
                outer = signed(outer);
            }
            let text = xml::to_string(&outer);
            assert_eq!(text.matches(start).count(), 1, "{text}");
            let answer = server
                .artifact_text(&text.replace(start, rewritten), &relay_state, &cookie)
                .await;
            server.expect(
                &format!("an artifact response signed {signature}, {what}"),
                answer.accepted(),
                &answer,
            );
        }
    }

    // What is signed when the `ArtifactResponse` is not: its one response, its assertion, both or nothing. The
    // assertion is accepted by its own signature, in every case.
    let key = server.encryption_key().await;
    for (what, response_signed, assertion_signed, encrypted, refusal) in [
        ("a signed response", true, true, false, None),
        ("a signed response, encrypted", true, true, true, None),
        ("a signed assertion", false, true, false, None),
        (
            "a signed response with an unsigned assertion",
            true,
            false,
            false,
            Some(INVALID_SIGNATURE),
        ),
        (
            "a signed response with an unsigned assertion, encrypted",
            true,
            false,
            true,
            Some(INVALID_RESPONSE),
        ),
        ("a signed assertion, encrypted", false, true, true, None),
        ("nothing", false, false, false, Some(INVALID_SIGNATURE)),
        (
            "nothing, encrypted",
            false,
            false,
            true,
            Some(INVALID_RESPONSE),
        ),
    ] {
        let (request, relay_state, cookie) = server.started_login().await;
        let mut assertion = Assertion::of(&unique("artifact"));
        assertion.confirmations = vec![Confirmation::bearer(&[
            ("NotOnOrAfter", at(60)),
            ("InResponseTo", request.clone()),
            ("Recipient", here.clone()),
        ])];
        let mut content = assertion.element();
        if assertion_signed {
            content = signed(content);
        }
        if encrypted {
            content = encrypted_element(&key, &xml::to_string(&content), "Assertion", |c| c);
        }
        let mut inner = response(&here, vec![content]).attr("InResponseTo", request);
        if response_signed {
            inner = signed(inner);
        }
        let mut outer = response(&here, vec![inner]);
        outer.name = "ArtifactResponse";
        outer.attrs.retain(|a| a.name != "Destination");
        let answer = server.artifact(&outer, &relay_state, &cookie).await;
        server.expect(
            &format!("an unsigned artifact response, signed is {what}"),
            match refusal {
                None => answer.accepted(),
                Some(message) => answer.refused(message),
            },
            &answer,
        );
        if refusal.is_some() {
            server
                .expect_event(
                    what,
                    "consumer",
                    ("IDENTITY_PROVIDER_RESPONSE_ERROR", "invalid_signature", ""),
                )
                .await;
        }
    }
}

/// Keycloak 26.8.4: a `ProxyRestriction` is refused unless the provider's `proxyRestrictionValidation` is `false`, and
/// more than one always (`ConditionsValidator.validateProxyRestriction`).
async fn proxy_restrictions(server: &mut Server) {
    let restriction = || el("saml", "ProxyRestriction").attr("Count", "1");
    for (what, provider, count, valid) in [
        ("by default", "open", 1, false),
        ("switched off", "proxied", 1, true),
        ("two, switched off", "proxied", 2, false),
    ] {
        let mut assertion = Assertion::of(&unique("proxied"));
        assertion.conditions = (0..count).map(|_| restriction()).collect();
        let answer = server.post(provider, vec![assertion.element()]).await;
        server.expect(
            &format!("proxy restriction, {what}"),
            if valid {
                answer.accepted()
            } else {
                answer.refused(EXPIRED)
            },
            &answer,
        );
        if !valid {
            server
                .expect_event(
                    what,
                    "consumer",
                    (
                        "IDENTITY_PROVIDER_RESPONSE_ERROR",
                        "invalid_saml_response",
                        "Assertion conditions are not valid",
                    ),
                )
                .await;
        }
    }
}

/// Keycloak 26.8.4: an assertion with `OneTimeUse` is accepted once, within its maximum age
/// (`SAMLEndpoint.registerOneTimeUse`).
async fn one_time_use(server: &mut Server) {
    let once = || el("saml", "OneTimeUse");
    let assertion = |issued: Option<i64>, conditions: Vec<El>| {
        let mut a = Assertion::of(&unique("once"));
        a.issued = issued.map(at);
        a.conditions = conditions;
        a
    };
    let used = assertion(Some(0), vec![once()]).element();
    let answer = server.post("open", vec![used.clone()]).await;
    server.expect("one time use, the first", answer.accepted(), &answer);
    let mut no_id = assertion(Some(0), vec![once()]).element();
    no_id.attrs.retain(|a| a.name != "ID");
    for (what, provider, element, reason) in [
        (
            "the second",
            "open",
            used.clone(),
            "OneTimeUse assertion has already been used",
        ),
        (
            "at another provider",
            "proxied",
            used,
            "OneTimeUse assertion has already been used",
        ),
        (
            "without an ID",
            "open",
            no_id,
            "OneTimeUse assertion has no ID",
        ),
        (
            "without an instant",
            "open",
            assertion(None, vec![once()]).element(),
            "OneTimeUse assertion has no IssueInstant",
        ),
        (
            "issued later",
            "open",
            assertion(Some(30), vec![once()]).element(),
            "OneTimeUse assertion has an IssueInstant in the future",
        ),
        (
            "an hour old",
            "open",
            assertion(Some(-3700), vec![once()]).element(),
            "OneTimeUse assertion exceeds the maximum age",
        ),
        (
            "past the configured age",
            "aged",
            assertion(Some(-40), vec![once()]).element(),
            "OneTimeUse assertion exceeds the maximum age",
        ),
        (
            "twice in the conditions",
            "open",
            assertion(Some(0), vec![once(), once()]).element(),
            "Assertion conditions are not valid",
        ),
    ] {
        let answer = server.post(provider, vec![element]).await;
        server.expect(
            &format!("one time use, {what}"),
            answer.refused(EXPIRED),
            &answer,
        );
        server
            .expect_event(
                what,
                "consumer",
                (
                    "IDENTITY_PROVIDER_RESPONSE_ERROR",
                    "invalid_saml_response",
                    reason,
                ),
            )
            .await;
    }
    let answer = server
        .post("aged", vec![assertion(Some(-10), vec![once()]).element()])
        .await;
    server.expect(
        "one time use, within the configured age",
        answer.accepted(),
        &answer,
    );
    // Without the condition an assertion may be used again.
    let again = assertion(Some(0), Vec::new()).element();
    for _ in 0..2 {
        let answer = server.post("open", vec![again.clone()]).await;
        server.expect(
            "an assertion without the condition",
            answer.accepted(),
            &answer,
        );
    }
}
