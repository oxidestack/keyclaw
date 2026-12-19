//! The last Oracle counterparts of `tests/postgres_admin.rs`'s swap tests: the organization group with the
//! `organization` feature off, the client key store round trips, the lists in the database's sort order, and the offline
//! session rows `UserSessionProviderTest.createSessions` persists (an Oracle golden). Included by `tests/oracle_admin.rs`.
//! Step lists and helpers are copied from `tests/postgres_admin.rs` (a snapshot, not shared).

#![allow(dead_code)]

use super::*;

/// item 196's patch queue §2: a database written with the default features, an organization `Acme` with
/// member alice; the same database after a restart with `--features-disabled=organization`.
const ORG_GROUP_FEATURE_OFF_SETUP: [(&str, &str, &str); 5] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"osw196","enabled":true,"organizationsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/users",
        r#"{"username":"alice","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/organizations/{{org:osw196:Acme}}/members",
        "{{user:osw196:alice}}",
    ),
];

/// With `organization` off, the organization's group is an ordinary group to `groups/{id}/**`, membership and default
/// groups, while `GET groups` and `GET users/{id}/groups` still leave it out and `groups/count` counts it.
const ORG_GROUP_FEATURE_OFF: [(&str, &str, &str); 16] = [
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/members",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/children",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/role-mappings",
        "",
    ),
    ("GET", "/admin/realms/osw196/groups", ""),
    (
        "GET",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups/count",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/users/{{user:osw196:bob}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/members",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/osw196/users/{{user:osw196:bob}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/default-groups/{{org-group:osw196:Acme}}",
        "",
    ),
    ("GET", "/admin/realms/osw196/default-groups", ""),
    (
        "DELETE",
        "/admin/realms/osw196/default-groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        r#"{"name":"renamed","attributes":{"k":["v1","v2"]}}"#,
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        "",
    ),
];

/// An answer body as compared: ids and the users' `createdTimestamp` masked, JSON in canonical form.
pub fn answer_masked(body: &str) -> String {
    let created = regex::Regex::new(r#""createdTimestamp":[0-9]+"#).unwrap();
    canonical::text_in(
        &created.replace_all(&uuid_masked(body), r#""createdTimestamp":0"#),
        SUITE,
    )
}

/// A request with a binary body and answer (`Connection: close`, the answer read to the end and de-chunked).
fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("answer head")
        + 4;
    let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[split..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body.as_slice();
        while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..eol]).trim(), 16)
                .unwrap_or(0);
            if size == 0 {
                break;
            }
            out.extend_from_slice(&rest[eol + 2..eol + 2 + size]);
            rest = &rest[eol + 2 + size + 2..];
        }
        body = out;
    }
    (status, body)
}

/// A `multipart/form-data` body of text fields and one `file` part.
fn multipart(fields: &[(&str, &str)], file: &[u8]) -> (String, Vec<u8>) {
    const BOUNDARY: &str = "kcrsSwapBoundary102";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: text/plain\r\n\r\n{value}\r\n")
                .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"store\"\r\nContent-Type: application/octet-stream\r\n\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={BOUNDARY}"), body)
}

/// What a downloaded key store holds, compared instead of its bytes (salts and entry times differ by design): per
/// alias, the entry kind and whether its key, certificate chain or trusted certificate is the client's stored one or
/// the realm's RS256 certificate.
fn describe_keystore(
    format: &str,
    bytes: &[u8],
    store_password: &str,
    key_password: &str,
    client_key: Option<&str>,
    client_cert: Option<&str>,
    realm_cert: &str,
) -> Value {
    use keyclaw::crypto::keystore::{self, Entry};
    let store = match keystore::load(format, bytes, store_password) {
        Ok(s) => s,
        Err(e) => return json!({ "unreadable": e.message() }),
    };
    let b64 = |b: &[u8]| keyclaw::crypto::b64(b);
    // Keys compared as keys: SUN and BouncyCastle encode the same PKCS #8 key differently.
    let same_key = |pkcs8: &[u8], stored: Option<&str>| {
        let stored = stored.and_then(keyclaw::crypto::b64_decode);
        match (rsa_key(pkcs8), stored.as_deref().and_then(rsa_key)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    };
    let which = |der: &[u8]| {
        let text = b64(der);
        if Some(text.as_str()) == client_cert {
            "client certificate".to_owned()
        } else if text == realm_cert {
            "realm certificate".to_owned()
        } else {
            "another certificate".to_owned()
        }
    };
    let mut aliases = store.aliases();
    aliases.sort();
    let mut out = serde_json::Map::new();
    for alias in aliases {
        // Which password opens the entry: the key password, else the store password.
        let (opened, read) = match store.entry(&alias, key_password) {
            Ok(e) => ("key password", Ok(e)),
            Err(_) => ("store password", store.entry(&alias, store_password)),
        };
        let entry = match read {
            Ok(Some(Entry::PrivateKey { key, chain })) => json!({
                "kind": "PrivateKeyEntry",
                "opened with": opened,
                "key": if same_key(&key.pkcs8, client_key) { "client key" } else { "another key" },
                "chain": chain.iter().map(|c| which(c)).collect::<Vec<_>>(),
            }),
            Ok(Some(Entry::TrustedCertificate(c))) => {
                json!({ "kind": "TrustedCertificateEntry", "certificate": which(&c) })
            }
            Ok(Some(other)) => json!({ "kind": other.class_name() }),
            Ok(None) => json!(null),
            Err(e) => json!({ "error": e.message() }),
        };
        out.insert(alias, entry);
    }
    Value::Object(out)
}

/// An RSA private key from its PKCS #8 or PKCS #1 encoding.
fn rsa_key(der: &[u8]) -> Option<rsa::RsaPrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    rsa::RsaPrivateKey::from_pkcs8_der(der)
        .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(der))
        .ok()
}

fn rsa_key_pkcs1(der: &[u8]) -> bool {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    rsa::RsaPrivateKey::from_pkcs1_der(der).is_ok()
}

/// Upload of a JKS key store and of a PEM certificate, and the key stores `download` and `generate-and-download` write
/// (JKS, PKCS12 and BCFKS, key and store passwords apart), parsed; then uploads of EC and Ed25519
/// keys from each format and of PKCS12 stores under BouncyCastle's password rules.
fn keystore_round_trips(port: u16) -> Vec<Value> {
    // A fresh token per request: on a loaded host the oracle's run outlasts the master realm's 60-second tokens.
    let bearer = || ("Authorization", format!("Bearer {}", admin_token(port)));
    let json_type = ("Content-Type", "application/json".to_owned());
    let call = |method: &str, path: &str, body: Option<&str>| -> (u16, String) {
        let mut headers = vec![(
            "Authorization".to_owned(),
            format!("Bearer {}", admin_token(port)),
        )];
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        let (status, body) = http(port, method, path, &headers, body);
        (status, dechunk(&body))
    };
    let mut out = Vec::new();
    assert_eq!(
        call(
            "POST",
            "/admin/realms",
            Some(r#"{"realm":"ks","enabled":true}"#)
        )
        .0,
        201
    );
    assert_eq!(
        call(
            "POST",
            "/admin/realms/ks/clients",
            Some(r#"{"clientId":"app","secret":"s"}"#)
        )
        .0,
        201
    );
    let (_, clients) = call("GET", "/admin/realms/ks/clients?clientId=app", None);
    let id = serde_json::from_str::<Value>(&clients).unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, keys) = call("GET", "/admin/realms/ks/keys", None);
    let keys: Value = serde_json::from_str(&keys).unwrap();
    let realm_cert = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["algorithm"] == "RS256" && k["status"] == "ACTIVE")
        .and_then(|k| k["certificate"].as_str())
        .unwrap()
        .to_owned();
    let base = format!("/admin/realms/ks/clients/{id}/certificates/jwt.credential");
    let stored = |out: &mut Vec<Value>| -> (Option<String>, Option<String>) {
        let (_, rep) = call("GET", &base, None);
        let rep: Value = serde_json::from_str(&rep).unwrap();
        let (key, cert) = (
            rep["privateKey"].as_str().map(str::to_owned),
            rep["certificate"].as_str().map(str::to_owned),
        );
        out.push(
            json!({ "stored": { "privateKey": key.is_some(), "certificate": cert.is_some() } }),
        );
        (key, cert)
    };
    // A JKS store of a key pair made here, uploaded.
    let key = keyclaw::crypto::RsaKey::generate(2048).unwrap();
    let cert = key.self_signed_v1("uploaded", 1_700_000_000_000);
    let pkcs8 = {
        use rsa::pkcs8::EncodePrivateKey;
        let der = keyclaw::crypto::b64_decode(&key.stored_private_key()).unwrap();
        let private =
            <rsa::RsaPrivateKey as rsa::pkcs1::DecodeRsaPrivateKey>::from_pkcs1_der(&der).unwrap();
        private.to_pkcs8_der().unwrap().as_bytes().to_vec()
    };
    let jks = {
        let options = jks::KeyStoreOptions {
            min_password_len: 0,
            ..jks::KeyStoreOptions::default()
        };
        let mut store = jks::KeyStore::with_options(options);
        let entry = jks::PrivateKeyEntry {
            creation_time: std::time::SystemTime::now(),
            private_key: pkcs8.clone(),
            certificate_chain: vec![jks::Certificate {
                cert_type: "X.509".into(),
                content: cert.clone(),
            }],
        };
        store
            .set_private_key_entry("clientkey", entry, b"keypass")
            .unwrap();
        let mut bytes = Vec::new();
        store.store(&mut bytes, b"storepass").unwrap();
        bytes
    };
    let upload = |kind: &str, fields: &[(&str, &str)], file: &[u8]| -> (u16, Value) {
        let (content_type, body) = multipart(fields, file);
        let (status, answer) = http_bytes(
            port,
            "POST",
            &format!("{base}/{kind}"),
            &[bearer(), ("Content-Type", content_type)],
            &body,
        );
        (
            status,
            serde_json::from_slice(&answer).unwrap_or(Value::Null),
        )
    };
    let fields = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "keypass"),
        ("storePassword", "storepass"),
    ];
    let (status, rep) = upload("upload", &fields, &jks);
    let extracted = rep["privateKey"]
        .as_str()
        .and_then(keyclaw::crypto::b64_decode)
        .unwrap_or_default();
    out.push(json!({
        "upload JKS": status,
        "key extracted": rsa_key(&extracted).is_some() && rsa_key(&extracted) == rsa_key(&pkcs8),
        "key encoding": if rsa_key_pkcs1(&extracted) { "PKCS#1" } else { "other" },
        "certificate extracted": rep["certificate"].as_str() == Some(keyclaw::crypto::b64(&cert).as_str()),
    }));
    let wrong = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "keypass"),
        ("storePassword", "nope"),
    ];
    out.push(json!({ "wrong store password": upload("upload", &wrong, &jks) }));
    let other_alias = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "other"),
        ("keyPassword", "keypass"),
        ("storePassword", "storepass"),
    ];
    out.push(json!({ "unknown alias": upload("upload", &other_alias, &jks) }));
    let wrong_key = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "nope"),
        ("storePassword", "storepass"),
    ];
    let (status, rep) = upload("upload", &wrong_key, &jks);
    out.push(json!({
        "wrong key password": status,
        "privateKey": rep["privateKey"].is_string(),
        "certificate extracted": rep["certificate"].as_str() == Some(keyclaw::crypto::b64(&cert).as_str()),
    }));
    let (_, _) = upload("upload", &fields, &jks);
    let (client_key, client_cert) = stored(&mut out);
    let download = |kind: &str, config: &str| -> (u16, Vec<u8>) {
        http_bytes(
            port,
            "POST",
            &format!("{base}/{kind}"),
            &[bearer(), json_type.clone()],
            config.as_bytes(),
        )
    };
    for format in ["JKS", "PKCS12", "BCFKS"] {
        for realm_certificate in ["", r#","realmCertificate":false"#] {
            let config = format!(
                r#"{{"format":"{format}","keyAlias":"Alias","keyPassword":"keyPass","storePassword":" storePass "{realm_certificate}}}"#
            );
            let (status, bytes) = download("download", &config);
            out.push(json!({
                "download": config,
                "status": status,
                "store": describe_keystore(format, &bytes, "storePass", "keyPass", client_key.as_deref(), client_cert.as_deref(), &realm_cert),
            }));
        }
    }
    // The certificate alone.
    let (status, _) = upload(
        "upload-certificate",
        &[("keystoreFormat", "Certificate PEM")],
        keyclaw::crypto::b64(&cert).as_bytes(),
    );
    out.push(json!({ "upload-certificate": status }));
    let (client_key, client_cert) = stored(&mut out);
    for format in ["JKS", "PKCS12", "BCFKS"] {
        let config =
            format!(r#"{{"format":"{format}","storePassword":"storePass","realmAlias":"Realm"}}"#);
        let (status, bytes) = download("download", &config);
        out.push(json!({
            "download": config,
            "status": status,
            "store": describe_keystore(format, &bytes, "storePass", "", client_key.as_deref(), client_cert.as_deref(), &realm_cert),
        }));
    }
    // A new key pair: only its certificate is kept.
    for format in ["JKS", "PKCS12", "BCFKS"] {
        let config = format!(
            r#"{{"format":"{format}","keyAlias":"gen","keyPassword":"k","storePassword":"s","keySize":1024,"validity":1}}"#
        );
        let (status, bytes) = download("generate-and-download", &config);
        let (stored_key, stored_cert) = stored(&mut out);
        let store = describe_keystore(
            format,
            &bytes,
            "s",
            "k",
            None,
            stored_cert.as_deref(),
            &realm_cert,
        );
        out.push(json!({ "generate-and-download": config, "status": status, "store": store, "key kept": stored_key.is_some() }));
    }
    // What uploads of other keys store, answered verbatim (the fixtures' keys and certificates are fixed). The PKCS12
    // store is BouncyCastle's: any key password opens a key protected with the store password, and a key protected with
    // another password (`pkcs12-sun-rsa-keypw.p12`, written by SUN with key password keypass) fails the load.
    let fixture = |name: &str| {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/crypto/keystore/testdata")
                .join(name),
        )
        .unwrap()
    };
    for (format, file, alias, key_password, store_password) in [
        (
            "JKS",
            "jks-ec.jks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-ec.p12",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-ec.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "JKS",
            "jks-ed25519.jks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-ed25519.p12",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-ed25519.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "keyalias",
            Some("keypassword"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "keyalias",
            Some("nope"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "KEYALIAS",
            None,
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-sun-rsa-keypw.p12",
            "keyalias",
            Some("keypass"),
            "storepass",
        ),
        (
            "PKCS12",
            "pkcs12-sun-rsa-keypw.p12",
            "keyalias",
            Some("storepass"),
            "storepass",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            Some("keypassword"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            None,
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "KEYALIAS",
            Some("keypassword"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa.bcfks",
            "keyalias",
            Some("password"),
            "nope",
        ),
        ("JKS", "jks-ec.jks", "keyalias", None, "password"),
    ] {
        let mut fields = vec![
            ("keystoreFormat", format),
            ("keyAlias", alias),
            ("storePassword", store_password),
        ];
        if let Some(key_password) = key_password {
            fields.push(("keyPassword", key_password));
        }
        let (status, rep) = upload("upload", &fields, &fixture(file));
        let (_, stored) = call("GET", &base, None);
        out.push(json!({
            "upload": [format, file, alias, key_password, store_password],
            "status": status,
            "answer": rep,
            "stored": serde_json::from_str::<Value>(&stored).unwrap_or(Value::Null),
        }));
    }
    out
}

/// Usernames (Keycloak lowercases them) and organization names whose Java string order and `en_US.utf8` order
/// differ: punctuation, case and a non-ASCII letter.
const COLLATION_USERS: [&str; 10] = [
    "beta", "Alpha", "alpha2", "_under", "zeta", "zed", "a-c", "abc", "émile", "eve",
];
const COLLATION_ORGS: [&str; 7] = ["beta", "Alpha", "alpha2", "_under", "Zeta", "zed", "émile"];

/// What upstream's framework does for `UserSessionProviderTest.testCreateSessions`: the managed realm
/// (`UserSessionProviderRealm`: `test`, clients `test-app` and `third-party`, `RealmConfigBuilder`'s `enabled`), the
/// `@BeforeEach` lambda, then the test body on the server. Each must answer 204 (`testing-run-on-server` answers a
/// lambda that returns normally without a body).
fn create_sessions_flow(port: u16) {
    let token = admin_token(port);
    let realm = json!({
        "realm": "test",
        "enabled": true,
        "clients": [
            { "clientId": "test-app", "enabled": true },
            { "clientId": "third-party", "enabled": true },
        ],
    });
    let (status, body) = create_realm_with(port, &token, &realm.to_string());
    assert_eq!(status, 201, "create realm: {body}");
    for (what, payload) in [
        ("before", SESSIONS_BEFORE_LAMBDA),
        ("testCreateSessions", SESSIONS_CREATE_SESSIONS),
    ] {
        let (status, body) = http(
            port,
            "POST",
            "/realms/master/testing-run-on-server?executionId=1",
            &[("Content-Type".into(), "text/plain;charset=utf-8".into())],
            Some(payload),
        );
        assert_eq!(status, 204, "{what}: {body}");
    }
}

fn collation_lifecycle() -> Vec<(&'static str, String, String)> {
    let mut steps = vec![
        (
            "POST",
            "/admin/realms".to_owned(),
            r#"{"realm":"ord","enabled":true,"organizationsEnabled":true}"#.to_owned(),
        ),
        (
            "PUT",
            "/admin/realms/ord/users/profile".to_owned(),
            r#"{"attributes":[{"name":"username"},{"name":"email"},{"name":"firstName","permissions":{"edit":["admin"]}},{"name":"lastName","permissions":{"edit":["admin"]}}],"unmanagedAttributePolicy":"ENABLED"}"#.to_owned(),
        ),
    ];
    for (i, u) in COLLATION_USERS.iter().enumerate() {
        steps.push((
            "POST",
            "/admin/realms/ord/users".to_owned(),
            format!(r#"{{"username":"{u}","email":"u{i}@x.org","enabled":true,"attributes":{{"k":["v"]}}}}"#),
        ));
    }
    for o in COLLATION_ORGS {
        steps.push((
            "POST",
            "/admin/realms/ord/organizations".to_owned(),
            format!(r#"{{"name":"{o}"}}"#),
        ));
    }
    for u in COLLATION_USERS {
        steps.push((
            "POST",
            "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members".to_owned(),
            format!("{{{{user:ord:{}}}}}", u.to_lowercase()),
        ));
    }
    // A group, a realm role and a client role holding every user (`getGroupMembersStream`, `getRoleMembersStream`).
    steps.push((
        "POST",
        "/admin/realms/ord/groups".to_owned(),
        r#"{"name":"holders"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/roles".to_owned(),
        r#"{"name":"holder"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/clients".to_owned(),
        r#"{"clientId":"capp"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles".to_owned(),
        r#"{"name":"cholder"}"#.to_owned(),
    ));
    for u in COLLATION_USERS {
        let user = format!("{{{{user:ord:{}}}}}", u.to_lowercase());
        steps.push((
            "PUT",
            format!("/admin/realms/ord/users/{user}/groups/{{{{group:ord:holders}}}}"),
            String::new(),
        ));
        steps.push((
            "POST",
            format!("/admin/realms/ord/users/{user}/role-mappings/realm"),
            r#"[{"id":"{{role:ord:holder}}","name":"holder"}]"#.to_owned(),
        ));
        steps.push((
            "POST",
            format!("/admin/realms/ord/users/{user}/role-mappings/clients/{{{{client:ord:capp}}}}"),
            r#"[{"id":"{{client-role:ord:capp:cholder}}","name":"cholder"}]"#.to_owned(),
        ));
    }
    steps.extend(collation_name_lists());
    for get in [
        "/admin/realms/ord/groups/{{group:ord:holders}}/members?briefRepresentation=true",
        "/admin/realms/ord/groups/{{group:ord:holders}}/members?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/roles/holder/users?briefRepresentation=true",
        "/admin/realms/ord/roles/holder/users?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles/cholder/users?briefRepresentation=true",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles/cholder/users?first=2&max=3&briefRepresentation=true",
    ] {
        steps.push(("GET", get.to_owned(), String::new()));
    }
    for get in [
        "/admin/realms/ord/users?briefRepresentation=true",
        "/admin/realms/ord/users?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/users?search=a&briefRepresentation=true",
        "/admin/realms/ord/users?search=a&first=1&max=2&briefRepresentation=true",
        "/admin/realms/ord/users?username=e&briefRepresentation=true",
        "/admin/realms/ord/users?email=x.org&first=1&max=4&briefRepresentation=true",
        "/admin/realms/ord/users?email=x.org&exact=false&briefRepresentation=true",
        "/admin/realms/ord/users?q=k:v&briefRepresentation=true",
        "/admin/realms/ord/users?q=k:v&first=3&max=3&briefRepresentation=true",
        "/admin/realms/ord/organizations",
        "/admin/realms/ord/organizations?first=1&max=2",
        "/admin/realms/ord/organizations?search=a",
        "/admin/realms/ord/organizations?search=e&first=1&max=2",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members?first=2&max=3",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members?search=a",
    ] {
        steps.push(("GET", get.to_owned(), String::new()));
    }
    steps
}

/// Subgroup names (of `parent`) and identity provider aliases (URL-safe) whose Java and `en_US.utf8` orders differ.
const COLLATION_SUBGROUPS: [&str; 6] = ["sub-b", "Sub_a", "suba", "_sub", "subZ", "subz2"];
const COLLATION_ALIASES: [&str; 7] = ["beta", "Alpha", "alpha2", "_under", "Zeta", "zed", "a-c"];
/// Client role names (on each [`COLLATION_ORGS`] client) whose Java and `en_US.utf8` orders differ.
const COLLATION_CLIENT_ROLES: [&str; 4] = ["b-x", "Bx", "bx2", "_bx"];

/// the lists Keycloak orders by name, alias or client id: realm and client roles (`RoleEntity.java:57-66`),
/// a role's composites and groups, a user's role mappings, top-level groups and subgroups (`JpaRealmProvider.java:541`
/// to `:777`, `GroupAdapter.java:182`), a user's groups, authorization resources, scopes, policies and permissions
/// (`JPAResourceStore.java:199`, `JPAScopeStore.java:155`, `JPAPolicyStore.java:201`), identity providers
/// (`JpaIdentityProviderStorageProvider.java:311`, `:357`), an organization's brokers and clients
/// (`JpaRealmProvider.java:936`). Names from [`COLLATION_ORGS`]; user `abc` holds every role and group. The
/// `ui-ext` available client roles, ordered by `clientId`, then role name (`JpaRealmProvider.java:397`).
fn collation_name_lists() -> Vec<(&'static str, String, String)> {
    let r = "/admin/realms/ord";
    let mut steps = Vec::new();
    let mut post = |path: String, body: String| steps.push(("POST", path, body));
    post(
        format!("{r}/clients"),
        r#"{"clientId":"authz","publicClient":false,"serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#
            .to_owned(),
    );
    post(format!("{r}/groups"), r#"{"name":"parent"}"#.to_owned());
    for n in COLLATION_ORGS {
        post(format!("{r}/roles"), format!(r#"{{"name":"{n}"}}"#));
        post(
            format!("{r}/clients/{{{{client:ord:capp}}}}/roles"),
            format!(r#"{{"name":"{n}"}}"#),
        );
        post(format!("{r}/groups"), format!(r#"{{"name":"{n}"}}"#));
        post(format!("{r}/clients"), format!(r#"{{"clientId":"{n}"}}"#));
        let rs = format!("{r}/clients/{{{{client:ord:authz}}}}/authz/resource-server");
        post(format!("{rs}/resource"), format!(r#"{{"name":"{n}"}}"#));
        post(format!("{rs}/scope"), format!(r#"{{"name":"{n}"}}"#));
        post(
            format!("{rs}/policy/role"),
            format!(r#"{{"name":"{n}","roles":[{{"id":"{{{{role:ord:holder}}}}"}}]}}"#),
        );
        post(
            format!("{rs}/permission/resource"),
            format!(r#"{{"name":"perm {n}","resources":["{n}"]}}"#),
        );
        // roles on several clients, so that both keys of the `ui-ext` client role lists matter.
        for role in COLLATION_CLIENT_ROLES {
            post(
                format!("{r}/clients/{{{{client:ord:{n}}}}}/roles"),
                format!(r#"{{"name":"{role}"}}"#),
            );
        }
    }
    for n in COLLATION_SUBGROUPS {
        post(
            format!("{r}/groups/{{{{group:ord:parent}}}}/children"),
            format!(r#"{{"name":"{n}"}}"#),
        );
    }
    for a in COLLATION_ALIASES {
        post(
            format!("{r}/identity-provider/instances"),
            format!(r#"{{"alias":"{a}","providerId":"oidc","config":{{"clientId":"c"}}}}"#),
        );
        post(
            format!("{r}/organizations/{{{{org:ord:Alpha}}}}/identity-providers"),
            format!(r#""{a}""#),
        );
    }
    let roles: Vec<String> = COLLATION_ORGS
        .iter()
        .map(|n| format!(r#"{{"id":"{{{{role:ord:{n}}}}}","name":"{n}"}}"#))
        .collect();
    let roles = format!("[{}]", roles.join(","));
    post(format!("{r}/roles/holder/composites"), roles.clone());
    post(
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm"),
        roles,
    );
    for n in COLLATION_ORGS.iter().chain(&COLLATION_SUBGROUPS) {
        steps.push((
            "PUT",
            format!("{r}/users/{{{{user:ord:abc}}}}/groups/{{{{group:ord:{n}}}}}"),
            String::new(),
        ));
        steps.push((
            "POST",
            format!("{r}/groups/{{{{group:ord:{n}}}}}/role-mappings/realm"),
            r#"[{"id":"{{role:ord:holder}}","name":"holder"}]"#.to_owned(),
        ));
    }
    let authz = "/admin/realms/ord/clients/{{client:ord:authz}}/authz/resource-server";
    for get in [
        format!("{r}/roles?briefRepresentation=true"),
        format!("{r}/roles?first=1&max=3"),
        format!("{r}/roles?search=a"),
        format!("{r}/roles?search=e&first=1&max=2"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles?first=1&max=3"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles?search=a"),
        format!("{r}/roles/holder/composites"),
        format!("{r}/roles-by-id/{{{{role:ord:holder}}}}/composites?first=1&max=3"),
        format!("{r}/roles-by-id/{{{{role:ord:holder}}}}/composites?search=e"),
        format!("{r}/roles/holder/composites/realm"),
        format!("{r}/roles/holder/groups"),
        format!("{r}/roles/holder/groups?first=1&max=3"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm/composite"),
        format!("{r}/groups"),
        format!("{r}/groups?first=1&max=3"),
        format!("{r}/groups?search=a"),
        format!("{r}/groups?search=sub"),
        format!("{r}/groups?search=e&first=1&max=2"),
        format!("{r}/groups?briefRepresentation=false"),
        format!("{r}/groups/{{{{group:ord:parent}}}}"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children?first=1&max=2"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children?search=a"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?first=1&max=3"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?search=a"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?briefRepresentation=false"),
        format!("{authz}/resource"),
        format!("{authz}/resource?first=1&max=3"),
        format!("{authz}/resource?name=a"),
        format!("{authz}/scope"),
        format!("{authz}/scope?first=1&max=3"),
        format!("{authz}/scope?name=e"),
        format!("{authz}/policy"),
        format!("{authz}/policy?first=1&max=3"),
        format!("{authz}/policy?name=a"),
        format!("{authz}/permission"),
        format!("{authz}/permission?first=1&max=3"),
        format!("{r}/identity-provider/instances"),
        format!("{r}/identity-provider/instances?first=1&max=3"),
        format!("{r}/identity-provider/instances?search=a"),
        format!("{r}/identity-provider/instances?briefRepresentation=true"),
        format!("{r}/organizations/{{{{org:ord:Alpha}}}}/identity-providers"),
        format!("{r}/clients"),
        format!("{r}/clients?first=1&max=3"),
        format!("{r}/clients?clientId=a&search=true"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=0&max=1000"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=3&max=7"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=20&max=11"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=b&max=1000"),
        format!(
            "{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=a&first=2&max=5"
        ),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=%C3%A9&max=100"),
    ] {
        steps.push(("GET", get, String::new()));
    }
    steps
}

/// The lists of [`collation_name_lists`] the oracle serves from a cache's `HashSet` (`RealmCacheSession.java:722`,
/// `:757`, role composites and mappings, `CachedOrganization.java:57`): their order is no contract, so they are
/// compared with every array sorted.
const COLLATION_UNORDERED: [&str; 8] = [
    "/admin/realms/ord/roles?briefRepresentation=true",
    "/admin/realms/ord/clients/{{client:ord:capp}}/roles",
    "/admin/realms/ord/roles/holder/composites",
    "/admin/realms/ord/roles/holder/composites/realm",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings/realm",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings/realm/composite",
    "/admin/realms/ord/organizations/{{org:ord:Alpha}}/identity-providers",
];

/// Pages of a query the oracle runs without `ORDER BY`: compared by their item counts only.
const COLLATION_UNORDERED_PAGES: [&str; 1] =
    ["/admin/realms/ord/roles/holder/groups?first=1&max=3"];

/// The client lists of [`collation_name_lists`]: compared by their `clientId`s only, since the clients carry
/// generated secrets and scope lists in no contract order.
const COLLATION_CLIENT_IDS: [&str; 3] = [
    "/admin/realms/ord/clients",
    "/admin/realms/ord/clients?first=1&max=3",
    "/admin/realms/ord/clients?clientId=a&search=true",
];

/// The `clientId`s of a JSON array `body`, in order; any other body unchanged.
fn client_ids(body: &str) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            Value::Array(items.iter().map(|c| c["clientId"].clone()).collect()).to_string()
        }
        _ => body.to_owned(),
    }
}

/// A JSON `body` with every array sorted by its elements' text; any other body unchanged.
fn arrays_sorted(body: &str) -> String {
    fn sort(v: &mut Value) {
        match v {
            Value::Array(items) => {
                items.iter_mut().for_each(sort);
                items.sort_by_key(|x| x.to_string());
            }
            Value::Object(m) => m.values_mut().for_each(sort),
            _ => {}
        }
    }
    match serde_json::from_str::<Value>(body) {
        Ok(mut v) => {
            sort(&mut v);
            v.to_string()
        }
        Err(_) => body.to_owned(),
    }
}

// ---- the session rows `UserSessionProviderTest.createSessions` writes ----

/// `UserSessionProviderTest.before`'s lambda (`lambda$before$417d1c58$1`, keycloak-tests-base 26.5.3), as
/// `RunOnServerClient.run` serializes it: `user1` and `user2` added to realm `test` with their emails.
const SESSIONS_BEFORE_LAMBDA: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAHZyADBvcmcua2V5Y2xvYWsudGVzdHMubW9kZWwuVXNlclNlc3Npb25Qcm92aWRlclRlc3QAAAAAAAAAAAAAAHhwdABDb3JnL2tleWNsb2FrL3Rlc3RmcmFtZXdvcmsvcmVtb3RlL3Byb3ZpZGVycy9ydW5vbnNlcnZlci9SdW5PblNlcnZlcnQAA3J1bnQAKChMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KVZ0ADBvcmcva2V5Y2xvYWsvdGVzdHMvbW9kZWwvVXNlclNlc3Npb25Qcm92aWRlclRlc3R0ABhsYW1iZGEkYmVmb3JlJDQxN2QxYzU4JDFxAH4AC3EAfgAL";

/// `RunTestOnServer("org.keycloak.tests.model.UserSessionProviderTest", "testCreateSessions")`, as
/// `RemoteTestFrameworkExtension` serializes it.
const SESSIONS_CREATE_SESSIONS: &str = "rO0ABXNyAD1vcmcua2V5Y2xvYWsudGVzdGZyYW1ld29yay5yZW1vdGUucnVub25zZXJ2ZXIuUnVuVGVzdE9uU2VydmVyAVdhDGcctsYCAAJMAAl0ZXN0Q2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAAp0ZXN0TWV0aG9kcQB+AAF4cHQAMG9yZy5rZXljbG9hay50ZXN0cy5tb2RlbC5Vc2VyU2Vzc2lvblByb3ZpZGVyVGVzdHQAEnRlc3RDcmVhdGVTZXNzaW9ucw==";

/// The class server's JARs (`tests/fixtures/class-server/`): what `RunTestOnServer` loads the test class and its
/// imports from, as `tests/scenarios/run_on_server_classes.json` lists them.
const SESSIONS_CLASS_SERVER: [&str; 9] = [
    "keycloak-tests-base-26.5.3-tests.jar",
    "keycloak-tests-utils-26.5.3.jar",
    "keycloak-test-framework-remote-26.5.3.jar",
    "keycloak-test-framework-core-26.5.3.jar",
    "keycloak-admin-client-tests-26.5.3.jar",
    "opentest4j-1.3.0.jar",
    "junit-jupiter-api-5.13.4.jar",
    "junit-platform-commons-1.13.4.jar",
    "hamcrest-2.2.jar",
];
const REMOTE_PROVIDERS_JAR: &str = "keycloak-test-framework-remote-providers-26.5.3.jar";
const SESSIONS_GOLDEN: &str = "tests/oracle/create_sessions_offline_rows.golden.json";

/// The remote-providers directory on the stand (`KEYCLOAK_RS_ORACLE_KC_PROVIDERS_REMOTE`: ojdbc17, orai18n and
/// `REMOTE_PROVIDERS_JAR`), the oracle's `providers/` for the sessions flow.
fn remote_providers() -> Option<String> {
    std::env::var("KEYCLOAK_RS_ORACLE_KC_PROVIDERS_REMOTE").ok()
}

/// A fresh directory holding exactly the class server's JARs (from this checkout's `tests/fixtures/class-server/`; the suite
/// runs on the stand), which the class server container mounts.
fn class_server_dir() -> String {
    let dir = std::env::temp_dir().join("kc1386-class-jars");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for jar in SESSIONS_CLASS_SERVER {
        std::fs::copy(
            manifest_dir().join("tests/fixtures/class-server").join(jar),
            dir.join(jar),
        )
        .unwrap();
    }
    dir.display().to_string()
}

/// Realm `test`'s `OFFLINE_USER_SESSION` and `OFFLINE_CLIENT_SESSION` rows with their foreign keys resolved: each
/// row's columns as stored, plus the username and `clientId` the ids name.
fn create_sessions_raw_rows(db: &Db) -> Value {
    let realm = db.texts("SELECT ID FROM REALM WHERE NAME = 'test'")[0].clone();
    let lookup = |table: &str, id_column: &str, name_column: &str| -> BTreeMap<String, String> {
        db.rows(table)
            .into_iter()
            .map(|r| {
                (
                    r[id_column].as_str().unwrap_or_default().to_owned(),
                    r[name_column].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    let users = lookup("USER_ENTITY", "id", "username");
    let clients = lookup("CLIENT", "id", "client_id");
    let user_sessions: Vec<Value> = db
        .rows("OFFLINE_USER_SESSION")
        .into_iter()
        .filter(|r| r["realm_id"].as_str() == Some(realm.as_str()))
        .collect();
    let ids: Vec<String> = user_sessions
        .iter()
        .map(|r| r["user_session_id"].as_str().unwrap_or_default().to_owned())
        .collect();
    json!({
        "user_sessions": user_sessions.iter().map(|r| json!({
            "row": r,
            "username": users.get(r["user_id"].as_str().unwrap_or_default()),
        })).collect::<Vec<_>>(),
        "client_sessions": db.rows("OFFLINE_CLIENT_SESSION").into_iter()
            .filter(|r| ids.iter().any(|i| r["user_session_id"].as_str() == Some(i.as_str())))
            .map(|r| json!({ "clientId": clients.get(r["client_id"].as_str().unwrap_or_default()), "row": r }))
            .collect::<Vec<_>>(),
    })
}
/// Keys of a session's `DATA` whose values are times: masked to `<time>` (the run's clock), kept when absent.
const SESSION_DATA_TIMES: [&str; 5] = [
    "started",
    "timestamp",
    "lastSessionRefresh",
    "startedAt",
    "userSessionStartedAt",
];

/// `DATA` parsed, string values with UUIDs masked, and the time-valued keys (top level and notes) masked.
fn masked_data(data: &Value) -> Value {
    let mut parsed: Value = match data.as_str() {
        Some(text) => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(uuid_masked(text)))
        }
        None => data.clone(),
    };
    fn walk(v: &mut Value) {
        match v {
            Value::String(s) => *s = uuid_masked(s),
            Value::Array(items) => items.iter_mut().for_each(walk),
            Value::Object(map) => {
                for (k, x) in map.iter_mut() {
                    if SESSION_DATA_TIMES.contains(&k.as_str()) && !x.is_null() {
                        *x = Value::String("<time>".into());
                    } else {
                        walk(x);
                    }
                }
            }
            _ => {}
        }
    }
    walk(&mut parsed);
    parsed
}

/// The rows as the golden keeps them: each user session named by its `ipAddress` (unique in `createSessions`), user
/// and client ids by username and `clientId`, the realm by name, times and `VERSION` masked, `DATA` parsed and
/// masked; sorted by those names.
fn create_sessions_rows(db: &Db) -> Value {
    let raw = create_sessions_raw_rows(db);
    let mut labels = BTreeMap::new();
    let mut user_sessions = Vec::new();
    for entry in raw["user_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let data = masked_data(&row["data"]);
        let label = format!("session:{}", data["ipAddress"].as_str().unwrap_or("?"));
        labels.insert(
            row["user_session_id"].as_str().unwrap().to_owned(),
            label.clone(),
        );
        let r = row.as_object_mut().unwrap();
        r.insert("user_session_id".into(), Value::String(label));
        r.insert(
            "user_id".into(),
            Value::String(format!(
                "user:{}",
                entry["username"].as_str().unwrap_or("?")
            )),
        );
        r.insert("realm_id".into(), Value::String("realm:test".into()));
        r.insert("data".into(), data);
        for k in ["created_on", "last_session_refresh", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        user_sessions.push(row);
    }
    let mut client_sessions = Vec::new();
    for entry in raw["client_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let r = row.as_object_mut().unwrap();
        let id = r["user_session_id"].as_str().unwrap().to_owned();
        r.insert(
            "user_session_id".into(),
            Value::String(labels.get(&id).cloned().unwrap_or(id)),
        );
        let client = format!("client:{}", entry["clientId"].as_str().unwrap_or("?"));
        // The `clientId` note names the client's internal id: shown as the client it names when it is the row's own.
        let raw_client = r["client_id"].clone();
        let mut data: Value = r["data"]
            .as_str()
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or(Value::Null);
        if data["notes"]["clientId"] == raw_client {
            data["notes"]["clientId"] = Value::String(client.clone());
        }
        let data = masked_data(&if data.is_null() {
            r["data"].clone()
        } else {
            data
        });
        r.insert("client_id".into(), Value::String(client));
        r.insert("data".into(), data);
        for k in ["timestamp", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        client_sessions.push(row);
    }
    let key = |v: &Value| format!("{}|{}", v["user_session_id"], v["client_id"]);
    user_sessions.sort_by_key(key);
    client_sessions.sort_by_key(key);
    json!({ "offline_user_session": user_sessions, "offline_client_session": client_sessions })
}

fn create_realm_with(port: u16, token: &str, body: &str) -> (u16, String) {
    http(
        port,
        "POST",
        "/admin/realms",
        &[
            ("Authorization".into(), format!("Bearer {token}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(body),
    )
}

/// The oracle with the remote providers (`testing-run-on-server`) and the class server beside it, as upstream's framework
/// starts it (working directory `/opt/keycloak/bin`); `during` gets the oracle's HTTP port.
fn run_remote_oracle(db: &Db, providers: &str, during: &mut dyn FnMut(u16)) {
    let _classes = ClassServer::start(&class_server_dir());
    oracle_full(db, &[], providers, Some("/opt/keycloak/bin"), during)
}

/// `KEYCLOAK_RS_ORACLE_RECORD=1`: the oracle on Oracle runs `UserSessionProviderTest.testCreateSessions`
/// itself (remote providers, class server); the rows it persists for realm `test` become the Oracle golden.
#[test]
fn record_create_sessions_offline_rows_golden() {
    let Some(target) = enabled() else { return };
    let Some(providers) = remote_providers() else {
        eprintln!("skipped: set KEYCLOAK_RS_ORACLE_KC_PROVIDERS_REMOTE");
        return;
    };
    if std::env::var_os("KEYCLOAK_RS_ORACLE_RECORD").is_none() {
        return;
    }
    let db = Db::new(target);
    let mut rows = None;
    run_remote_oracle(&db, &providers, &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&db));
    });
    let rows = rows.expect("recorded");
    let golden = json!({
        "recorded": "Keycloak 26.5.3 on Oracle Database Free 23ai with keycloak-test-framework-remote-providers 26.5.3 and a class server: realm test's OFFLINE_USER_SESSION / OFFLINE_CLIENT_SESSION rows after UserSessionProviderTest's @BeforeEach and testCreateSessions (tests/oracle/swaps_1386.rs record_create_sessions_offline_rows_golden)",
        "rows": rows,
    });
    let path = manifest_dir().join(SESSIONS_GOLDEN);
    std::fs::write(path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
}

/// keyclaw with the same provider JAR runs the same flow on Oracle; its rows for realm `test` equal the Oracle golden,
/// `DATA` compared as JSON (key order is not contract).
#[test]
fn create_sessions_offline_rows_equal_the_golden() {
    let Some(target) = enabled() else { return };
    let path = manifest_dir().join(SESSIONS_GOLDEN);
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("skipped: no golden {SESSIONS_GOLDEN} (record it first)");
        return;
    };
    let golden: Value = serde_json::from_str(&text).unwrap();
    let jar = std::fs::read(
        manifest_dir()
            .join("tests/fixtures/providers")
            .join(REMOTE_PROVIDERS_JAR),
    )
    .unwrap();
    let file = format!("providers/{REMOTE_PROVIDERS_JAR}");
    let db = Db::schema_only(target);
    let mut rows = None;
    rs_with_files(&db, &ADMIN, &[(&file, &jar)], &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&db));
    });
    let rows = rows.expect("rows read");
    assert!(
        rows == golden["rows"],
        "keyclaw:\n{}\ngolden:\n{}",
        serde_json::to_string_pretty(&rows).unwrap(),
        serde_json::to_string_pretty(&golden["rows"]).unwrap()
    );
}

#[test]
fn swap_organization_group_with_organization_feature_off_equals_the_oracles() {
    let Some(target) = enabled() else { return };
    const OFF: &str = "--features-disabled=organization";
    let (odb, rdb) = (Db::new(target), Db::schema_only(target));
    let mut setup = None;
    oracle(&odb, &mut |p| {
        setup = Some(lifecycle(&odb, p, &ORG_GROUP_FEATURE_OFF_SETUP).0)
    });
    let oracle_setup = setup.take().unwrap();
    let mut oracle_side = None;
    oracle_with(&odb, &[OFF], &mut |p| {
        oracle_side = Some(lifecycle_answers(&odb, p, &ORG_GROUP_FEATURE_OFF))
    });
    rs(&rdb, &ADMIN, &mut |p| {
        setup = Some(lifecycle(&rdb, p, &ORG_GROUP_FEATURE_OFF_SETUP).0)
    });
    let rs_setup = setup.take().unwrap();
    assert_eq!(rs_setup, oracle_setup, "setup statuses");
    assert_eq!(oracle_setup, [201, 201, 201, 201, 201], "setup statuses");
    let mut rs_side = None;
    rs_full(&rdb, &ADMIN, &[OFF], &[], &mut |p| {
        rs_side = Some(lifecycle_answers(&rdb, p, &ORG_GROUP_FEATURE_OFF))
    });
    let (oracle_statuses, oracle_added, oracle_removed, oracle_answers) = oracle_side.unwrap();
    let (rs_statuses, rs_added, rs_removed, rs_answers) = rs_side.unwrap();
    let mut diffs = Vec::new();
    for (i, ((step, o), r)) in ORG_GROUP_FEATURE_OFF
        .iter()
        .zip(&oracle_answers)
        .zip(&rs_answers)
        .enumerate()
    {
        let (o, r) = (
            (oracle_statuses[i], answer_masked(o)),
            (rs_statuses[i], answer_masked(r)),
        );
        if o != r {
            diffs.push(format!(
                "{} {}: oracle {o:?}, keyclaw {r:?}",
                step.0, step.1
            ));
        }
    }
    diffs.extend(differences(
        (oracle_added, oracle_removed),
        (rs_added, rs_removed),
    ));
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

#[test]
fn swap_client_keystores_parse_equal_to_the_oracles() {
    let Some(target) = enabled() else { return };
    let (odb, rdb) = (Db::new(target), Db::schema_only(target));
    let mut oracle_side = None;
    oracle(&odb, &mut |p| oracle_side = Some(keystore_round_trips(p)));
    let mut rs_side = None;
    rs(&rdb, &ADMIN, &mut |p| {
        rs_side = Some(keystore_round_trips(p))
    });
    let (oracle_side, rs_side) = (oracle_side.unwrap(), rs_side.unwrap());
    let diffs: Vec<String> = oracle_side
        .iter()
        .zip(rs_side.iter())
        .filter(|(o, r)| o != r)
        .map(|(o, r)| format!("oracle:  {o}\nkeyclaw: {r}"))
        .collect();
    assert_eq!(oracle_side.len(), rs_side.len());
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// On Oracle: users, organizations and members in the database's sort order (`NLS_SORT`, `NLS_COMP` of the
/// stand's database, printed), `first`/`max` pages included; keyclaw answers the same.
#[test]
fn swap_lists_in_the_database_collation_equal_the_oracles() {
    let Some(target) = enabled() else { return };
    let owned = collation_lifecycle();
    let steps: Vec<Step> = owned
        .iter()
        .map(|(m, p, b)| {
            (
                *m,
                &*Box::leak(p.clone().into_boxed_str()),
                &*Box::leak(b.clone().into_boxed_str()),
            )
        })
        .collect();
    let (odb, rdb) = (Db::new(target), Db::schema_only(target));
    eprintln!(
        "NLS: {:?}",
        odb.texts("SELECT parameter || '=' || value FROM nls_database_parameters WHERE parameter IN ('NLS_SORT','NLS_COMP','NLS_CHARACTERSET','NLS_NCHAR_CHARACTERSET')")
    );
    let mut oracle_side = None;
    oracle(&odb, &mut |p| {
        oracle_side = Some(lifecycle_answers(&odb, p, &steps))
    });
    let mut rs_side = None;
    rs(&rdb, &ADMIN, &mut |p| {
        rs_side = Some(lifecycle_answers(&rdb, p, &steps))
    });
    let (oracle_statuses, _, _, oracle_answers) = oracle_side.unwrap();
    let (rs_statuses, _, _, rs_answers) = rs_side.unwrap();
    let mut diffs = Vec::new();
    for (i, ((step, o), r)) in steps
        .iter()
        .zip(&oracle_answers)
        .zip(&rs_answers)
        .enumerate()
    {
        let (mut o, mut r) = (answer_masked(o), answer_masked(r));
        if COLLATION_UNORDERED.contains(&step.1) {
            (o, r) = (arrays_sorted(&o), arrays_sorted(&r));
        }
        if COLLATION_CLIENT_IDS.contains(&step.1) {
            (o, r) = (client_ids(&o), client_ids(&r));
        }
        // `groupsInRole` has no `ORDER BY` (`GroupRoleMappingEntity.java:38`): which groups a page holds follows the
        // database's physical (here: primary key index, so id) order, and the ids differ between the two starts.
        if COLLATION_UNORDERED_PAGES.contains(&step.1) {
            let count = |b: &str| {
                serde_json::from_str::<Value>(b).map(|v| v.as_array().map_or(0, Vec::len))
            };
            (o, r) = (
                format!("{:?} items", count(&o)),
                format!("{:?} items", count(&r)),
            );
        }
        // The `ui-ext` client role lists must hold roles on the oracle, or their comparison proves nothing.
        if step.1.contains("/ui-ext/available-roles/") {
            assert_eq!(oracle_statuses[i], 200, "{}: {o}", step.1);
            assert!(o.starts_with("[{"), "{}: {o}", step.1);
        }
        let (o, r) = ((oracle_statuses[i], o), (rs_statuses[i], r));
        if o != r {
            diffs.push(format!(
                "{} {}: oracle {o:?}, keyclaw {r:?}",
                step.0, step.1
            ));
        }
    }
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}
