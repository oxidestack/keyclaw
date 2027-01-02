//! A server of its own and a small browser for the login flow tests: pages are fetched, their forms posted and their
//! redirects followed with a cookie jar, so a test reads as the steps a person takes.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::common::{self, BoundPorts};

/// A `start-dev` server on free ports, stopped and its home removed when the test ends.
pub struct Server {
    pub port: u16,
    home: PathBuf,
    token: String,
    _child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self._child.start_kill();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

impl Server {
    pub async fn start(name: &str) -> Server {
        let home =
            std::env::temp_dir().join(format!("keyclaw-login-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join("conf")).unwrap();
        common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
        let ports_file = BoundPorts::file(&home);
        let _ = std::fs::remove_file(&ports_file);
        let mut cmd = Command::new(home.join("bin/kc.sh"));
        cmd.arg("start-dev")
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .env("KEYCLOAK_RS_BIND_PORTS", common::BIND_EPHEMERAL)
            .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let mut child =
            common::keyclaw_home::spawn_retrying_tokio(&mut cmd).expect("spawn keyclaw");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        tokio::time::timeout(Duration::from_secs(180), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.contains(" started in ") {
                    return;
                }
            }
            panic!("keyclaw for {name} ended before its started line");
        })
        .await
        .expect("keyclaw prints its started line");
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        let port = BoundPorts::read(&ports_file)
            .expect("keyclaw reports its ports")
            .http;
        let _ = std::fs::remove_file(&ports_file);
        let mut server = Server {
            port,
            home,
            token: String::new(),
            _child: child,
        };
        let login = common::send(
            port,
            &json!({
                "method": "POST",
                "path": "/realms/master/protocol/openid-connect/token",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "grant_type=password&client_id=admin-cli&username=admin&password=admin",
            }),
        )
        .await;
        let login: Value = serde_json::from_str(login["body"].as_str().unwrap()).unwrap();
        server.token = login["access_token"].as_str().unwrap().to_owned();
        server
    }

    pub fn url(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    async fn admin(&self, method: &str, path: &str, body: Option<&Value>) -> Value {
        let mut step = json!({
            "method": method,
            "path": format!("/admin/realms{path}"),
            "headers": {"Authorization": format!("Bearer {}", self.token), "Content-Type": "application/json"},
        });
        if let Some(body) = body {
            step["body"] = json!(body.to_string());
        }
        let answer = common::send(self.port, &step).await;
        let status = answer["status"].as_u64().unwrap_or(0);
        assert!((200..300).contains(&status), "{method} {path}: {answer}");
        serde_json::from_str(answer["body"].as_str().unwrap_or("")).unwrap_or(Value::Null)
    }

    pub async fn create_realm(&self, realm: &Value) {
        self.admin("POST", "", Some(realm)).await;
    }

    pub async fn update_realm(&self, realm: &str, change: &Value) {
        self.admin("PUT", &format!("/{realm}"), Some(change)).await;
    }

    pub async fn get(&self, path: &str) -> Value {
        self.admin("GET", path, None).await
    }

    /// The realm's events of one type, newest first.
    pub async fn events(&self, realm: &str, kind: &str) -> Vec<Value> {
        let events = self.get(&format!("/{realm}/events?type={kind}")).await;
        events.as_array().cloned().unwrap_or_default()
    }

    pub async fn user(&self, realm: &str, username: &str) -> Value {
        self.get(&format!("/{realm}/users?username={username}&exact=true"))
            .await[0]
            .clone()
    }
}

/// One answer, and the address it came from.
#[derive(Clone, Debug)]
pub struct Page {
    pub path: String,
    pub status: u64,
    pub location: Option<String>,
    pub body: String,
}

/// The first capture group of `pattern` in `text`.
fn find(text: &str, pattern: &str) -> Option<String> {
    regex::Regex::new(pattern)
        .unwrap()
        .captures(text)
        .map(|c| c[1].replace("&amp;", "&"))
}

impl Page {
    /// The address the page's form posts to.
    pub fn action(&self) -> String {
        local(
            &find(&self.body, r#"(?s)<form[^>]*\saction="([^"]+)""#)
                .unwrap_or_else(|| panic!("no form: {self:#?}")),
        )
    }

    /// The address of the first link whose path ends with `to`.
    pub fn link(&self, to: &str) -> String {
        local(
            &find(&self.body, &format!(r#"href="([^"]*{to}[^"]*)""#))
                .unwrap_or_else(|| panic!("no {to}: {self:#?}")),
        )
    }

    /// A query parameter of the form's address.
    pub fn parameter(&self, name: &str) -> String {
        find(&self.action(), &format!("[?&]{name}=([^&]+)"))
            .unwrap_or_else(|| panic!("no {name}: {self:#?}"))
    }

    /// The `data-page-id` of the login theme's body element.
    pub fn id(&self) -> String {
        find(&self.body, r#"data-page-id="([^"]+)""#).unwrap_or_default()
    }

    #[track_caller]
    pub fn is(&self, status: u64, id: &str) -> &Self {
        assert_eq!((self.status, self.id().as_str()), (status, id), "{self:#?}");
        self
    }

    #[track_caller]
    pub fn says(&self, text: &str) -> &Self {
        assert!(self.body.contains(text), "{text:?} is missing: {self:#?}");
        self
    }

    /// The authorization code of a login that went back to the application.
    #[track_caller]
    pub fn code(&self) -> String {
        self.location
            .as_deref()
            .filter(|l| l.starts_with(CALLBACK))
            .and_then(|l| find(l, "[?&]code=([^&]+)"))
            .unwrap_or_else(|| panic!("not logged in: {self:#?}"))
    }
}

pub const CALLBACK: &str = "http://app.example/callback";

/// The path and query of an address of the server.
fn local(url: &str) -> String {
    match url.strip_prefix("http://") {
        Some(rest) => rest[rest.find('/').unwrap()..].to_owned(),
        None => url.to_owned(),
    }
}

/// A browser: its cookies with the path each was set for.
pub struct Browser<'a> {
    server: &'a Server,
    cookies: Vec<(String, String, String)>,
    /// The name and password of an `Authorization: Basic` header on every request.
    pub basic: Option<(&'static str, &'static str)>,
}

impl<'a> Browser<'a> {
    pub fn new(server: &'a Server) -> Self {
        Browser {
            server,
            cookies: Vec::new(),
            basic: None,
        }
    }

    pub fn forget_cookies(&mut self) {
        self.cookies.clear();
    }

    pub fn cookie(&self, name: &str) -> (String, String, String) {
        self.cookies
            .iter()
            .find(|(_, n, _)| n == name)
            .unwrap_or_else(|| panic!("no cookie {name}"))
            .clone()
    }

    pub fn set_cookie(&mut self, cookie: (String, String, String)) {
        self.cookies
            .retain(|(p, n, _)| (p, n) != (&cookie.0, &cookie.1));
        if !cookie.2.is_empty() {
            self.cookies.push(cookie);
        }
    }

    pub fn drop_cookie(&mut self, name: &str) {
        self.cookies.retain(|(_, n, _)| n != name);
    }

    /// One request without following a redirect.
    pub async fn send(&mut self, method: &str, path: &str, form: &[(&str, &str)]) -> Page {
        let cookies = self
            .cookies
            .iter()
            .filter(|(p, _, _)| path.starts_with(p.as_str()))
            .map(|(_, n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut step = json!({"method": method, "path": path, "headers": {}});
        if !cookies.is_empty() {
            step["headers"]["Cookie"] = json!(cookies);
        }
        if let Some((name, password)) = self.basic {
            use base64::Engine;
            let value =
                base64::engine::general_purpose::STANDARD.encode(format!("{name}:{password}"));
            step["headers"]["Authorization"] = json!(format!("Basic {value}"));
        }
        if method == "POST" {
            step["headers"]["Content-Type"] = json!("application/x-www-form-urlencoded");
            let body = form
                .iter()
                .map(|(k, v)| format!("{k}={}", common::capture::form_encode(v)))
                .collect::<Vec<_>>();
            step["body"] = json!(body.join("&"));
        }
        let answer = common::send(self.server.port, &step).await;
        let mut location = None;
        for header in answer["headers"].as_array().unwrap_or(&Vec::new()) {
            let value = header[1].as_str().unwrap();
            match header[0].as_str().unwrap().to_ascii_lowercase().as_str() {
                "location" => location = Some(value.to_owned()),
                "set-cookie" => {
                    let (name, rest) = value.split_once('=').unwrap();
                    let (content, attributes) = rest.split_once(';').unwrap_or((rest, ""));
                    let path = find(attributes, "(?i)path=([^;]+)").unwrap_or_else(|| "/".into());
                    let content = if attributes.contains("Max-Age=0") {
                        ""
                    } else {
                        content
                    };
                    self.set_cookie((path, name.to_owned(), content.to_owned()));
                }
                _ => {}
            }
        }
        Page {
            path: path.to_owned(),
            status: answer["status"]
                .as_u64()
                .unwrap_or_else(|| panic!("{path}: {answer}")),
            location,
            body: answer["body"].as_str().unwrap_or("").to_owned(),
        }
    }

    /// Follows the page's redirects as long as they stay on the server.
    pub async fn follow(&mut self, mut page: Page) -> Page {
        while let Some(to) = page
            .location
            .as_deref()
            .filter(|l| l.starts_with(&self.server.url()))
        {
            page = self.send("GET", &local(to), &[]).await;
        }
        page
    }

    pub async fn open(&mut self, path: &str) -> Page {
        let page = self.send("GET", path, &[]).await;
        self.follow(page).await
    }

    /// Posts the page's form.
    pub async fn submit(&mut self, page: &Page, form: &[(&str, &str)]) -> Page {
        let answer = self.send("POST", &page.action(), form).await;
        self.follow(answer).await
    }

    /// Opens the login of the realm's client `app`; `more` is appended to the query.
    pub async fn login(&mut self, realm: &str, more: &str) -> Page {
        let callback = common::capture::form_encode(CALLBACK);
        self.open(&format!(
            "/realms/{realm}/protocol/openid-connect/auth?response_type=code&client_id=app&redirect_uri={callback}&state=s{more}"
        ))
        .await
    }

    /// The `preferred_username` of the tokens the code is good for.
    pub async fn username(&mut self, realm: &str, page: &Page) -> String {
        let answer = self
            .send(
                "POST",
                &format!("/realms/{realm}/protocol/openid-connect/token"),
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", "app"),
                    ("redirect_uri", CALLBACK),
                    ("code", &page.code()),
                ],
            )
            .await;
        let tokens: Value = serde_json::from_str(&answer.body).unwrap();
        let token = tokens["access_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer:#?}"));
        let payload = token.split('.').nth(1).unwrap();
        let payload = base64_url(payload);
        let claims: Value = serde_json::from_slice(&payload).unwrap();
        claims["preferred_username"].as_str().unwrap().to_owned()
    }
}

fn base64_url(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

/// The realm every test starts from: the public client `app` and the given users and settings.
pub fn realm(name: &str, users: Value, more: Value) -> Value {
    let mut realm = json!({
        "realm": name,
        "enabled": true,
        "eventsEnabled": true,
        "clients": [{"clientId": "app", "publicClient": true, "redirectUris": [CALLBACK]}],
        "users": users,
    });
    for (key, value) in more.as_object().unwrap() {
        realm[key] = value.clone();
    }
    realm
}

/// A user whose password is `<name>-password`.
pub fn user(name: &str) -> Value {
    json!({
        "username": name,
        "enabled": true,
        "email": format!("{name}@example.org"),
        "emailVerified": true,
        "firstName": name,
        "lastName": "User",
        "credentials": [{"type": "password", "value": format!("{name}-password")}],
    })
}

/// A flow of `(requirement, authenticator)`; a name that starts with `flow:` is a sub-flow.
pub fn flow(alias: &str, top: bool, executions: &[(&str, &str)]) -> Value {
    let executions = executions
        .iter()
        .enumerate()
        .map(|(i, (requirement, name))| {
            let mut e = json!({"requirement": requirement, "priority": (i + 1) * 10, "userSetupAllowed": false});
            match name.strip_prefix("flow:") {
                Some(alias) => {
                    e["flowAlias"] = json!(alias);
                    e["authenticatorFlow"] = json!(true);
                }
                None => {
                    e["authenticator"] = json!(name);
                    e["authenticatorFlow"] = json!(false);
                }
            }
            e
        })
        .collect::<Vec<_>>();
    json!({"alias": alias, "description": "", "providerId": "basic-flow", "topLevel": top, "builtIn": false,
           "authenticationExecutions": executions})
}
