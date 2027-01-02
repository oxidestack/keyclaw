//! What a user-managed permission can reach, where keyclaw answers other than Keycloak 26.5.3 does
//! (`docs/divergences.md`), and the checks no recorded scenario can hold for that reason.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

#[allow(dead_code)]
mod common;

const TOKEN: &str = "/realms/u/protocol/openid-connect/token";
const UMA: &str = "/realms/u/authz/protection/uma-policy";

/// A keyclaw with the realm of the `authz_protection_uma_policy` scenario.
struct Server {
    port: u16,
    home: PathBuf,
    child: Child,
    admin: String,
    /// The admin API of the resource server `rs`.
    authz: String,
    /// The resource server's own token.
    pat: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("no text: {v}")).into()
}

async fn send(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<(&str, String)>,
) -> (u16, Value) {
    let mut step = json!({ "method": method, "path": path, "headers": {} });
    if let Some(token) = token {
        step["headers"]["Authorization"] = json!(format!("Bearer {token}"));
    }
    if let Some((content_type, body)) = body {
        step["headers"]["Content-Type"] = json!(content_type);
        step["body"] = json!(body);
    }
    let answer = common::send(port, &step).await;
    let status = answer["status"]
        .as_u64()
        .unwrap_or_else(|| panic!("no answer to {method} {path}: {answer}"));
    let body = answer["body"].as_str().unwrap_or_default();
    let body = serde_json::from_str(body).unwrap_or_else(|_| json!(body));
    (u16::try_from(status).unwrap(), body)
}

async fn login(port: u16, path: &str, form: &str) -> String {
    let form = Some(("application/x-www-form-urlencoded", form.to_owned()));
    let (status, body) = send(port, "POST", path, None, form).await;
    assert_eq!(status, 200, "{body}");
    text(&body["access_token"])
}

impl Server {
    async fn start(name: &str) -> Self {
        let home =
            std::env::temp_dir().join(format!("keyclaw-uma-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join("conf")).unwrap();
        common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
        let ports_file = home.join("ports");
        let mut command = Command::new(home.join("bin/kc.sh"));
        command
            .arg("start-dev")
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
        tokio::time::timeout(Duration::from_secs(300), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.contains(" started in ") {
                    return;
                }
            }
            panic!("keyclaw ended before its started line");
        })
        .await
        .expect("keyclaw starts");
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        let port = common::BoundPorts::read(&ports_file).expect("ports").http;
        let mut server = Server {
            port,
            home,
            child,
            admin: String::new(),
            authz: String::new(),
            pat: String::new(),
        };
        server.admin = login(
            port,
            "/realms/master/protocol/openid-connect/token",
            "grant_type=password&client_id=admin-cli&username=admin&password=admin",
        )
        .await;
        let scenario: Value =
            serde_json::from_str(include_str!("scenarios/authz_protection_uma_policy.json"))
                .unwrap();
        let realm = text(&scenario["steps"][1]["body"]);
        let (status, body) = server
            .admin(
                "POST",
                "/admin/realms",
                Some(serde_json::from_str(&realm).unwrap()),
            )
            .await;
        assert_eq!(status, 201, "{body}");
        let (_, clients) = server
            .admin("GET", "/admin/realms/u/clients?clientId=rs", None)
            .await;
        server.authz = format!(
            "/admin/realms/u/clients/{}/authz/resource-server",
            text(&clients[0]["id"])
        );
        server.pat = login(
            port,
            TOKEN,
            "grant_type=client_credentials&client_id=rs&client_secret=s",
        )
        .await;
        server
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let body = body.map(|b| ("application/json", b.to_string()));
        send(self.port, method, path, Some(token), body).await
    }

    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, &self.admin, body).await
    }

    async fn user(&self, name: &str) -> String {
        let form =
            format!("grant_type=password&client_id=rs&client_secret=s&password=p&username={name}");
        login(self.port, TOKEN, &form).await
    }

    async fn user_id(&self, name: &str) -> String {
        let path = format!("/admin/realms/u/users?username={name}&exact=true");
        text(&self.admin("GET", &path, None).await.1[0]["id"])
    }

    /// A resource with the scope `view`: `owner`'s with owner managed access, or else the resource server's.
    async fn resource(&self, name: &str, owner: Option<&str>) -> String {
        let mut body = json!({ "name": name, "resource_scopes": ["view"] });
        if let Some(owner) = owner {
            body["owner"] = json!(owner);
            body["ownerManagedAccess"] = json!(true);
        }
        let path = "/realms/u/authz/protection/resource_set";
        let (status, body) = self.call("POST", path, &self.pat, Some(body)).await;
        assert_eq!(status, 201, "{body}");
        text(&body["_id"])
    }

    async fn permission(&self, token: &str, resource: &str, body: Value) -> String {
        let path = format!("{UMA}/{resource}");
        let (status, body) = self.call("POST", &path, token, Some(body)).await;
        assert_eq!(status, 200, "{body}");
        text(&body["id"])
    }

    /// The administrator's user policy `only-dave`, and a permission of theirs that uses it.
    async fn admins_policy(&self) -> String {
        let path = format!("{}/policy/user", self.authz);
        let body = json!({ "name": "only-dave", "users": ["dave"] });
        let (status, body) = self.admin("POST", &path, Some(body)).await;
        assert_eq!(status, 201, "{body}");
        let id = text(&body["id"]);
        let resource = self.resource("servers", None).await;
        let path = format!("{}/permission/resource", self.authz);
        let body = json!({ "name": "admins", "resources": [resource], "policies": ["only-dave"] });
        let (status, body) = self.admin("POST", &path, Some(body)).await;
        assert_eq!(status, 201, "{body}");
        id
    }

    /// The administrator's `time` policy, whose time has passed.
    async fn expired_policy(&self) -> String {
        let path = format!("{}/policy/time", self.authz);
        let body = json!({ "name": "expired", "notOnOrAfter": "2000-01-01 00:00:00" });
        let (status, body) = self.admin("POST", &path, Some(body)).await;
        assert_eq!(status, 201, "{body}");
        text(&body["id"])
    }

    /// The ids of the policies associated with `policy`.
    async fn associated(&self, policy: &str) -> Vec<String> {
        let path = format!("{}/policy/{policy}/associatedPolicies", self.authz);
        let (status, body) = self.admin("GET", &path, None).await;
        assert_eq!(status, 200, "{body}");
        let mut ids: Vec<String> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|p| text(&p["id"]))
            .collect();
        ids.sort();
        ids
    }

    /// The administrator associates exactly `policies` with the permission `policy`.
    async fn associate(&self, policy: &str, name: &str, policies: &[&str]) {
        let path = format!("{}/policy/{policy}", self.authz);
        let body = json!({ "name": name, "type": "uma", "policies": policies });
        let (status, body) = self.admin("PUT", &path, Some(body)).await;
        assert_eq!(status, 201, "{body}");
    }

    /// The user policy `policy` is there and names `user` alone.
    async fn assert_names(&self, policy: &str, user: &str) {
        let path = format!("{}/policy/user/{policy}", self.authz);
        let (status, body) = self.admin("GET", &path, None).await;
        assert_eq!(status, 200, "the policy naming {user}: {body}");
        assert_eq!(body["users"], json!([self.user_id(user).await]), "{body}");
    }

    async fn status(&self, policy: &str) -> u16 {
        let path = format!("{}/policy/{policy}", self.authz);
        self.admin("GET", &path, None).await.0
    }

    async fn granted(&self, token: &str, resource: &str) -> u16 {
        let form = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket&audience=rs\
             &response_mode=permissions&permission={resource}%23view"
        );
        let form = Some(("application/x-www-form-urlencoded", form));
        send(self.port, "POST", TOKEN, Some(token), form).await.0
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_users_permission_names_no_policies() {
    let server = Server::start("named").await;
    let only_dave = server.admins_policy().await;
    let alice = server.user("alice").await;
    let mine = server.resource("mine", Some("alice")).await;
    let refused = json!({
        "error": "invalid_request",
        "error_description": "Policies cannot be set on a user-managed permission",
    });
    for policies in [
        json!(["only-dave"]),
        json!([only_dave]),
        json!(["absent"]),
        json!([]),
    ] {
        let path = format!("{UMA}/{mine}");
        let body = json!({ "name": "named", "policies": policies });
        let answer = server.call("POST", &path, &alice, Some(body)).await;
        assert_eq!(answer, (400, refused.clone()), "create with {policies}");
    }
    let id = server
        .permission(
            &alice,
            &mine,
            json!({ "name": "plain", "users": ["carol"] }),
        )
        .await;
    let path = format!("{UMA}/{id}");
    for policies in [json!(["only-dave"]), json!([])] {
        let body = json!({ "name": "plain", "users": ["carol"], "policies": policies });
        let answer = server.call("PUT", &path, &alice, Some(body)).await;
        assert_eq!(answer, (400, refused.clone()), "update with {policies}");
    }
    server.assert_names(&only_dave, "dave").await;
    assert_eq!(server.associated(&id).await.len(), 1);
    // The resource of the permission cannot be taken from it.
    let body = json!({ "name": "plain", "users": ["carol"], "resources": [] });
    let (status, body) = server.call("PUT", &path, &alice, Some(body)).await;
    assert_eq!(
        (status, &body["error_description"]),
        (400, &json!("Uma permission resource cannot be changed")),
        "{body}"
    );
    assert_eq!(server.call("GET", &path, &alice, None).await.0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permissions_update_and_delete_change_only_its_own_policies() {
    let server = Server::start("own").await;
    let only_dave = server.admins_policy().await;
    let alice = server.user("alice").await;
    let bob = server.user("bob").await;
    let bobs = server.resource("bobs", Some("bob")).await;
    let first = server.resource("first", Some("alice")).await;
    let second = server.resource("second", Some("alice")).await;
    let to = |user: &str| json!({ "name": "p", "users": [user] });

    // One of the administrator's that no permission uses.
    let path = format!("{}/policy/user", server.authz);
    let body = json!({ "name": "spare", "users": ["dave"] });
    let (status, body) = server.admin("POST", &path, Some(body)).await;
    assert_eq!(status, 201, "{body}");
    let spare = text(&body["id"]);

    let expired = server.expired_policy().await;

    // Another owner's policy, the administrator's three, one that another permission of the same owner uses, and that
    // permission itself.
    let theirs = server
        .permission(&bob, &bobs, json!({ "name": "bob", "users": ["dave"] }))
        .await;
    let bobs_child = server.associated(&theirs).await.remove(0);
    let other = server
        .permission(&alice, &second, json!({ "name": "q", "users": ["carol"] }))
        .await;
    let shared = server.associated(&other).await.remove(0);
    let others = [&only_dave, &spare, &bobs_child, &shared, &other, &expired].map(String::as_str);
    let untouched = async || {
        server.assert_names(&only_dave, "dave").await;
        server.assert_names(&spare, "dave").await;
        server.assert_names(&bobs_child, "dave").await;
        server.assert_names(&shared, "carol").await;
        assert_eq!(server.status(&expired).await, 200);
        assert_eq!(server.associated(&theirs).await, [bobs_child.clone()]);
        assert_eq!(server.associated(&other).await, [shared.clone()]);
    };
    // A permission of alice's, with the others associated by the administrator.
    let linked = async || {
        let id = server.permission(&alice, &first, to("carol")).await;
        let own = server.associated(&id).await.remove(0);
        let mut policies = others.to_vec();
        policies.push(&own);
        server.associate(&id, "p", &policies).await;
        assert_eq!(server.associated(&id).await.len(), others.len() + 1);
        (id, own)
    };

    let (id, own) = linked().await;
    let path = format!("{UMA}/{id}");
    let (status, body) = server.call("PUT", &path, &alice, Some(to("bob"))).await;
    assert_eq!(status, 201, "{body}");
    untouched().await;
    // The types a representation cannot set stay linked.
    let mut kept = [own.clone(), other.clone(), expired.clone()];
    kept.sort();
    assert_eq!(server.associated(&id).await, kept);
    server.assert_names(&own, "bob").await;
    let (status, body) = server.call("DELETE", &path, &alice, None).await;
    assert_eq!(status, 204, "{body}");

    // An update that empties every set removes the permission's own policy, and with it the permission.
    let (id, own) = linked().await;
    let path = format!("{UMA}/{id}");
    let (status, body) = server
        .call("PUT", &path, &alice, Some(json!({ "name": "p" })))
        .await;
    assert_eq!(status, 201, "{body}");
    untouched().await;
    assert_eq!(
        (server.status(&own).await, server.status(&id).await),
        (404, 404)
    );

    let (id, own) = linked().await;
    let (status, body) = server
        .call("DELETE", &format!("{UMA}/{id}"), &alice, None)
        .await;
    assert_eq!(status, 204, "{body}");
    untouched().await;
    assert_eq!(server.status(&own).await, 404);

    // The admin API's delete of the same.
    let (id, own) = linked().await;
    let path = format!("{}/policy/{id}", server.authz);
    let (status, body) = server.admin("DELETE", &path, None).await;
    assert_eq!(status, 204, "{body}");
    untouched().await;
    assert_eq!(server.status(&own).await, 404);

    // The revoked grant of a permission ticket deletes the permission the ticket made.
    let tickets = "/realms/u/authz/protection/permission/ticket";
    let body = json!({
        "resource": first, "scopeName": "view", "requesterName": "carol", "granted": true,
    });
    let (status, ticket) = server.call("POST", tickets, &alice, Some(body)).await;
    assert_eq!(status, 200, "{ticket}");
    let (_, found) = server.call("GET", UMA, &alice, None).await;
    let granted = found
        .as_array()
        .unwrap()
        .iter()
        .map(|p| text(&p["id"]))
        .find(|p| *p != other)
        .unwrap_or_else(|| panic!("no permission for the ticket: {found}"));
    let mut policies = server.associated(&granted).await;
    policies.extend([only_dave.clone(), expired.clone()]);
    let name = text(
        &server
            .admin("GET", &format!("{}/policy/{granted}", server.authz), None)
            .await
            .1["name"],
    );
    let policies: Vec<&str> = policies.iter().map(String::as_str).collect();
    server.associate(&granted, &name, &policies).await;
    let path = format!("{tickets}/{}", text(&ticket["id"]));
    let (status, body) = server.call("DELETE", &path, &alice, None).await;
    assert_eq!(status, 204, "{body}");
    untouched().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permission_left_without_a_policy_of_its_own_by_an_update_is_removed() {
    let server = Server::start("left").await;
    let only_dave = server.admins_policy().await;
    let expired = server.expired_policy().await;
    let alice = server.user("alice").await;
    let dave = server.user("dave").await;
    let mine = server.resource("mine", Some("alice")).await;
    // An update that empties the list, and one that only unlinks the policy the administrator put in place of the
    // permission's own.
    for (own_stays, sent) in [
        (true, json!({ "name": "p" })),
        (false, json!({ "name": "p", "description": "d" })),
    ] {
        let id = server
            .permission(&alice, &mine, json!({ "name": "p", "users": ["dave"] }))
            .await;
        let first = if own_stays {
            server.associated(&id).await.remove(0)
        } else {
            only_dave.clone()
        };
        server.associate(&id, "p", &[&first, &expired]).await;
        assert_eq!(server.granted(&dave, &mine).await, 403);
        let path = format!("{UMA}/{id}");
        let (status, body) = server.call("PUT", &path, &alice, Some(sent)).await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(server.status(&id).await, 404, "own stays: {own_stays}");
        assert_eq!(server.status(&expired).await, 200);
        server.assert_names(&only_dave, "dave").await;
        assert_eq!(server.granted(&dave, &mine).await, 403);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_users_permission_is_not_there() {
    let server = Server::start("theirs").await;
    let alice = server.user("alice").await;
    let bob = server.user("bob").await;
    let mine = server.resource("mine", Some("alice")).await;
    let id = server
        .permission(&alice, &mine, json!({ "name": "p", "users": ["carol"] }))
        .await;
    let path = format!("{UMA}/{id}");
    let absent = json!({
        "error": "invalid_request",
        "error_description": format!("Policy with [{id}] does not exist"),
    });
    for token in [&bob, &server.pat] {
        for (method, body) in [
            ("GET", None),
            ("PUT", Some(json!({ "name": "p", "users": ["bob"] }))),
            ("DELETE", None),
        ] {
            let answer = server.call(method, &path, token, body).await;
            assert_eq!(answer, (404, absent.clone()), "{method}");
        }
    }
    let (status, body) = server.call("GET", &path, &alice, None).await;
    assert_eq!((status, &body["users"]), (200, &json!(["carol"])), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owned_permission_counts_only_on_its_owners_resource() {
    let server = Server::start("counts").await;
    let alice = server.user("alice").await;
    let carol = server.user("carol").await;
    let mine = server.resource("mine", Some("alice")).await;
    let bobs = server.resource("bobs", Some("bob")).await;
    let id = server
        .permission(&alice, &mine, json!({ "name": "p", "users": ["carol"] }))
        .await;
    assert_eq!(server.granted(&carol, &mine).await, 200);
    // The administrator moves alice's permission to bob's resource.
    let path = format!("{}/policy/{id}", server.authz);
    let body = json!({ "name": "p", "type": "uma", "resources": [bobs] });
    let (status, body) = server.admin("PUT", &path, Some(body)).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(server.granted(&carol, &bobs).await, 403);
}
