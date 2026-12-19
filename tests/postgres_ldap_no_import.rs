//! A user of an `ldap` component with `importEnabled` false on PostgreSQL, against the oracle:
//! after the admin reads of scenario `ldap_no_import`, a password login and an account-API consent, Keycloak keeps
//! no `user_entity` row (nor `user_attribute` `LDAP_ID` link, credential or role mapping) for the user; the
//! `f:<component>:<LDAP username>` id is what `offline_user_session`, `event_entity`, `fed_user_consent` and its
//! `federated_user` index row store. keyclaw must leave the same rows.
//!
//! Opt-in like the swap harness (needs Docker: PostgreSQL, the oracle, upstream's embedded LDAP server):
//! `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_ldap_no_import`. With `KEYCLOAK_RS_DUMP=<dir>` the oracle's and
//! keyclaw's rows and answers are written there as `oracle.txt` and `rs.txt`.

#[path = "common/ldap.rs"]
#[allow(dead_code)]
mod ldap;
mod postgres_support;

use postgres_support::*;
use serde_json::{Value, json};

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];
const REALM_ID: &str = "dddddddd-dddd-4ddd-bddd-dddddddddddd";
const FID: &str = "f:ldap-noi:jbrown";

/// Scenario `ldap_no_import`'s realm with a consent-required client.
fn realm(ldap_url: &str) -> String {
    let mapper = |n: &str, attr: &str, ldap_attr: &str, mandatory: &str| {
        json!({"id": format!("m-{n}"), "name": n, "providerId": "user-attribute-ldap-mapper",
               "config": {"user.model.attribute": [attr], "ldap.attribute": [ldap_attr], "read.only": ["true"],
                          "always.read.value.from.ldap": ["true"], "is.mandatory.in.ldap": [mandatory]}})
    };
    json!({
        "id": REALM_ID, "realm": "noi", "enabled": true, "eventsEnabled": true,
        "components": {"org.keycloak.storage.UserStorageProvider": [{
            "id": "ldap-noi", "name": "ldap-noi", "providerId": "ldap",
            "config": {
                "enabled": ["true"], "priority": ["0"], "vendor": ["other"], "connectionUrl": [ldap_url],
                "usersDn": ["ou=People,dc=keycloak,dc=org"], "authType": ["simple"],
                "bindDn": ["uid=admin,ou=system"], "bindCredential": ["secret"],
                "usernameLDAPAttribute": ["uid"], "rdnLDAPAttribute": ["uid"], "uuidLDAPAttribute": ["uid"],
                "userObjectClasses": ["inetOrgPerson, organizationalPerson"], "searchScope": ["1"],
                "customUserSearchFilter": ["(uid=jbrown)"], "editMode": ["READ_ONLY"], "importEnabled": ["false"],
                "syncRegistrations": ["false"], "pagination": ["true"]},
            "subComponents": {"org.keycloak.storage.ldap.mappers.LDAPStorageMapper": [
                mapper("username", "username", "uid", "true"), mapper("email", "email", "mail", "false"),
                mapper("first name", "firstName", "cn", "true"), mapper("last name", "lastName", "sn", "true")]}}]},
        "users": [{"id": "u-alice", "username": "alice", "enabled": true}],
        "clients": [
            {"clientId": "pub", "publicClient": true, "directAccessGrantsEnabled": true, "redirectUris": ["*"]},
            {"clientId": "conf", "publicClient": true, "consentRequired": true, "redirectUris": ["*"]},
            // The pairwise subject hashes the f: id (scenario `ldap_no_import` masks it as a UUID).
            {"clientId": "pw", "publicClient": true, "directAccessGrantsEnabled": true,
             "redirectUris": ["http://localhost/cb"],
             "protocolMappers": [{"name": "pairwise", "protocol": "openid-connect",
                                  "protocolMapper": "oidc-sha256-pairwise-sub-mapper",
                                  "config": {"sectorIdentifierUri": "", "pairwiseSubAlgorithmSalt": "salt"}}]}],
    })
    .to_string()
}

fn token(port: u16, realm: &str, client: &str, user: &str, password: &str) -> String {
    let (status, body) = http(
        port,
        "POST",
        &format!("/realms/{realm}/protocol/openid-connect/token"),
        &[(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        Some(&format!(
            "grant_type=password&client_id={client}&username={user}&password={password}&scope=openid"
        )),
    );
    assert_eq!(status, 200, "token {realm}/{user}: {body}");
    serde_json::from_str::<Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn bearer(token: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".to_owned(), format!("Bearer {token}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
    ]
}

/// A chunked HTTP/1.1 body decoded (`postgres_support::http` returns it raw), as `tests/postgres_admin.rs` does.
fn dechunk(body: &str) -> String {
    if body.starts_with('{') || body.starts_with('[') || body.is_empty() {
        return body.to_owned();
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    out
}

/// The flow; one line per answer (`method path -> status`), the bodies left out (the scenario compares them) but for
/// the ids the user shows: userinfo `sub` (plain and pairwise) and the account API's `id`.
fn flow(port: u16, ldap_url: &str) -> Vec<String> {
    let cli = token(port, "master", "admin-cli", "admin", "admin");
    let admin = bearer(&cli);
    let mut out = Vec::new();
    let mut call = |method: &str, path: &str, headers: &[(String, String)], body: Option<&str>| {
        let (status, text) = http(port, method, path, headers, body);
        out.push(format!("{method} {path} -> {status}"));
        dechunk(&text)
    };
    let r = "/admin/realms/noi";
    call("POST", "/admin/realms", &admin, Some(&realm(ldap_url)));
    for path in [
        "/users/count",
        "/users?briefRepresentation=true",
        "/users?search=jbrown",
        &format!("/users/{FID}"),
        &format!("/users/{FID}?userProfileMetadata=true"),
        &format!("/users/{FID}/groups"),
        &format!("/users/{FID}/role-mappings"),
        &format!("/users/{FID}/credentials"),
        &format!("/users/{FID}/sessions"),
    ] {
        call("GET", &format!("{r}{path}"), &admin, None);
    }
    // `token` asserts the 200 of the password login.
    let user = token(port, "noi", "pub", "jbrown", "password");
    let info = call(
        "GET",
        "/realms/noi/protocol/openid-connect/userinfo",
        &bearer(&user),
        None,
    );
    let field = |text: &str, name: &str| {
        serde_json::from_str::<Value>(text).map_or(Value::Null, |v| v[name].clone())
    };
    let sub = field(&info, "sub");
    let pairwise = token(port, "noi", "pw", "jbrown", "password");
    let pairwise = call(
        "GET",
        "/realms/noi/protocol/openid-connect/userinfo",
        &bearer(&pairwise),
        None,
    );
    let pairwise = field(&pairwise, "sub");
    let account = call("GET", "/realms/noi/account/", &bearer(&user), None);
    let account = field(&account, "id");
    let scopes = call("GET", &format!("{r}/client-scopes"), &admin, None);
    let scopes: Value = serde_json::from_str(&scopes).unwrap();
    let profile = scopes
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "profile")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    for path in [format!("/users/{FID}/sessions"), "/users/count".to_owned()] {
        call("GET", &format!("{r}{path}"), &admin, None);
    }
    // Last, its answers marked for the consent part of [`render`].
    let consent = json!({"grantedScopes": [{"id": profile, "name": "profile"}]}).to_string();
    call(
        "POST",
        "/realms/noi/account/applications/conf/consent",
        &bearer(&user),
        Some(&consent),
    );
    call("GET", &format!("{r}/users/{FID}/consents"), &admin, None);
    // The admin logout: the user's not-before goes to federated storage (`fedNotBefore`, the `federated_user` index
    // row) and its online sessions go; a second login stores a session again.
    call("POST", &format!("{r}/users/{FID}/logout"), &admin, None);
    call("GET", &format!("{r}/users/{FID}"), &admin, None);
    token(port, "noi", "pub", "jbrown", "password");
    call("GET", &format!("{r}/users/{FID}/sessions"), &admin, None);
    let mut out: Vec<String> = out
        .into_iter()
        .map(|l| {
            if l.contains("consent") {
                format!("{CONSENT_MARK}{l}")
            } else {
                l
            }
        })
        .collect();
    out.push(format!("userinfo sub {sub}"));
    out.push(format!("pairwise sub {pairwise}"));
    out.push(format!("account id {account}"));
    out
}

/// The realm's rows that keep a user's state, the f: id kept and every other id blanked: one line per row.
fn rows(pg: &Pg, db: &str) -> Vec<String> {
    let q = |sql: &str| -> Vec<String> {
        pg.psql(db, sql)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let realm = format!("'{REALM_ID}'");
    let mut out = Vec::new();
    let sections: [(&str, String); 14] = [
        (
            "user_entity",
            format!(
                "select username, coalesce(federation_link, '') from user_entity where realm_id = {realm} order by 1"
            ),
        ),
        (
            "user_attribute",
            format!(
                "select u.username, a.name from user_attribute a join user_entity u on u.id = a.user_id \
                 where u.realm_id = {realm} order by 1, 2"
            ),
        ),
        (
            "credential",
            format!(
                "select c.type from credential c join user_entity u on u.id = c.user_id \
                 where u.realm_id = {realm} order by 1"
            ),
        ),
        (
            "user_role_mapping (users other than alice)",
            format!(
                "select m.user_id from user_role_mapping m left join user_entity u on u.id = m.user_id \
                 where coalesce(u.username, '') <> 'alice' and (u.realm_id = {realm} or m.user_id like 'f:%') order by 1"
            ),
        ),
        (
            "user_group_membership",
            "select user_id from user_group_membership where user_id like 'f:%' order by 1"
                .to_owned(),
        ),
        (
            "user_consent",
            "select user_id from user_consent where user_id like 'f:%' order by 1".to_owned(),
        ),
        (
            "offline_user_session",
            format!(
                "select user_id, offline_flag from offline_user_session where realm_id = {realm} order by 1, 2"
            ),
        ),
        (
            "offline_client_session (by user)",
            format!(
                "select s.user_id from offline_client_session c join offline_user_session s \
                 on s.user_session_id = c.user_session_id where s.realm_id = {realm} order by 1"
            ),
        ),
        (
            "event_entity",
            format!(
                "select type, coalesce(client_id, ''), coalesce(user_id, '') from event_entity \
                 where realm_id = {realm} and type not like '%CONSENT%' order by 1, 2, 3"
            ),
        ),
        (
            "event_entity (consents)",
            format!(
                "select type, coalesce(client_id, ''), coalesce(user_id, '') from event_entity \
                 where realm_id = {realm} and type like '%CONSENT%' order by 1, 2, 3"
            ),
        ),
        (
            "fed_user_consent",
            format!(
                "select user_id, storage_provider_id from fed_user_consent where realm_id = {realm} order by 1"
            ),
        ),
        (
            "fed_user_consent_cl_scope",
            format!(
                "select c.user_id from fed_user_consent_cl_scope s join fed_user_consent c \
                 on c.id = s.user_consent_id where c.realm_id = {realm} order by 1"
            ),
        ),
        (
            "federated_user",
            format!(
                "select id, storage_provider_id from federated_user where realm_id = {realm} order by 1"
            ),
        ),
        (
            "fed_user_attribute",
            format!(
                "select user_id, name, storage_provider_id from fed_user_attribute where realm_id = {realm} \
                 order by 1, 2"
            ),
        ),
    ];
    for (name, sql) in sections {
        out.push(format!("== {name}"));
        out.extend(q(&sql));
    }
    out
}

/// The account-API consent's rows (its event, `fed_user_consent` and its scopes). The `federated_user` index row is
/// the logout's too (`fedNotBefore`), so it stays in the core part.
const CONSENT_SECTIONS: [&str; 3] = [
    "event_entity (consents)",
    "fed_user_consent",
    "fed_user_consent_cl_scope",
];

/// The prefix of the consent part's answers in [`flow`]'s lines.
const CONSENT_MARK: &str = "consent part: ";

/// `answers` and `rows`, split into the login-and-admin-reads part and the consent part ([`CONSENT_SECTIONS`]).
fn render(answers: &[String], rows: &[String]) -> (String, String) {
    let (marked, plain): (Vec<&String>, Vec<&String>) =
        answers.iter().partition(|l| l.starts_with(CONSENT_MARK));
    let mut core: String = plain.iter().map(|l| format!("{l}\n")).collect();
    core.push_str("--- rows\n");
    let mut consent: String = marked.iter().map(|l| format!("{l}\n")).collect();
    let mut in_consent = false;
    for line in rows {
        if let Some(name) = line.strip_prefix("== ") {
            in_consent = CONSENT_SECTIONS.contains(&name);
        }
        let out = if in_consent { &mut consent } else { &mut core };
        out.push_str(line);
        out.push('\n');
    }
    (core, consent)
}

/// Both runs, once per test binary: (oracle, keyclaw), each as [`render`] splits it.
fn runs() -> &'static ((String, String), (String, String)) {
    static RUNS: std::sync::OnceLock<((String, String), (String, String))> =
        std::sync::OnceLock::new();
    RUNS.get_or_init(run_both)
}

fn run_both() -> ((String, String), (String, String)) {
    let pg = Pg::start("swap-ldap-no-import");
    pg.create_database("rs");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ldif =
        std::fs::read(manifest_dir().join("tests/fixtures/ldap/default-users.ldif")).unwrap();
    let directory = runtime
        .block_on(ldap::Directory::start(
            &unique("ldap"),
            &ldif,
            startup_timeout(),
        ))
        .expect("the LDAP directory");
    // The oracle reaches the directory on PostgreSQL's network, keyclaw on the host port.
    let connect = docker(&["network", "connect", &pg.network, &directory.container]);
    assert!(
        connect.status.success(),
        "docker network connect: {connect:?}"
    );
    // The directory's port inside the sidecar (`tests/common/ldap.rs`, upstream's `ldap.port` default).
    let oracle_url = format!("ldap://{}:10389", directory.container);
    let rs_url = format!("ldap://127.0.0.1:{}", directory.port);

    let mut args = vec![
        format!("--db-url-host={}", pg.name),
        format!("--db-url-database={DB_NAME}"),
        format!("--db-username={DB_USER}"),
        format!("--db-password={DB_PASSWORD}"),
    ];
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut oracle_answers = Vec::new();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle_answers = flow(port, &oracle_url)
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let oracle = render(&oracle_answers, &rows(&pg, DB_NAME));

    let mut rs_answers = Vec::new();
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| rs_answers = flow(port, &rs_url));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs = render(&rs_answers, &rows(&pg, "rs"));
    drop(directory);
    // `connect` above made the directory a member of `pg`'s network; it is gone before `pg` drops the network.
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::Path::new(&dir);
        std::fs::write(dir.join("oracle.txt"), format!("{}{}", oracle.0, oracle.1)).unwrap();
        std::fs::write(dir.join("rs.txt"), format!("{}{}", rs.0, rs.1)).unwrap();
    }
    (oracle, rs)
}

/// After the admin reads and a password login, no local row stands behind the user, and
/// the sessions and events carry the f: id as the oracle's do.
#[test]
fn swap_ldap_no_import_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let ((oracle, _), (rs, _)) = runs();
    assert!(
        oracle.contains(&format!("{FID}|0"))
            && oracle.contains("== user_entity\nalice|\n== user_attribute\n"),
        "the oracle stored no session under the f: id, or a local row: the probe proves nothing:\n{oracle}"
    );
    assert_eq!(
        oracle, rs,
        "keyclaw's rows for a non-imported LDAP user differ from the oracle's"
    );
}

/// The account-API consent of such a user: `fed_user_consent` with the realm and the storage provider, and the
/// `federated_user` index row (`JpaUserFederatedStorageProvider.createIndex`).
#[test]
fn swap_ldap_no_import_consent_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let ((_, oracle), (_, rs)) = runs();
    assert!(
        oracle.contains(&format!("fed_user_consent\n{FID}|ldap-noi")),
        "the oracle stored no consent under the f: id, the probe proves nothing:\n{oracle}"
    );
    assert_eq!(
        oracle, rs,
        "keyclaw's consent rows for a non-imported LDAP user differ from the oracle's"
    );
}
