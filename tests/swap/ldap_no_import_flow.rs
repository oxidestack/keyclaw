//! The flow of the non-imported LDAP user probe, shared by `tests/postgres_ldap_no_import.rs` and
//! `tests/mssql_ldap_no_import.rs`: the realm, the logins, the account-API consent and the rendering of answers and
//! rows. The row queries (`rows`) stay with each database.

use crate::postgres_support::http;
use serde_json::{Value, json};

pub const REALM_ID: &str = "dddddddd-dddd-4ddd-bddd-dddddddddddd";
pub const FID: &str = "f:ldap-noi:jbrown";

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
pub fn flow(port: u16, ldap_url: &str) -> Vec<String> {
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

/// The account-API consent's rows (its event, `fed_user_consent` and its scopes). The `federated_user` index row is
/// the logout's too (`fedNotBefore`), so it stays in the core part.
pub const CONSENT_SECTIONS: [&str; 3] = [
    "event_entity (consents)",
    "fed_user_consent",
    "fed_user_consent_cl_scope",
];

/// The prefix of the consent part's answers in [`flow`]'s lines.
pub const CONSENT_MARK: &str = "consent part: ";

/// `answers` and `rows`, split into the login-and-admin-reads part and the consent part ([`CONSENT_SECTIONS`]).
pub fn render(answers: &[String], rows: &[String]) -> (String, String) {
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
