//! A user of an `ldap` component with `importEnabled` false on PostgreSQL, against the oracle:
//! after the admin reads of scenario `ldap_no_import`, a password login and an account-API consent, Keycloak keeps
//! no `user_entity` row (nor `user_attribute` `LDAP_ID` link, credential or role mapping) for the user; the
//! `f:<component>:<LDAP username>` id is what `offline_user_session`, `event_entity`, `fed_user_consent` and its
//! `federated_user` index row store. keyclaw must leave the same rows.
//!
//! Opt-in like the swap harness (needs Docker: PostgreSQL, the oracle, upstream's embedded LDAP server):
//! `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_ldap_no_import`. With `KEYCLOAK_RS_DUMP=<dir>` the oracle's and
//! keyclaw's rows and answers are written there as `oracle.txt` and `rs.txt`.

#[path = "swap/ldap_no_import_flow.rs"]
mod flow_shared;
#[path = "common/ldap.rs"]
#[allow(dead_code)]
mod ldap;
mod postgres_support;

use flow_shared::*;
use postgres_support::*;

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];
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
