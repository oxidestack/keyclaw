//! A user of an `ldap` component with `importEnabled` false on SQL Server, against the oracle, the counterpart of
//! `tests/postgres_ldap_no_import.rs`: after the admin reads of scenario `ldap_no_import`, a password login and an
//! account-API consent, Keycloak keeps no `user_entity` row (nor `user_attribute` `LDAP_ID` link, credential or role
//! mapping) for the user; the `f:<component>:<LDAP username>` id is what `offline_user_session`, `event_entity`,
//! `fed_user_consent` and its `federated_user` index row store. keyclaw must leave the same rows. The flow and the
//! rendering are the PostgreSQL suite's (`tests/swap/ldap_no_import_flow.rs`); the row queries are T-SQL.
//!
//! SQL Server and the oracle run on a dc-pool amd64 stand and the suite runs ON it (`ci/mssql-suites.sh`; the variables
//! are in `tests/mssql/admin_harness.rs`), together with the LDAP sidecar (Docker, on the stand): the oracle runs on
//! the host network, so both implementations dial the directory's published port on `127.0.0.1`. Opt-in with
//! `KEYCLOAK_RS_SWAP=1`. With `KEYCLOAK_RS_DUMP=<dir>` the oracle's and keyclaw's rows and answers are written there as
//! `oracle.txt` and `rs.txt`.

#[path = "swap/ldap_no_import_flow.rs"]
mod flow_shared;
#[path = "mssql/admin_harness.rs"]
mod harness;
#[path = "common/ldap.rs"]
#[allow(dead_code)]
mod ldap;
mod postgres_support;

use flow_shared::*;
use harness::*;
use postgres_support::{manifest_dir, run_rs_in, startup_timeout, unique};

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

/// The realm's rows that keep a user's state, the f: id kept and every other id blanked: one line per row, columns
/// joined with `|` (`CONCAT_WS`, so every nullable column goes through `coalesce`).
fn rows(db: &Db) -> Vec<String> {
    let realm = format!("'{REALM_ID}'");
    let mut out = Vec::new();
    let sections: [(&str, String); 14] = [
        (
            "user_entity",
            format!(
                "select concat_ws('|', username, coalesce(federation_link, '')) from user_entity \
                 where realm_id = {realm} order by 1"
            ),
        ),
        (
            "user_attribute",
            format!(
                "select concat_ws('|', u.username, a.name) from user_attribute a join user_entity u on u.id = a.user_id \
                 where u.realm_id = {realm} order by 1"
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
                "select concat_ws('|', user_id, offline_flag) from offline_user_session where realm_id = {realm} order by 1"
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
                "select concat_ws('|', type, coalesce(client_id, ''), coalesce(user_id, '')) from event_entity \
                 where realm_id = {realm} and type not like '%CONSENT%' order by 1"
            ),
        ),
        (
            "event_entity (consents)",
            format!(
                "select concat_ws('|', type, coalesce(client_id, ''), coalesce(user_id, '')) from event_entity \
                 where realm_id = {realm} and type like '%CONSENT%' order by 1"
            ),
        ),
        (
            "fed_user_consent",
            format!(
                "select concat_ws('|', user_id, storage_provider_id) from fed_user_consent where realm_id = {realm} order by 1"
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
                "select concat_ws('|', id, storage_provider_id) from federated_user where realm_id = {realm} order by 1"
            ),
        ),
        (
            "fed_user_attribute",
            format!(
                "select concat_ws('|', user_id, name, storage_provider_id) from fed_user_attribute where realm_id = {realm} \
                 order by 1"
            ),
        ),
    ];
    for (name, sql) in sections {
        out.push(format!("== {name}"));
        out.extend(db.texts(&sql).into_iter().filter(|l| !l.is_empty()));
    }
    out
}

type Parts = ((String, String), (String, String));

/// Both runs, once per test binary: (oracle, keyclaw), each as [`render`] splits it; `None` when the suite is not
/// enabled.
fn runs() -> Option<&'static Parts> {
    static RUNS: std::sync::OnceLock<Option<Parts>> = std::sync::OnceLock::new();
    RUNS.get_or_init(run_both).as_ref()
}

fn run_both() -> Option<Parts> {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return None;
    }
    let Some(port) = port() else {
        eprintln!(
            "skipped: set KEYCLOAK_RS_MSSQL=1 and KEYCLOAK_RS_MSSQL_PORT (see tests/mssql_swap.rs)"
        );
        return None;
    };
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
    // The oracle runs on the host network of the stand, as keyclaw does.
    let url = format!("ldap://127.0.0.1:{}", directory.port);

    let db = Db::new(port);
    let mut oracle_answers = Vec::new();
    oracle(&db, &mut |p| oracle_answers = flow(p, &url));
    let oracle_parts = render(&oracle_answers, &rows(&db));

    let db = Db::new(port);
    let mut args = db.args();
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let mut rs_answers = Vec::new();
    let run = run_rs_in(&args, &[], &[], &mut |p| rs_answers = flow(p, &url));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs_parts = render(&rs_answers, &rows(&db));
    drop(directory);
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::path::Path::new(&dir);
        std::fs::write(
            dir.join("oracle.txt"),
            format!("{}{}", oracle_parts.0, oracle_parts.1),
        )
        .unwrap();
        std::fs::write(dir.join("rs.txt"), format!("{}{}", rs_parts.0, rs_parts.1)).unwrap();
    }
    Some((oracle_parts, rs_parts))
}

/// After the admin reads and a password login, no local row stands behind the user, and
/// the sessions and events carry the f: id as the oracle's do.
#[test]
fn swap_ldap_no_import_rows_equal_the_oracles() {
    let Some(((oracle, _), (rs, _))) = runs() else {
        return;
    };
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
    let Some(((_, oracle), (_, rs))) = runs() else {
        return;
    };
    assert!(
        oracle.contains(&format!("fed_user_consent\n{FID}|ldap-noi")),
        "the oracle stored no consent under the f: id, the probe proves nothing:\n{oracle}"
    );
    assert_eq!(
        oracle, rs,
        "keyclaw's consent rows for a non-imported LDAP user differ from the oracle's"
    );
}
