//! `UserModelTest`'s `@TestOnServer` bodies (keycloak-tests-base 26.5.3,
//! `org/keycloak/tests/model/UserModelTest.java`), over the managed realm `original` the framework creates for each
//! method (`@InjectRealm(lifecycle = METHOD)`). Each `runJobInTransaction` is one commit, as in the parent module.

use std::sync::Arc;

use serde_json::{Value, json};

use super::super::run_on_server::{Thrown, hamcrest, junit};
use super::{Stop, commit, deref};
use crate::realm::Realm;
use crate::realm::rows::Staging;
use crate::store::{self, Write};
use crate::users::User;

const ORIGINAL: &str = "original";

/// `currentSession.realms().getRealmByName("original")`: dereferenced by the next model call.
fn original() -> Result<Arc<Realm>, Stop> {
    deref(crate::realm::realm(ORIGINAL))
}

/// One job's staging over what `UserProvider.addUser` reads and writes: the realm (its default role), its default
/// groups and required actions, its users.
async fn users_job(realm_id: &str) -> Result<Staging, Stop> {
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
        ("user_entity", by_realm()),
    ])
    .await?;
    Ok(Staging::stored(tables))
}

async fn commit_job(st: Staging) -> Result<(), Stop> {
    let (_, writes) = st.finish();
    commit(&writes).await
}

/// `UserAdapter` setters of the entity's columns on a staged user.
fn set_column(st: &mut Staging, user: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("user_entity", |r| r.str("id") == user) {
        st.set("user_entity", i, column, value);
    }
}

/// `UserAdapter.setEmail`: lower-cased; the constraint column follows it unless the realm allows duplicates.
fn set_email(st: &mut Staging, realm: &Realm, user: &str, email: &str) {
    let email = email.to_lowercase();
    set_column(st, user, "email", json!(email));
    if !realm.column_bool("duplicate_emails_allowed") {
        set_column(st, user, "email_constraint", json!(email));
    }
}

async fn by_username(realm: &Realm, username: &str) -> Result<Option<User>, Stop> {
    Ok(crate::users::by_username(&realm.id, username).await?)
}

/// `UserAdapter.setSingleAttribute(name, value)` of a stored user (a custom attribute): every value replaced, a null
/// value removes the attribute.
fn set_single_attribute(user: &str, name: &str, value: Option<&str>) -> Vec<Write> {
    let mut writes = vec![remove_attribute(user, name)];
    if let Some(v) = value {
        writes.push(Write::Insert {
            table: "user_attribute",
            values: crate::admin::users::attribute_row(user, name, v),
        });
    }
    writes
}

/// `UserAdapter.setAttribute(name, values)` of a stored user.
fn set_attribute(user: &str, name: &str, values: &[&str]) -> Vec<Write> {
    let mut writes = vec![remove_attribute(user, name)];
    for v in values {
        writes.push(Write::Insert {
            table: "user_attribute",
            values: crate::admin::users::attribute_row(user, name, v),
        });
    }
    writes
}

/// `UserAdapter.removeAttribute(name)`.
fn remove_attribute(user: &str, name: &str) -> Write {
    Write::Delete {
        table: "user_attribute",
        key: vec![("user_id", json!(user)), ("name", json!(name))],
    }
}

/// `UserModel.getAttributes()` of the JPA adapter: the custom attributes in stored order, then the four root
/// attributes from the columns.
fn attributes(user: &User) -> Vec<(String, Vec<Option<String>>)> {
    let mut out: Vec<(String, Vec<Option<String>>)> = Vec::new();
    for (n, v) in &user.attributes {
        match out.iter_mut().find(|(k, _)| k == n) {
            Some((_, vs)) => vs.push(Some(v.clone())),
            None => out.push((n.clone(), vec![Some(v.clone())])),
        }
    }
    out.push(("firstName".into(), vec![user.first_name.clone()]));
    out.push(("lastName".into(), vec![user.last_name.clone()]));
    out.push(("email".into(), vec![user.email.clone()]));
    out.push(("username".into(), vec![Some(user.username.clone())]));
    out
}

fn custom(user: &User, name: &str) -> Vec<String> {
    user.attributes
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

// Hamcrest 2.2 matchers the bodies use that the parent's `hamcrest` lacks; the reason is always empty.

fn fail(description: &str, mismatch: &str) -> Stop {
    Stop::Thrown(Thrown::Assertion(format!(
        "\nExpected: {description}\n     but: {mismatch}"
    )))
}

/// `equalTo(expected)` over strings, either side possibly null.
fn equal_to_str(actual: Option<&str>, expected: Option<&str>) -> Result<(), Stop> {
    if actual == expected {
        return Ok(());
    }
    let show = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), hamcrest::quoted);
    Err(fail(&show(expected), &format!("was {}", show(actual))))
}

/// `equalTo(expected)` over `Integer`s / `Long`s.
fn equal_to_num(actual: i64, expected: i64) -> Result<(), Stop> {
    if actual == expected {
        return Ok(());
    }
    Err(fail(&format!("<{expected}>"), &format!("was <{actual}>")))
}

/// `empty()` over a collection of strings.
fn empty(actual: &[String]) -> Result<(), Stop> {
    if actual.is_empty() {
        return Ok(());
    }
    Err(fail(
        "an empty collection",
        &format!("<{}>", hamcrest::list(actual)),
    ))
}

/// `nullValue()` over a string.
fn null_value(actual: Option<&str>) -> Result<(), Stop> {
    match actual {
        None => Ok(()),
        Some(a) => Err(fail("null", &format!("was {}", hamcrest::quoted(a)))),
    }
}

/// The users of a search, by username: `UserModel` equality is by id, and the usernames of one realm are unique.
fn names(users: &[User]) -> Vec<String> {
    users.iter().map(|u| u.username.clone()).collect()
}

/// `assertThat(users, hasSize(n))`.
fn has_size(users: &[User], n: usize) -> Result<(), Stop> {
    Ok(hamcrest::has_size("", users.len(), n)?)
}

// ---------------------------------------------------------------------------------------------------------------
// Searches (`JpaUserProvider.searchForUserStream(realm, attributes)` and friends).

/// One search parameter of `searchForUserStream(realm, attributes)`.
#[derive(Clone, Copy)]
enum Param<'a> {
    LastName(&'a str),
    Email(&'a str),
    Search(&'a str),
    IncludeServiceAccount(bool),
}

/// `getSearchOptionPredicate` of one word of `UserModel.SEARCH`: a prefix `like` (`*` a wildcard) on the username,
/// email and lower-cased first and last names; a quoted word is an exact match.
fn search_word(user: &User, word: &str) -> bool {
    let value = word.to_lowercase();
    let fields = [
        Some(user.username.clone()),
        user.email.clone(),
        user.first_name.as_ref().map(|s| s.to_lowercase()),
        user.last_name.as_ref().map(|s| s.to_lowercase()),
    ];
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let exact = &value[1..value.len() - 1];
        return fields.iter().flatten().any(|f| f == exact);
    }
    let parts: Vec<&str> = value.split('*').collect();
    fields.iter().flatten().any(|f| like_prefix(f, &parts))
}

/// `like 'a%b%...%'` over the `*`-separated parts of a pattern.
fn like_prefix(field: &str, parts: &[&str]) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return true;
    };
    let Some(mut tail) = field.strip_prefix(first) else {
        return false;
    };
    for p in rest {
        match tail.find(p) {
            Some(i) => tail = &tail[i + p.len()..],
            None => return false,
        }
    }
    true
}

/// `searchForUserStream(realm, attributes[, first, max])`, ordered by username.
async fn search(
    realm: &Realm,
    params: &[Param<'_>],
    max: Option<usize>,
) -> Result<Vec<User>, Stop> {
    let rows = store::backend()
        .select("user_entity", &[("realm_id", json!(realm.id))])
        .await?;
    let mut users = Vec::new();
    for r in rows.iter() {
        if let Some(u) = crate::users::by_id(r.str("id")).await? {
            users.push(u);
        }
    }
    users.retain(|u| {
        params.iter().all(|p| match p {
            Param::LastName(v) => u
                .last_name
                .as_ref()
                .is_some_and(|l| l.to_lowercase().contains(&v.to_lowercase())),
            Param::Email(v) => u
                .email
                .as_ref()
                .is_some_and(|e| e.contains(&v.to_lowercase())),
            Param::Search(s) => s.split_whitespace().all(|w| search_word(u, w)),
            Param::IncludeServiceAccount(include) => {
                *include || u.service_account_client_link.is_none()
            }
        })
    });
    users.sort_by(|a, b| a.username.cmp(&b.username));
    if let Some(max) = max {
        users.truncate(max);
    }
    Ok(users)
}

// ---------------------------------------------------------------------------------------------------------------
// The bodies.

pub(super) async fn persist_user() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user = super::add_user(&mut st, &realm.id, "user")?;
    set_column(&mut st, &user, "first_name", json!("first-name"));
    set_column(&mut st, &user, "last_name", json!("last-name"));
    set_email(&mut st, &realm, &user, "email");
    let created = st
        .find("user_entity", &[("id", &user)])
        .and_then(|r| r.value("created_timestamp").as_i64());
    junit::assert_not_null(created.is_some(), None)?;
    // test that timestamp is current with 10s tollerance
    junit::assert_true(
        crate::clock::current_time_millis() - created.unwrap_or_default() < 10000,
        None,
    )?;
    crate::realm::import::users::add_required_action(&mut st, &user, "CONFIGURE_TOTP");
    crate::realm::import::users::add_required_action(&mut st, &user, "UPDATE_PASSWORD");
    commit_job(st).await?;

    let expected = deref(crate::users::by_id(&user).await?)?;
    let persisted = deref(by_username(&realm, "user").await?)?;
    assert_user_model(&expected, &persisted)?;
    let persisted2 = deref(crate::users::by_id(&user).await?)?;
    assert_user_model(&expected, &persisted2)?;

    for params in [
        &[Param::LastName("last-name")][..],
        &[Param::Email("email")][..],
        &[Param::LastName("last-name"), Param::Email("email")][..],
    ] {
        let found = search(&realm, params, None).await?;
        has_size(&found, 1)?;
        equal_to_str(Some(&found[0].username), Some("user"))?;
    }
    Ok(())
}

/// `assertUserModel(expected, actual)`.
fn assert_user_model(expected: &User, actual: &User) -> Result<(), Stop> {
    equal_to_str(Some(&actual.username), Some(&expected.username))?;
    match (actual.created_timestamp, expected.created_timestamp) {
        (Some(a), Some(e)) => equal_to_num(a, e)?,
        (a, e) if a != e => return Err(fail("null", "was null")),
        _ => {}
    }
    equal_to_str(actual.first_name.as_deref(), expected.first_name.as_deref())?;
    equal_to_str(actual.last_name.as_deref(), expected.last_name.as_deref())?;
    let expected_actions: Vec<&str> = expected
        .required_actions
        .iter()
        .map(String::as_str)
        .collect();
    Ok(hamcrest::contains_in_any_order(
        "",
        Some(&actual.required_actions),
        &expected_actions,
    )?)
}

pub(super) async fn web_origin_set() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = super::job(&realm).await?;
    for client_id in ["user", "oauthclient2"] {
        let client = super::add_client(&mut st, &realm.id, None, client_id)?;
        let origins = |st: &Staging| -> Vec<String> {
            st.rows("web_origins")
                .iter()
                .filter(|r| r.str("client_id") == client)
                .map(|r| r.str("value").to_owned())
                .collect()
        };
        empty(&origins(&st))?;
        for (add, size) in [("origin-1", 1), ("origin-2", 2)] {
            st.insert(
                "web_origins",
                vec![("client_id", json!(client)), ("value", json!(add))],
            );
            hamcrest::has_size("", origins(&st).len(), size)?;
        }
        for (remove, size) in [("origin-2", 1), ("origin-1", 0)] {
            if let Some(i) = st.position("web_origins", |r| {
                r.str("client_id") == client && r.str("value") == remove
            }) {
                st.remove("web_origins", i);
            }
            if size == 0 {
                empty(&origins(&st))?;
            } else {
                hamcrest::has_size("", origins(&st).len(), size)?;
            }
        }
    }
    super::commit_job(st).await
}

/// `getRequiredActionsStream()` of a stored user.
async fn required_actions(realm: &Realm) -> Result<Vec<String>, Stop> {
    Ok(deref(by_username(realm, "user").await?)?.required_actions)
}

fn add_required_action(user: &str, action: &str) -> Vec<Write> {
    vec![
        remove_required_action(user, action),
        Write::Insert {
            table: "user_required_action",
            values: vec![("user_id", json!(user)), ("required_action", json!(action))],
        },
    ]
}

fn remove_required_action(user: &str, action: &str) -> Write {
    Write::Delete {
        table: "user_required_action",
        key: vec![("user_id", json!(user)), ("required_action", json!(action))],
    }
}

pub(super) async fn user_required_actions() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user = super::add_user(&mut st, &realm.id, "user")?;
    let staged: Vec<String> = st
        .rows("user_required_action")
        .iter()
        .filter(|r| r.str("user_id") == user)
        .map(|r| r.str("required_action").to_owned())
        .collect();
    commit_job(st).await?;
    empty(&staged)?;

    commit(&add_required_action(&user, "CONFIGURE_TOTP")).await?;
    let actions = required_actions(&realm).await?;
    hamcrest::has_size("", actions.len(), 1)?;
    hamcrest::contains("", &actions, &["CONFIGURE_TOTP"])?;

    commit(&add_required_action(&user, "CONFIGURE_TOTP")).await?;
    let actions = required_actions(&realm).await?;
    hamcrest::has_size("", actions.len(), 1)?;
    hamcrest::contains("", &actions, &["CONFIGURE_TOTP"])?;

    commit(&add_required_action(&user, "VERIFY_EMAIL")).await?;
    let actions = required_actions(&realm).await?;
    hamcrest::has_size("", actions.len(), 2)?;
    hamcrest::contains_in_any_order("", Some(&actions), &["CONFIGURE_TOTP", "VERIFY_EMAIL"])?;

    commit(&[remove_required_action(&user, "CONFIGURE_TOTP")]).await?;
    let actions = required_actions(&realm).await?;
    hamcrest::has_size("", actions.len(), 1)?;
    hamcrest::contains("", &actions, &["VERIFY_EMAIL"])?;

    commit(&[remove_required_action(&user, "VERIFY_EMAIL")]).await?;
    empty(&required_actions(&realm).await?)
}

pub(super) async fn user_multiple_attributes() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user = super::add_user(&mut st, &realm.id, "user")?;
    super::add_user(&mut st, &realm.id, "user-noattrs")?;
    super::set_user_attribute(&mut st, &user, "key1", &["value1"]);
    super::set_user_attribute(&mut st, &user, "key2", &["val21", "val22"]);
    commit_job(st).await?;

    let realm = original()?;
    let u = deref(by_username(&realm, "user").await?)?;
    let vals = custom(&u, "key1");
    hamcrest::has_size("", vals.len(), 1)?;
    hamcrest::contains("", &vals, &["value1"])?;
    equal_to_str(u.first_attribute("key1").as_deref(), Some("value1"))?;
    let vals = custom(&u, "key2");
    hamcrest::has_size("", vals.len(), 2)?;
    hamcrest::contains_in_any_order("", Some(&vals), &["val21", "val22"])?;
    empty(&custom(&u, "key3"))?;
    null_value(u.first_attribute("key3").as_deref())?;
    let keys: Vec<String> = attributes(&u).into_iter().map(|(k, _)| k).collect();
    hamcrest::has_size("", keys.len(), 6)?;
    hamcrest::contains_in_any_order(
        "",
        Some(&keys),
        &["username", "firstName", "lastName", "email", "key1", "key2"],
    )?;
    // Test remove and rewrite attribute
    let mut writes = vec![remove_attribute(&u.id, "key1")];
    writes.extend(set_single_attribute(&u.id, "key2", Some("val23")));
    commit(&writes).await?;

    let realm = original()?;
    let u = deref(by_username(&realm, "user").await?)?;
    null_value(u.first_attribute("key1").as_deref())?;
    let vals = custom(&u, "key2");
    hamcrest::has_size("", vals.len(), 1)?;
    equal_to_str(Some(&vals[0]), Some("val23"))
}

pub(super) async fn update_user_attribute() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user = super::add_user(&mut st, &realm.id, "user")?;
    super::set_user_attribute(&mut st, &user, "key1", &["value1"]);
    commit_job(st).await?;

    let realm = original()?;
    let u = deref(by_username(&realm, "user").await?)?;
    // Update attribute
    commit(&set_attribute(&u.id, "key1", &["val2"])).await?;
    let u = deref(crate::users::by_id(&u.id).await?)?;
    // Ensure same transaction is able to see updated value
    let all = attributes(&u);
    let keys: Vec<String> = all.iter().map(|(k, _)| k.clone()).collect();
    hamcrest::has_size("", keys.len(), 5)?;
    hamcrest::contains_in_any_order(
        "",
        Some(&keys),
        &["key1", "firstName", "lastName", "email", "username"],
    )?;
    Ok(hamcrest::contains("", &custom(&u, "key1"), &["val2"])?)
}

pub(super) async fn update_user_single_attribute() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user = super::add_user(&mut st, &realm.id, "user")?;
    commit_job(st).await?;
    let mut writes = set_single_attribute(&user, "key1", Some("value1"));
    writes.extend(set_single_attribute(&user, "key2", Some("value2")));
    writes.extend(set_single_attribute(&user, "key3", None)); //KEYCLOAK-7014
    // Overwrite the first attribute
    writes.extend(set_single_attribute(&user, "key1", Some("value3")));
    commit(&writes).await?;
    let expected = |u: &User| -> Result<(), Stop> {
        let want: Vec<(String, Vec<Option<String>>)> = vec![
            ("key1".into(), vec![Some("value3".into())]),
            ("key2".into(), vec![Some("value2".into())]),
            ("firstName".into(), vec![None]),
            ("lastName".into(), vec![None]),
            ("email".into(), vec![None]),
            ("username".into(), vec![Some("user".into())]),
        ];
        let mut got = attributes(u);
        let mut want_sorted = want.clone();
        got.sort();
        want_sorted.sort();
        if got == want_sorted {
            return Ok(());
        }
        let show = |m: &[(String, Vec<Option<String>>)]| -> String {
            let entries: Vec<String> = m
                .iter()
                .map(|(k, vs)| {
                    let vs: Vec<String> = vs
                        .iter()
                        .map(|v| v.clone().unwrap_or_else(|| "null".into()))
                        .collect();
                    format!("{k}=[{}]", vs.join(", "))
                })
                .collect();
            format!("{{{}}}", entries.join(", "))
        };
        Err(fail(
            &format!("<{}>", show(&want)),
            &format!("was <{}>", show(&got)),
        ))
    };
    expected(&deref(crate::users::by_id(&user).await?)?)?;

    let realm = original()?;
    expected(&deref(by_username(&realm, "user").await?)?)
}

pub(super) async fn search_by_string() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    super::add_user(&mut st, &realm.id, "user1")?;
    commit_job(st).await?;

    let realm = original()?;
    let user1 = by_username(&realm, "user1").await?;
    let users = search(&realm, &[Param::Search("user")], Some(7)).await?;
    has_size(&users, 1)?;
    let expected: Vec<&str> = user1.iter().map(|u| u.username.as_str()).collect();
    Ok(hamcrest::contains("", &names(&users), &expected)?)
}

/// `searchForUserByUserAttributeStream(realm, name, value)`: an exact match on one attribute value.
async fn by_attribute(realm: &Realm, name: &str, value: &str) -> Result<Vec<String>, Stop> {
    let users = search(realm, &[], None).await?;
    Ok(users
        .iter()
        .filter(|u| u.attributes.iter().any(|(n, v)| n == name && v == value))
        .map(|u| u.username.clone())
        .collect())
}

pub(super) async fn search_by_user_attribute() -> Result<(), Stop> {
    let result = search_by_user_attribute_jobs().await;
    // `finally`: `cleanupSession.realms().removeRealm("other")` in a session of its own, which cannot see the realm
    // the test's own (still open) session created: nothing is removed, and the test's session commits `other` when
    // the request ends.
    result
}

async fn search_by_user_attribute_jobs() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user1 = super::add_user(&mut st, &realm.id, "user1")?;
    let user2 = super::add_user(&mut st, &realm.id, "user2")?;
    let user3 = super::add_user(&mut st, &realm.id, "user3")?;
    super::set_user_attribute(&mut st, &user1, "key1", &["value1"]);
    super::set_user_attribute(&mut st, &user1, "key2", &["value21"]);
    super::set_user_attribute(&mut st, &user2, "key1", &["value1"]);
    super::set_user_attribute(&mut st, &user2, "key2", &["value22"]);
    super::set_user_attribute(&mut st, &user3, "key2", &["value21"]);
    // `new RealmManager(session).createRealm("other", "other")` on the test's own session, and a user of it in the
    // job's session.
    let other = super::create_realm("other", "other").await?;
    let mut other_st = users_job(&other.id).await?;
    let other_user = super::add_user(&mut other_st, &other.id, "user1")?;
    super::set_user_attribute(&mut other_st, &other_user, "key2", &["value21"]);
    commit_job(st).await?;
    commit_job(other_st).await?;

    let realm = original()?;
    for (name, value, expected) in [
        ("key1", "value1", &["user1", "user2"][..]),
        ("key2", "value21", &["user1", "user3"][..]),
    ] {
        let users = by_attribute(&realm, name, value).await?;
        hamcrest::has_size("", users.len(), 2)?;
        hamcrest::contains_in_any_order("", Some(&users), expected)?;
    }
    let users = by_attribute(&realm, "key2", "value22").await?;
    hamcrest::has_size("", users.len(), 1)?;
    hamcrest::contains("", &users, &["user2"])?;
    empty(&by_attribute(&realm, "key3", "value3").await?)
}

pub(super) async fn service_account_link() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let mut clients = super::job(&realm).await?;
    let client = super::add_client(&mut clients, &realm.id, None, "foo")?;
    super::commit_job(clients).await?;
    let user1 = super::add_user(&mut st, &realm.id, "user1")?;
    set_column(&mut st, &user1, "first_name", json!("John"));
    set_column(&mut st, &user1, "last_name", json!("Doe"));
    let user2 = super::add_user(&mut st, &realm.id, "user2")?;
    set_column(&mut st, &user2, "first_name", json!("John"));
    set_column(&mut st, &user2, "last_name", json!("Doe"));
    commit_job(st).await?;

    // Search
    let account = crate::users::service_account(&realm.id, &client).await?;
    null_value(account.as_ref().map(|u| u.username.as_str()))?;
    let users = search(
        &realm,
        &[
            Param::Search("John Doe"),
            Param::IncludeServiceAccount(true),
        ],
        None,
    )
    .await?;
    has_size(&users, 2)?;
    hamcrest::contains_in_any_order("", Some(&names(&users)), &["user1", "user2"])?;
    // Link service account
    commit(&[Write::Update {
        table: "user_entity",
        key: vec![("id", json!(user1))],
        set: vec![("service_account_client_link", json!(client))],
    }])
    .await?;

    let realm = original()?;
    let client = deref(realm.client_by_client_id("foo"))?.id.clone();
    let searched = crate::users::service_account(&realm.id, &client).await?;
    equal_to_str(
        searched.as_ref().map(|u| u.username.as_str()),
        Some("user1"),
    )?;
    let users = search(
        &realm,
        &[
            Param::Search("John Doe"),
            Param::IncludeServiceAccount(false),
        ],
        None,
    )
    .await?;
    has_size(&users, 1)?;
    hamcrest::contains("", &names(&users), &["user2"])?;
    let users = search(&realm, &[Param::IncludeServiceAccount(false)], None).await?;
    has_size(&users, 1)?;
    hamcrest::contains("", &names(&users), &["user2"])?;
    let users = search(&realm, &[], None).await?;
    has_size(&users, 2)?;
    hamcrest::contains_in_any_order("", Some(&names(&users)), &["user1", "user2"])?;
    let all = search(&realm, &[], None).await?;
    equal_to_num(all.len() as i64, 2)?;
    let without = all
        .iter()
        .filter(|u| u.service_account_client_link.is_none())
        .count();
    equal_to_num(without as i64, 1)?;
    // Remove client
    super::remove_client(ORIGINAL, &client).await?;

    let realm = original()?;
    // Assert service account removed as well
    null_value(
        by_username(&realm, "user1")
            .await?
            .as_ref()
            .map(|u| u.username.as_str()),
    )
}

/// `user.hasRole(role)`: a direct mapping, or one through a composite.
fn has_role(realm: &Realm, user: &User, role: &str) -> bool {
    user.role_ids
        .iter()
        .any(|r| super::has_role(realm, r, role))
}

pub(super) async fn grant_to_all() -> Result<(), Stop> {
    let result = grant_to_all_jobs().await;
    // `finally`: both realms are gone by now unless a job failed first.
    for name in ["realm1", "realm2"] {
        if let Some(realm) = crate::realm::realm_by_id(name) {
            super::remove_realm(&realm).await?;
        }
    }
    result
}

async fn grant_to_all_jobs() -> Result<(), Stop> {
    let realm1 = super::create_realm("realm1", "realm1").await?;
    let mut st = users_job(&realm1.id).await?;
    let mut roles = super::job(&realm1).await?;
    let role1 = crate::realm::import::roles::add_realm_role(&mut roles, &realm1.id, None, "role1")
        .map_err(|_| Stop::Duplicate)?;
    super::commit_job(roles).await?;
    super::add_user(&mut st, &realm1.id, "user1")?;
    super::add_user(&mut st, &realm1.id, "user2")?;
    commit_job(st).await?;
    let realm2 = super::create_realm("realm2", "realm2").await?;
    let mut st = users_job(&realm2.id).await?;
    super::add_user(&mut st, &realm2.id, "user1")?;
    commit_job(st).await?;

    // `grantToAllUsers(realm1, role1)`: the `grantRoleToAllUsers` insert over the realm's users without it.
    let realm1 = deref(crate::realm::realm("realm1"))?;
    deref(realm1.roles.get(&role1))?;
    let users = store::backend()
        .select("user_entity", &[("realm_id", json!(realm1.id))])
        .await?;
    let mut writes = Vec::new();
    for u in users.iter() {
        let id = u.str("id").to_owned();
        writes.push(Write::Delete {
            table: "user_role_mapping",
            key: vec![("role_id", json!(role1)), ("user_id", json!(id))],
        });
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role1)), ("user_id", json!(id))],
        });
    }
    commit(&writes).await?;

    let realm1 = deref(crate::realm::realm("realm1"))?;
    let user1 = deref(by_username(&realm1, "user1").await?)?;
    let user2 = deref(by_username(&realm1, "user2").await?)?;
    junit::assert_true(has_role(&realm1, &user1, &role1), None)?;
    junit::assert_true(has_role(&realm1, &user2, &role1), None)?;
    let realm2 = deref(crate::realm::realm("realm2"))?;
    let realm2_user1 = deref(by_username(&realm2, "user1").await?)?;
    junit::assert_false(has_role(&realm2, &realm2_user1, &role1), None)?;
    super::remove_realm(&realm2).await?;
    super::remove_realm(&realm1).await
}

pub(super) async fn user_not_before() -> Result<(), Stop> {
    let realm = original()?;
    let mut st = users_job(&realm.id).await?;
    let user1 = super::add_user(&mut st, &realm.id, "user1")?;
    set_column(&mut st, &user1, "not_before", json!(10));
    commit_job(st).await?;

    let realm = original()?;
    let u = deref(by_username(&realm, "user1").await?)?;
    equal_to_num(u.not_before, 10)?;
    // Try to update
    commit(&[Write::Update {
        table: "user_entity",
        key: vec![("id", json!(u.id))],
        set: vec![("not_before", json!(20))],
    }])
    .await?;

    let realm = original()?;
    let u = deref(by_username(&realm, "user1").await?)?;
    equal_to_num(u.not_before, 20)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(username: &str, first: &str, last: &str, email: Option<&str>) -> User {
        User {
            username: username.into(),
            first_name: Some(first.into()),
            last_name: Some(last.into()),
            email: email.map(Into::into),
            ..User::default()
        }
    }

    #[test]
    fn the_search_words_are_prefix_matches_on_the_four_fields() {
        let u = user("user1", "John", "Doe", Some("jd@example.org"));
        assert!(search_word(&u, "user"));
        assert!(search_word(&u, "John"));
        assert!(search_word(&u, "doe"));
        assert!(search_word(&u, "jd@"));
        assert!(!search_word(&u, "ohn"));
        assert!(search_word(&u, "*ohn"));
        assert!(search_word(&u, "\"john\""));
        assert!(!search_word(&u, "\"jo\""));
        let words = "John Doe";
        assert!(words.split_whitespace().all(|w| search_word(&u, w)));
        assert!(!"John Smith".split_whitespace().all(|w| search_word(&u, w)));
    }

    #[test]
    fn get_attributes_holds_the_custom_and_root_attributes() {
        let mut u = user("user", "f", "l", None);
        u.attributes = vec![
            ("key2".into(), "a".into()),
            ("key1".into(), "b".into()),
            ("key2".into(), "c".into()),
        ];
        let keys: Vec<String> = attributes(&u).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            ["key2", "key1", "firstName", "lastName", "email", "username"]
        );
        assert_eq!(
            attributes(&u)[0].1,
            vec![Some("a".into()), Some("c".into())]
        );
    }

    #[test]
    fn hamcrest_equal_to_and_empty_messages() {
        let message = |r: Result<(), Stop>| match r {
            Err(Stop::Thrown(Thrown::Assertion(m))) => m,
            _ => panic!("no assertion"),
        };
        assert_eq!(
            message(equal_to_str(Some("a"), Some("user"))),
            "\nExpected: \"user\"\n     but: was \"a\""
        );
        assert_eq!(
            message(equal_to_num(20, 10)),
            "\nExpected: <10>\n     but: was <20>"
        );
        assert_eq!(
            message(empty(&["x".into()])),
            "\nExpected: an empty collection\n     but: <[x]>"
        );
        assert_eq!(
            message(null_value(Some("v"))),
            "\nExpected: null\n     but: was \"v\""
        );
    }
}
