//! The import's rows on a template realm, checked against what the oracle wrote for the same representations
//! (`tests/postgres_admin.rs swap_realm_import_rows_equal_the_oracles` compares them in full).

use serde_json::{Value, json};

use super::*;
use crate::realm::{Tables, template};

fn staged(body: Value) -> Result<(Staging, String), Failure> {
    let tables: Tables = template::new_realm("imp", "imp-id", &|_| Some("ref".into())).unwrap();
    let mut st = Staging::new(tables);
    import(&mut st, "imp-id", body.as_object().unwrap())?;
    Ok((st, "imp-id".into()))
}

fn client<'a>(st: &'a Staging, client_id: &str) -> crate::realm::Row<'a> {
    st.find("client", &[("client_id", client_id)]).unwrap()
}

#[test]
fn clients_get_keycloaks_defaults_secrets_scopes_and_service_accounts() {
    let (st, realm) = staged(json!({
        "clients": [
            {"clientId": "pub", "publicClient": true},
            {"clientId": "gen"},
            {"clientId": "sa", "serviceAccountsEnabled": true, "secret": "x"},
            {"clientId": "web", "consentRequired": true, "redirectUris": ["http://h:1/*", "/rel"],
             "defaultClientScopes": ["email"], "optionalClientScopes": ["address", "email"],
             "protocolMappers": [{"name": "m", "protocol": "openid-connect", "protocolMapper": "p",
                                  "config": {"id.token.claim": "true", "e": ""}}]}
        ]
    }))
    .unwrap();
    let p = client(&st, "pub");
    assert_eq!(p.value("secret"), &Value::Null);
    assert_eq!(p.value("node_rereg_timeout"), &json!(-1));
    assert_eq!(p.value("full_scope_allowed"), &json!(true));
    let gen_id = client(&st, "gen").str("id").to_owned();
    assert_eq!(client(&st, "gen").str("secret").len(), 32);
    assert!(
        st.find(
            "client_attributes",
            &[
                ("client_id", &gen_id),
                ("name", "client.secret.creation.time")
            ]
        )
        .is_some()
    );
    let web = client(&st, "web");
    assert_eq!(web.value("full_scope_allowed"), &json!(false));
    let web_id = web.str("id").to_owned();
    let origins: Vec<String> = st
        .rows("web_origins")
        .iter()
        .filter(|r| r.str("client_id") == web_id)
        .map(|r| r.str("value").to_owned())
        .collect();
    assert_eq!(origins, ["http://h:1"]);
    let scopes: Vec<(String, bool)> = st
        .rows("client_scope_client")
        .iter()
        .filter(|r| r.str("client_id") == web_id)
        .map(|r| {
            let name = st
                .find("client_scope", &[("id", r.str("scope_id"))])
                .unwrap()
                .str("name")
                .to_owned();
            (name, r.value("default_scope").as_bool().unwrap())
        })
        .collect();
    let mut scopes = scopes;
    scopes.sort();
    assert_eq!(
        scopes,
        [("address".to_owned(), false), ("email".to_owned(), true)]
    );
    let mapper = st
        .find("protocol_mapper", &[("client_id", &web_id)])
        .unwrap()
        .str("id")
        .to_owned();
    let mut config: Vec<String> = st
        .rows("protocol_mapper_config")
        .iter()
        .filter(|r| r.str("protocol_mapper_id") == mapper)
        .map(|r| r.str("name").to_owned())
        .collect();
    config.sort();
    assert_eq!(config, ["id.token.claim", "userinfo.token.claim"]);
    // The service account: a user with the default role, and the service_account scope as a default scope.
    let sa_id = client(&st, "sa").str("id").to_owned();
    let user = st
        .find("user_entity", &[("service_account_client_link", &sa_id)])
        .unwrap();
    assert_eq!(user.str("username"), "service-account-sa");
    let default_role = st
        .find("realm", &[("id", &realm)])
        .unwrap()
        .str("default_role")
        .to_owned();
    assert!(
        st.find(
            "user_role_mapping",
            &[("user_id", user.str("id")), ("role_id", &default_role)]
        )
        .is_some()
    );
    let sa_scope = st
        .find("client_scope", &[("name", "service_account")])
        .unwrap()
        .str("id")
        .to_owned();
    assert!(
        st.find(
            "client_scope_client",
            &[("client_id", &sa_id), ("scope_id", &sa_scope)]
        )
        .is_some()
    );
    // Every client gets the post-logout default.
    for c in ["pub", "gen", "sa", "web"] {
        let id = client(&st, c).str("id").to_owned();
        assert!(
            st.find(
                "client_attributes",
                &[("client_id", &id), ("name", "post.logout.redirect.uris")]
            )
            .is_some(),
            "{c}"
        );
    }
}

#[test]
fn staged_rows_come_back_as_inserts_after_the_template() {
    let (st, _) =
        staged(json!({"roles": {"realm": [{"name": "r1", "attributes": {"a": ["1", "2"]}}]}}))
            .unwrap();
    let base_roles = st.tables.table("keycloak_role").unwrap().rows.len() - 1;
    let (tables, writes) = st.finish();
    assert_eq!(
        tables.table("keycloak_role").unwrap().rows.len(),
        base_roles
    );
    assert!(tables.table("role_attribute").is_none());
    let tables_written: Vec<&str> = writes
        .iter()
        .map(|w| match w {
            crate::store::Write::Insert { table, .. } => *table,
            _ => panic!(),
        })
        .collect();
    assert_eq!(
        tables_written,
        ["keycloak_role", "role_attribute", "role_attribute"]
    );
}

#[test]
fn roles_groups_and_users_resolve_by_name_and_path() {
    let (st, realm) = staged(json!({
        "clients": [{"clientId": "app"}],
        "roles": {"realm": [{"name": "r1"}, {"name": "r2", "composites": {"realm": ["r1"], "client": {"app": ["c1"]}}}],
                  "client": {"app": [{"name": "c1"}]}},
        "groups": [{"name": "g", "realmRoles": ["r1", "made"], "subGroups": [{"name": "s"}]}],
        "defaultGroups": ["/g/s"],
        "users": [{"username": "Bob", "email": "B@X", "groups": ["/g/s"], "realmRoles": ["r2"],
                   "clientRoles": {"app": ["c1"]}, "requiredActions": ["verify_email"],
                   "attributes": {"firstName": ["F"], "z": ["1"]}, "credentials": [{"type": "password", "value": "pw"}]}]
    }))
    .unwrap();
    let r2 = roles::realm_role(&st, &realm, "r2").unwrap();
    assert_eq!(
        st.rows("composite_role")
            .iter()
            .filter(|c| c.str("composite") == r2)
            .count(),
        2
    );
    assert!(roles::realm_role(&st, &realm, "made").is_some());
    let sub = users::group_by_path(&st, &realm, "/g/s").unwrap();
    assert!(
        st.find("realm_default_groups", &[("group_id", &sub)])
            .is_some()
    );
    let bob = st.find("user_entity", &[("username", "bob")]).unwrap();
    assert_eq!(bob.str("email"), "b@x");
    assert_eq!(bob.str("first_name"), "F");
    assert_eq!(bob.value("enabled"), &json!(false));
    let id = bob.str("id").to_owned();
    assert!(
        st.find(
            "user_group_membership",
            &[("user_id", &id), ("group_id", &sub)]
        )
        .is_some()
    );
    assert!(
        st.find(
            "user_required_action",
            &[("user_id", &id), ("required_action", "VERIFY_EMAIL")]
        )
        .is_some()
    );
    assert_eq!(
        st.rows("user_role_mapping")
            .iter()
            .filter(|m| m.str("user_id") == id)
            .count(),
        2
    );
    assert!(
        st.find("credential", &[("user_id", &id), ("type", "password")])
            .is_some()
    );
}

/// `StringListMapDeserializer`: a user attribute given as a single value is a one-element list (upstream's
/// `model/testrealm.json` gives `wburke` `"old-email": "bburke@redhat.com"`).
#[test]
fn single_valued_user_attributes_are_one_element_lists() {
    let (st, _) = staged(json!({
        "users": [{"username": "w", "attributes": {"old-email": "b@x", "n": 7, "lastName": "L", "gone": null}}]
    }))
    .unwrap();
    let w = st.find("user_entity", &[("username", "w")]).unwrap();
    assert_eq!(w.str("last_name"), "L");
    let id = w.str("id").to_owned();
    let values = |name: &str| -> Vec<String> {
        st.rows("user_attribute")
            .iter()
            .filter(|a| a.str("user_id") == id && a.str("name") == name)
            .map(|a| a.str("value").to_owned())
            .collect()
    };
    assert_eq!(values("old-email"), ["b@x"]);
    assert_eq!(values("n"), ["7"]);
    assert!(values("gone").is_empty());
}

#[test]
fn failures_follow_keycloaks_exceptions() {
    assert!(matches!(
        staged(json!({"roles": {"realm": [{"name": "a"}, {"name": "a"}]}})),
        Err(Failure::Conflict(None))
    ));
    assert!(matches!(
        staged(json!({"users": [{"username": "u", "groups": ["/nope"]}]})),
        Err(Failure::Server(_))
    ));
    assert!(matches!(
        staged(json!({"identityProviders": [{"alias": "s", "providerId": "spiffe"}]})),
        Err(Failure::Server(m)) if m == "Invalid identity provider id [spiffe]"
    ));
    assert!(matches!(
        staged(
            json!({"identityProviders": [{"alias": "o", "providerId": "oidc", "firstBrokerLoginFlowAlias": "nope"}]})
        ),
        Err(Failure::BadRequest(_))
    ));
    assert!(matches!(
        staged(json!({"clientPolicies": {"policies": [{"name": "p", "profiles": ["missing"]}]}})),
        Err(Failure::Server(_))
    ));
}

#[test]
fn client_policies_are_stored_as_keycloak_writes_them() {
    let (st, realm) = staged(json!({
        "clientProfiles": {"profiles": [{"name": "e", "executors": [{"executor": "pkce-enforcer", "configuration": {}}]}]},
        "clientPolicies": {"policies": [{"name": "p", "conditions": [{"condition": "any-client", "configuration": {}}], "profiles": ["e"]}]}
    }))
    .unwrap();
    let get = |n: &str| {
        st.find("realm_attribute", &[("realm_id", &realm), ("name", n)])
            .unwrap()
            .str("value")
            .to_owned()
    };
    assert_eq!(
        get("client-policies.profiles"),
        r#"{"profiles":[{"name":"e","executors":[{"executor":"pkce-enforcer","configuration":{}}]}]}"#
    );
    assert_eq!(
        get("client-policies.policies"),
        r#"{"policies":[{"name":"p","enabled":false,"conditions":[{"condition":"any-client","configuration":{}}],"profiles":["e"]}]}"#
    );
}

#[test]
fn a_realms_own_full_representation_imports() {
    // `RealmRemoveTest.removeRealm`: `GET /admin/realms/{realm}` re-imported after the realm is removed.
    let tables: Tables = template::new_realm("imp", "imp-id", &|_| Some("ref".into())).unwrap();
    let realm = crate::realm::Realm::from_tables(&tables, "imp").unwrap();
    let full = crate::realm::rep::full(&realm);
    let input = crate::admin::realm_input::parse(full.as_bytes()).expect("binds");
    assert_eq!(input.unsupported(), None);
    let body: Value = serde_json::from_str(&full).unwrap();
    let (st, realm_id) = staged(body.clone()).unwrap();
    let r = st.find("realm", &[("id", &realm_id)]).unwrap();
    let default_role = body["defaultRole"]["id"].as_str().unwrap();
    assert_eq!(r.str("default_role"), default_role);
    let role = st.find("keycloak_role", &[("id", default_role)]).unwrap();
    assert_eq!(role.value("description"), &json!("${role_default-roles}"));
    assert_eq!(
        st.rows("composite_role")
            .iter()
            .filter(|c| c.str("composite") == default_role)
            .count(),
        4
    );
}

#[test]
fn policies_localization_and_flow_bindings_are_set_as_import_realm_does() {
    let attr = |st: &Staging, name: &str| {
        st.find("realm_attribute", &[("realm_id", "imp-id"), ("name", name)])
            .map(|r| r.value("value").clone())
    };
    let (st, _) = staged(json!({
        "otpPolicyType": "hotp", "otpPolicyDigits": 8,
        "webAuthnPolicyRpEntityName": "rp", "webAuthnPolicyAcceptableAaguids": ["a", "b"],
        "webAuthnPolicyPasswordlessPasskeysEnabled": true,
        "localizationTexts": {"en": {"k": "v", "n": 1}},
        "browserFlow": "direct grant", "firstBrokerLoginFlow": "browser",
        "organizationsEnabled": true, "verifiableCredentialsEnabled": false
    }))
    .unwrap();
    let r = st.find("realm", &[("id", "imp-id")]).unwrap();
    assert_eq!(r.value("otp_policy_type"), &json!("hotp"));
    assert_eq!(r.value("otp_policy_digits"), &json!(8));
    assert_eq!(r.value("otp_policy_period"), &json!(0));
    assert_eq!(r.value("otp_policy_alg"), &Value::Null);
    let direct = realm_settings::flow_by_alias(&st, "imp-id", "direct grant").unwrap();
    assert_eq!(r.str("browser_flow"), direct);
    assert_eq!(attr(&st, "webAuthnPolicyRpEntityName"), Some(json!("rp")));
    assert_eq!(
        attr(&st, "webAuthnPolicyAcceptableAaguids"),
        Some(json!("a,b"))
    );
    assert_eq!(
        attr(&st, "webAuthnPolicyPasskeysEnabledPasswordless"),
        Some(json!("true"))
    );
    assert_eq!(attr(&st, "organizationsEnabled"), Some(json!("true")));
    assert_eq!(
        attr(&st, "verifiableCredentialsEnabled"),
        Some(json!("false"))
    );
    let browser = realm_settings::flow_by_alias(&st, "imp-id", "browser").unwrap();
    assert_eq!(attr(&st, "firstBrokerLoginFlowId"), Some(json!(browser)));
    let l = st
        .find(
            "realm_localizations",
            &[("realm_id", "imp-id"), ("locale", "en")],
        )
        .unwrap();
    assert_eq!(l.value("texts"), &json!(r#"{"k":"v","n":"1"}"#));
    assert!(matches!(
        staged(json!({"browserFlow": "nope"})),
        Err(Failure::Server(_))
    ));
}

#[test]
fn given_flows_replace_the_templates_and_migrate_flows_adds_the_missing_defaults() {
    let (st, realm_id) = staged(json!({
        "browserFlow": "mine",
        "authenticationFlows": [{"alias": "mine", "providerId": "basic-flow", "topLevel": true, "authenticationExecutions": [
            {"authenticator": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10}]}],
        "requiredActions": [{"alias": "configure_totp", "name": "Configure Totp", "providerId": "configure_totp", "enabled": true}]
    }))
    .unwrap();
    let top: Vec<String> = st
        .rows("authentication_flow")
        .iter()
        .filter(|f| f.value("top_level") == &json!(true))
        .map(|f| f.str("alias").to_owned())
        .collect();
    assert_eq!(top.len(), 9, "{top:?}");
    assert!(top.contains(&"mine".to_owned()) && top.contains(&"browser".to_owned()));
    let mine = realm_settings::flow_by_alias(&st, &realm_id, "mine").unwrap();
    assert_eq!(
        st.find("realm", &[("id", &realm_id)])
            .unwrap()
            .str("browser_flow"),
        mine
    );
    let actions: Vec<(String, String)> = st
        .rows("required_action_provider")
        .iter()
        .map(|a| (a.str("alias").to_owned(), a.str("name").to_owned()))
        .collect();
    assert_eq!(
        actions,
        [
            ("CONFIGURE_TOTP".to_owned(), "Configure OTP".to_owned()),
            ("delete_account".to_owned(), "Delete Account".to_owned())
        ]
    );
}

/// The names of a client's attached scopes (default or not), sorted.
fn client_scope_names(st: &Staging, client_id: &str, default: bool) -> Vec<String> {
    let id = client(st, client_id).str("id").to_owned();
    let mut names: Vec<String> = st
        .rows("client_scope_client")
        .iter()
        .filter(|r| r.str("client_id") == id && r.value("default_scope").as_bool() == Some(default))
        .map(|r| {
            st.find("client_scope", &[("id", r.str("scope_id"))])
                .unwrap()
                .str("name")
                .to_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn given_client_scopes_replace_the_defaults_but_offline_access() {
    let (st, realm) = staged(json!({
        "clientScopes": [{"name": "s 1", "protocol": "openid-connect", "attributes": {"k": "v", "n": null},
                          "protocolMappers": [{"name": "m", "protocol": "openid-connect", "protocolMapper": "p", "config": {"id.token.claim": "true"}}]},
                         {"name": "s3"}],
        "defaultDefaultClientScopes": ["s_1", "missing"],
        "defaultOptionalClientScopes": ["offline_access"],
        "clients": [{"clientId": "c", "publicClient": true, "defaultClientScopes": ["s3"]}]
    }))
    .unwrap();
    let mut names: Vec<String> = st
        .rows("client_scope")
        .iter()
        .filter(|r| r.str("realm_id") == realm)
        .map(|r| r.str("name").to_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["offline_access", "s3", "s_1"]);
    // Only the representation's scopes are in its lists; the template's `offline_access` stays optional.
    let defaults: Vec<(String, bool)> = st
        .rows("default_client_scope")
        .iter()
        .filter(|r| r.str("realm_id") == realm)
        .map(|r| {
            (
                st.find("client_scope", &[("id", r.str("scope_id"))])
                    .unwrap()
                    .str("name")
                    .to_owned(),
                r.value("default_scope") == &json!(true),
            )
        })
        .collect();
    assert_eq!(
        defaults,
        [
            ("offline_access".to_owned(), false),
            ("s_1".to_owned(), true)
        ]
    );
    // The built-in clients keep no scopes; `c` gets its own, and `s3` the protocol `addClientScopes` gives it.
    assert!(client_scope_names(&st, "account", true).is_empty());
    assert_eq!(client_scope_names(&st, "c", true), ["s3"]);
    assert_eq!(
        st.find("client_scope", &[("name", "s3")])
            .unwrap()
            .str("protocol"),
        "openid-connect"
    );
    let s1 = st
        .find("client_scope", &[("name", "s_1")])
        .unwrap()
        .str("id")
        .to_owned();
    assert!(
        st.find(
            "client_scope_attributes",
            &[("scope_id", &s1), ("name", "n")]
        )
        .unwrap()
        .value("value")
        .is_null()
    );
    let mapper = st
        .find("protocol_mapper", &[("client_scope_id", &s1)])
        .unwrap()
        .str("id")
        .to_owned();
    assert!(
        st.find(
            "protocol_mapper_config",
            &[
                ("protocol_mapper_id", &mapper),
                ("name", "userinfo.token.claim")
            ]
        )
        .is_some()
    );
}

#[test]
fn built_in_roles_given_by_representation_follow_setup_offline_tokens() {
    let role = |st: &Staging, name: &str| {
        let r = st
            .find("keycloak_role", &[("realm_id", "imp-id"), ("name", name)])
            .unwrap();
        (
            r.str("id").to_owned(),
            r.opt("description").map(str::to_owned),
        )
    };
    // The role alone: `setupOfflineTokens` keeps its own and drops the representation's.
    let (st, _) = staged(json!({"roles": {"realm": [{"id": "x1", "name": "offline_access", "description": "mine"}]}})).unwrap();
    assert_eq!(
        role(&st, "offline_access").1.as_deref(),
        Some("${role_offline-access}")
    );
    // Role and scope: both from the representation; `uma_authorization` too, without the default role composite.
    let (st, _) = staged(json!({
        "clientScopes": [{"name": "offline_access"}],
        "roles": {"realm": [{"id": "x1", "name": "offline_access", "description": "mine"}, {"id": "x2", "name": "uma_authorization"}]}
    }))
    .unwrap();
    assert_eq!(
        role(&st, "offline_access"),
        ("x1".to_owned(), Some("mine".to_owned()))
    );
    assert_eq!(role(&st, "uma_authorization").0, "x2");
    assert!(st.find("composite_role", &[("child_role", "x2")]).is_none());
    assert_eq!(
        st.rows("client_scope")
            .iter()
            .filter(|r| r.str("name") == "offline_access")
            .count(),
        1
    );
}

#[test]
fn given_key_providers_and_policies_replace_the_templates() {
    let (st, realm) = staged(json!({"components": {
        "org.keycloak.keys.KeyProvider": [{"id": "k1", "name": "hmac", "providerId": "hmac-generated", "config": {"priority": ["5"]}}],
        "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy": [
            {"name": "Max", "providerId": "max-clients", "subType": "anonymous", "config": {"max-clients": ["3"]}}]
    }}))
    .unwrap();
    let components: Vec<String> = st
        .rows("component")
        .iter()
        .filter(|r| r.str("realm_id") == realm)
        .map(|r| r.str("name").to_owned())
        .collect();
    assert_eq!(components.len(), 2, "{components:?}");
    // `validateConfiguration` generated the secret.
    assert!(
        st.find(
            "component_config",
            &[("component_id", "k1"), ("name", "secret")]
        )
        .is_some()
    );
    assert!(matches!(
        staged(
            json!({"components": {"org.keycloak.keys.KeyProvider": [{"name": "x", "providerId": "nope"}]}})
        ),
        Err(Failure::Server(_))
    ));
}

#[test]
fn built_in_clients_given_by_representation_replace_the_templates() {
    let (st, realm) = staged(json!({
        "clients": [{"clientId": "realm-management", "bearerOnly": true}, {"clientId": "security-admin-console", "publicClient": true},
                    {"clientId": "account", "publicClient": true}],
        "roles": {"client": {"realm-management": [{"name": "realm-admin"}, {"name": "view-users"}]}}
    }))
    .unwrap();
    let rm = client(&st, "realm-management").str("id").to_owned();
    let names: Vec<String> = st
        .rows("keycloak_role")
        .iter()
        .filter(|r| r.opt("client") == Some(rm.as_str()))
        .map(|r| r.str("name").to_owned())
        .collect();
    // `checkRealmAdminManagementRoles` adds the 16 missing admin roles, then impersonation.
    assert_eq!(names.len(), 19, "{names:?}");
    let admin = st
        .find("keycloak_role", &[("client", &rm), ("name", "realm-admin")])
        .unwrap()
        .str("id")
        .to_owned();
    assert_eq!(
        st.rows("composite_role")
            .iter()
            .filter(|r| r.str("composite") == admin)
            .count(),
        17
    );
    // `account-console` went with the template's `account`; `delete-account` is set up on the given one.
    assert!(
        st.find(
            "client",
            &[("realm_id", &realm), ("client_id", "account-console")]
        )
        .is_none()
    );
    let account = client(&st, "account").str("id").to_owned();
    assert!(
        st.find(
            "keycloak_role",
            &[("client", &account), ("name", "delete-account")]
        )
        .is_some()
    );
    // The console gets the locale mapper.
    let console = client(&st, "security-admin-console").str("id").to_owned();
    assert!(
        st.find(
            "protocol_mapper",
            &[("client_id", &console), ("name", "locale")]
        )
        .is_some()
    );
}

#[test]
fn deprecated_collections_become_clients_and_scope_mappings() {
    let (st, _) = staged(json!({
        "applications": [{"name": "app", "secret": "s"}],
        "oauthClients": [{"name": "oc", "secret": "s"}],
        "roles": {"application": {"app": [{"name": "ar"}]}},
        "applicationScopeMappings": {"app": [{"client": "oc", "roles": ["ar"]}]}
    }))
    .unwrap();
    assert_eq!(client(&st, "app").value("name"), &Value::Null);
    let oc = client(&st, "oc");
    assert_eq!(
        (oc.value("consent_required"), oc.value("full_scope_allowed")),
        (&json!(true), &json!(false))
    );
    let oc = oc.str("id").to_owned();
    let app = client(&st, "app").str("id").to_owned();
    let ar = st
        .find("keycloak_role", &[("client", &app), ("name", "ar")])
        .unwrap()
        .str("id")
        .to_owned();
    assert!(
        st.find("scope_mapping", &[("client_id", &oc), ("role_id", &ar)])
            .is_some()
    );
}

#[test]
fn an_older_keycloak_version_runs_the_import_migrations() {
    let (st, realm) = staged(json!({
        "keycloakVersion": "24.0.5",
        "clientScopes": [],
        "clients": [{"clientId": "c", "publicClient": true}, {"clientId": "b", "bearerOnly": true}]
    }))
    .unwrap();
    // 25.0.0 adds `basic` to the OIDC clients that are not bearer-only, 26.1.0 `service_account`; 18.0.0 (`acr`) and
    // 24.0.0 (HS512 provider, user profile) are older than the representation.
    assert_eq!(client_scope_names(&st, "c", true), ["basic"]);
    assert!(client_scope_names(&st, "b", true).is_empty());
    assert!(
        st.find(
            "client_scope",
            &[("realm_id", &realm), ("name", "service_account")]
        )
        .is_some()
    );
    assert!(
        st.find("client_scope", &[("realm_id", &realm), ("name", "acr")])
            .is_none()
    );
    assert!(
        st.find(
            "component",
            &[
                ("realm_id", &realm),
                ("provider_id", "declarative-user-profile")
            ]
        )
        .is_none()
    );
}

#[test]
fn optional_executions_move_into_a_conditional_sub_flow() {
    let (st, realm) = staged(json!({
        "authenticationFlows": [{"alias": "f", "providerId": "basic-flow", "topLevel": true, "builtIn": false,
            "authenticationExecutions": [{"authenticator": "auth-otp-form", "requirement": "OPTIONAL", "priority": 30}]}]
    }))
    .unwrap();
    let parent = st
        .find(
            "authentication_flow",
            &[("realm_id", &realm), ("alias", "f")],
        )
        .unwrap()
        .str("id")
        .to_owned();
    let sub = st
        .find(
            "authentication_flow",
            &[
                ("realm_id", &realm),
                ("alias", "f - auth-otp-form - Conditional"),
            ],
        )
        .unwrap();
    assert_eq!(sub.value("top_level"), &json!(false));
    let sub = sub.str("id").to_owned();
    let link = st
        .find(
            "authentication_execution",
            &[("flow_id", &parent), ("auth_flow_id", &sub)],
        )
        .unwrap();
    assert_eq!(
        (link.value("requirement"), link.value("priority")),
        (&json!(1), &json!(30))
    );
    let mut inner: Vec<(String, i64, i64)> = st
        .rows("authentication_execution")
        .iter()
        .filter(|r| r.str("flow_id") == sub)
        .map(|r| {
            (
                r.str("authenticator").to_owned(),
                r.value("requirement").as_i64().unwrap(),
                r.value("priority").as_i64().unwrap(),
            )
        })
        .collect();
    inner.sort();
    assert_eq!(
        inner,
        [
            ("auth-otp-form".to_owned(), 0, 20),
            ("conditional-user-configured".to_owned(), 0, 10)
        ]
    );
}

#[test]
fn organizations_get_their_group_domains_identity_providers_and_members() {
    let (st, realm) = staged(json!({
        "organizationsEnabled": true,
        "identityProviders": [{"alias": "i", "providerId": "oidc", "enabled": true, "config": {"clientId": "x"}}],
        "users": [{"username": "m"}],
        "organizations": [{"name": "o", "enabled": false, "domains": [{"name": "A.example"}, {"name": " "}],
            "attributes": {"k": ["1"], "e": []}, "identityProviders": [{"alias": "i"}],
            "members": [{"username": "M", "membershipType": "MANAGED"}]}]
    }))
    .unwrap();
    let org = st
        .find("org", &[("realm_id", &realm), ("alias", "o")])
        .unwrap();
    let (id, group) = (org.str("id").to_owned(), org.str("group_id").to_owned());
    let g = st.find("keycloak_group", &[("id", &group)]).unwrap();
    assert_eq!((g.str("name"), g.value("type")), (id.as_str(), &json!(1)));
    let domains: Vec<String> = st
        .rows("org_domain")
        .iter()
        .filter(|r| r.str("org_id") == id)
        .map(|r| r.str("name").to_owned())
        .collect();
    assert_eq!(domains, ["a.example"]);
    let attributes: Vec<String> = st
        .rows("group_attribute")
        .iter()
        .filter(|r| r.str("group_id") == group)
        .map(|r| r.str("name").to_owned())
        .collect();
    assert_eq!(attributes, ["k"]);
    let idp = st
        .find(
            "identity_provider",
            &[("realm_id", &realm), ("provider_alias", "i")],
        )
        .unwrap();
    assert_eq!(
        (idp.str("organization_id"), idp.value("enabled")),
        (id.as_str(), &json!(false))
    );
    let user = st
        .find("user_entity", &[("realm_id", &realm), ("username", "m")])
        .unwrap()
        .str("id")
        .to_owned();
    let membership = st
        .find(
            "user_group_membership",
            &[("user_id", &user), ("group_id", &group)],
        )
        .unwrap();
    assert_eq!(membership.str("membership_type"), "UNMANAGED");
    // A realm with organizations disabled refuses them at the organization group.
    assert_eq!(
        staged(json!({"organizations": [{"name": "o"}]})).err(),
        Some(Failure::BadRequest(
            "Can not update organization group".into()
        ))
    );
}
