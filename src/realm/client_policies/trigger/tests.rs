use serde_json::json;

use super::*;

fn jwt(payload: &str, alias: &'static str) -> JwtGrant<'static> {
    JwtGrant {
        payload: Box::leak(payload.to_owned().into_boxed_str()).as_bytes(),
        identity_provider: Some(alias),
        default_scopes_outside_token: vec!["basic".into()],
    }
}

fn run_jwt(
    profiles: &str,
    policies: &str,
    grant: &JwtGrant,
    scope: Option<&str>,
) -> Result<Option<Vec<String>>, Refusal> {
    let client = facts();
    let mut t = Trigger::new(Event::JwtAuthorizationGrant);
    t.jwt = Some(grant);
    t.scope_param = scope;
    t.client = Some(&client);
    trigger(Some(profiles), Some(policies), &mut t).map(|o| o.restricted_scopes)
}

fn facts() -> ClientFacts {
    ClientFacts {
        client_id: "c".into(),
        protocol: Some("openid-connect".into()),
        public_client: false,
        bearer_only: false,
        client_authenticator_type: Some("client-secret".into()),
        roles: vec!["r1".into()],
        attributes: vec![("a".into(), "1".into())],
        default_scopes: vec!["basic".into(), "profile".into()],
        optional_scopes: vec!["address".into()],
        secret: Some("secret".into()),
    }
}

const GRANT_POLICY: &str = r#"{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"grant-type","configuration":{"is-negative-logic":false,"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"]}}],"profiles":["e"]}]}"#;

fn claim_profile(config: &str) -> String {
    format!(
        r#"{{"profiles":[{{"name":"e","executors":[{{"executor":"jwt-claim-enforcer","configuration":{config}}}]}}]}}"#
    )
}

fn refusal<T>(error: &str, detail: &str) -> Result<T, Refusal> {
    Err(Refusal::Policy {
        error: error.into(),
        detail: detail.into(),
    })
}

fn invalid<T>(detail: &str) -> Result<T, Refusal> {
    refusal("invalid_request", detail)
}

#[test]
fn the_claim_enforcer_checks_presence_type_and_value() {
    let run = |config: &str, payload: &str| {
        run_jwt(
            &claim_profile(config),
            GRANT_POLICY,
            &jwt(payload, "idp"),
            None,
        )
    };
    assert_eq!(
        run(r#"{"claim-name":"username"}"#, r#"{"sub":"s"}"#),
        invalid("Required claim 'username' is missing from the token")
    );
    assert_eq!(
        run(r#"{"claim-name":"username"}"#, r#"{"username":null}"#),
        invalid("Required claim 'username' is missing from the token")
    );
    assert_eq!(
        run(r#"{"claim-name":"username"}"#, r#"{"username":{}}"#),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"claim-name":"username","allowed-value":" "}"#,
            r#"{"username":[1]}"#
        ),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"claim-name":"username","allowed-value":"x"}"#,
            r#"{"username":{"a":1}}"#
        ),
        invalid("Value type for claim 'username' not allowed")
    );
    assert_eq!(
        run(
            r#"{"claim-name":"username","allowed-value":"x"}"#,
            r#"{"username":true}"#
        ),
        invalid("Value type for claim 'username' not allowed")
    );
    assert_eq!(
        run(
            r#"{"claim-name":"sub","allowed-value":"basic-user-id-1"}"#,
            r#"{"sub":"basic-user-id"}"#
        ),
        invalid("Value for claim 'sub' not allowed")
    );
    assert_eq!(
        run(
            r#"{"claim-name":"level","allowed-value":"^(3|5)$"}"#,
            r#"{"level":3}"#
        ),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"claim-name":"level","allowed-value":"3\.0"}"#,
            r#"{"level":3.0}"#
        ),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"claim-name":"level","allowed-value":"^(3|5)$"}"#,
            r#"{"level":2}"#
        ),
        invalid("Value for claim 'level' not allowed")
    );
    assert_eq!(
        run(r#"{}"#, r#"{"level":2}"#),
        invalid("Invalid configuration")
    );
}

#[test]
fn policies_run_only_when_their_conditions_hold() {
    let profile = claim_profile(r#"{"claim-name":"missing"}"#);
    let run =
        |policies: &str, alias: &'static str| run_jwt(&profile, policies, &jwt("{}", alias), None);
    let refused = invalid("Required claim 'missing' is missing from the token");
    assert_eq!(run(GRANT_POLICY, "idp"), refused);
    assert_eq!(run(&GRANT_POLICY.replace("true", "false"), "idp"), Ok(None));
    assert_eq!(
        run(
            &GRANT_POLICY.replace(
                r#""is-negative-logic":false"#,
                r#""is-negative-logic":true"#
            ),
            "idp"
        ),
        Ok(None)
    );
    assert_eq!(
        run(&GRANT_POLICY.replace("jwt-bearer", "x"), "idp"),
        Ok(None)
    );
    let idp = |negative: bool, aliases: &str| {
        format!(
            r#"{{"policies":[{{"name":"p","enabled":true,"conditions":[{{"condition":"identity-provider-alias","configuration":{{"is-negative-logic":{negative},"identity_provider_aliases":{aliases}}}}}],"profiles":["e"]}}]}}"#
        )
    };
    assert_eq!(run(&idp(false, r#"["other","idp"]"#), "idp"), refused);
    assert_eq!(run(&idp(false, r#"["other"]"#), "idp"), Ok(None));
    assert_eq!(run(&idp(true, r#"["other"]"#), "idp"), refused);
    assert!(matches!(
        run(&idp(false, "null"), "idp"),
        Err(Refusal::Runtime(_))
    ));
    // No condition, or only abstaining ones: not satisfied.
    assert_eq!(
        run(
            r#"{"policies":[{"name":"p","enabled":true,"profiles":["e"]}]}"#,
            "idp"
        ),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"acr-condition"}],"profiles":["e"]}]}"#,
            "idp"
        ),
        Ok(None)
    );
    assert_eq!(
        run(
            r#"{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"acr-condition"},{"condition":"any-client"}],"profiles":["e"]}]}"#,
            "idp"
        ),
        refused
    );
    // A global profile's executors ignore the event; an unknown profile is skipped.
    assert_eq!(
        run(
            &GRANT_POLICY.replace(r#""e""#, r#""fapi-1-advanced","nope""#),
            "idp"
        ),
        Ok(None)
    );
}

fn policy(conditions: &str) -> String {
    format!(
        r#"{{"policies":[{{"name":"p","enabled":true,"conditions":{conditions},"profiles":["e"]}}]}}"#
    )
}

const REJECT: &str =
    r#"{"profiles":[{"name":"e","executors":[{"executor":"reject-request","configuration":{}}]}]}"#;

fn rejected(
    event: Event,
    client: Option<&ClientFacts>,
    conditions: &str,
    scope: Option<&str>,
) -> bool {
    let mut t = Trigger::new(event);
    t.client = client;
    t.scope_param = scope;
    let mut rep = json!({"clientId": "new", "publicClient": true, "protocol": "openid-connect"});
    if event == Event::Register {
        t.proposed = Some(&mut rep);
    }
    match trigger(Some(REJECT), Some(&policy(conditions)), &mut t) {
        Ok(_) => false,
        Err(Refusal::Policy { error, detail }) => {
            assert_eq!(
                (error.as_str(), detail.as_str()),
                ("invalid_request", "Request not allowed")
            );
            true
        }
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn client_conditions_vote_on_the_events_they_list() {
    let c = facts();
    let roles = r#"[{"condition":"client-roles","configuration":{"roles":["x","r1"]}}]"#;
    assert!(rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        roles,
        None
    ));
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        roles,
        None
    ));
    assert!(rejected(Event::Updated, Some(&c), roles, None));
    assert!(!rejected(Event::Update, None, roles, None));
    // ABSTAIN on the password grant, `REGISTER`, `VIEW`: the policy has no YES.
    assert!(!rejected(
        Event::ResourceOwnerPasswordCredentialsRequest,
        Some(&c),
        roles,
        None
    ));
    assert!(!rejected(Event::Register, None, roles, None));
    assert!(!rejected(Event::View, Some(&c), roles, None));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        r#"[{"condition":"client-roles","configuration":{"roles":["x"]}}]"#,
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        r#"[{"condition":"client-roles","configuration":{}}]"#,
        None
    ));

    let access = |types: &str| {
        format!(r#"[{{"condition":"client-access-type","configuration":{{"type":{types}}}}}]"#)
    };
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &access(r#"["confidential"]"#),
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &access(r#"["public"]"#),
        None
    ));
    // `REGISTER` reads the proposed representation.
    assert!(rejected(
        Event::Register,
        None,
        &access(r#"["public"]"#),
        None
    ));
    assert!(!rejected(
        Event::Register,
        None,
        &access(r#"["confidential"]"#),
        None
    ));

    let protocol = |p: &str| {
        format!(r#"[{{"condition":"client-type","configuration":{{"protocol":"{p}"}}}}]"#)
    };
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &protocol("openid-connect"),
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &protocol("saml"),
        None
    ));
    assert!(rejected(
        Event::Register,
        None,
        &protocol("openid-connect"),
        None
    ));

    let attributes = |a: &str| {
        format!(
            r#"[{{"condition":"client-attributes","configuration":{{"attributes":{}}}}}]"#,
            serde_json::to_string(a).unwrap()
        )
    };
    assert!(rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        &attributes(r#"[{"key":"a","value":"1"}]"#),
        None
    ));
    assert!(rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        &attributes("[]"),
        None
    ));
    assert!(!rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        &attributes(r#"[{"key":"a","value":"2"}]"#),
        None
    ));
    assert!(!rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        &attributes(r#"[{"key":"a","value":"1"},{"key":"a","value":"1"}]"#),
        None
    ));

    let scopes = |kind: &str, s: &str| {
        format!(
            r#"[{{"condition":"client-scopes","configuration":{{"type":"{kind}","scopes":{s}}}}}]"#
        )
    };
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &scopes("Default", r#"["profile"]"#),
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &scopes("Default", r#"["address"]"#),
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &scopes("Optional", r#"["address"]"#),
        None
    ));
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &scopes("Optional", r#"["address"]"#),
        Some("email address")
    ));
    assert!(rejected(
        Event::JwtAuthorizationGrant,
        Some(&c),
        &scopes("Any", r#"["address"]"#),
        Some("address")
    ));
    assert!(!rejected(
        Event::ResourceOwnerPasswordCredentialsRequest,
        Some(&c),
        &scopes("Any", r#"["profile"]"#),
        None
    ));
}

#[test]
fn grant_type_and_updater_conditions_follow_the_event() {
    let c = facts();
    let grant = |g: &str| {
        format!(r#"[{{"condition":"grant-type","configuration":{{"grant_types":["{g}"]}}}}]"#)
    };
    assert!(rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        &grant("client_credentials"),
        None
    ));
    assert!(!rejected(
        Event::ServiceAccountTokenResponse,
        Some(&c),
        &grant("client_credentials"),
        None
    ));
    assert!(rejected(
        Event::ResourceOwnerPasswordCredentialsRequest,
        Some(&c),
        &grant("password"),
        None
    ));
    // A NO on the request, an ABSTAIN on the response: only the response is refused.
    let mixed = r#"[{"condition":"any-client"},{"condition":"grant-type","configuration":{"grant_types":["password"]}}]"#;
    assert!(!rejected(
        Event::ServiceAccountTokenRequest,
        Some(&c),
        mixed,
        None
    ));
    assert!(rejected(
        Event::ServiceAccountTokenResponse,
        Some(&c),
        mixed,
        None
    ));

    let updater = |u: Updater, sources: &str| {
        let mut t = Trigger::new(Event::Update);
        t.updater = Some(u);
        trigger(
            Some(REJECT),
            Some(&policy(&format!(
                r#"[{{"condition":"client-updater-context","configuration":{{"update-client-source":{sources}}}}}]"#
            ))),
            &mut t,
        )
        .is_err()
    };
    assert!(updater(
        Updater::RegistrationAccessToken,
        r#"["ByRegistrationAccessToken"]"#
    ));
    assert!(!updater(
        Updater::Anonymous,
        r#"["ByRegistrationAccessToken"]"#
    ));
    assert!(updater(
        Updater::AuthenticatedUser,
        r#"["ByInitialAccessToken","ByAuthenticatedUser"]"#
    ));
}

fn register(executor: &str, config: &str, rep: &mut Value) -> Result<Outcome, Refusal> {
    let profiles = format!(
        r#"{{"profiles":[{{"name":"e","executors":[{{"executor":"{executor}","configuration":{config}}}]}}]}}"#
    );
    let mut t = Trigger::new(Event::Register);
    t.updater = Some(Updater::Anonymous);
    t.proposed = Some(rep);
    trigger(
        Some(&profiles),
        Some(&policy(r#"[{"condition":"any-client"}]"#)),
        &mut t,
    )
}

#[test]
fn registration_executors_auto_configure_then_validate() {
    let mut rep =
        json!({"clientId": "n", "directAccessGrantsEnabled": true, "implicitFlowEnabled": false});
    assert_eq!(
        register("reject-ropc-grant", r#"{"auto-configure":false}"#, &mut rep),
        refusal(
            "invalid_client_metadata",
            "Invalid client metadata: resource owner password credentials grant enabled"
        )
    );
    assert!(register("reject-ropc-grant", r#"{"auto-configure":true}"#, &mut rep).is_ok());
    assert_eq!(rep["directAccessGrantsEnabled"], false);
    assert!(matches!(
        register("reject-ropc-grant", "{}", &mut rep),
        Err(Refusal::Runtime(_))
    ));
    assert!(matches!(
        register(
            "reject-implicit-grant",
            r#"{"auto-configure":false}"#,
            &mut json!({})
        ),
        Err(Refusal::Runtime(_))
    ));

    let mut rep = json!({"clientId": "n"});
    assert_eq!(
        register("pkce-enforcer", r#"{"auto-configure":false}"#, &mut rep),
        refusal(
            "invalid_client_metadata",
            "Invalid client metadata: code_challenge_method"
        )
    );
    assert!(register("pkce-enforcer", r#"{"auto-configure":true}"#, &mut rep).is_ok());
    assert_eq!(rep["attributes"]["pkce.code.challenge.method"], "S256");

    let mut rep = json!({"clientId": "n", "fullScopeAllowed": true});
    assert_eq!(
        register(
            "full-scope-disabled",
            r#"{"auto-configure":false}"#,
            &mut rep
        ),
        refusal(
            "invalid_registration",
            "Not permitted to enable fullScopeAllowed"
        )
    );
    assert!(
        register(
            "full-scope-disabled",
            r#"{"auto-configure":false}"#,
            &mut json!({})
        )
        .is_ok()
    );

    let mut rep = json!({"clientId": "n"});
    assert_eq!(
        register("consent-required", r#"{"auto-configure":false}"#, &mut rep),
        refusal(
            "invalid_registration",
            "Client is required to enable consentRequired"
        )
    );
    assert!(register("consent-required", r#"{"auto-configure":true}"#, &mut rep).is_ok());
    assert_eq!(rep["consentRequired"], true);

    let mut rep = json!({"clientId": "n"});
    assert!(
        register("secure-client-authenticator", r#"{"allowed-client-authenticators":["client-jwt"],"default-client-authenticator":"client-jwt"}"#, &mut rep).is_ok()
    );
    assert_eq!(rep["clientAuthenticatorType"], "client-jwt");
    assert_eq!(
        register(
            "secure-client-authenticator",
            r#"{"allowed-client-authenticators":["client-x509"]}"#,
            &mut rep
        ),
        refusal(
            "invalid_client_metadata",
            "Invalid client metadata: token_endpoint_auth_method"
        )
    );
    assert!(
        register(
            "secure-client-authenticator",
            r#"{"allowed-client-authenticators":[]}"#,
            &mut json!({"publicClient": true})
        )
        .is_ok()
    );

    assert_eq!(
        register(
            "registration-access-token-rotation-disabled",
            "{}",
            &mut json!({})
        )
        .map(|o| o.rotation_disabled),
        Ok(true)
    );
    assert!(register("secure-logout", "{}", &mut json!({})).is_ok());
    assert_eq!(
        register(
            "secure-logout",
            "{}",
            &mut json!({"frontchannelLogout": true})
        ),
        refusal(
            "invalid_registration",
            "Front-channel logout is not allowed for this client"
        )
    );
    assert!(matches!(
        register(
            "secure-logout",
            r#"{"allow-front-channel-logout":null}"#,
            &mut json!({})
        ),
        Err(Refusal::Runtime(_))
    ));

    let mut rep = json!({"attributes": {"id.token.signed.response.alg": "ES512"}});
    assert!(
        register(
            "secure-signature-algorithm",
            r#"{"default-algorithm":"RS256"}"#,
            &mut rep
        )
        .is_ok()
    );
    assert_eq!(rep["attributes"]["id.token.signed.response.alg"], "ES512");
    assert_eq!(
        rep["attributes"]["token.endpoint.auth.signing.alg"],
        "PS256"
    );
    assert_eq!(
        register(
            "secure-ciba-req-sig-algorithm",
            "{}",
            &mut json!({"attributes": {"ciba.backchannel.auth.request.signing.alg": "RS256"}})
        ),
        refusal("invalid_request", "not allowed signature algorithm.")
    );

    let mut rep = json!({"rootUrl": "https://app.example"});
    assert!(register("secure-client-uris", "{}", &mut rep).is_ok());
    assert_eq!(rep["redirectUris"], json!(["https://app.example"]));
    assert_eq!(
        register(
            "secure-client-uris",
            "{}",
            &mut json!({"attributes": {"request.uris": "https://a ## http://b"}})
        ),
        refusal("invalid_client_metadata", "Invalid requestUris")
    );
}

#[test]
fn cfg_delimiter_splits_as_java() {
    use super::java_split_cfg;
    assert_eq!(java_split_cfg(""), vec![String::new()]);
    assert_eq!(java_split_cfg("a ## b##c"), vec!["a", "b", "c"]);
    assert_eq!(java_split_cfg("a##"), vec!["a"]);
    assert_eq!(java_split_cfg("##a"), vec!["", "a"]);
    assert!(java_split_cfg("##").is_empty());
}

#[test]
fn token_request_executors() {
    let c = facts();
    let any = policy(r#"[{"condition":"any-client"}]"#);
    let run = |event: Event, executor: &str, config: &str, assertion: Option<&str>| {
        let profiles = format!(
            r#"{{"profiles":[{{"name":"e","executors":[{{"executor":"{executor}","configuration":{config}}}]}}]}}"#
        );
        let mut t = Trigger::new(event);
        t.client = Some(&c);
        t.client_assertion = assertion;
        trigger(Some(&profiles), Some(&any), &mut t)
    };
    assert_eq!(
        run(
            Event::ResourceOwnerPasswordCredentialsRequest,
            "reject-ropc-grant",
            "{}",
            None
        ),
        refusal(
            "invalid_grant",
            "resource owner password credentials grant is prohibited."
        )
    );
    assert!(
        run(
            Event::ServiceAccountTokenRequest,
            "reject-ropc-grant",
            "{}",
            None
        )
        .is_ok()
    );
    assert_eq!(
        run(
            Event::ServiceAccountTokenRequest,
            "holder-of-key-enforcer",
            "{}",
            None
        ),
        invalid("Client Certification missing for MTLS HoK Token Binding")
    );
    assert_eq!(
        run(
            Event::ServiceAccountTokenRequest,
            "use-lightweight-access-token",
            "{}",
            None
        )
        .map(|o| o.lightweight),
        Ok(true)
    );
    assert_eq!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-client-authenticator",
            r#"{"allowed-client-authenticators":["client-jwt"]}"#,
            None
        ),
        invalid("Configured client authentication method not allowed for client")
    );
    assert!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-client-authenticator",
            r#"{"allowed-client-authenticators":["client-secret"]}"#,
            None
        )
        .is_ok()
    );
    let rs256 = "eyJhbGciOiJSUzI1NiJ9.e30.x";
    let es256 = "eyJhbGciOiJFUzI1NiJ9.e30.x";
    assert_eq!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-signature-algorithm-signed-jwt",
            "{}",
            Some(rs256)
        ),
        invalid("not allowed signature algorithm.")
    );
    assert!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-signature-algorithm-signed-jwt",
            "{}",
            Some(es256)
        )
        .is_ok()
    );
    assert!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-signature-algorithm-signed-jwt",
            "{}",
            None
        )
        .is_ok()
    );
    assert_eq!(
        run(
            Event::ServiceAccountTokenRequest,
            "secure-signature-algorithm-signed-jwt",
            "{}",
            Some("x")
        ),
        invalid("not allowed input format.")
    );
}

#[test]
fn the_downscope_executor_restricts_to_the_assertions_scopes() {
    let profiles = r#"{"profiles":[{"name":"e","executors":[{"executor":"downscope-assertion-grant-enforcer","configuration":{}}]}]}"#;
    let run = |payload: &str, scope: Option<&str>| {
        run_jwt(profiles, GRANT_POLICY, &jwt(payload, "idp"), scope)
    };
    let sorted = |r: Result<Option<Vec<String>>, Refusal>| {
        let mut v = r.unwrap().unwrap();
        v.sort();
        v
    };
    assert_eq!(
        sorted(run(r#"{"scope":"email profile"}"#, None)),
        ["basic", "email", "profile"]
    );
    assert_eq!(
        sorted(run(r#"{"scope":"email profile address"}"#, Some("address"))),
        ["address", "basic", "email", "profile"]
    );
    assert_eq!(sorted(run(r#"{}"#, None)), ["basic"]);
    assert_eq!(
        run(r#"{"scope":"email profile"}"#, Some("address email")),
        refusal(
            "invalid_scope",
            "Scopes [address] not present in the initial access token [profile, email]"
        )
    );
    // `JWTAuthorizationGrantDownscopeClientPoliciesTest.java:57`: both sets in Java `HashSet` order.
    assert_eq!(
        run(
            r#"{"scope":"email address"}"#,
            Some("email profile address")
        ),
        refusal(
            "invalid_scope",
            "Scopes [profile] not present in the initial access token [address, email]"
        )
    );
    assert_eq!(
        run(r#"{"scope":["a"]}"#, None),
        invalid("Assertion contains an invalid access token")
    );
}

#[test]
fn saml_executors_check_the_admin_target_client() {
    let profiles = r#"{"profiles":[]}"#;
    let policies = r#"{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"any-client","configuration":{}}],"profiles":["saml-security-profile"]}]}"#;
    let run = |target: &TargetClient, admin: bool| {
        let client = facts();
        let mut t = Trigger::new(Event::Registered);
        t.client = Some(&client);
        t.target = Some(target);
        t.admin = admin;
        trigger(Some(profiles), Some(policies), &mut t).map(|_| ())
    };
    let attrs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>()
    };
    let good = TargetClient {
        facts: ClientFacts {
            protocol: Some("saml".into()),
            attributes: attrs(&[
                ("saml.client.signature", "true"),
                ("saml.server.signature", "true"),
                ("saml.force.post.binding", "true"),
            ]),
            ..facts()
        },
        root_url: Some("https://sp".into()),
        redirect_uris: vec!["https://sp/acs".into()],
        ..TargetClient::default()
    };
    assert_eq!(run(&good, true), Ok(()));
    let cast = run(&good, false);
    assert!(
        matches!(cast, Err(Refusal::Runtime(m)) if m.contains("DynamicClientRegisteredContext cannot be cast"))
    );
    let meta = |d: &str| refusal::<()>("invalid_client_metadata", d);
    let http = TargetClient {
        root_url: Some("http://sp".into()),
        ..good.clone()
    };
    assert_eq!(run(&http, true), meta("Non secure scheme for Root URL"));
    let wildcard = TargetClient {
        redirect_uris: vec!["https://sp/*".into()],
        ..good.clone()
    };
    assert_eq!(
        run(&wildcard, true),
        meta("Unsecure wildcard redirect https://sp/* for Valid redirect URIs")
    );
    let query = TargetClient {
        redirect_uris: vec!["https://sp/*?x".into()],
        ..good.clone()
    };
    assert_eq!(run(&query, true), Ok(()));
    let mut unsigned = good.clone();
    unsigned.facts.attributes = attrs(&[
        ("saml.client.signature", "true"),
        ("saml.force.post.binding", "true"),
    ]);
    assert_eq!(
        run(&unsigned, true),
        meta(
            "Signatures not ensured for the client. Ensure Client signature required and Sign documents or Sign assertions are ON"
        )
    );
    let mut redirect = good.clone();
    redirect
        .facts
        .attributes
        .retain(|(k, _)| k != "saml.force.post.binding");
    assert_eq!(
        run(&redirect, true),
        meta("Force POST binding is not enabled")
    );
    let oidc = TargetClient {
        facts: facts(),
        root_url: Some("http://x".into()),
        ..TargetClient::default()
    };
    assert_eq!(run(&oidc, true), Ok(()));
}

#[test]
fn saml_executors_check_the_endpoint_requests() {
    let profiles = r#"{"profiles":[]}"#;
    let policies = r#"{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"client-type","configuration":{"protocol":"saml"}}],"profiles":["saml-security-profile"]}]}"#;
    let run = |event: Event, attrs: &[(&str, &str)], saml: SamlFacts| {
        let mut client = facts();
        client.protocol = Some("saml".into());
        client.attributes = attrs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut t = Trigger::new(event);
        t.client = Some(&client);
        t.saml = Some(saml);
        trigger(Some(profiles), Some(policies), &mut t).map(|_| ())
    };
    let signed = [
        ("saml.client.signature", "true"),
        ("saml.server.signature", "true"),
    ];
    // The signature enforcer is the first executor of the profile to refuse an unsigned client.
    assert!(
        run(
            Event::SamlAuthnRequest,
            &[("saml.force.post.binding", "true")],
            SamlFacts::default(),
        )
        .is_err_and(|e| matches!(e, Refusal::Policy { error, .. } if error == "invalid_request"))
    );
    let mut ok = signed.to_vec();
    ok.push(("saml.force.post.binding", "true"));
    assert_eq!(
        run(Event::SamlAuthnRequest, &ok, SamlFacts::default()),
        Ok(())
    );
    // REDIRECT binding without `saml.force.post.binding`.
    assert_eq!(
        run(
            Event::SamlLogoutRequest,
            &signed,
            SamlFacts {
                redirect: true,
                ..SamlFacts::default()
            },
        ),
        refusal(
            "invalid_request",
            "REDIRECT binding is used for the logout request and it is not allowed."
        )
    );
    // The explicit ACS URL is checked instead of the client's attributes.
    assert_eq!(
        run(
            Event::SamlAuthnRequest,
            &[
                ("saml.client.signature", "true"),
                ("saml.server.signature", "true"),
                ("saml.force.post.binding", "true"),
                ("saml_assertion_consumer_url_post", "http://x/acs"),
            ],
            SamlFacts {
                acs_url: Some("https://x/acs"),
                ..SamlFacts::default()
            },
        ),
        Ok(())
    );
}
