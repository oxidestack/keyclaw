//! The request lists of `tests/postgres_admin.rs`'s remaining swap tests, a snapshot copied verbatim, replayed by
//! `tests/mssql_admin.rs` on SQL Server. Each list is one scenario of `mssql_admin::scenarios()`.

#![allow(dead_code)]

use super::*;

pub const KP: &str = "org.keycloak.keys.KeyProvider";

pub const USP: &str = "org.keycloak.storage.UserStorageProvider";

pub const LMT: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";

/// Realm imports of the settings a full `RealmRepresentation` carries (item 039-2): the default role, OTP and WebAuthn
/// policies, localization texts, flow bindings by alias, the organization and verifiable-credential switches, a
/// current `keycloakVersion`; then authenticator configs, flows and required actions, and a built-in client.
pub const IMPORTS_039_2: [(&str, &str, &str); 4] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings","enabled":true,"keycloakVersion":"26.5.3","defaultRole":{"id":"0e9f9d4e-2f7b-4d43-9d39-8e1f3c1a0b01","name":"default-roles-imp-settings","composite":true,"clientRole":false,"containerId":"x","attributes":{"a":["1"]}},"otpPolicyType":"hotp","otpPolicyAlgorithm":"HmacSHA256","otpPolicyDigits":8,"otpPolicyLookAheadWindow":2,"otpPolicyPeriod":45,"otpPolicyCodeReusable":true,"otpSupportedApplications":["FreeOTP"],"webAuthnPolicyRpEntityName":"rp","webAuthnPolicySignatureAlgorithms":["ES256"],"webAuthnPolicyAttestationConveyancePreference":"direct","webAuthnPolicyCreateTimeout":30,"webAuthnPolicyAvoidSameAuthenticatorRegister":true,"webAuthnPolicyAcceptableAaguids":["a1","a2"],"webAuthnPolicyExtraOrigins":[],"webAuthnPolicyPasswordlessRpId":"localhost","webAuthnPolicyPasswordlessPasskeysEnabled":true,"localizationTexts":{"en":{"a":"A","b":"B"},"de":{"a":"Ä"}},"browserFlow":"direct grant","registrationFlow":"registration","directGrantFlow":"browser","resetCredentialsFlow":"reset credentials","clientAuthenticationFlow":"clients","dockerAuthenticationFlow":"docker auth","firstBrokerLoginFlow":"browser","organizationsEnabled":true,"verifiableCredentialsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings-bad-flow","browserFlow":"nope"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings-otp-only","otpPolicyType":"totp"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // `AdminConsoleWhoAmILocaleTest`'s locale-on realm: the built-in `admin-cli` given by the representation.
        r#"{"realm":"imp-admin-cli","enabled":true,"internationalizationEnabled":true,"supportedLocales":["en","de"],"defaultLocale":"en","users":[{"username":"u","enabled":true,"email":"u@x.org","emailVerified":true,"firstName":"My","lastName":"Locale","attributes":{"locale":["de"]},"credentials":[{"type":"password","value":"password"}],"clientRoles":{"realm-management":["realm-admin"]}}],"clients":[{"clientId":"admin-cli","enabled":true,"name":"admin-cli","secret":"secret","attributes":{"security.admin.console":"true"},"directAccessGrantsEnabled":true},{"clientId":"admin-cli-not-allowed","enabled":true,"name":"admin-cli-not-allowed","secret":"secret","attributes":{"security.admin.console":null},"directAccessGrantsEnabled":true}]}"#,
    ),
];

/// Realm imports of client scopes, components, built-in clients and the deprecated collections (item 039-3): client
/// scopes with mappers, attributes and the realm's default lists; the built-in `offline_access` and
/// `uma_authorization` given by representation; key providers and client registration policies; built-in clients that
/// replace the ones `RealmManager` would set up; `applications`, `oauthClients` and `applicationScopeMappings`.
pub const IMPORTS_039_3: [(&str, &str, &str); 11] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-scopes","clientScopes":[{"name":"s1","description":"d","protocol":"openid-connect","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"false","empty":"","nul":null},"protocolMappers":[{"name":"m1","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y","id.token.claim":"true","e":""}}]},{"id":"3f1e2a6c-5b7d-4c8e-9f01-23456789abcd","name":"s2","protocol":"saml"},{"name":"s3"}],"defaultDefaultClientScopes":["s1","missing","s3"],"defaultOptionalClientScopes":["s2"],"clients":[{"clientId":"c1","publicClient":true},{"clientId":"c2","publicClient":true,"defaultClientScopes":["s3"],"optionalClientScopes":["s1"]}],"roles":{"realm":[{"name":"r"}]},"scopeMappings":[{"clientScope":"s1","roles":["r"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-scopes-empty","clientScopes":[]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-both","clientScopes":[{"id":"9a0b1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d","name":"offline_access","protocol":"openid-connect","attributes":{"display.on.consent.screen":"true"}}],"roles":{"realm":[{"id":"0b1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d3e","name":"offline_access","description":"mine"},{"name":"uma_authorization","description":"uma"}]},"scopeMappings":[{"clientScope":"offline_access","roles":["offline_access"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-role","roles":{"realm":[{"id":"1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f","name":"offline_access","description":"mine"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-scope","clientScopes":[{"name":"offline_access","protocol":"openid-connect"},{"name":"other"}],"defaultOptionalClientScopes":["offline_access"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-keys","components":{"org.keycloak.keys.KeyProvider":[{"id":"2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a","name":"hmac","providerId":"hmac-generated","subComponents":{},"config":{"priority":["50"],"algorithm":["HS256"]}},{"name":"aes","providerId":"aes-generated","config":{"priority":["10"]}}],"org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy":[{"name":"Max Clients Limit","providerId":"max-clients","subType":"anonymous","subComponents":{},"config":{"max-clients":["20"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-bad-component","components":{"org.keycloak.keys.KeyProvider":[{"name":"x","providerId":"nope","config":{}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // `realm-management` without `admin-cli` (its setup postponed) and with only some admin roles.
        r#"{"realm":"imp-rm","clients":[{"clientId":"realm-management","bearerOnly":true,"name":"RM"}],"roles":{"client":{"realm-management":[{"name":"realm-admin","composite":true,"composites":{"client":{"realm-management":["view-users"]}}},{"name":"view-users"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-console","clients":[{"clientId":"security-admin-console","publicClient":true,"redirectUris":["/admin/imp-console/console/*"]},{"clientId":"broker","bearerOnly":true}],"roles":{"client":{"broker":[{"name":"read-token","description":"rt"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-account","clients":[{"clientId":"account","publicClient":true},{"clientId":"account-console","publicClient":true}],"roles":{"client":{"account":[{"name":"manage-account"},{"name":"view-profile"}]}},"defaultRoles":["x"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-deprecated","applications":[{"name":"app","secret":"s","redirectUris":["http://localhost/*"]}],"oauthClients":[{"name":"oc","secret":"s"}],"roles":{"realm":[{"name":"u","composite":true,"composites":{"application":{"app":["ar"]}}}],"application":{"app":[{"name":"ar"}]}},"applicationScopeMappings":{"app":[{"client":"oc","roles":["ar"]}]},"clientTemplates":[{"name":"tpl","protocol":"openid-connect"}],"users":[{"username":"du","applicationRoles":{"app":["ar"]}}]}"#,
    ),
];

/// password changes under `passwordHistory` / `passwordAge` keep the replaced password as a
/// `password-history` row and trim the history (priority shifts and version bumps included). Each user is imported
/// with a password only, so the import's own credential priorities (a separate quirk) do not show.
pub const PASSWORD_HISTORY_LIFECYCLE: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ph","enabled":true,"passwordPolicy":"passwordHistory(3)","users":[{"username":"pa","enabled":true,"credentials":[{"type":"password","value":"Pass-1"}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-3"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-4"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-5"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}",
        r#"{"credentials":[{"type":"password","value":"Pass-6"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"pc","enabled":true,"passwordPolicy":"passwordHistory(2) and passwordAge(1)","users":[{"username":"pc","enabled":true,"credentials":[{"type":"password","value":"C-1"}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/pc/users/{{user:pc:pc}}/reset-password",
        r#"{"type":"password","value":"C-2"}"#,
    ),
];

/// Realm imports with sub-collections, one realm per collection, in the shapes upstream's test framework
/// sends (`RealmConfigBuilder`, `ClientConfigBuilder`, `UserConfigBuilder`, `IdentityProviderBuilder`, client
/// policies) and a few export-style extras.
pub const IMPORTS: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-clients","enabled":true,"clients":[{"clientId":"test-public","enabled":true,"publicClient":true},{"clientId":"conf","enabled":true,"publicClient":false,"secret":"test-secret","attributes":{"oauth2.jwt.authorization.grant.enabled":"true"}},{"clientId":"sa","enabled":true,"serviceAccountsEnabled":true,"clientAuthenticatorType":"federated-jwt","attributes":{"jwt.credential.issuer":"idp","jwt.credential.sub":"ext"}},{"clientId":"web","enabled":true,"secret":"s","name":"Web","description":"d","rootUrl":"http://localhost:8080","baseUrl":"/app","adminUrl":"http://localhost:8080/admin","redirectUris":["http://localhost:8080/*","/rel/*"],"directAccessGrantsEnabled":true,"consentRequired":true,"defaultClientScopes":["email","profile"],"optionalClientScopes":["address"],"protocolMappers":[{"name":"hc","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y","access.token.claim":"true","empty":""}}]},{"clientId":"gen","enabled":true},{"clientId":"bearer","bearerOnly":true,"webOrigins":["+"],"fullScopeAllowed":false}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-idps","enabled":true,"identityProviders":[{"alias":"oidc-idp","providerId":"oidc","enabled":true,"config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","validateSignature":"true","supportsClientAssertions":"true"}},{"alias":"kc","providerId":"keycloak-oidc","displayName":"KC","enabled":false,"trustEmail":true,"storeToken":true,"linkOnly":true,"hideOnLogin":true,"firstBrokerLoginFlowAlias":"first broker login","config":{"clientId":"c","clientSecret":"s","authorizationUrl":"http://localhost/auth","tokenUrl":"http://localhost/token","empty":""}}],"identityProviderMappers":[{"name":"m","identityProviderAlias":"oidc-idp","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","syncMode":"INHERIT"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // Preview providers: refused while their features are off (the server here runs without features).
        r#"{"realm":"imp-idps-preview","enabled":true,"identityProviders":[{"alias":"spiffe-idp","providerId":"spiffe","enabled":true,"config":{"trustDomain":"spiffe://mytrust-domain","bundleEndpoint":"http://127.0.0.1:8500/idp/jwks"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-policies","enabled":true,"clientProfiles":{"profiles":[{"name":"executor","description":"executor description","executors":[{"executor":"downscope-assertion-grant-enforcer","configuration":{}}]}]},"clientPolicies":{"policies":[{"name":"policy","description":"description of policy","enabled":true,"conditions":[{"condition":"grant-type","configuration":{"is-negative-logic":false,"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"]}}],"profiles":["executor"]}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-roles","enabled":true,"clients":[{"clientId":"app"}],"roles":{"realm":[{"name":"r1","description":"d","attributes":{"a":["1","2"]}},{"name":"r2","composite":true,"composites":{"realm":["r1"],"client":{"app":["c1"]}}}],"client":{"app":[{"name":"c1"},{"name":"c2","composite":true,"composites":{"realm":["r1"]}}]}},"defaultRoles":["r1"],"scopeMappings":[{"client":"app","roles":["r2"]}],"clientScopeMappings":{"app":[{"client":"app","roles":["c2"]}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-groups","enabled":true,"clients":[{"clientId":"gapp"}],"roles":{"realm":[{"name":"gr"}],"client":{"gapp":[{"name":"gc"}]}},"groups":[{"name":"g1","attributes":{"k":["v"]},"realmRoles":["gr"],"clientRoles":{"gapp":["gc"]},"subGroups":[{"name":"g1a"}]},{"name":"g2"}],"defaultGroups":["/g2"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-users","enabled":true,"clients":[{"clientId":"uapp"},{"clientId":"svc","serviceAccountsEnabled":true,"secret":"x"}],"roles":{"realm":[{"name":"ur"}],"client":{"uapp":[{"name":"uc"}]}},"groups":[{"name":"ug"}],"identityProviders":[{"alias":"idp","providerId":"oidc","enabled":true,"config":{"issuer":"http://127.0.0.1:8500"}}],"users":[{"username":"Basic-User","enabled":true,"email":"Basic@Localhost","firstName":"First","lastName":"Last","emailVerified":true,"credentials":[{"type":"password","value":"password"}],"realmRoles":["ur"],"clientRoles":{"uapp":["uc"]},"groups":["/ug"],"requiredActions":["VERIFY_EMAIL"],"attributes":{"x":["1","2"]},"federatedIdentities":[{"identityProvider":"idp","userId":"basic-user-id","userName":"basic-user"}]},{"username":"plain","enabled":false},{"username":"service-account-svc","enabled":true,"serviceAccountClientId":"svc","realmRoles":["ur"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-lists","enabled":true,"eventsEnabled":true,"eventsListeners":["jboss-logging","email"],"enabledEventTypes":["LOGIN","LOGOUT"],"internationalizationEnabled":true,"supportedLocales":["en","de"],"defaultLocale":"en","smtpServer":{"host":"localhost","port":"3025","from":"admin@localhost"},"requiredCredentials":["password"],"browserSecurityHeaders":{"xFrameOptions":"DENY"}}"#,
    ),
];

/// Clients whose secret the import generates (no `secret` given, confidential).
pub const GENERATED_SECRETS: [&str; 5] = ["gen", "sa", "app", "gapp", "uapp"];

/// Identity providers and their mappers through the admin API: creates of each modelled config class
/// (every representation field, the legacy hide flag, a masked secret, refused configurations and duplicates),
/// updates (masked secret kept, rename moving a user's federated identity, another provider id), mapper create /
/// update / delete, and deletes taking the provider's mappers and links with them. The oracle runs `start --optimized`
/// without the preview features, so the SPIFFE, Kubernetes and JWT grant providers are refused as unknown here (the
/// `admin_idp` oracle scenario covers them).
pub const IDP_LIFECYCLE: [(&str, &str, &str); 17] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"idpw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"identityProviders":[{"alias":"ren","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500"}}],"users":[{"username":"linked","enabled":true,"federatedIdentities":[{"identityProvider":"ren","userId":"ext-id","userName":"ext"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","validateSignature":"true","supportsClientAssertions":"true","clientSecret":"s3cret","empty":""}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"full","displayName":"Full","providerId":"keycloak-oidc","enabled":false,"updateProfileFirstLoginMode":"on","trustEmail":true,"storeToken":false,"addReadTokenRoleOnCreate":true,"authenticateByDefault":false,"linkOnly":true,"firstBrokerLoginFlowAlias":"first broker login","postBrokerLoginFlowAlias":"browser","config":{"a":"1","hideOnLoginPage":"true","clientSecret":"${vault.x}"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"sp","providerId":"spiffe","config":{"trustDomain":"spiffe://test","bundleEndpoint":"https://localhost"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"k8","providerId":"kubernetes","config":{"issuer":"http://127.0.0.1:8500"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"jg","providerId":"jwt-authorization-grant","config":{"issuer":"http://127.0.0.1:8500"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"bad","providerId":"spiffe","config":{"trustDomain":"bad"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc"}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ext",
        r#"{"alias":"ext","providerId":"oidc","hideOnLogin":true,"config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","supportsClientAssertions":"true","clientSecret":"**********"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ren",
        r#"{"alias":"ren2","providerId":"oidc","displayName":"Renamed","config":{"issuer":"http://127.0.0.1:8501"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/full",
        r#"{"alias":"full","providerId":"oauth2","config":{"userInfoUrl":"http://localhost/u","userIDClaim":"sub","userNameClaim":"u","emailClaim":"e"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01","name":"m1","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","empty":"","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e02","name":"m2","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers/0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01","name":"m1b","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"b"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers/0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e02",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ren2",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ext",
        "",
    ),
];

/// User federated identities: links added on create and through `users/{id}/federated-identity/{alias}`
/// (an alias without an identity provider included), a duplicate, removals (a missing link), the identity provider's
/// removal taking its links along, and the admin events.
pub const FEDERATED_IDENTITY_LIFECYCLE: [(&str, &str, &str); 9] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fiw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"identityProviders":[{"alias":"idp1","providerId":"oidc","config":{"clientId":"c","clientSecret":"s"}}],"users":[{"username":"fed1","enabled":true},{"username":"fed2","enabled":true,"federatedIdentities":[{"identityProvider":"idp1","userId":"f2-id","userName":"f2"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/idp1",
        r#"{"userId":"f1-id","userName":"f1"}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/idp1",
        r#"{"userId":"again"}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/nope",
        r#"{"identityProvider":"x","userId":"n-id"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        "",
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        r#"{"userId":"f2-new"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fiw/identity-provider/instances/idp1",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/nope",
        "",
    ),
];

/// Hashed passwords over existing ones (the non-`GET` requests of
/// `admin_credential_hashed_password_over_existing`): a realm import with two hashed passwords per user, a hashed one
/// after a `value` one and the reverse; PUT users with a hashed password over the existing one (without and with an
/// id and label), then with an OTP and another password; POST users and partial import with two hashed passwords. The
/// `credential` rows, `version` included (a column the admin API does not show).
pub const HASHED_PASSWORD_LIFECYCLE: [(&str, &str, &str); 6] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm": "org", "enabled": true, "users": [{"id": "bbbbbbbb-0000-0000-0000-000000000001", "username": "imp2", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-a"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-b", "userLabel": "second", "createdDate": 1000}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000002", "username": "impvh", "enabled": true, "credentials": [{"type": "password", "value": "pw1"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000003", "username": "imphv", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-c", "userLabel": "first", "createdDate": 1000}, {"type": "password", "value": "pw1"}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000004", "username": "loc1", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-d", "userLabel": "first", "createdDate": 1000}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}"}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "password", "secretData": "{\"value\":\"z\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":3,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-d", "userLabel": "ignored"}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "otp", "secretData": "{\"value\":\"s\"}", "credentialData": "{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}"}, {"type": "password", "secretData": "{\"value\":\"w\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":4,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "third", "createdDate": 2000}]}"#,
    ),
    (
        "POST",
        "/admin/realms/org/users",
        r#"{"username": "new1", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/org/partialImport",
        r#"{"ifResourceExists": "FAIL", "users": [{"id": "bbbbbbbb-0000-0000-0000-000000000005", "username": "pimp", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-e"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}]}"#,
    ),
];

/// Initial access tokens and client registration: the `client_initial_access` rows (created, counted down,
/// removed), clients registered through the `openid-connect` and `default` providers with their registration tokens,
/// an update with the registration access token, and the admin events of the initial access resource.
pub const REGISTRATION_LIFECYCLE: [(&str, &str, &str); 9] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"reg","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/reg/clients-initial-access",
        r#"{"count":2,"expiration":0,"webOrigins":["https://origin1"]}"#,
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/openid-connect",
        "AS:token\n{\"client_name\":\"c1\",\"redirect_uris\":[\"https://app/cb\"],\"grant_types\":[\"authorization_code\",\"client_credentials\",\"refresh_token\"],\"scope\":\"address\",\"backchannel_logout_uri\":\"https://app/bl\"}",
    ),
    (
        "PUT",
        "/realms/reg/clients-registrations/openid-connect/{{captured:client_id}}",
        "AS:registration_access_token\n{\"client_id\":\"{{captured:client_id}}\",\"client_name\":\"updated\",\"redirect_uris\":[\"https://app/cb2\"]}",
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/default",
        "AS:token\n{\"clientId\":\"dflt\",\"redirectUris\":[\"https://d/*\"],\"attributes\":{\"a\":\"b\"}}",
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/default",
        "AS:token\n{\"clientId\":\"refused\"}",
    ),
    (
        "POST",
        "/admin/realms/reg/clients-initial-access",
        r#"{"count":1,"expiration":60}"#,
    ),
    (
        "DELETE",
        "/admin/realms/reg/clients-initial-access/{{captured:id}}",
        "",
    ),
    (
        "DELETE",
        "/realms/reg/clients-registrations/default/dflt",
        "AS:registrationAccessToken\n",
    ),
];

/// Client registration with authorization services (the requests of `client_registration_authorization`):
/// default registrations with the flag (with and without a service account), refused as public, with settings only and
/// with the flag off; an update importing settings (scopes, resources, client / scope / resource policies), an update
/// resetting them, a public update; settings on a plain client's update, a flag-only update on another (ignored); and an openid-connect registration with the
/// `uma-ticket` grant type, updated without it. Each update follows its client's create: the registration access token
/// is the last answer's.
pub const AUTHZ_REGISTRATION_LIFECYCLE: [(&str, &str, &str); 16] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"azr","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/azr/clients-initial-access",
        r#"{"count":50,"expiration":0}"#,
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a2\",\"serviceAccountsEnabled\":true,\"authorizationServicesEnabled\":true,\"authorizationSettings\":{\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a3\",\"publicClient\":true,\"authorizationServicesEnabled\":true}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a4\",\"authorizationSettings\":{\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a5\",\"authorizationServicesEnabled\":false}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a1\",\"authorizationServicesEnabled\":true}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\",\"authorizationSettings\":{\"decisionStrategy\":\"AFFIRMATIVE\",\"scopes\":[{\"name\":\"read\"},{\"name\":\"write\",\"displayName\":\"Write\"}],\"resources\":[{\"name\":\"r1\",\"scopes\":[{\"name\":\"read\"}]},{\"name\":\"r2\",\"uris\":[\"/r2/*\"],\"attributes\":{\"k\":[\"v\"]}}],\"policies\":[{\"name\":\"p1\",\"type\":\"client\",\"config\":{\"clients\":\"[\\\"a1\\\"]\"}},{\"name\":\"perm1\",\"type\":\"scope\",\"config\":{\"scopes\":\"[\\\"read\\\"]\",\"applyPolicies\":\"[\\\"p1\\\"]\"}},{\"name\":\"perm2\",\"type\":\"resource\",\"config\":{\"resources\":\"[\\\"r2\\\"]\",\"applyPolicies\":\"[\\\"p1\\\"]\"}}]}}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\",\"publicClient\":true,\"authorizationServicesEnabled\":false}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"c1\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/c1",
        "AS:registrationAccessToken\n{\"clientId\":\"c1\",\"authorizationSettings\":{\"policyEnforcementMode\":\"PERMISSIVE\",\"allowRemoteResourceManagement\":false,\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"c2\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/c2",
        "AS:registrationAccessToken\n{\"clientId\":\"c2\",\"authorizationServicesEnabled\":true}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/openid-connect",
        "AS:token\n{\"client_name\":\"o1\",\"redirect_uris\":[\"http://x/cb\"],\"grant_types\":[\"authorization_code\",\"urn:ietf:params:oauth:grant-type:uma-ticket\"]}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/openid-connect/{{captured:client_id}}",
        "AS:registration_access_token\n{\"client_id\":\"{{captured:client_id}}\",\"redirect_uris\":[\"http://x/cb\"],\"grant_types\":[\"authorization_code\"]}",
    ),
];

/// Organizations (item 154's patch queue §4): organizations with domains, attributes, an alias, a
/// description and a redirect URL, a refused one reusing a domain, members added (one user in two organizations), an
/// update replacing name, domains and attributes and disabling it, a member removed and an organization deleted; the
/// `org`, `org_domain`, internal group (type 1), group attribute and membership rows, and the admin events.
pub const ORGANIZATION_LIFECYCLE: [(&str, &str, &str); 13] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"osw","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com","verified":true}],"attributes":{"k":["v1","v2"]},"description":"d","redirectUrl":"https://acme.com/r"}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"beta","alias":"b-alias","domains":[{"name":"beta.org"},{"name":"beta.net"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Charlie","attributes":{"tier":["gold"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Other2","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/users",
        r#"{"username":"alice","email":"alice@acme.com","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members",
        "{{user:osw:alice}}",
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members",
        "{{user:osw:bob}}",
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:beta}}/members",
        "{{user:osw:alice}}",
    ),
    (
        "PUT",
        "/admin/realms/osw/organizations/{{org:osw:beta}}",
        r#"{"name":"beta2","alias":"b-alias","description":"new","enabled":false,"domains":[{"name":"beta.org","verified":true}],"attributes":{"x":["1"]}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members/{{user:osw:bob}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/osw/organizations/{{org:osw:Charlie}}",
        "",
    ),
];

/// Organization identity providers: brokers created with `kc.org.domain`, created already linked through
/// `organizationId` and through the `kc.org` config entry, linked and unlinked through
/// `organizations/{id}/identity-providers`, an update that cannot move the link and drops a blank domain, a domain
/// removed from the organization clearing the broker's `kc.org.domain`, and an organization deleted with a broker
/// linked; the `IDENTITY_PROVIDER.ORGANIZATION_ID` and `IDENTITY_PROVIDER_CONFIG` rows, and the admin events.
pub const ORGANIZATION_IDP_LIFECYCLE: [(&str, &str, &str); 13] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"oiw","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations",
        r#"{"name":"beta","domains":[{"name":"beta.org"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b1","providerId":"oidc","config":{"clientId":"c","clientSecret":"s","kc.org.domain":"acme.com","kc.org.broker.redirect.mode.email-matches":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b2","providerId":"oidc","config":{"clientId":"c"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b3","providerId":"oidc","organizationId":"{{org:oiw:beta}}","config":{"clientId":"c","kc.org.domain":"beta.org"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b4","providerId":"oidc","config":{"clientId":"c","kc.org":"{{org:oiw:beta}}","kc.org.domain":"ANY"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}/identity-providers",
        "b1",
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}/identity-providers",
        "\"b2\"",
    ),
    (
        "PUT",
        "/admin/realms/oiw/identity-provider/instances/b2",
        r#"{"alias":"b2","providerId":"oidc","organizationId":"{{org:oiw:beta}}","config":{"clientId":"c","kc.org.domain":" "}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/oiw/organizations/{{org:oiw:beta}}/identity-providers/b4",
        "",
    ),
    (
        "PUT",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}",
        r#"{"name":"Acme","alias":"Acme","domains":[{"name":"acme.org"}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/oiw/organizations/{{org:oiw:beta}}",
        "",
    ),
];

/// The organization internal group guard (item 107's patch queue §1): an organization's group (type 1)
/// reached through `groups/{id}/**`, a top-level and a child move by id, `users/{id}/groups/{groupId}` and
/// `default-groups/{groupId}`; only the realm, organization, users, membership and `reg` group rows and the admin
/// events are written.
pub const ORG_GROUP_LIFECYCLE: [(&str, &str, &str); 21] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"og","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/organizations",
        r#"{"name":"Acme","attributes":{"tier":["gold"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/og/users",
        r#"{"username":"alice","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/organizations/{{org:og:Acme}}/members",
        "{{user:og:alice}}",
    ),
    ("POST", "/admin/realms/og/groups", r#"{"name":"reg"}"#),
    ("GET", "/admin/realms/og/groups/{{org-group:og:Acme}}", ""),
    (
        "PUT",
        "/admin/realms/og/groups/{{org-group:og:Acme}}",
        r#"{"name":"renamed"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/og/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/children",
        "",
    ),
    (
        "POST",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/children",
        r#"{"name":"sub"}"#,
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/members",
        "",
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/role-mappings",
        "",
    ),
    (
        "POST",
        "/admin/realms/og/groups",
        r#"{"id":"{{org-group:og:Acme}}","name":"x"}"#,
    ),
    (
        "POST",
        "/admin/realms/og/groups/{{group:og:reg}}/children",
        r#"{"id":"{{org-group:og:Acme}}","name":"x"}"#,
    ),
    (
        "PUT",
        "/admin/realms/og/users/{{user:og:bob}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/users/{{user:og:alice}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/users/{{user:og:bob}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/og/users/{{user:og:alice}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/og/default-groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/default-groups/{{org-group:og:Acme}}",
        "",
    ),
];

/// Identity provider mapper config sync (the requests of `admin_idp_mapper_sync`): role and group
/// mappers on two providers, then realm and client role renames (a dotted client role name), a description-only role
/// update, a group rename, moves to the top level and under another group, renames of groups whose names hold `*` and
/// `_`, a rename to a name with a slash, and client updates (a `clientId` rename, one without `clientId` and one with
/// `"clientId":null`, both of which drop the client prefix); the `idp_mapper_config` rows each one rewrites, and the
/// admin events.
pub const MAPPER_SYNC_LIFECYCLE: [(&str, &str, &str); 50] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"msw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    ("POST", "/admin/realms/msw/clients", r#"{"clientId":"app"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r1"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r1x"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r2"}"#),
    (
        "POST",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles",
        r#"{"name":"c1"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles",
        r#"{"name":"c.dot"}"#,
    ),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"g"}"#),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:g}}/children",
        r#"{"name":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:sub}}/children",
        r#"{"name":"leaf"}"#,
    ),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"h"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"gx"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"s*t"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"a_c"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"k"}"#),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","clientId":"x","clientSecret":"s3cret"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances",
        r#"{"alias":"ext2","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","clientId":"x","clientSecret":"s3cret"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"hardcoded-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"client-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"dotted-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c.dot","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"near-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r1x","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        r#"{"name":"other-idp-role","identityProviderAlias":"ext2","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"group","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"subgroup","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g/sub","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"leaf","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g/sub/leaf","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"near-group","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/gx","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"star-wild","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/sXYt/z","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"under-near","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/abc/q","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"attribute-with-role","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","role":"r1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"k-sub","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/k/q","syncMode":"INHERIT"}}"#,
    ),
    ("PUT", "/admin/realms/msw/roles/r1", r#"{"name":"r1-new"}"#),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles/c1",
        r#"{"name":"c2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles/c.dot",
        r#"{"name":"c.renamed"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/roles/r2",
        r#"{"description":"no name"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:g}}",
        r#"{"name":"g2"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups",
        r#"{"id":"{{group:msw:sub}}","name":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:h}}/children",
        r#"{"id":"{{group:msw:sub}}","name":"sub"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:s*t}}",
        r#"{"name":"st2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:k}}",
        r#"{"name":"k/z"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}",
        r#"{"clientId":"app2"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app2}}",
        r#"{"description":"no clientId"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"client-role-2","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app2.c2","syncMode":"INHERIT"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app2}}",
        r#"{"clientId":null,"description":"null clientId"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
];

/// Registered nodes, the registration access token, pushes and generated client key pairs.
pub const CLIENT_NODE_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cn","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients",
        r#"{"clientId":"app","publicClient":true,"registeredNodes":{"n1":11}}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/nodes",
        r#"{"node":"n2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/cn/clients/{{client:cn:app}}",
        r#"{"clientId":"app","publicClient":true,"frontchannelLogout":false,"registeredNodes":{"n3":5,"n1":12}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/cn/clients/{{client:cn:app}}/nodes/n3",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/registration-access-token",
        "",
    ),
    (
        "GET",
        "/admin/realms/cn/clients/{{client:cn:app}}/test-nodes-available",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/push-revocation",
        "",
    ),
    ("POST", "/admin/realms/cn/push-revocation", ""),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/jwt.credential/generate",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/jwt.credential/generate-and-download",
        r#"{"format":"JKS","keyPassword":"k","storePassword":"s","keySize":1024}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/saml.signing/generate",
        "",
    ),
];

/// Fine-grained admin permissions v2: `adminPermissionsEnabled` through `PUT /admin/realms/{realm}`
/// (enable, disable, enable again) and through the realm import, on and off (`AdminPermissionsSchema.init`: the
/// `admin-permissions` client, its resource server, scopes and resource types), and the removal of a realm that has
/// them.
pub const ADMIN_PERMISSIONS_LIFECYCLE: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-imp","enabled":true,"adminPermissionsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-off","enabled":true,"adminPermissionsEnabled":false}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-del","enabled":true,"adminPermissionsEnabled":true}"#,
    ),
    ("DELETE", "/admin/realms/fgap-del", ""),
];

/// Fine-grained admin permissions v2 object removal (the writes of `admin_fgap_object_removal`): user,
/// group, role and client policies and `Users` / `Groups` / `Roles` / `Clients` permissions on `admin-permissions`,
/// resource permissions on an ordinary resource server's user-owned resource; then a user removed, a user owning that
/// resource removed, a group with a subgroup, a realm role, a service account switched off and two clients (one with a
/// client role and a service account) removed. Each removal touches its own objects, so the end rows show each one.
pub const FGAP_REMOVAL_LIFECYCLE: [(&str, &str, &str); 30] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgr","enabled":true,"adminPermissionsEnabled":true,"users":[{"username":"alice","enabled":true},{"username":"bob","enabled":true},{"username":"carol","enabled":true}],"groups":[{"name":"g1","subGroups":[{"name":"g1sub"}]},{"name":"g2"}],"roles":{"realm":[{"name":"r1"},{"name":"r2"}],"client":{"c2":[{"name":"cr"}]}},"clients":[{"clientId":"c1"},{"clientId":"c2","secret":"s","serviceAccountsEnabled":true},{"clientId":"rs","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"resources":[{"name":"bob-res","owner":{"name":"bob"},"ownerManagedAccess":true},{"name":"shared-res"}],"policies":[{"name":"cp-c2","type":"client","config":{"clients":"[\"c2\"]"}},{"name":"cp-c1c2","type":"client","config":{"clients":"[\"c1\",\"c2\"]"}}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:rs}}/authz/resource-server/permission/resource",
        r#"{"name":"bob-perm","resources":["{{resource:fgr:bob-res}}"],"policies":["cp-c1c2"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:rs}}/authz/resource-server/permission/resource",
        r#"{"name":"both-perm","resources":["{{resource:fgr:bob-res}}","shared-res"],"policies":["cp-c2"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/user",
        r#"{"name":"pu","users":["{{user:fgr:alice}}","{{user:fgr:bob}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/user",
        r#"{"name":"pu-a","users":["{{user:fgr:alice}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/group",
        r#"{"name":"pg","groups":[{"id":"{{group:fgr:g1sub}}"},{"id":"{{group:fgr:g2}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/group",
        r#"{"name":"pg-sub","groups":[{"id":"{{group:fgr:g1sub}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/role",
        r#"{"name":"pr","roles":[{"id":"{{role:fgr:r1}}"},{"id":"{{client-role:fgr:c2:cr}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/role",
        r#"{"name":"pr-cr","roles":[{"id":"{{client-role:fgr:c2:cr}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/client",
        r#"{"name":"pc","clients":["{{client:fgr:c1}}","{{client:fgr:c2}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/client",
        r#"{"name":"pc-2","clients":["{{client:fgr:c2}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-users","resourceType":"Users","resources":["alice","bob","carol"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-alice","resourceType":"Users","resources":["alice"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-ab","resourceType":"Users","resources":["alice","bob"],"scopes":["manage"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-sa","resourceType":"Users","resources":["service-account-c2"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-groups","resourceType":"Groups","resources":["{{group:fgr:g1}}","{{group:fgr:g1sub}}","{{group:fgr:g2}}"],"scopes":["view"],"policies":["pg"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-g1","resourceType":"Groups","resources":["{{group:fgr:g1}}","{{group:fgr:g1sub}}"],"scopes":["manage"],"policies":["pg"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-roles","resourceType":"Roles","resources":["{{role:fgr:r1}}","{{client-role:fgr:c2:cr}}","{{role:fgr:r2}}"],"scopes":["map-role"],"policies":["pr"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-cr","resourceType":"Roles","resources":["{{client-role:fgr:c2:cr}}"],"scopes":["map-role-composite"],"policies":["pr"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-clients","resourceType":"Clients","resources":["c1","c2"],"scopes":["view"],"policies":["pc"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-c2","resourceType":"Clients","resources":["c2"],"scopes":["manage"],"policies":["pc"]}"#,
    ),
    ("DELETE", "/admin/realms/fgr/users/{{user:fgr:alice}}", ""),
    ("DELETE", "/admin/realms/fgr/users/{{user:fgr:bob}}", ""),
    ("DELETE", "/admin/realms/fgr/groups/{{group:fgr:g1}}", ""),
    (
        "DELETE",
        "/admin/realms/fgr/roles-by-id/{{role:fgr:r1}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/fgr/clients",
        r#"{"clientId":"c3","secret":"s","serviceAccountsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-sa3","resourceType":"Users","resources":["service-account-c3","carol"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgr/clients/{{client:fgr:c3}}",
        r#"{"clientId":"c3","serviceAccountsEnabled":false}"#,
    ),
    ("DELETE", "/admin/realms/fgr/clients/{{client:fgr:c2}}", ""),
    ("DELETE", "/admin/realms/fgr/clients/{{client:fgr:c1}}", ""),
];

/// Authentication management: flows created (a given id, sub-flows), executions added by provider and by
/// representation, raised and updated, authenticator configs on an execution and standalone (created, updated,
/// removed), a flow with sub-flows and configs copied, a flow renamed and an execution deep-deleted, with their admin
/// events. Ids the steps address are given in the requests, so no lookup is needed.
pub const AUTHENTICATION_LIFECYCLE: [(&str, &str, &str); 15] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"authw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows",
        r#"{"id":"11111111-1111-4111-8111-111111111111","alias":"swap-flow","description":"d","providerId":"basic-flow","topLevel":true}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/executions/execution",
        r#"{"provider":"auth-cookie"}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/executions/flow",
        r#"{"alias":"swap-sub","type":"basic-flow","description":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-sub/executions/execution",
        r#"{"provider":"conditional-user-configured","priority":7}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions",
        r#"{"id":"22222222-2222-4222-8222-222222222222","authenticator":"idp-create-user-if-unique","requirement":"ALTERNATIVE","parentFlow":"11111111-1111-4111-8111-111111111111","priority":40}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222/config",
        r#"{"id":"33333333-3333-4333-8333-333333333333","alias":"swap-cfg","config":{"require.password.update.after.registration":"true","blank":""}}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222/raise-priority",
        "",
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/flows/swap-flow/executions",
        r#"{"id":"22222222-2222-4222-8222-222222222222","requirement":"REQUIRED","priority":5}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/config",
        r#"{"id":"44444444-4444-4444-8444-444444444444","alias":"standalone","config":{"a":"1"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/config/44444444-4444-4444-8444-444444444444",
        r#"{"alias":"standalone2","config":{"b":"2"}}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/copy",
        r#"{"newName":"swap-copy"}"#,
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/flows/11111111-1111-4111-8111-111111111111",
        r#"{"alias":"swap-flow2","description":"renamed","providerId":"basic-flow","topLevel":true}"#,
    ),
    (
        "DELETE",
        "/admin/realms/authw/authentication/config/44444444-4444-4444-8444-444444444444",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222",
        "",
    ),
];

/// Required actions under `/authentication`: updates (renamed, a partial PUT nulling the alias), configs
/// (set, a validation refusal, removed), raise / lower priority, removal and registration (the next priority).
pub const REQUIRED_ACTIONS_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"raw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_PROFILE",
        r#"{"alias":"UP2","name":"Upd","enabled":true,"priority":5,"defaultAction":true,"config":{"a":"b","c":""}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/TERMS_AND_CONDITIONS",
        r#"{"name":"T&C"}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_PASSWORD/config",
        r#"{"config":{"max_auth_age":"60","other":"x"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        r#"{"config":{"verifyEmail":"true","max_auth_age":"-1"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        r#"{"config":{"verifyEmail":"true","emailResendCooldownSeconds":"45"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/required-actions/update_user_locale/raise-priority",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/required-actions/CONFIGURE_TOTP/lower-priority",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/raw/authentication/required-actions/delete_account",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/register-required-action",
        r#"{"providerId":"delete_account","name":"DA"}"#,
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/register-required-action",
        r#"{"providerId":"TERMS_AND_CONDITIONS","name":"TC"}"#,
    ),
];

/// Client authorization services: a realm import with resource servers (none, a service account, full
/// settings: scopes, resources with uris, attributes and an undeclared scope, a user-owned resource, role / user / client
/// / group / time / aggregate policies and resource and scope permissions), clients created, enabled, disabled, forced
/// off by `publicClient`, refused as public, and removed with their resource servers, and a realm removed with one;
/// clients created, updated and imported with `authorizationSettings` and no `authorizationServicesEnabled`.
pub const AUTHZ_LIFECYCLE: [(&str, &str, &str); 22] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"roles":{"realm":[{"name":"r1"}],"client":{"rs-settings":[{"name":"cr"}]}},"groups":[{"name":"g1"}],"users":[{"username":"alice","enabled":true}],"clients":[{"clientId":"rs-plain","secret":"s","directAccessGrantsEnabled":true,"authorizationServicesEnabled":true},{"clientId":"rs-sa","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true},{"clientId":"rs-settings","secret":"s","authorizationServicesEnabled":true,"authorizationSettings":{"allowRemoteResourceManagement":false,"policyEnforcementMode":"PERMISSIVE","decisionStrategy":"AFFIRMATIVE","scopes":[{"name":"read"},{"name":"write","displayName":"W","iconUri":"http://i"}],"resources":[{"name":"res1","type":"urn:t","displayName":"R1","uris":["/a","/b"],"ownerManagedAccess":true,"icon_uri":"http://r","scopes":[{"name":"read"},{"name":"delete"}],"attributes":{"k":["v1","v2"]}},{"name":"res2","owner":{"name":"alice"}}],"policies":[{"name":"rp","type":"role","logic":"POSITIVE","decisionStrategy":"UNANIMOUS","config":{"roles":"[{\"id\":\"r1\",\"required\":true},{\"id\":\"rs-settings/cr\"}]","fetchRoles":"true"}},{"name":"up","type":"user","config":{"users":"[\"alice\"]"}},{"name":"cp","type":"client","config":{"clients":"[\"rs-plain\"]"}},{"name":"gp","type":"group","config":{"groups":"[{\"path\":\"/g1\",\"extendChildren\":false}]","groupsClaim":""}},{"name":"tp","type":"time","logic":"NEGATIVE","config":{"nbf":"2020-01-01 00:00:00"}},{"name":"agg","type":"aggregate","decisionStrategy":"AFFIRMATIVE","config":{"applyPolicies":"[\"rp\",\"up\"]"}},{"name":"perm-res","type":"resource","config":{"resources":"[\"res1\"]","applyPolicies":"[\"agg\"]"}},{"name":"perm-scope","type":"scope","description":"d","config":{"resources":"[\"res1\"]","scopes":"[\"read\"]","applyPolicies":"[\"cp\"]"}}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-nousers","enabled":true,"clients":[{"clientId":"rs-plain","secret":"s","authorizationServicesEnabled":true},{"clientId":"rs-sa","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-new","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-set","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"policyEnforcementMode":"DISABLED","scopes":[{"name":"s1"}],"resources":[{"name":"x","uris":["/x"],"attributes":{"a":["1"]},"scopes":[{"name":"s1"}]}],"policies":[{"name":"up","type":"user","config":{"users":"[\"alice\"]"}},{"name":"perm","type":"scope","config":{"resources":"[\"x\"]","scopes":"[\"s1\"]","applyPolicies":"[\"up\"]"}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-plain","secret":"s"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new","authorizationServicesEnabled":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","publicClient":true,"frontchannelLogout":false,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-pub","publicClient":true,"serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-nosa","secret":"s","authorizationServicesEnabled":true}"#,
    ),
    // `authorizationSettings` alone enables authorization services (`getAuthorizationServicesEnabled()`).
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so","secret":"s","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so-nosa","secret":"s","authorizationSettings":{"scopes":[{"name":"read"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so-plain","secret":"s"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-so-plain}}",
        r#"{"clientId":"c-so-plain","authorizationSettings":{"scopes":[{"name":"w"}]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"w"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-so","enabled":true,"clients":[{"clientId":"so-sa","secret":"s","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}},{"clientId":"so-nosa","secret":"s","authorizationSettings":{"scopes":[{"name":"x"}]}}]}"#,
    ),
    ("DELETE", "/admin/realms/az/clients/{{client:az:c-set}}", ""),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-del","enabled":true,"users":[{"username":"bob","enabled":true}],"clients":[{"clientId":"rs","secret":"s","authorizationServicesEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}],"resources":[{"name":"res","uris":["/r"],"attributes":{"a":["1"]},"scopes":[{"name":"read"}]}],"policies":[{"name":"up","type":"user","config":{"users":"[\"bob\"]"}},{"name":"perm","type":"scope","config":{"resources":"[\"res\"]","scopes":"[\"read\"]","applyPolicies":"[\"up\"]"}}]}}]}"#,
    ),
    ("DELETE", "/admin/realms/az-del", ""),
];

/// Identity providers beyond OIDC basics: the social providers with config classes of their own and the
/// SAML broker created (the SAML one from imported metadata configuration, legacy `hideOnLoginPage` included),
/// updated, refused by their validation, given a mapper, partially imported, and deleted (the SAML one kept, so its
/// rows are compared), with the admin events.
pub const IDP_TYPES_LIFECYCLE: [(&str, &str, &str); 10] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"idpt","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"google","providerId":"google","config":{"clientId":"c","clientSecret":"s","hostedDomain":"example.com","userIp":"true","offlineAccess":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"ms","providerId":"microsoft","displayName":"MS","enabled":false,"config":{"clientId":"c","tenantId":"t"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"so","providerId":"stackoverflow","config":{"clientId":"c","key":"k","authorizationUrl":"ftp://x"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"saml","providerId":"saml","config":{"validateSignature":"true","hideOnLoginPage":"true","signingCertificate":"MIIB","postBindingLogout":"true","singleLogoutServiceUrl":"http://localhost:8080/auth/realms/master/protocol/saml","postBindingResponse":"true","nameIDPolicyFormat":"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent","idpEntityId":"http://localhost:8080/auth/realms/master","loginHint":"false","enabledFromMetadata":"true","postBindingAuthnRequest":"true","singleSignOnServiceUrl":"http://localhost:8080/auth/realms/master/protocol/saml","wantAuthnRequestsSigned":"true","addExtensionsElementWithKeyInfo":"false","artifactBindingResponse":"false","emptyOne":""}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpt/identity-provider/instances/saml",
        r#"{"alias":"saml","providerId":"saml","displayName":"SAML","trustEmail":true,"config":{"singleSignOnServiceUrl":"https://idp.example/sso","principalType":"ATTRIBUTE","nameIDPolicyFormat":"urn:oasis:names:tc:SAML:2.0:nameid-format:transient","signSpMetadata":"true"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpt/identity-provider/instances/saml",
        r#"{"alias":"saml","providerId":"saml","config":{"useMetadataDescriptorUrl":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances/saml/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f1150","name":"att","identityProviderAlias":"saml","identityProviderMapper":"saml-user-attribute-idp-mapper","config":{"attribute.name":"mail","user.attribute":"email","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","identityProviders":[{"alias":"google","providerId":"google","config":{"clientId":"g2"}},{"alias":"stackoverflow","providerId":"stackoverflow","config":{"key":"k2"}},{"alias":"paypal","providerId":"paypal","config":{"sandbox":"true"}},{"alias":"os","providerId":"openshift-v4","config":{"baseUrl":"https://api.example"}}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/idpt/identity-provider/instances/ms",
        "",
    ),
];

/// Realm imports of item 039-4: what `RepresentationToModel.createClient` applies beyond the client's columns (flow
/// binding overrides, registered nodes, the deprecated `clientTemplate`, SAML clients), users' `clientConsents`, an
/// `OPTIONAL` execution (`MigrateTo8_0_0`), the failures of `admin_realm_import_extras`, two consents to one client,
/// the realm-level `privateKey` (`DefaultKeyProviders.createProviders(realm, privateKey, certificate)`) and
/// organizations (`importOrganizations`, the failures of `admin_realm_import_organizations`, a disabled organization
/// with an identity provider and a MANAGED member).
pub const IMPORTS_039_4: [(&str, &str, &str); 26] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ix","enabled":true,"authenticationFlows":[{"id":"0f1e2d3c-0000-4000-8000-000000000001","alias":"my-browser","description":"mine","providerId":"basic-flow","topLevel":true,"builtIn":false,"authenticationExecutions":[{"authenticator":"auth-cookie","requirement":"ALTERNATIVE","priority":10,"authenticatorFlow":false},{"authenticator":"auth-otp-form","requirement":"OPTIONAL","priority":20,"authenticatorFlow":false}]}],"clients":[{"clientId":"c1","secret":"s1","authenticationFlowBindingOverrides":{"browser":"0f1e2d3c-0000-4000-8000-000000000001","direct_grant":""},"registeredNodes":{"node-a":1700000000},"clientTemplate":"service_account"},{"clientId":"urn:sp","protocol":"saml","redirectUris":["https://sp.example/*"],"attributes":{"saml.signature.algorithm":"RSA_SHA256"}},{"clientId":"urn:sp2","protocol":"saml","attributes":{"saml.artifact.binding.identifier":"given"}},{"clientId":"c4","secret":"s4","clientTemplate":"service_account","defaultClientScopes":["email"]},{"clientId":"c5","secret":"s5","clientTemplate":"phone"}],"users":[{"username":"alice","enabled":true,"clientConsents":[{"clientId":"c1","grantedClientScopes":["email"],"createdDate":1,"lastUpdatedDate":2},{"clientId":"c5","grantedClientScopes":["profile","profile"]}]},{"username":"bob","clientConsents":[{"clientId":"c1","grantedRealmRoles":["offline_access","x"]}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf1","clients":[{"clientId":"c","authenticationFlowBindingOverrides":{"browser":"no-such-flow"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf2","users":[{"username":"u","clientConsents":[{"clientId":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf3","clients":[{"clientId":"c"}],"users":[{"username":"u","clientConsents":[{"clientId":"c","grantedClientScopes":["nope"]}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf4","clients":[{"clientId":"c","registeredNodes":{"n":null}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf6","clients":[{"clientId":"c","publicClient":true,"consentRequired":true}],"users":[{"username":"u","clientConsents":[{"clientId":"c","grantedRealmRoles":["offline_access"]}]}],"clientScopes":[{"name":"only","protocol":"openid-connect"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf5","clients":[{"clientId":"c"}],"users":[{"username":"u","clientConsents":[{"clientId":"c"},{"clientId":"c"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk","enabled":true,"privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","certificate":"MIIC/zCCAeegAwIBAgIUdIPUwN1UgBuiqRZHCZqNQE5a5wQwDQYJKoZIhvcNAQELBQAwDjEMMAoGA1UEAwwDaXBrMCAXDTI2MTAxMDAwMTA0NloYDzIxMjYwOTE2MDAxMDQ2WjAOMQwwCgYDVQQDDANpcGswggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC3GPyTi6QCe5IPi0uky1WdRL9FBJfn0U3mA4UGh/iDC/qlCinRrMrhHM2SP923vuU1C43240jRAk2R0XB6I05r6Wga9Db2QVeBsUBx+52Nst5pTw50srGfu+ao57nVeBu04IQ0gKlkgk26AYrgFMjick1Qin4+NxzNDNKltwLTPzSvHHWU5acHTlV9W+eAhqOaBQ2JSWtIvfASThTUw8wUM/lC2xchDj/8UCtCeFN9TiQyadjsSlLuPlcYdvpsC2vI+wsFh1AmjLnZZxrXP85z8+/tAZFE9mWV7y1cA/dstknmbQX6JzRpGgzFb7fMCh+UlXdmxZ+s+291ZdIiDtKjAgMBAAGjUzBRMB0GA1UdDgQWBBQ9FtIzK44y1rcjJ1SrvgNpPZhHxjAfBgNVHSMEGDAWgBQ9FtIzK44y1rcjJ1SrvgNpPZhHxjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBqq/mlrQcICrWAPmwrU59X7LRdNzP61sI2vmGjaIJjUwbW+LPxB+L+yNYocZXzRNQgY28zt1TLCT+D+r6y0QpmZ4q4gu05rFGaW8ZDUuS5IjuQgN5Kxk7VpGUbZGU2KKxIQ3OdCAYkR1U5MP5eE5aaXV5W5MJo75VY/UBZgAmzMesrrdO0KDLyt78+PNUUdG7lJ8r8/hWo80I0/b/u2mAP9f3hTvELDVuEjGDINiv8/JjmStCDt8YO/XGYDJA7ATGWBkjssbZ9ca4ETue2chYanpKergvB2nCjC7ouMEGWo8P89q9kv/v8haQIa2fzV7thok2FeV6Pj0oZDVOWWvEm","publicKey":"ignored"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk2","privateKey":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==\n-----END RSA PRIVATE KEY-----"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk3","privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","components":{"org.keycloak.keys.KeyProvider":[{"name":"h","providerId":"hmac-generated","config":{"priority":["5"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk4","privateKey":"nonsense"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk5","privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","certificate":"nonsense"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"io","enabled":true,"organizationsEnabled":true,"identityProviders":[{"alias":"idp1","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example/auth","tokenUrl":"https://idp.example/token","kc.org.domain":"a.example"}},{"alias":"idp2","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example/auth","tokenUrl":"https://idp.example/token","kc.org.domain":"a.example"}}],"users":[{"username":"alice","enabled":true},{"username":"bob","enabled":true}],"organizations":[{"name":"Org A","alias":"orga","description":"d","redirectUrl":"https://a.example/x","attributes":{"k":["v1","v2"],"e":[]},"domains":[{"name":"a.example","verified":true},null,{"name":" "},{"name":"a.example"}],"identityProviders":[{"alias":"idp1"}],"members":[{"username":"alice","membershipType":"MANAGED"},{"username":"Bob"}]},{"name":"orgb","redirectUrl":"","enabled":false,"domains":[{"name":"B.example"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof1","organizationsEnabled":true,"organizations":[{"name":" "}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof2","organizationsEnabled":true,"organizations":[{"name":"x"},{"name":"y","alias":"x"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof3","organizationsEnabled":true,"organizations":[{"name":"x"},{"name":"x","alias":"z"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof4","organizationsEnabled":true,"organizations":[{"name":"x","redirectUrl":"ftp://nope"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof5","organizationsEnabled":true,"organizations":[{"name":"x","identityProviders":[{"alias":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof6","organizationsEnabled":true,"organizations":[{"name":"x","members":[{"username":"nobody"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof7","organizationsEnabled":true,"users":[{"username":"u"}],"organizations":[{"name":"x","members":[{"username":"u"},{"username":"u"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof8","organizationsEnabled":true,"identityProviders":[{"alias":"i","providerId":"oidc","config":{"clientId":"x"}}],"organizations":[{"name":"x","identityProviders":[{"alias":"i"}]},{"name":"y","identityProviders":[{"alias":"i"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof9","organizationsEnabled":true,"organizations":[{"name":"x","domains":[{"name":"not a domain"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof10","organizationsEnabled":true,"organizations":[{"name":"x","domains":[{"name":"d.example"}]},{"name":"y","domains":[{"name":"d.example"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof11","organizationsEnabled":true,"organizations":[{"name":"with space"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof12","organizationsEnabled":false,"organizations":[{"name":"x"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"io-off","organizationsEnabled":true,"identityProviders":[{"alias":"i","providerId":"oidc","enabled":true,"config":{"clientId":"x"}}],"users":[{"username":"m"}],"organizations":[{"name":"off","enabled":false,"identityProviders":[{"alias":"i"}],"members":[{"username":"m","membershipType":"MANAGED"}]}]}"#,
    ),
];

/// `RealmLocalizationResource` writes on a realm imported with texts: a text put into an existing and a
/// new locale (empty: the harness sends a body-less `PUT` without a media type, which the `text/plain` method takes),
/// JSON maps merged into a new and an existing locale (numbers and booleans as strings, a null value removing its
/// key), a `null` map for a new locale (stored as `null`), a text and a locale deleted, an unknown locale's delete
/// refused; then `text/plain` texts put into an existing and a new locale, a JSON file uploaded as
/// `multipart/form-data` into a new and an existing locale, and an upload without a `file` part refused. No admin
/// events, although the realm records them.
pub const LOCALIZATION_LIFECYCLE: [(&str, &str, &str); 14] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"swl","enabled":true,"defaultLocale":"en","adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"localizationTexts":{"en":{"a":"A","b":"B"},"de":{"a":"A-de"}}}"#,
    ),
    ("PUT", "/admin/realms/swl/localization/en/c", ""),
    ("PUT", "/admin/realms/swl/localization/fr/x", ""),
    (
        "POST",
        "/admin/realms/swl/localization/es",
        r#"{"a":"1","n":1,"t":true,"z":null}"#,
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        r#"{"b":"B2","a":null,"d":"D"}"#,
    ),
    ("POST", "/admin/realms/swl/localization/nl", "null"),
    ("DELETE", "/admin/realms/swl/localization/de/a", ""),
    ("DELETE", "/admin/realms/swl/localization/fr", ""),
    ("DELETE", "/admin/realms/swl/localization/zz", ""),
    (
        "PUT",
        "/admin/realms/swl/localization/en/t",
        "CT:text/plain\nText en",
    ),
    (
        "PUT",
        "/admin/realms/swl/localization/pt/t",
        "CT:text/plain; charset=UTF-8\nTexto pt ã",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/it",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"file\"; filename=\"it.json\"\r\nContent-Type: application/json\r\n\r\n{\"a\":\"A-it\",\"b\":\"B-it\"}\r\n--kcrsLoc131--\r\n",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"file\"; filename=\"en.json\"\r\nContent-Type: application/octet-stream\r\n\r\n{\"b\":\"B3\",\"f\":\"F\"}\r\n--kcrsLoc131--\r\n",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\n{\"g\":\"G\"}\r\n--kcrsLoc131--\r\n",
    ),
];

/// Client `authenticationFlowBindingOverrides` set, cleared and mis-set through the admin API, and a flow bound under
/// a name `isFlowUsed` ignores deleted.
pub const FLOW_OVERRIDES_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fob","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/authentication/flows",
        r#"{"id":"flow-one","alias":"one","providerId":"basic-flow","topLevel":true,"builtIn":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/authentication/flows",
        r#"{"id":"flow-two","alias":"two","providerId":"basic-flow","topLevel":true,"builtIn":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-a","clientId":"a","authenticationFlowBindingOverrides":{"browser":"flow-one","direct_grant":"","x":null}}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-b","clientId":"b","authenticationFlowBindingOverrides":{"browser":"nope"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"direct_grant":"flow-two","other":"flow-one"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"browser":"","other":null,"nothere":" "}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"name":"renamed","authenticationFlowBindingOverrides":{"browser":"nope"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fob/authentication/flows/flow-two",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"direct_grant":"flow-one","other":"flow-two"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fob/authentication/flows/flow-two",
        "",
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-c","clientId":"c","authenticationFlowBindingOverrides":{"browser":"flow-one"}}"#,
    ),
];

/// `frontchannelLogout` of admin client updates that leave it out, and of the registration access token's answer, which
/// the ACTION event records: no field masked.
// The ids here are `fcl-client-c`, not `client-c`: FLOW_OVERRIDES_LIFECYCLE creates a client with id `client-c` in another realm,
// and the oracle answers a client id that is already taken (a primary key violation) 409 while keyclaw answers 500 (1380, patch-queue).
pub const FRONTCHANNEL_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fcl","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients",
        r#"{"id":"client-p","clientId":"p","publicClient":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-p",
        r#"{"clientId":"p","publicClient":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/client-p/registration-access-token",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-p",
        r#"{"frontchannelLogout":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/client-p/registration-access-token",
        "",
    ),
    (
        "POST",
        "/admin/realms/fcl/clients",
        r#"{"id":"fcl-client-c","clientId":"c","protocol":"openid-connect","publicClient":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/fcl-client-c",
        r#"{"frontchannelLogout":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/fcl-client-c/registration-access-token",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/fcl-client-c",
        r#"{"bearerOnly":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/fcl-client-c",
        r#"{"publicClient":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/fcl-client-c",
        r#"{"publicClient":false,"bearerOnly":false}"#,
    ),
];

/// Removing a user storage provider that has imported users: `UserStorageManager.preRemove` deletes the
/// provider's imported users with their role mappings, group memberships, credentials, attributes, required actions
/// and identity provider links; another provider's users and local users stay.
pub const USER_STORAGE_REMOVAL: [(&str, &str, &str); 3] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fedr","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"roles":{"realm":[{"name":"r1"}],"client":{"app":[{"name":"c1"}]}},"groups":[{"name":"g1"}],"clients":[{"clientId":"app","publicClient":true,"redirectUris":["http://localhost/*"]}],"identityProviders":[{"alias":"idp","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"http://localhost/auth","tokenUrl":"http://localhost/token"}}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"aaaaaaaa-0000-0000-0000-000000000001","name":"krb1","providerId":"kerberos","config":{"kerberosRealm":["EX.COM"],"serverPrincipal":["HTTP/h@EX.COM"],"keyTab":["/tmp/k"],"editMode":["UNSYNCED"]}},{"id":"aaaaaaaa-0000-0000-0000-000000000002","name":"krb2","providerId":"kerberos","config":{"kerberosRealm":["EX.COM"],"serverPrincipal":["HTTP/h@EX.COM"],"keyTab":["/tmp/k"],"editMode":["UNSYNCED"]}}]},"users":[{"id":"bbbbbbbb-0000-0000-0000-000000000001","username":"fed1","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000001","email":"fed1@ex.com","attributes":{"a":["1","2"]},"realmRoles":["r1"],"clientRoles":{"app":["c1"]},"groups":["/g1"],"requiredActions":["UPDATE_PASSWORD"],"credentials":[{"type":"password","value":"pw"}],"federatedIdentities":[{"identityProvider":"idp","userId":"u1","userName":"u1"}]},{"id":"bbbbbbbb-0000-0000-0000-000000000002","username":"fed2","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000001"},{"id":"bbbbbbbb-0000-0000-0000-000000000003","username":"fed3","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000002","realmRoles":["r1"],"attributes":{"b":["3"]}},{"id":"bbbbbbbb-0000-0000-0000-000000000004","username":"local1","enabled":true,"realmRoles":["r1"],"groups":["/g1"]}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fedr/components/aaaaaaaa-0000-0000-0000-000000000001",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fedr/components/aaaaaaaa-0000-0000-0000-000000000001",
        "",
    ),
];

/// Realm imports (the bodies of scenarios `admin_realm_import_claims`, `admin_realm_import_ldap_federation`
/// and `admin_realm_import_federated_users`): applications' `claims`, LDAP mappers whose validation looks up the
/// imported realm, the legacy `userFederationProviders` / `userFederationMappers` (default LDAP mappers, spnego
/// switched), and `federatedUsers` in the `fed_user_*` tables with their failures.
pub const IMPORTS_0039: [(&str, &str, &str); 25] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cl","roles":{},"applications":[{"name":"app1","claims":{"name":true,"email":false}},{"name":"app2","claims":{"name":true},"protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"oidc-usermodel-property-mapper","config":{"user.attribute":"email","claim.name":"x"}}]}],"oauthClients":[{"name":"oc","claims":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cl2","applications":[{"name":"app1","claims":{"name":true,"email":false}},{"name":"app2","claims":{"name":true},"protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"oidc-usermodel-property-mapper","config":{"user.attribute":"email","claim.name":"x"}}]}],"oauthClients":[{"name":"oc","claims":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lm","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lm","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"hg","providerId":"hardcoded-ldap-group-mapper","config":{"group":["/g1/g2"]}},{"name":"hg2","providerId":"hardcoded-ldap-group-mapper","config":{"group":["g1"]}},{"name":"hr","providerId":"hardcoded-ldap-role-mapper","config":{"role":["c1.cr"]}},{"name":"hr2","providerId":"hardcoded-ldap-role-mapper","config":{"role":["r1"]}},{"name":"gm","providerId":"group-ldap-mapper","config":{"groups.dn":["ou=g,dc=example"],"mode":["READ_ONLY"],"groups.path":["/g1"]}},{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"],"write.only":["true"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf1","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf1","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"hardcoded-ldap-group-mapper","config":{"group":["/nope"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf2","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf2","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"hardcoded-ldap-role-mapper","config":{"role":["c1.nope"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf3","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf3","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"group-ldap-mapper","config":{"groups.dn":["ou=g"],"mode":["READ_ONLY"],"groups.path":["/g1/zz"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf4","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf4","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["READ_ONLY"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"],"write.only":["true"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf5","components":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf","userFederationProviders":[{"id":"fed-ldap-1","displayName":"ldap-one","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"},"priority":3,"fullSyncPeriod":-1,"changedSyncPeriod":86400},{"id":"fed-ldap-2","displayName":"ldap-two","providerName":"ldap","config":{"vendor":"ad","editMode":"WRITABLE","usernameLDAPAttribute":"cn","rdnLDAPAttribute":"cn","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"},"priority":1},{"displayName":"krb","providerName":"kerberos","config":{"serverPrincipal":" HTTP/x@R ","kerberosRealm":"R","keyTab":"/k"}},{"displayName":"other","providerName":"custom"}],"userFederationMappers":[{"id":"fm-1","name":"my-mapper","federationProviderDisplayName":"ldap-one","federationMapperType":"user-attribute-ldap-mapper","config":{"user.model.attribute":"email","ldap.attribute":"mail"}},{"name":"orphan","federationProviderDisplayName":"nope","federationMapperType":"user-attribute-ldap-mapper","config":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf2","groups":[{"name":"g"}],"userFederationProviders":[{"id":"k-ldap","displayName":"kl","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none","allowKerberosAuthentication":"true","kerberosRealm":"R","serverPrincipal":"HTTP/x@R","keyTab":"/k"}},{"id":"m-ldap","displayName":"ml","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"}}],"userFederationMappers":[{"name":"gm","federationProviderDisplayName":"ml","federationMapperType":"group-ldap-mapper","config":{"groups.dn":"ou=g","mode":"READ_ONLY","groups.path":"/g"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf3","userFederationProviders":[{"displayName":"k","providerName":"kerberos"}],"userFederationMappers":[{"name":"m","federationProviderDisplayName":"k","federationMapperType":"user-attribute-ldap-mapper"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf4","userFederationProviders":[{"id":"l4","displayName":"l","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"}}],"userFederationMappers":[{"name":"m","federationProviderDisplayName":"l","federationMapperType":"hardcoded-ldap-group-mapper","config":{"group":"/nope"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fu","roles":{"realm":[{"name":"r1"}]},"clients":[{"clientId":"c1","consentRequired":true}],"groups":[{"name":"g1"}],"identityProviders":[{"alias":"idp","providerId":"oidc","config":{"clientId":"x"}}],"federatedUsers":[{"id":"f:prov1:alice","username":"alice","attributes":{"a":["1","2"],"b":null},"requiredActions":["UPDATE_PASSWORD","UPDATE_PASSWORD","VERIFY_EMAIL"],"credentials":[{"type":"password","secretData":"{\"value\":\"x\",\"salt\":\"\"}","credentialData":"{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\"}","createdDate":5,"userLabel":"l"},{"id":"cred-2","type":"otp","secretData":"{}","credentialData":"{}"}],"realmRoles":["r1","newrole"],"clientRoles":{"c1":["cr","cr2"]},"groups":["/g1"],"federatedIdentities":[{"identityProvider":"idp","userId":"u1","userName":"un"}],"clientConsents":[{"clientId":"c1","grantedClientScopes":["email"],"grantedRealmRoles":["offline_access"]}],"notBefore":7},{"id":"plain-id","username":"bob","attributes":{"x":["y"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf1","federatedUsers":[{"id":"f:p:a","groups":["/nope"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf2","federatedUsers":[{"id":"f:p:a","clientRoles":{"nope":["x"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf3","federatedUsers":[{"id":"f:p:a","clientConsents":[{"clientId":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf4","federatedUsers":[{"id":"f:p:a","credentials":[{"type":"password","userLabel":"l"},{"type":"otp","userLabel":"l"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf5","federatedUsers":[{"username":"noid","attributes":{"a":["1"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf6","federatedUsers":[{"username":"noid"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf7","clients":[{"clientId":"c"}],"federatedUsers":[{"id":"f:p:a","clientConsents":[{"clientId":"c"},{"clientId":"c"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf8","federatedUsers":[{"id":"f:p:a"},{"id":"f:p:a","requiredActions":["X"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf9","federatedUsers":[{"id":"f:p:a","credentials":[{"type":"password","userLabel":"l"}]},{"id":"f:p:a","attributes":{"x":["1"]},"credentials":[{"type":"otp","userLabel":" L "}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf10","federatedUsers":[{"clientRoles":{"nope":["x"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf11","federatedUsers":[{"realmRoles":["r"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf12","clients":[{"clientId":"c"}],"federatedUsers":[{"clientConsents":[{"clientId":"c"}]}]}"#,
    ),
];

/// The authentication part of upstream's full export `testrealm-user-null-attr.json` (`UserAttributesTest`): flows with
/// sub-flows and configs, authenticator configs, required actions and the flow bindings; the configs alone
/// (`RealmCreateTest`'s `testrealm-keycloak-6146.json`); one custom flow, so `migrateFlows` adds the defaults back;
/// required actions without `delete_account`, with a duplicate alias.
pub fn flow_imports() -> Vec<String> {
    let resources = manifest_dir()
        .join("upstream/keycloak/tests/base/src/test/resources/org/keycloak/tests/admin");
    let read = |p: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(resources.join(p)).unwrap()).unwrap()
    };
    let export = read("user/testrealm-user-null-attr.json");
    let mut flows = json!({"realm": "imp-flows", "enabled": true});
    for k in [
        "authenticationFlows",
        "authenticatorConfig",
        "requiredActions",
        "browserFlow",
        "registrationFlow",
        "directGrantFlow",
        "resetCredentialsFlow",
        "clientAuthenticationFlow",
        "dockerAuthenticationFlow",
    ] {
        flows[k] = export[k].clone();
    }
    let configs = json!({"realm": "imp-config-only", "authenticatorConfig": read("realm/testrealm-keycloak-6146.json")["authenticatorConfig"]});
    vec![
        flows.to_string(),
        configs.to_string(),
        json!({"realm": "imp-one-flow", "browserFlow": "mine", "authenticatorConfig": [{"alias": "c1", "config": {"k": "v", "e": ""}}],
               "authenticationFlows": [
                   {"alias": "mine", "providerId": "basic-flow", "topLevel": true, "builtIn": false, "authenticationExecutions": [
                       {"authenticator": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10, "authenticatorFlow": false},
                       {"requirement": "ALTERNATIVE", "priority": 20, "flowAlias": "mine forms", "authenticatorFlow": true},
                       {"authenticator": "identity-provider-redirector", "authenticatorConfig": "c1", "requirement": "DISABLED", "authenticatorFlow": false}]},
                   {"alias": "mine forms", "providerId": "basic-flow", "topLevel": false, "builtIn": false, "authenticationExecutions": [
                       {"authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10}]}],
               "requiredActions": [{"alias": "configure_totp", "name": "Configure Totp", "providerId": "configure_totp", "enabled": true, "priority": 5, "config": {"a": "1", "b": ""}},
                                   {"alias": "custom", "name": "Custom", "providerId": "custom", "defaultAction": true}]})
        .to_string(),
        json!({"realm": "imp-dup-action", "requiredActions": [{"alias": "x", "providerId": "x"}, {"alias": "x", "providerId": "x"}]}).to_string(),
        json!({"realm": "imp-bad-config-ref", "authenticationFlows": [{"alias": "f", "topLevel": true, "authenticationExecutions": [
            {"authenticator": "auth-cookie", "authenticatorConfig": "missing", "requirement": "REQUIRED"}]}]})
        .to_string(),
    ]
}

/// Upstream's full exports: `UserAttributesTest`'s `testrealm-user-null-attr.json` (built-in clients, client scopes,
/// components, flows) and `RealmCreateTest`'s `testrealm.json` (deprecated `applications`, `oauthClients`,
/// `applicationScopeMappings`).
pub fn upstream_exports() -> Vec<String> {
    let resources = manifest_dir()
        .join("upstream/keycloak/tests/base/src/test/resources/org/keycloak/tests/admin");
    ["user/testrealm-user-null-attr.json", "realm/testrealm.json"]
        .iter()
        .map(|p| std::fs::read_to_string(resources.join(p)).unwrap())
        .collect()
}

/// Key provider components: creates with generated material, a refused configuration, updates (a key size
/// change regenerating, a representation without `providerType` failing in the admin event), a delete.
pub fn component_lifecycle() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "POST",
            "/admin/realms",
            r#"{"realm":"cmpw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#.into(),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"h","providerId":"hmac-generated","providerType":"{KP}","config":{{"priority":["5"],"secretSize":["32"],"algorithm":["HS384"],"blank":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"r","providerId":"rsa-generated","providerType":"{KP}","config":{{"keySize":["1024"],"active":["false"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"e","providerId":"ecdsa-generated","providerType":"{KP}","config":{{"ecdsaEllipticCurveKey":["P-384"],"ecGenerateCertificate":["true"],"enabled":null}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"bad","providerId":"hmac-generated","providerType":"{KP}","config":{{"secretSize":["1234"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:h}}",
            format!(r#"{{"name":"h2","providerId":"hmac-generated","providerType":"{KP}","config":{{"priority":["7"],"secret":["**********"],"enabled":["false"],"active":null}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:r}}",
            format!(r#"{{"providerId":"rsa-generated","providerType":"{KP}","config":{{"keySize":["2048"],"active":[""]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:r}}",
            r#"{"name":"untyped","config":{"priority":["3"]}}"#.into(),
        ),
        ("DELETE", "/admin/realms/cmpw/components/{{component:cmpw:e}}", String::new()),
    ]
}

/// Built-in `ldap` user storage providers through the admin components endpoints: refused configurations
/// (custom filter, an unknown edit mode), creates of a writable, an Active Directory read-only and a Kerberos-enabled
/// provider (their default mappers, the vendor's `krbPrincipalAttribute`, the realm's `auth-spnego` executions switched
/// to ALTERNATIVE), updates (a refused filter, the username LDAP attribute propagated to the `username` mapper, a masked
/// bind credential kept, Kerberos switched off and on again: the rows show the last switch), and a delete taking the
/// mappers with it. Ids are given, since a new provider's short id is random.
pub fn ldap_lifecycle() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "POST",
            "/admin/realms",
            r#"{"realm":"ldw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#.into(),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"name":"bad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"customUserSearchFilter":["dc=x"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"name":"bad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["writable"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-one","name":"one","providerId":"ldap","providerType":"{USP}","config":{{"priority":["2"],"editMode":["WRITABLE"],"bindDn":["cn=manager"],"bindCredential":["password"],"blank":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-ad","name":"ad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["READ_ONLY"],"vendor":["ad"],"usernameLDAPAttribute":["sAMAccountName"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-krb","name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["true"],"syncRegistrations":["true"],"usePasswordModifyExtendedOp":["true"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-one",
            format!(r#"{{"name":"one","providerId":"ldap","providerType":"{USP}","config":{{"priority":["2"],"editMode":["WRITABLE"],"customUserSearchFilter":["(dc=x"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-one",
            format!(r#"{{"name":"one2","providerId":"ldap","providerType":"{USP}","config":{{"priority":["3"],"editMode":["WRITABLE"],"bindDn":["cn=updated"],"bindCredential":["**********"],"customUserSearchFilter":["(dc=x)"],"usernameLDAPAttribute":["cn"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-krb",
            format!(r#"{{"name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["false"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-krb",
            format!(r#"{{"name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["true"]}}}}"#),
        ),
        ("DELETE", "/admin/realms/ldw/components/ldapw-ad", String::new()),
        // item 058-c2: LDAP mappers created and updated directly (the group mapper's onCreate/onUpdate
        // under a provider that does not import), the `kerberos` user storage factory (trimmed configuration, the
        // auth-spnego switch on create, update and removal), the declarative user profile component.
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-noimp","name":"noimp","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["READ_ONLY"],"importEnabled":["false"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"m-group","name":"grp","parentId":"ldapw-noimp","providerId":"group-ldap-mapper","providerType":"{LMT}","config":{{"groups.dn":["ou=g,dc=x"],"mode":["IMPORT"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"m-role","name":"hr","parentId":"ldapw-one","providerId":"hardcoded-ldap-role-mapper","providerType":"{LMT}","config":{{"role":["offline_access"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/m-group",
            format!(r#"{{"name":"grp","parentId":"ldapw-noimp","providerId":"group-ldap-mapper","providerType":"{LMT}","config":{{"groups.dn":["ou=g2,dc=x"],"mode":["IMPORT"],"groups.path":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"krb-sp","name":"kerberos","providerId":"kerberos","providerType":"{USP}","config":{{"priority":["2"],"serverPrincipal":[" HTTP/h@R "],"kerberosRealm":["R "]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/krb-sp",
            format!(r#"{{"name":"kerberos","providerId":"kerberos","providerType":"{USP}","config":{{"priority":["3"],"keyTab":[" /kt"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            r#"{"id":"up-c","name":"up","providerId":"declarative-user-profile","providerType":"org.keycloak.userprofile.UserProfileProvider","config":{"kc.user.profile.config":["{\"attributes\":[{\"name\":\"username\"},{\"name\":\"email\"}]}"]}}"#.into(),
        ),
        ("DELETE", "/admin/realms/ldw/components/krb-sp", String::new()),
        ("DELETE", "/admin/realms/ldw/components/ldapw-noimp", String::new()),
    ]
}

/// The user columns [`user_volatile`] masks, plus generated client secrets and their creation times.
pub fn import_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = user_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client"
                    if GENERATED_SECRETS.contains(&r["client_id"].as_str().unwrap_or_default()) =>
                {
                    r["secret"] = json!("<generated>")
                }
                "client_attributes" if r["name"] == "client.secret.creation.time" => {
                    r["value"] = json!("<time>")
                }
                _ => {}
            }
        }
    }
    rows
}

/// Key material the providers generate, beside what [`normalised`] masks.
pub fn component_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = user_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            if table == "component_config"
                && ["kid", "ecdsaPrivateKey", "ecdsaPublicKey"]
                    .contains(&r["name"].as_str().unwrap_or_default())
            {
                r["value"] = json!("<generated>");
            }
        }
    }
    rows
}

/// [`user_volatile`], with the stored hashes and creation dates the requests carried kept: only `value` passwords
/// (random salt) and credentials created without a `createdDate` are masked.
pub fn hashed_password_volatile(
    rows: BTreeMap<String, Vec<Value>>,
) -> BTreeMap<String, Vec<Value>> {
    let kept: Vec<(Value, Value)> = rows
        .get("credential")
        .into_iter()
        .flatten()
        .map(|r| (r["secret_data"].clone(), r["created_date"].clone()))
        .collect();
    let mut rows = user_volatile(rows);
    if let Some(credentials) = rows.get_mut("credential") {
        for (r, (secret, created)) in credentials.iter_mut().zip(kept) {
            // The requests' hashes have an empty salt; `value` passwords get a random one.
            if secret.as_str().is_some_and(|s| s.contains(r#""salt":"""#)) {
                r["secret_data"] = secret;
            }
            if [json!(1000), json!(2000)].contains(&created) {
                r["created_date"] = created;
            }
        }
    }
    rows
}

/// Generated secrets, initial access timestamps and registration token ids masked (ids stay structural).
pub fn registration_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client_initial_access" => r["timestamp"] = json!(0),
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                // The service account of a client registered without a client id is named after its random id.
                "user_entity" => {
                    if let Some(name) = r["username"].as_str() {
                        r["username"] = json!(uuid_masked(name));
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

/// [`group_volatile`], with `group_attribute` rows ordered by name and value: `canonical_ids` names an organization's
/// internal group after the first of its attribute rows it meets, and rows otherwise come in insertion order, which
/// is not compared.
pub fn organization_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = group_volatile(rows);
    if let Some(attributes) = rows.get_mut("group_attribute") {
        attributes.sort_by_cached_key(|a| (a["name"].to_string(), a["value"].to_string()));
    }
    rows
}

/// [`organization_volatile`], with `identity_provider` rows ordered by alias: `canonical_ids` names an organization
/// after the first broker row that links it, and an `UPDATE` moves a row to the end of PostgreSQL's physical order,
/// which is not compared.
pub fn organization_idp_volatile(
    rows: BTreeMap<String, Vec<Value>>,
) -> BTreeMap<String, Vec<Value>> {
    let mut rows = organization_volatile(rows);
    if let Some(idps) = rows.get_mut("identity_provider") {
        idps.sort_by_cached_key(|r| r["provider_alias"].to_string());
    }
    rows
}

/// [`client_volatile`] plus what the registration requests make random or time-dependent: the registration token id, the
/// time a node registers at now, generated keys and certificates, and the token and key material in event
/// representations.
pub fn client_node_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let generated =
        regex::Regex::new(r#"("(registrationAccessToken|privateKey|certificate)":)"[^"]*""#)
            .unwrap();
    let node_time = regex::Regex::new(r#""n2":[0-9]+"#).unwrap();
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                "client_node_registrations" if r["name"] == "n2" => r["value"] = json!(0),
                "client_attributes"
                    if r["name"].as_str().is_some_and(|n| {
                        n.ends_with(".private.key") || n.ends_with(".certificate")
                    }) =>
                {
                    r["value"] = json!("<generated>")
                }
                "admin_event_entity" => {
                    if let Some(rep) = r["representation"].as_str() {
                        let rep = generated.replace_all(rep, "$1\"<generated>\"");
                        let rep = node_time.replace_all(&rep, "\"n2\":0");
                        r["representation"] = json!(rep);
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

/// [`authz_volatile`], with ids inside a policy's JSON config that name no row left (objects removed in the flow, kept
/// in user, group and role policies' stored config) replaced by `<removed>` first.
pub fn fgap_removal_volatile(
    mut rows: BTreeMap<String, Vec<Value>>,
) -> BTreeMap<String, Vec<Value>> {
    let ids: std::collections::BTreeSet<String> = rows
        .values()
        .flatten()
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect();
    let gone = |v: &Value| -> Value {
        match v {
            Value::String(s) if s.len() == 36 && !ids.contains(s) => json!("<removed>"),
            Value::Object(m) => {
                let mut m = m.clone();
                if let Some(Value::String(id)) = m.get("id")
                    && id.len() == 36
                    && !ids.contains(id)
                {
                    m.insert("id".into(), json!("<removed>"));
                }
                Value::Object(m)
            }
            other => other.clone(),
        }
    };
    for r in rows.get_mut("policy_config").into_iter().flatten() {
        if let Some(Value::Array(items)) = r["value"]
            .as_str()
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
        {
            let items: Vec<Value> = items.iter().map(gone).collect();
            r["value"] = json!(Value::Array(items).to_string());
        }
    }
    authz_volatile(rows)
}

/// [`client_volatile`], resource attribute row ids masked, and the ids a policy's configuration names inside its JSON
/// text (users, clients, groups, roles) replaced by those rows' names, its sets sorted (a `HashSet`'s order is not
/// contract).
pub fn authz_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for (table, column) in [
        ("user_entity", "username"),
        ("client", "client_id"),
        ("keycloak_group", "name"),
        ("keycloak_role", "name"),
    ] {
        for r in rows.get(table).into_iter().flatten() {
            if let (Some(id), Some(name)) = (r["id"].as_str(), r[column].as_str()) {
                names.insert(id.to_owned(), format!("<{table}:{name}>"));
            }
        }
    }
    let rename = |v: &Value| -> Value {
        match v {
            Value::String(s) => json!(names.get(s).cloned().unwrap_or_else(|| s.clone())),
            Value::Object(m) => {
                let mut m = m.clone();
                if let Some(Value::String(id)) = m.get("id")
                    && let Some(n) = names.get(id)
                {
                    m.insert("id".into(), json!(n));
                }
                Value::Object(m)
            }
            other => other.clone(),
        }
    };
    // A resource attribute row's own id is random and names nothing; the rows are sorted so that the resource they
    // name is labelled the same way on both sides.
    if let Some(attributes) = rows.get_mut("resource_attribute") {
        for r in attributes.iter_mut() {
            r["id"] = json!("<id>");
        }
        attributes.sort_by_key(|r| (r["name"].to_string(), r["value"].to_string()));
    }
    for r in rows.get_mut("policy_config").into_iter().flatten() {
        if let Some(Value::Array(items)) = r["value"]
            .as_str()
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
        {
            let mut items: Vec<String> = items.iter().map(|i| rename(i).to_string()).collect();
            items.sort();
            r["value"] = json!(format!("[{}]", items.join(",")));
        }
    }
    rows
}

/// [`client_volatile`] plus the registration token id on the client, and the token and the secret's creation time in the
/// ACTION events.
pub fn frontchannel_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let token = regex::Regex::new(
        r#"("(registrationAccessToken|client\.secret\.creation\.time)":)"[^"]*""#,
    )
    .unwrap();
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                "admin_event_entity" => {
                    if let Some(rep) = r["representation"].as_str() {
                        r["representation"] =
                            json!(token.replace_all(rep, "$1\"<generated>\"").into_owned());
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

/// [`import_volatile`], with user attributes in name order: the order a user's attributes are written in is not
/// contract, and the structural id labels follow the rows' order.
pub fn import_039_3_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    if let Some(attributes) = rows.get_mut("user_attribute") {
        attributes.sort_by_key(|r| (r["name"].to_string(), r["value"].to_string()));
    }
    rows
}

/// [`import_volatile`], with generated SAML client secrets and the consents' dates masked.
pub fn import_039_4_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if r["protocol"] == "saml" => r["secret"] = json!("<generated>"),
                "user_consent" => {
                    r["created_date"] = json!("<time>");
                    r["last_updated_date"] = json!("<time>");
                }
                _ => {}
            }
        }
    }
    rows
}

/// [`import_volatile`], with the generated secrets of the imports' confidential clients and the federated consents'
/// dates masked.
pub fn import_0039_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    if let Some(clients) = rows.get_mut("client") {
        for r in clients.iter_mut() {
            if ["app1", "app2", "oc", "c1", "c"]
                .contains(&r["client_id"].as_str().unwrap_or_default())
            {
                r["secret"] = json!("<generated>");
            }
        }
    }
    if let Some(consents) = rows.get_mut("fed_user_consent") {
        for r in consents.iter_mut() {
            r["created_date"] = json!("<time>");
            r["last_updated_date"] = json!("<time>");
        }
    }
    rows
}
