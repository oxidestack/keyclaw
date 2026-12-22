//! `GET /admin/serverinfo`: `AdminRoot.getServerInfo` (CORS preflight, bearer authentication, `isAdmin`) and
//! `ServerInfoAdminResource.getInfo`, the whole `ServerInfoRepresentation` in its member order.
//!
//! What describes the 26.5.3 distribution is copied from the oracle (`start-dev`, recorded into
//! `golden/serverinfo.json`): crypto info, themes, social and identity providers, the SPI provider list, protocol
//! mapper types and built-in mappers, client installations, component types, password policies and the enums. The
//! rest is computed here: the system, CPU and memory info (only for callers of the administration realm or with
//! `view-system`), the profile and the features (the server's one resolution, `realm::features`, over the oracle's feature
//! catalogue `golden/serverinfo_features.json`), and the JPA connection's operational info. Provider lists that a `--features`
//! value changes stay those of the default profile.

use std::sync::OnceLock;

use super::auth::{self, Failure};
use super::{FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error};
use crate::config::Config;
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::features::{Profile, catalogue};

/// The oracle's answer without `systemInfo`, `cpuInfo`, `memoryInfo`, `profileInfo` and `features`.
const STATIC: &str = include_str!("golden/serverinfo.json");
/// `connectionsJpa`'s operational info in [`STATIC`] (the oracle's `start-dev` H2 file database).
const ORACLE_JPA: &str = r#"{"databaseUrl":"jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb","databaseUser":"","databaseProduct":"H2 2.3.230 (2024-07-15)","databaseDriver":"H2 JDBC Driver 2.3.230 (2024-07-15)"}"#;
const H2_PRODUCT: &str = "H2 2.3.230 (2024-07-15)";
const H2_DRIVER: &str = "H2 JDBC Driver 2.3.230 (2024-07-15)";
/// The pgjdbc the oracle image ships (`lib/lib/main/org.postgresql.postgresql-42.7.7.jar`).
const POSTGRES_DRIVER: &str = "PostgreSQL JDBC Driver 42.7.7";
const VERSION: &str = "26.5.3";

/// What `getInfo` reads from the configuration.
#[derive(Debug, Clone, Default)]
struct Settings {
    /// `databaseUrl` and `databaseUser`, or `None` for the oracle's own (`start-dev`).
    jpa: Option<(String, String)>,
    postgres: bool,
    /// The SQL Server datasource of `db=mssql`: its product is read from the server.
    mssql: Option<crate::storage::mssql::url::Datasource>,
    /// The MariaDB or MySQL datasource of `db=mariadb`/`db=mysql`: product and, on MySQL, user are read
    /// from the server.
    mysql: Option<crate::storage::mysql::url::Datasource>,
    /// The Oracle datasource of `db=oracle`: product and user are read from the server.
    oracle: Option<crate::storage::oracle::url::Datasource>,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();
static STARTED_MILLIS: OnceLock<i64> = OnceLock::new();
static POSTGRES_VERSION: OnceLock<String> = OnceLock::new();
static MSSQL_PRODUCT: OnceLock<String> = OnceLock::new();
static MYSQL_PRODUCT: OnceLock<(String, String)> = OnceLock::new();
static ORACLE_PRODUCT: OnceLock<(String, String)> = OnceLock::new();

/// Reads the options `getInfo` depends on; called once at startup, with the server's configuration.
pub fn init(config: &Config) {
    let db = config.value("db").unwrap_or_else(|| "dev-file".into());
    let mut mssql = None;
    let mut mysql = None;
    let mut oracle = None;
    let (jpa, postgres) = match db.as_str() {
        "mssql" if crate::storage::mssql::url::Datasource::from_config(config).is_ok() => {
            let ds = crate::storage::mssql::url::Datasource::from_config(config).expect("checked");
            // The driver's normalised URL where it is recorded, else the configured one.
            let url = crate::storage::mssql::metadata_url(&ds).unwrap_or_else(|| ds.url.clone());
            let user = ds.user.clone();
            mssql = Some(ds);
            (Some((url, user)), false)
        }
        vendor @ ("mariadb" | "mysql")
            if crate::storage::mysql::url::Datasource::from_config(config, vendor).is_ok() =>
        {
            let ds = crate::storage::mysql::url::Datasource::from_config(config, vendor)
                .expect("checked");
            let url = crate::storage::mysql::metadata_url(&ds);
            let user = ds.user.clone();
            mysql = Some(ds);
            (Some((url, user)), false)
        }
        "oracle" if crate::storage::oracle::url::Datasource::from_config(config).is_ok() => {
            let ds = crate::storage::oracle::url::Datasource::from_config(config).expect("checked");
            // Oracle's `getURL` answers the URL as configured; the user is replaced by the server's `USER` when read.
            let (url, user) = (ds.url.clone(), ds.user.to_uppercase());
            oracle = Some(ds);
            (Some((url, user)), false)
        }
        "postgres" => {
            let user = crate::storage::postgres::url::Datasource::from_config(config)
                .map(|d| d.user)
                .unwrap_or_default();
            (
                Some((crate::storage::postgres::url::jdbc_url(config), user)),
                true,
            )
        }
        _ => (
            Some((
                h2_metadata_url(&crate::storage::h2::url(config)),
                String::new(),
            )),
            false,
        ),
    };
    let _ = SETTINGS.set(Settings {
        jpa,
        postgres,
        mssql,
        mysql,
        oracle,
    });
    started_millis();
}

/// The URL H2's `DatabaseMetaData.getURL` reports for a connection opened with `url`: `ConnectionInfo` removes the
/// settings (everything from the first `;`), so `db-url-properties` and `amendH2`'s additions never show (
/// recorded in `tests/scenarios/admin_serverinfo_dev_file_url.json`).
fn h2_metadata_url(url: &str) -> String {
    url.split(';').next().unwrap_or(url).to_owned()
}

fn settings() -> Settings {
    SETTINGS.get().cloned().unwrap_or_default()
}

/// `AdminRoot.getServerInfo` for `/admin/serverinfo` and the paths under it.
pub async fn handle(request: &Request) -> Response {
    if request.method == "OPTIONS" {
        return super::preflight(request);
    }
    let auth = match auth::authenticate(request).await {
        Ok(auth) => auth,
        Err(Failure::Unauthorized(cookies)) => return super::unauthorized(None, cookies),
        Err(Failure::ServerError) => return error(None, 500, SERVER_ERROR),
    };
    if !auth.is_admin() {
        return error(None, 403, FORBIDDEN);
    }
    super::cors(server_info(request, &auth).await, request, &auth, false)
}

/// `ServerInfoAdminResource` for an authenticated admin.
async fn server_info(request: &Request, auth: &auth::AdminAuth) -> Response {
    let rest = request
        .path()
        .strip_prefix("/admin/serverinfo")
        .unwrap_or("");
    if !matches!(rest, "" | "/") {
        return error(None, 404, NOT_FOUND);
    }
    match request.method.as_str() {
        "GET" | "HEAD" => {}
        _ => return error(None, 405, METHOD_NOT_ALLOWED),
    }
    // `RealmManager.isAdministrationRealm(userRealm) || hasOneAdminRole(VIEW_SYSTEM)`.
    let system = auth.is_master() || auth.has_one_admin_role(&auth.realm, &["view-system"]);
    let body = info(system, &settings()).await;
    let mut r = entity(None, body);
    if request.method == "HEAD" {
        // The entity is not written, so neither its length nor a chunked encoding is announced.
        r.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("content-length")
                && !n.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    r
}

/// `ServerInfoAdminResource.getInfo`.
async fn info(system: bool, s: &Settings) -> String {
    let mut out = String::from("{");
    if system {
        out.push_str(&format!(
            r#""systemInfo":{},"cpuInfo":{{"processorCount":{}}},"memoryInfo":{},"#,
            system_info(),
            std::thread::available_parallelism().map_or(1, |n| n.get()),
            memory_info()
        ));
    }
    let profile = crate::realm::features::profile();
    out.push_str(&format!(
        r#""profileInfo":{},"features":{},"#,
        profile_info(&profile),
        feature_reps(&profile)
    ));
    use crate::providers::scripts::{Kind, deployed};
    let rest = with_script_policies(&static_info()[1..], deployed(Kind::Policy));
    let rest = if crate::realm::features::enabled("scripts") {
        let authenticators: Vec<_> = deployed(Kind::Authenticator).collect();
        let mappers: Vec<_> = deployed(Kind::Mapper).collect();
        with_script_providers(&rest, &authenticators, &mappers)
    } else {
        rest
    };
    let rest = if crate::realm::features::enabled("oid4vc-vci") {
        with_delta(&rest, OID4VC_DELTA)
    } else {
        rest
    };
    let rest = if crate::realm::client_policies::testsuite_jar() {
        with_testsuite_client_authenticators(&with_delta(&rest, &testsuite_client_policies_delta()))
    } else {
        rest
    };
    let rest = without_disabled_features(&rest);
    let jpa = jpa_info(s).await;
    out.push_str(&rest.replacen(ORACLE_JPA, &jpa, 1));
    out
}

/// The client-policy executor factories the oracle still lists with `--features-disabled=client-policies` (the rest are
/// `EnvironmentDependentProviderFactory`s that need the feature).
const EXECUTORS_WITHOUT_CLIENT_POLICIES: [&str; 3] = [
    "registration-access-token-rotation-disabled",
    "suppress-refresh-token-rotation",
    "use-lightweight-access-token",
];

/// [`STATIC`] for the server's profile: with the `client-policies` feature disabled no condition factory is listed
/// (neither the `client-policy-condition` SPI nor its component type) and only [`EXECUTORS_WITHOUT_CLIENT_POLICIES`]
/// of the executors.
///
/// A feature disabled at run time (the old suite's `@DisableFeature(skipRestart = true)`) leaves the `client-policy-condition`
/// SPI listed with no providers: only a start without the feature never loads the SPI.
fn static_info() -> &'static str {
    static WITHOUT_CLIENT_POLICIES: OnceLock<String> = OnceLock::new();
    static DISABLED_AT_RUN_TIME: OnceLock<String> = OnceLock::new();
    if crate::realm::features::default_enabled("client-policies") {
        return STATIC;
    }
    if crate::realm::features::enabled_at_startup("client-policies") {
        return DISABLED_AT_RUN_TIME.get_or_init(|| without_client_policies(STATIC, true));
    }
    WITHOUT_CLIENT_POLICIES.get_or_init(|| without_client_policies(STATIC, false))
}

fn without_client_policies(info: &str, keep_condition_spi: bool) -> String {
    use crate::json::Json;
    let Some(Json::Object(mut top)) = crate::json::parse(info) else {
        return info.to_owned();
    };
    let kept = |id: &str| EXECUTORS_WITHOUT_CLIENT_POLICIES.contains(&id);
    for (key, value) in top.iter_mut() {
        let Json::Object(members) = value else {
            continue;
        };
        match key.as_str() {
            "providers" => {
                if keep_condition_spi {
                    if let Some((_, Json::Object(spi))) = members
                        .iter_mut()
                        .find(|(k, _)| k == "client-policy-condition")
                        && let Some((_, Json::Object(providers))) =
                            spi.iter_mut().find(|(k, _)| k == "providers")
                    {
                        providers.clear();
                    }
                } else {
                    members.retain(|(spi, _)| spi != "client-policy-condition");
                }
                if let Some((_, Json::Object(spi))) = members
                    .iter_mut()
                    .find(|(k, _)| k == "client-policy-executor")
                    && let Some((_, Json::Object(providers))) =
                        spi.iter_mut().find(|(k, _)| k == "providers")
                {
                    providers.retain(|(id, _)| kept(id));
                }
            }
            "componentTypes" => {
                members.retain(|(t, _)| t != "org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProvider");
                if let Some((_, Json::Array(types))) = members.iter_mut().find(|(k, _)| {
                    k == "org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider"
                }) {
                    types.retain(|t| {
                        t.members()
                            .and_then(|m| m.iter().find(|(k, _)| k == "id"))
                            .is_some_and(|(_, id)| matches!(id, Json::String(id) if kept(id)))
                    });
                }
            }
            _ => {}
        }
    }
    let mut out = String::new();
    Json::Object(top).write(&mut out);
    out
}

/// The provider factories whose `isSupported` asks for a feature (`EnvironmentDependentProviderFactory`), by the feature
/// (unversioned key): `(SPI name, provider id)` of each, which the server info lists only while the feature is
/// enabled (`FeatureDeployerUtil.undeployFactoriesAfterFeatureDisabled` removes them when the old suite disables the
/// feature at run time). Recorded from 26.5.3 with `start-dev --features-disabled=recovery-codes`.
const FEATURE_FACTORIES: [(&str, &[(&str, &str)]); 1] = [(
    "recovery-codes",
    &[
        ("authenticator", "auth-recovery-authn-code-form"),
        ("credential", "keycloak-recovery-authn-codes"),
        ("password-policy", "recoveryCodesWarningThreshold"),
        ("required-action", "CONFIGURE_RECOVERY_AUTHN_CODES"),
    ],
)];

/// The credential types a feature adds to the options of a condition's credential list.
const FEATURE_CREDENTIAL_TYPES: [(&str, &str); 1] = [("recovery-codes", "recovery-authn-codes")];

/// `rest` (the server info after its opening brace) without the factories of the features that are disabled: their
/// providers, the component types of the authenticators and the password policies among them.
fn without_disabled_features(rest: &str) -> String {
    use crate::json::Json;
    let off: Vec<&(&str, &str)> = FEATURE_FACTORIES
        .iter()
        .filter(|(feature, _)| !crate::realm::features::enabled(feature))
        .flat_map(|(_, factories)| factories.iter())
        .collect();
    if off.is_empty() {
        return rest.to_owned();
    }
    let Some(Json::Object(mut top)) = crate::json::parse(&format!("{{{rest}")) else {
        return rest.to_owned();
    };
    let ids: Vec<&str> = off.iter().map(|(_, id)| *id).collect();
    let id_listed = |t: &Json| {
        t.members()
            .and_then(|m| m.iter().find(|(k, _)| k == "id"))
            .is_some_and(|(_, id)| matches!(id, Json::String(id) if ids.contains(&id.as_str())))
    };
    for (key, value) in top.iter_mut() {
        match (key.as_str(), value) {
            ("providers", Json::Object(spis)) => {
                for (spi, factory) in off.iter().map(|(spi, f)| (*spi, *f)) {
                    if let Some((_, Json::Object(entry))) = spis.iter_mut().find(|(k, _)| k == spi)
                        && let Some((_, Json::Object(providers))) =
                            entry.iter_mut().find(|(k, _)| k == "providers")
                    {
                        providers.retain(|(id, _)| id != factory);
                    }
                }
            }
            ("componentTypes", Json::Object(types)) => {
                for (_, list) in types.iter_mut() {
                    if let Json::Array(items) = list {
                        items.retain(|t| !id_listed(t));
                    }
                }
            }
            ("passwordPolicies", Json::Array(items)) => items.retain(|t| !id_listed(t)),
            _ => {}
        }
    }
    // The credential types a condition offers (`conditional-credential`'s `credentials` options).
    for (feature, credential) in FEATURE_CREDENTIAL_TYPES {
        if crate::realm::features::enabled(feature) {
            continue;
        }
        if let Some((_, Json::Object(types))) = top.iter_mut().find(|(k, _)| k == "componentTypes")
        {
            for (_, list) in types.iter_mut() {
                let Json::Array(items) = list else { continue };
                for item in items.iter_mut() {
                    if let Json::Object(members) = item
                        && let Some((_, Json::Array(props))) =
                            members.iter_mut().find(|(k, _)| k == "properties")
                    {
                        for prop in props.iter_mut() {
                            if let Json::Object(pm) = prop
                                && let Some((_, Json::Array(options))) =
                                    pm.iter_mut().find(|(k, _)| k == "options")
                            {
                                options
                                    .retain(|o| !matches!(o, Json::String(s) if s == credential));
                            }
                        }
                    }
                }
            }
        }
    }
    for (key, value) in top.iter_mut() {
        match (key.as_str(), value) {
            _ => {}
        }
    }
    let mut out = String::new();
    Json::Object(top).write(&mut out);
    // The caller's text has no opening brace.
    out.remove(0);
    out
}

/// What the preview feature `oid4vc-vci` adds to the server info, recorded from 26.5.3 (`start-dev
/// --features=oid4vc-vci`): the providers of the OID4VC SPIs, the `oid4vc` protocol's mapper types and built-in mappers,
/// the `ProtocolMapper` and `CredentialBuilder` component types (sorted by id, as the oracle lists them) and the mapper
/// types the client registration policy `allowed-protocol-mappers` offers.
const OID4VC_DELTA: &str = include_str!("golden/serverinfo_oid4vc.json");

/// What the old suite's testsuite providers JAR adds to the client-policy SPIs, recorded from 26.5.3 with the JAR in
/// `providers/` (`TestRaiseExceptionExecutorFactory` and `TestRaiseExceptionConditionFactory`, always supported, and
/// `TestEnhancedPluggableTokenManagerExecutorFactory`, which like the built-in executors is listed only while the
/// `client-policies` feature is on).
fn testsuite_client_policies_delta() -> String {
    let enhanced = crate::realm::features::enabled("client-policies");
    let executors = if enhanced {
        r#""test-enhanced-token-mgr":{"order":0},"test-raise-exception":{"order":0}"#
    } else {
        r#""test-raise-exception":{"order":0}"#
    };
    let executor_types = if enhanced {
        r#"{"id":"test-enhanced-token-mgr","helpText":"NA","properties":[],"metadata":{}},{"id":"test-raise-exception","helpText":"NA","properties":[],"metadata":{}}"#
    } else {
        r#"{"id":"test-raise-exception","helpText":"NA","properties":[],"metadata":{}}"#
    };
    format!(
        r#"{{"providers":{{"client-policy-executor":{{"internal":true,"providers":{{{executors}}}}},"client-policy-condition":{{"internal":true,"providers":{{"test-raise-exception":{{"order":0}}}}}}}},"componentTypes":{{"org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider":[{executor_types}],"org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProvider":[{{"id":"test-raise-exception","properties":[],"metadata":{{}}}}]}}}}"#
    )
}

/// The `secure-client-authenticator` executor's `allowed-client-authenticators` and `default-client-authenticator`
/// offer every `ClientAuthenticatorFactory`: the JAR's three go between `client-secret` and `client-x509`, where their
/// ids fall in the `HashMap` they are listed from (a String-keyed one: the same on every JVM).
fn with_testsuite_client_authenticators(info: &str) -> String {
    use crate::json::{Json, parse};
    let Some(Json::Object(mut top)) = parse(&format!("{{{info}")) else {
        return info.to_owned();
    };
    let added = [
        "testsuite-client-id-required",
        "testsuite-client-passthrough",
        "testsuite-client-dummy",
    ];
    if let Some((_, Json::Object(types))) = top.iter_mut().find(|(k, _)| k == "componentTypes")
        && let Some((_, Json::Array(executors))) = types.iter_mut().find(|(k, _)| {
            k == "org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider"
        })
    {
        for executor in executors.iter_mut() {
            let Json::Object(members) = executor else {
                continue;
            };
            if !members.iter().any(|(k, v)| {
                k == "id" && matches!(v, Json::String(s) if s == "secure-client-authenticator")
            }) {
                continue;
            }
            let Some((_, Json::Array(props))) = members.iter_mut().find(|(k, _)| k == "properties")
            else {
                continue;
            };
            for prop in props.iter_mut() {
                let Json::Object(pm) = prop else { continue };
                let Some((_, Json::Array(options))) = pm.iter_mut().find(|(k, _)| k == "options")
                else {
                    continue;
                };
                let at = options
                    .iter()
                    .position(|o| matches!(o, Json::String(s) if s == "client-secret"));
                if let Some(at) = at {
                    for (i, id) in added.iter().enumerate() {
                        options.insert(at + 1 + i, Json::String((*id).to_owned()));
                    }
                }
            }
        }
    }
    let mut out = String::new();
    Json::Object(top).write(&mut out);
    out[1..].to_owned()
}

/// `info` (the text after the opening brace) with a delta of the same shape merged in: see [`OID4VC_DELTA`].
fn with_delta(info: &str, delta: &str) -> String {
    use crate::json::{Json, parse};
    let (Some(Json::Object(mut top)), Some(Json::Object(delta))) =
        (parse(&format!("{{{info}")), parse(delta))
    else {
        return info.to_owned();
    };
    fn member<'a>(members: &'a mut [(String, Json)], key: &str) -> Option<&'a mut Json> {
        members.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    fn id_of(j: &Json) -> &str {
        match j {
            Json::Object(m) => m
                .iter()
                .find(|(k, _)| k == "id")
                .map_or("", |(_, v)| if let Json::String(s) = v { s } else { "" }),
            _ => "",
        }
    }
    for (key, added) in delta {
        if key == "clientTypeProtocol" {
            // The `client-type` condition's `protocol` property lists the `oid4vc` protocol first and defaults to it.
            let Json::Object(replacement) = &added else {
                continue;
            };
            if let Some(Json::Object(ct)) = member(&mut top, "componentTypes")
                && let Some(Json::Array(types)) = member(
                    ct,
                    "org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProvider",
                )
                && let Some(Json::Object(t)) = types.iter_mut().find(|t| id_of(t) == "client-type")
                && let Some(Json::Array(props)) = member(t, "properties")
                && let Some(Json::Object(prop)) = props.first_mut()
            {
                for (name, value) in replacement {
                    if let Some(slot) = member(prop, name) {
                        *slot = value.clone();
                    }
                }
            }
            continue;
        }
        let Json::Object(added_members) = &added else {
            // `allowedProtocolMapperOptions`: options of the client registration policy.
            if let Json::Array(options) = added
                && let Some(Json::Object(ct)) = member(&mut top, "componentTypes")
                && let Some(Json::Array(types)) = member(
                    ct,
                    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy",
                )
            {
                for t in types.iter_mut() {
                    let Json::Object(t) = t else { continue };
                    let Some(Json::Array(props)) = member(t, "properties") else {
                        continue;
                    };
                    for p in props.iter_mut() {
                        let Json::Object(p) = p else { continue };
                        if matches!(member(p, "name"), Some(Json::String(n)) if n == "allowed-protocol-mapper-types")
                            && let Some(Json::Array(existing)) = member(p, "options")
                        {
                            // The `HashSet`'s order changes with the added ids: the oracle's whole list replaces it.
                            *existing = options.clone();
                        }
                    }
                }
            }
            continue;
        };
        let Some(Json::Object(section)) = member(&mut top, &key) else {
            continue;
        };
        for (name, value) in added_members {
            match (member(section, name), value) {
                // `providers`: an SPI that exists gets the new provider ids; `componentTypes`: the new types of an
                // existing key.
                (Some(Json::Object(spi)), Json::Object(add)) => {
                    if let Some(Json::Object(providers)) = member(spi, "providers")
                        && let Some((_, Json::Object(add_providers))) =
                            add.iter().find(|(k, _)| k == "providers")
                    {
                        providers.extend(add_providers.iter().cloned());
                    }
                }
                (Some(Json::Array(existing)), Json::Array(add)) => {
                    existing.extend(add.iter().cloned());
                    // `componentTypes` lists are sorted by id.
                    if key == "componentTypes" {
                        existing.sort_by(|a, b| id_of(a).cmp(id_of(b)));
                    }
                }
                (Some(_), _) => {}
                (None, value) => section.push((name.clone(), value.clone())),
            }
        }
    }
    let mut out = String::new();
    Json::Object(top).write(&mut out);
    // `info` is the text after the opening brace.
    out[1..].to_owned()
}

/// The `policy` SPI's providers in [`STATIC`].
const POLICY_PROVIDERS: &str = r#""policy":{"internal":true,"providers":{"#;

/// `providers.policy.providers` with each deployed script policy (`DeployedScriptPolicyFactory`, `{"order":0}`); a
/// JAR's script authenticators and mappers are listed only with the preview feature `scripts`, and provider lists stay
/// those of the default profile (module doc). Member order is a `HashMap`'s upstream, not contract.
fn with_script_policies<'a>(
    info: &str,
    deployed: impl Iterator<Item = &'a crate::providers::scripts::Script>,
) -> String {
    let added: String = deployed
        .map(|s| format!(r#"{}:{{"order":0}},"#, json_string(&s.id)))
        .collect();
    info.replacen(POLICY_PROVIDERS, &format!("{POLICY_PROVIDERS}{added}"), 1)
}

/// `ProviderConfigProperty`s of `DeployedScriptOIDCProtocolMapper` (`multivalued` and the attribute config of
/// `UserPropertyMapper`, as `OIDCAttributeMapperHelper.addAttributeConfig` adds them), recorded from 26.5.3.
const SCRIPT_MAPPER_PROPERTIES: &str = r#"[{"name":"multivalued","label":"multivalued.label","helpText":"multivalued.tooltip","type":"boolean","defaultValue":false,"secret":false,"required":false,"readOnly":false},{"name":"claim.name","label":"tokenClaimName.label","helpText":"tokenClaimName.tooltip","type":"String","secret":false,"required":true,"readOnly":false},{"name":"jsonType.label","label":"jsonType.label","helpText":"jsonType.tooltip","type":"List","options":["String","long","int","boolean","JSON"],"secret":false,"required":false,"readOnly":false},{"name":"id.token.claim","label":"includeInIdToken.label","helpText":"includeInIdToken.tooltip","type":"boolean","defaultValue":"true","secret":false,"required":false,"readOnly":false},{"name":"access.token.claim","label":"includeInAccessToken.label","helpText":"includeInAccessToken.tooltip","type":"boolean","defaultValue":"true","secret":false,"required":false,"readOnly":false},{"name":"lightweight.claim","label":"includeInLightweight.label","helpText":"includeInLightweight.tooltip","type":"boolean","defaultValue":"false","secret":false,"required":false,"readOnly":false},{"name":"userinfo.token.claim","label":"includeInUserInfo.label","helpText":"includeInUserInfo.tooltip","type":"boolean","defaultValue":"true","secret":false,"required":false,"readOnly":false},{"name":"introspection.token.claim","label":"includeInIntrospection.label","helpText":"includeInIntrospection.tooltip","type":"boolean","defaultValue":"true","secret":false,"required":false,"readOnly":false}]"#;

/// `ScriptBasedAuthenticatorFactory.getConfigProperties`, recorded from 26.5.3.
const SCRIPT_AUTHENTICATOR_PROPERTIES: &str = r#"[{"name":"scriptName","label":"Script Name","helpText":"The name of the script used to authenticate.","type":"String","secret":false,"required":false,"readOnly":false},{"name":"scriptDescription","label":"Script Description","helpText":"The description of the script used to authenticate.","type":"String","secret":false,"required":false,"readOnly":false},{"name":"scriptCode","label":"Script Source","helpText":"The script used to authenticate. Scripts must at least define a function with the name 'authenticate(context)' that accepts a context (AuthenticationFlowContext) parameter.\nThis authenticator exposes the following additional variables: 'script', 'realm', 'user', 'session', 'authenticationSession', 'httpRequest', 'LOG'","type":"Script","secret":false,"required":false,"readOnly":false}]"#;

/// The server info with the deployed script authenticators (`DeployedScriptAuthenticatorFactory`) and OIDC protocol
/// mappers (`DeployedScriptOIDCProtocolMapper`) of the recognised JARs: both are `EnvironmentDependentProviderFactory`s
/// of the preview feature `scripts`, so they appear only with it. Each is a provider of its SPI, a protocol mapper
/// type or an authenticator component type, and (mappers) an option of the client registration policy
/// `allowed-protocol-mapper-types`, after the recorded members in registration order (upstream's order is a `HashMap`'s, not contract). Deployed SAML
/// mappers (`DeployedScriptSAMLProtocolMapper`) are not listed: no recognised JAR declares one.
fn with_script_providers(
    info: &str,
    authenticators: &[&crate::providers::scripts::Script],
    mappers: &[&crate::providers::scripts::Script],
) -> String {
    use crate::json::{Json, parse};
    if authenticators.is_empty() && mappers.is_empty() {
        return info.to_owned();
    }
    let Some(Json::Object(mut top)) = parse(&format!("{{{info}")) else {
        return info.to_owned();
    };
    let json = |text: String| parse(&text).expect("script provider JSON");
    let order = || Json::Object(vec![("order".into(), Json::Number("0".into()))]);
    fn member<'a>(members: &'a mut [(String, Json)], key: &str) -> Option<&'a mut Json> {
        members.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    for (key, value) in top.iter_mut() {
        let Json::Object(members) = value else {
            continue;
        };
        match key.as_str() {
            "providers" => {
                for (spi, ids) in [
                    (
                        "authenticator",
                        authenticators.iter().map(|s| &s.id).collect::<Vec<_>>(),
                    ),
                    ("protocol-mapper", mappers.iter().map(|s| &s.id).collect()),
                ] {
                    if let Some(Json::Object(spi)) = member(members, spi)
                        && let Some(Json::Object(providers)) = member(spi, "providers")
                    {
                        providers.extend(ids.into_iter().map(|id| (id.clone(), order())));
                    }
                }
            }
            "protocolMapperTypes" => {
                if let Some(Json::Array(types)) = member(members, "openid-connect") {
                    let items: Vec<(String, Json)> = mappers
                        .iter()
                        .map(|s| {
                            let help = s.description.as_ref().map_or_else(String::new, |d| format!(r#","helpText":{}"#, json_string(d)));
                            (s.id.clone(), json(format!(
                                r#"{{"id":{},"name":{},"category":"Token mapper"{help},"priority":50,"properties":{SCRIPT_MAPPER_PROPERTIES}}}"#,
                                json_string(&s.id),
                                json_string(&s.name)
                            )))
                        })
                        .collect();
                    types.extend(items.into_iter().map(|(_, e)| e));
                }
            }
            "componentTypes" => {
                if let Some(Json::Array(types)) =
                    member(members, "org.keycloak.authentication.Authenticator")
                {
                    let items: Vec<(String, Json)> = authenticators
                        .iter()
                        .map(|s| {
                            let help = s.name.replace(['/', '.'], "-");
                            (s.id.clone(), json(format!(
                                r#"{{"id":{},"helpText":{},"properties":{SCRIPT_AUTHENTICATOR_PROPERTIES},"metadata":{{}}}}"#,
                                json_string(&s.id),
                                json_string(&help)
                            )))
                        })
                        .collect();
                    types.extend(items.into_iter().map(|(_, e)| e));
                }
                if let Some(Json::Array(types)) =
                    member(members, "org.keycloak.protocol.ProtocolMapper")
                {
                    let items: Vec<(String, Json)> = mappers
                        .iter()
                        .map(|s| {
                            let help = s.description.as_ref().map_or_else(String::new, |d| format!(r#","helpText":{}"#, json_string(d)));
                            (s.id.clone(), json(format!(
                                r#"{{"id":{}{help},"properties":{SCRIPT_MAPPER_PROPERTIES},"metadata":{{}}}}"#,
                                json_string(&s.id)
                            )))
                        })
                        .collect();
                    types.extend(items.into_iter().map(|(_, e)| e));
                }
                if let Some(Json::Array(types)) = member(
                    members,
                    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy",
                ) {
                    for t in types.iter_mut() {
                        let Json::Object(t) = t else { continue };
                        let Some(Json::Array(props)) = member(t, "properties") else {
                            continue;
                        };
                        for p in props.iter_mut() {
                            let Json::Object(p) = p else { continue };
                            if !matches!(member(p, "name"), Some(Json::String(n)) if n == "allowed-protocol-mapper-types")
                            {
                                continue;
                            }
                            if let Some(Json::Array(options)) = member(p, "options") {
                                let items: Vec<(String, Json)> = mappers
                                    .iter()
                                    .map(|s| (s.id.clone(), Json::String(s.id.clone())))
                                    .collect();
                                options.extend(items.into_iter().map(|(_, e)| e));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = String::new();
    Json::Object(top).write(&mut out);
    // `info` is the text after the opening brace.
    out[1..].to_owned()
}

/// `connectionsJpa`'s `operationalInfo` (`QuarkusJpaConnectionProviderFactory`: the JDBC metadata).
async fn jpa_info(s: &Settings) -> String {
    let Some((url, user)) = &s.jpa else {
        return ORACLE_JPA.to_owned();
    };
    let mut user = user.clone();
    let (product, driver) = if let Some(ds) = &s.mysql {
        let read = match MYSQL_PRODUCT.get() {
            Some(p) => Some(p.clone()),
            None => match crate::storage::mysql::product_of(ds).await {
                Some(p) => Some(MYSQL_PRODUCT.get_or_init(|| p).clone()),
                None => None,
            },
        };
        let (product, server_user) = read.unwrap_or_default();
        // Connector/J's `getUserName` is `USER()`; MariaDB Connector/J answers the configured user.
        if ds.vendor == "mysql" && !server_user.is_empty() {
            user = server_user;
        }
        (
            product,
            crate::storage::mysql::driver(&ds.vendor).to_owned(),
        )
    } else if let Some(ds) = &s.oracle {
        let read = match ORACLE_PRODUCT.get() {
            Some(p) => Some(p.clone()),
            None => match crate::storage::oracle::product_of(ds).await {
                Some(p) => Some(ORACLE_PRODUCT.get_or_init(|| p).clone()),
                None => None,
            },
        };
        let (product, server_user) = read.unwrap_or_default();
        if !server_user.is_empty() {
            user = server_user;
        }
        (product, crate::storage::oracle::DRIVER.to_owned())
    } else if let Some(ds) = &s.mssql {
        let product = match MSSQL_PRODUCT.get() {
            Some(p) => p.clone(),
            None => match crate::storage::mssql::product_of(ds).await {
                Some(p) => MSSQL_PRODUCT.get_or_init(|| p).clone(),
                None => String::new(),
            },
        };
        (product, crate::storage::mssql::DRIVER.to_owned())
    } else if s.postgres {
        (
            format!("PostgreSQL {}", postgres_version().await),
            POSTGRES_DRIVER.to_owned(),
        )
    } else {
        (H2_PRODUCT.to_owned(), H2_DRIVER.to_owned())
    };
    format!(
        r#"{{"databaseUrl":{},"databaseUser":{},"databaseProduct":{},"databaseDriver":{}}}"#,
        json_string(url),
        json_string(&user),
        json_string(&product),
        json_string(&driver)
    )
}

/// pgjdbc's `getDatabaseProductVersion`: the server's `server_version`.
async fn postgres_version() -> String {
    if let Some(v) = POSTGRES_VERSION.get() {
        return v.clone();
    }
    let Some(crate::store::Postgres { client, .. }) = crate::store::backend().postgres() else {
        return String::new();
    };
    let version = match client
        .lock()
        .await
        .query_one("SHOW server_version", &[])
        .await
    {
        Ok(row) => row.try_get::<_, String>(0).unwrap_or_default(),
        Err(_) => return String::new(),
    };
    POSTGRES_VERSION.get_or_init(|| version).clone()
}

// ---------------------------------------------------------------------------------------------------------------
// Profile

/// `ProfileInfoRepresentation`. The three lists are `HashSet`s upstream; their order is not contract.
fn profile_info(p: &Profile) -> String {
    let all = catalogue();
    let names = |pick: &dyn Fn(usize) -> bool| -> String {
        let n: Vec<String> = (0..all.len())
            .filter(|&i| pick(i))
            .map(|i| json_string(&all[i].name))
            .collect();
        format!("[{}]", n.join(","))
    };
    format!(
        r#"{{"name":"{}","disabledFeatures":{},"previewFeatures":{},"experimentalFeatures":{}}}"#,
        if p.preview { "preview" } else { "default" },
        names(&|i| !p.enabled[i]),
        names(&|i| matches!(
            all[i].kind.as_str(),
            "PREVIEW" | "PREVIEW_DISABLED_BY_DEFAULT"
        )),
        names(&|i| all[i].kind == "EXPERIMENTAL"),
    )
}

/// `createFeatureRepresentations`.
fn feature_reps(p: &Profile) -> String {
    let items: Vec<String> = catalogue()
        .iter()
        .zip(&p.enabled)
        .map(|(f, on)| {
            let deps: Vec<String> = f.dependencies.iter().map(|d| json_string(d)).collect();
            format!(
                r#"{{"name":{},"label":{},"type":{},"dependencies":[{}],"enabled":{}}}"#,
                json_string(&f.name),
                json_string(&f.label),
                json_string(&f.kind),
                deps.join(","),
                on
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

// ---------------------------------------------------------------------------------------------------------------
// System, CPU and memory

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// `KeycloakSessionFactory.getServerStartupTimestamp`: the process's start (Linux), else the first time asked.
fn started_millis() -> i64 {
    *STARTED_MILLIS.get_or_init(|| process_start_millis().unwrap_or_else(now_millis))
}

fn process_start_millis() -> Option<i64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The fields after the parenthesised command; `starttime` is field 22, in clock ticks since boot.
    let after = stat.rsplit_once(')')?.1;
    let ticks: i64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let btime: i64 = std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // `sysconf(_SC_CLK_TCK)` is 100 on every Linux the image runs on.
    Some(btime * 1000 + ticks * 10)
}

/// `SystemInfoRepresentation.formatUptime`.
fn format_uptime(millis: i64) -> String {
    let mut secs = millis / 1000;
    let s = if secs >= 60 { secs % 60 } else { secs };
    secs /= 60;
    let m = if secs >= 60 { secs % 60 } else { secs };
    secs /= 60;
    let h = if secs >= 24 { secs % 24 } else { secs };
    let d = secs / 24;
    let plural = |n: i64| if n != 1 { "s" } else { "" };
    format!(
        "{d} day{}, {h} hour{}, {m} minute{}, {s} second{}",
        plural(d),
        plural(h),
        plural(m),
        plural(s)
    )
}

/// `java.util.Date.toString` in GMT: `EEE MMM dd HH:mm:ss zzz yyyy`.
fn date_string(millis: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = millis.div_euclid(1000);
    let c = crate::crypto::civil(secs);
    let weekday = (secs.div_euclid(86_400) + 4).rem_euclid(7) as usize;
    format!(
        "{} {} {:02} {:02}:{:02}:{:02} GMT {}",
        DAYS[weekday],
        MONTHS[c.month as usize - 1],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

/// Java's `os.name`.
fn os_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Mac OS X",
        other => other,
    }
}

/// Java's `os.version`: the kernel release.
fn os_version() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .or_else(|| {
            std::process::Command::new("uname")
                .arg("-r")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Java's `os.arch`.
fn os_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        other => other,
    }
}

/// `user.language` + `user.country` from the POSIX locale (`C` / `POSIX` / unset read as `en_US`).
fn user_locale() -> Option<String> {
    let lc = ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let lc = lc.split(['.', '@']).next().unwrap_or("");
    let lc = if lc.is_empty() || lc == "C" || lc == "POSIX" {
        "en_US"
    } else {
        lc
    };
    let (language, country) = lc.split_once('_')?;
    Some(format!("{language}_{country}"))
}

/// `SystemInfoRepresentation.create`. The JVM fields are the oracle image's JVM, as `--version`, the JSON log and the
/// metrics report it.
fn system_info() -> String {
    let now = now_millis();
    let uptime = now - started_millis();
    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        _ => "x86_64",
    };
    let user = std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "keycloak".into());
    let dir = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| "/".into());
    let timezone = std::env::var("TZ")
        .ok()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "GMT".into());
    let locale = user_locale()
        .map(|l| format!(r#","userLocale":{}"#, json_string(&l)))
        .unwrap_or_default();
    format!(
        concat!(
            r#"{{"version":"{}","serverTime":{},"uptime":{},"uptimeMillis":{},"javaVersion":"21.0.10","#,
            r#""javaVendor":"Red Hat, Inc.","javaVm":"OpenJDK 64-Bit Server VM","javaVmVersion":"21.0.10+7-LTS","#,
            r#""javaRuntime":"OpenJDK Runtime Environment","javaHome":"/usr/lib/jvm/java-21-openjdk-21.0.10.0.7-1.el9.{}","#,
            r#""osName":{},"osArchitecture":{},"osVersion":{},"fileEncoding":"UTF-8","userName":{},"userDir":{},"#,
            r#""userTimezone":{}{}}}"#
        ),
        VERSION,
        json_string(&date_string(now)),
        json_string(&format_uptime(uptime)),
        uptime,
        arch,
        json_string(os_name()),
        json_string(os_arch()),
        json_string(&os_version()),
        json_string(&user),
        json_string(&dir),
        json_string(&timezone),
        locale
    )
}

/// The memory the process may use: the cgroup limit, else the physical memory.
fn memory_limit() -> Option<i64> {
    let cgroup = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok());
    if cgroup.is_some() {
        return cgroup;
    }
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        return meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<i64>().ok())
            .map(|kb| kb * 1024);
    }
    std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
}

/// The process's resident memory.
fn resident() -> Option<i64> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        return status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<i64>().ok())
            .map(|kb| kb * 1024);
    }
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<i64>()
                .ok()
        })
        .map(|kb| kb * 1024)
}

/// `MemoryInfoRepresentation.formatMemory`.
fn format_memory(bytes: i64) -> String {
    if bytes > 1024 * 1024 {
        format!("{} MB", bytes / (1024 * 1024))
    } else if bytes > 1024 {
        format!("{} kB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// `MemoryInfoRepresentation.create`. The JVM's `maxMemory` is `-XX:MaxRAMPercentage=70` (kc.sh) of the memory
/// limit; the resident memory stands in for the used heap.
fn memory_info() -> String {
    let total = (memory_limit().unwrap_or(1 << 30) * 70 / 100).max(1);
    let used = resident().unwrap_or(0).min(total);
    let free = total - used;
    format!(
        r#"{{"total":{total},"totalFormated":"{}","used":{used},"usedFormated":"{}","free":{free},"freePercentage":{},"freeFormated":"{}"}}"#,
        format_memory(total),
        format_memory(used),
        free * 100 / total,
        format_memory(free)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn deployed_script_authenticators_and_mappers_are_listed_with_the_scripts_feature() {
        // The oracle with `--features=scripts` and the old suite's providers-deployment JAR (scenario
        // `script_deployed_authenticators_mappers`, whose server info step is not compared: hash order).
        use crate::providers::scripts;
        let deployed = scripts::load(&scripts::tests::testsuite_deployment_jar()).unwrap();
        let of = |k: scripts::Kind| deployed.iter().filter(|s| s.kind == k).collect::<Vec<_>>();
        let info = with_script_providers(
            &STATIC[1..],
            &of(scripts::Kind::Authenticator),
            &of(scripts::Kind::Mapper),
        );
        let info: serde_json::Value = serde_json::from_str(&format!("{{{info}")).unwrap();
        let ids = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|e| e["id"].as_str().unwrap().to_owned())
                .collect()
        };
        let scripts_in = |spi: &str| {
            info["providers"][spi]["providers"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with("script-"))
                .count()
        };
        assert_eq!(scripts_in("authenticator"), 2);
        assert_eq!(scripts_in("protocol-mapper"), 4);
        let types = &info["protocolMapperTypes"]["openid-connect"];
        assert_eq!(
            ids(types)
                .iter()
                .filter(|k| k.starts_with("script-"))
                .count(),
            4
        );
        let mapper = types
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "script-scripts/test-script-mapper1.js")
            .unwrap();
        assert_eq!(mapper["name"], "scripts/test-script-mapper1.js");
        assert_eq!(mapper["category"], "Token mapper");
        assert_eq!(mapper["priority"], 50);
        assert_eq!(mapper["properties"].as_array().unwrap().len(), 8);
        let component = |t: &str| ids(&info["componentTypes"][t]);
        assert!(
            component("org.keycloak.authentication.Authenticator")
                .contains(&"script-scripts/auth-example.js".to_owned())
        );
        assert!(
            component("org.keycloak.protocol.ProtocolMapper")
                .contains(&"script-scripts/test-script-mapper3.js".to_owned())
        );
        let options = info["componentTypes"]["org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|t| t["properties"].as_array().unwrap().iter())
            .find(|p| p["name"] == "allowed-protocol-mapper-types")
            .unwrap()["options"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(
            options
                .iter()
                .filter(|o| o.as_str().unwrap().starts_with("script-"))
                .count(),
            4
        );
        assert_eq!(with_script_providers(&STATIC[1..], &[], &[]), &STATIC[1..]);
    }

    #[test]
    fn deployed_script_policies_are_policy_providers() {
        // The oracle with the old suite's providers-deployment JAR: the
        // policy SPI lists its 35 script policies, and nothing else in the answer changes.
        use crate::providers::scripts;
        let deployed = scripts::load(&scripts::tests::testsuite_deployment_jar()).unwrap();
        let info = with_script_policies(
            STATIC,
            deployed.iter().filter(|s| s.kind == scripts::Kind::Policy),
        );
        let info: serde_json::Value = serde_json::from_str(&info).unwrap();
        let policy = info["providers"]["policy"]["providers"]
            .as_object()
            .unwrap();
        assert_eq!(policy.len(), 12 + 35);
        assert_eq!(
            policy["script-scripts/only-owner-policy.js"],
            serde_json::json!({"order": 0})
        );
        let authenticators = info["providers"]["authenticator"]["providers"]
            .as_object()
            .unwrap();
        assert!(!authenticators.keys().any(|k| k.starts_with("script-")));
        assert_eq!(with_script_policies(STATIC, std::iter::empty()), STATIC);
    }

    use super::*;
    use crate::realm::features::CATALOGUE_JSON;
    use crate::realm::model::ProtocolMapper;
    use serde_json::Value;

    /// The oracle's `profileInfo` on the default profile (its lists are `HashSet`s: compared as sets).
    const ORACLE_PROFILE: &str = r#"{"name":"default","disabledFeatures":["PASSKEYS_CONDITIONAL_UI_AUTHENTICATOR","ROLLING_UPDATES_V2","SPIFFE","OID4VC_VCI","DECLARATIVE_UI","SCRIPTS","DOCKER","FIPS","MULTI_SITE","JWT_AUTHORIZATION_GRANT","OPENTELEMETRY_LOGS","TRANSIENT_USERS","KUBERNETES_SERVICE_ACCOUNTS","DB_TIDB","CLUSTERLESS","IPA_TUURA_FEDERATION","CLIENT_ADMIN_API_V2","CLIENT_SECRET_ROTATION","OPENAPI","INSTAGRAM_BROKER","TOKEN_EXCHANGE_EXTERNAL_INTERNAL_V2","HTTP_OPTIMIZED_SERIALIZERS","OPENTELEMETRY_METRICS","DYNAMIC_SCOPES","QUICK_THEME","ADMIN_FINE_GRAINED_AUTHZ","WORKFLOWS","CLIENT_AUTH_FEDERATED","CLIENT_TYPES","TOKEN_EXCHANGE","LOGOUT_ALL_SESSIONS_V1","LOGIN_V1"],"previewFeatures":["WORKFLOWS","CLIENT_AUTH_FEDERATED","JWT_AUTHORIZATION_GRANT","ROLLING_UPDATES_V2","OPENTELEMETRY_LOGS","SPIFFE","SCRIPTS","TOKEN_EXCHANGE","CLIENT_SECRET_ROTATION","KUBERNETES_SERVICE_ACCOUNTS","HTTP_OPTIMIZED_SERIALIZERS"],"experimentalFeatures":["DB_TIDB","CLUSTERLESS","IPA_TUURA_FEDERATION","OID4VC_VCI","DECLARATIVE_UI","CLIENT_ADMIN_API_V2","OPENAPI","TOKEN_EXCHANGE_EXTERNAL_INTERNAL_V2","OPENTELEMETRY_METRICS","DYNAMIC_SCOPES","QUICK_THEME","TRANSIENT_USERS","CLIENT_TYPES"]}"#;

    fn sorted_set(v: &Value, key: &str) -> Vec<String> {
        let mut s: Vec<String> = v[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect();
        s.sort();
        s
    }

    #[test]
    fn default_profile_is_the_oracles() {
        let p = Profile::defaults();
        assert_eq!(feature_reps(&p), CATALOGUE_JSON);
        let ours: Value = serde_json::from_str(&profile_info(&p)).unwrap();
        let oracle: Value = serde_json::from_str(ORACLE_PROFILE).unwrap();
        assert_eq!(ours["name"], oracle["name"]);
        for key in [
            "disabledFeatures",
            "previewFeatures",
            "experimentalFeatures",
        ] {
            assert_eq!(sorted_set(&ours, key), sorted_set(&oracle, key), "{key}");
        }
    }

    #[test]
    fn client_policy_factories_without_the_feature() {
        let info = without_client_policies(STATIC, false);
        assert!(info.contains(ORACLE_JPA));
        assert!(info.contains(POLICY_PROVIDERS));
        assert!(!info.contains("\"client-policy-condition\""));
        assert!(!info.contains("\"secure-response-type\""));
        assert!(info.contains("\"suppress-refresh-token-rotation\""));
    }

    /// The mapper types and built-in mappers name exactly the providers `protocol_mappers` registers (36).
    #[test]
    fn mapper_types_are_the_registered_providers() {
        let v: Value = serde_json::from_str(STATIC).unwrap();
        let registered = |provider: &str| {
            super::super::protocol_mappers::effective_rep(&ProtocolMapper {
                id: "x".into(),
                name: "x".into(),
                protocol: "x".into(),
                mapper: provider.into(),
                config: Default::default(),
            })
            .is_some()
        };
        let mut types = 0;
        for (protocol, list) in v["protocolMapperTypes"].as_object().unwrap() {
            for t in list.as_array().unwrap() {
                assert!(
                    registered(t["id"].as_str().unwrap()),
                    "{protocol} {}",
                    t["id"]
                );
                types += 1;
            }
        }
        assert_eq!(types, 36);
        for list in v["builtinProtocolMappers"].as_object().unwrap().values() {
            for m in list.as_array().unwrap() {
                assert!(registered(m["protocolMapper"].as_str().unwrap()), "{m}");
            }
        }
        assert!(STATIC.contains(ORACLE_JPA));
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 11);
    }

    #[test]
    fn h2_metadata_urls_drop_the_settings() {
        assert_eq!(
            h2_metadata_url(
                "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0"
            ),
            "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb"
        );
        assert_eq!(
            h2_metadata_url("jdbc:h2:mem:keycloakdb"),
            "jdbc:h2:mem:keycloakdb"
        );
    }

    #[test]
    fn java_formats() {
        assert_eq!(format_uptime(8137), "0 days, 0 hours, 0 minutes, 8 seconds");
        assert_eq!(
            format_uptime(90_061_000),
            "1 day, 1 hour, 1 minute, 1 second"
        );
        assert_eq!(
            format_uptime(3_600_000),
            "0 days, 1 hour, 0 minutes, 0 seconds"
        );
        assert_eq!(
            date_string(1_791_103_645_000),
            "Sun Oct 04 08:47:25 GMT 2026"
        );
        assert_eq!(format_memory(17_616_076_800), "16800 MB");
        assert_eq!(format_memory(2048), "2 kB");
    }
}
