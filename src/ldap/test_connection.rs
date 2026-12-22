//! `POST /admin/realms/{realm}/testLDAPConnection`: `TestLdapConnectionResource`
//! (`federation/ldap/src/main/java/org/keycloak/services/resources/admin/TestLdapConnectionResource.java`), the JSON
//! variant and the deprecated form variant, over `LDAPServerCapabilitiesManager.testLDAP`: `testConnection` connects
//! without binding, `testAuthentication` binds with the given credentials (the stored one for `**********` when the
//! component's URL and bind DN are the same). Failures answer 400 with `getErrorCode`'s name.

use serde_json::Value;

use crate::admin::auth::AdminAuth;
use crate::admin::{
    FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, error, error_message_in, no_content_with,
};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::keys::{self, Config};

/// `ComponentRepresentation.SECRET_VALUE`.
const SECRET_VALUE: &str = "**********";
/// `LDAPServerCapabilitiesManager.DEFAULT_TEST_TIMEOUT`.
const DEFAULT_TEST_TIMEOUT: u64 = 30000;
const TEST_CONNECTION: &str = "testConnection";
const TEST_AUTHENTICATION: &str = "testAuthentication";
const QUERY_SERVER_CAPABILITIES: &str = "queryServerCapabilities";

/// `TestLdapConnectionRepresentation`.
#[derive(Debug, Default)]
pub struct Test {
    action: Option<String>,
    connection_url: Option<String>,
    bind_dn: Option<String>,
    bind_credential: Option<String>,
    connection_timeout: Option<String>,
    component_id: Option<String>,
    auth_type: Option<String>,
    use_truststore_spi: Option<String>,
    start_tls: Option<String>,
}

fn is_form(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn parsed(request: &Request) -> Result<Test, ()> {
    if is_form(request) {
        let form = crate::oidc::form(request);
        let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        return Ok(Test {
            action: get("action"),
            connection_url: get("connectionUrl"),
            bind_dn: get("bindDn"),
            bind_credential: get("bindCredential"),
            connection_timeout: get("connectionTimeout"),
            component_id: get("componentId"),
            // The form variant always tests a simple bind.
            auth_type: Some("simple".into()),
            use_truststore_spi: get("useTruststoreSpi"),
            start_tls: get("startTls"),
        });
    }
    let body: Value = serde_json::from_slice(&request.body).map_err(|_| ())?;
    let Value::Object(m) = body else {
        return if body.is_null() {
            Ok(Test::default())
        } else {
            Err(())
        };
    };
    let get = |k: &str| m.get(k).and_then(text);
    Ok(Test {
        action: get("action"),
        connection_url: get("connectionUrl"),
        bind_dn: get("bindDn"),
        bind_credential: get("bindCredential"),
        connection_timeout: get("connectionTimeout"),
        component_id: get("componentId"),
        auth_type: get("authType"),
        use_truststore_spi: get("useTruststoreSpi"),
        start_tls: get("startTls"),
    })
}

/// `parseConnectionTimeout`: a positive integer, else 30 s.
fn timeout(v: Option<&str>) -> u64 {
    v.filter(|v| !v.trim().is_empty())
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v > 0)
        .map_or(DEFAULT_TEST_TIMEOUT, |v| v as u64)
}

/// `buildLDAPConfig`: the test's settings, the stored bind credential for the secret placeholder.
fn config(test: &Test, target: &Realm) -> Config {
    let mut credential = test.bind_credential.clone();
    if let Some(component_id) = &test.component_id
        && test.auth_type.as_deref() != Some("none")
        && credential.as_deref() == Some(SECRET_VALUE)
        && let Some(stored) = target.components.iter().find(|c| &c.id == component_id)
    {
        let same_urls = {
            let a: Vec<&str> = test
                .connection_url
                .as_deref()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            let b: Vec<&str> = keys::get(&stored.config, "connectionUrl")
                .unwrap_or("")
                .split_whitespace()
                .collect();
            a == b
        };
        let same_dn = match (&test.bind_dn, keys::get(&stored.config, "bindDn")) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        if same_urls && same_dn {
            credential = keys::get(&stored.config, "bindCredential").map(str::to_owned);
        }
    }
    let mut c: Config = Vec::new();
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            keys::put(&mut c, k, v);
        }
    };
    put("authType", test.auth_type.clone());
    put("bindDn", test.bind_dn.clone());
    put("bindCredential", credential);
    put("connectionUrl", test.connection_url.clone());
    put("useTruststoreSpi", test.use_truststore_spi.clone());
    put("startTls", test.start_tls.clone());
    let t = timeout(test.connection_timeout.as_deref()).to_string();
    put("connectionTimeout", Some(t.clone()));
    put("readTimeout", Some(t));
    c
}

fn log_error(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// `LDAPServerCapabilitiesManager.queryServerCapabilities`: the JSON array, `[]` for another action (logged).
pub async fn query_capabilities(test: &Test, target: &Realm) -> Result<String, ()> {
    if test.action.as_deref() != Some(QUERY_SERVER_CAPABILITIES) {
        log_error(&format!(
            "KC-SERVICES0054: Unknown action: {}",
            test.action.as_deref().unwrap_or("null")
        ));
        return Ok("[]".into());
    }
    let config = config(test, target);
    let mut settings = super::settings(&config, DEFAULT_TEST_TIMEOUT);
    if let Some((_, credential)) = settings.bind.as_mut() {
        // The vault read's `RuntimeException` ends the query: the resource answers 400 for any exception.
        *credential = keys::vault_secret_or_thrown(credential, &target.name).map_err(|_| ())?;
    }
    let mut c = super::directory::connect(&settings).await.map_err(|_| ())?;
    let attributes = [
        "supportedControl",
        "supportedExtension",
        "supportedFeatures",
    ]
    .map(String::from);
    let found = c
        .search(
            "",
            0,
            "(objectClass=*)",
            &attributes,
            "LdapOperation: search\n baseDn: \n filter: (objectClass=*)\n searchScope: 0\n \
             returningAttrs: [supportedControl, supportedExtension, supportedFeatures]\n resultSize: 0"
                .into(),
        )
        .await;
    c.close().await;
    let found = found.map_err(|_| ())?;
    // "Could not query root DSE: unexpected result size".
    let [root] = found.as_slice() else {
        return Err(());
    };
    // `LinkedHashSet<LDAPCapabilityRepresentation>`: one entry per (oid, type), in the directory's order.
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for (attr, kind) in [
        ("supportedControl", "CONTROL"),
        ("supportedExtension", "EXTENSION"),
        ("supportedFeatures", "FEATURE"),
    ] {
        for oid in root.values(attr).unwrap_or(&[]) {
            if !seen.contains(&(oid.as_str(), kind)) {
                seen.push((oid.as_str(), kind));
            }
        }
    }
    let items: Vec<String> = seen
        .iter()
        .map(|(oid, kind)| {
            format!(
                r#"{{"oid":{},"type":"{kind}"}}"#,
                crate::json::json_string(oid)
            )
        })
        .collect();
    Ok(format!("[{}]", items.join(",")))
}

pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    if request.method != "POST" {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    if is_form(request)
        && let Some(refused) = crate::oidc::form_refused(request, target)
    {
        return refused;
    }
    let Ok(mut test) = parsed(request) else {
        return error(
            Some(target),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        );
    };
    // `auth.realm().requireManageRealm()`.
    if !auth.can_manage_realm(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    match test_ldap(&mut test, target).await {
        Ok(()) => no_content_with(request, Some(target), true),
        Err(code) => error_message_in(Some(target), 400, code),
    }
}

/// `LDAPServerCapabilitiesManager.testLDAP`.
async fn test_ldap(test: &mut Test, target: &Realm) -> Result<(), &'static str> {
    let action = test.action.clone().unwrap_or_default();
    if action != TEST_CONNECTION && action != TEST_AUTHENTICATION {
        log_error(&format!(
            "KC-SERVICES0054: Unknown action: {}",
            test.action.as_deref().unwrap_or("null")
        ));
        return Err("NamingError");
    }
    if action == TEST_AUTHENTICATION {
        if test.bind_dn.as_deref().is_none_or(str::is_empty)
            && test.auth_type.as_deref() == Some("simple")
        {
            return Err("InvalidBindDN");
        }
    } else {
        test.auth_type = Some("none".into());
    }
    let config = config(test, target);
    let mut settings = super::settings(&config, DEFAULT_TEST_TIMEOUT);
    // `LDAPContextManager.getVaultSecret`: a `${vault.<key>}` bind credential is the vault's secret.
    if let Some((_, credential)) = settings.bind.as_mut() {
        // A failed vault read is `RuntimeException(e)`: `testLDAP` catches every `Exception`, logs it the same way
        // and `getErrorCode` answers `UnknownError` for what is no `NamingException`.
        match keys::vault_secret_or_thrown(credential, &target.name) {
            Ok(secret) => *credential = secret,
            Err(thrown) => {
                let prefix = if action == TEST_AUTHENTICATION {
                    "Error when authenticating to LDAP: "
                } else {
                    "Error when connecting to LDAP: "
                };
                log_error(&format!(
                    "KC-SERVICES0055: {prefix}java.lang.RuntimeException: {thrown}"
                ));
                return Err("UnknownError");
            }
        }
    }
    let anonymous = action == TEST_AUTHENTICATION && test.auth_type.as_deref() == Some("none");
    let result = match super::directory::connect(&settings).await {
        // `ldapContext.reconnect(null)`: "reconnect to force an anonymous bind operation", which a directory
        // without anonymous access refuses.
        Ok(mut c) if anonymous => {
            let bound = c.anonymous_bind().await;
            c.close().await;
            bound
        }
        Ok(c) => {
            c.close().await;
            Ok(())
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            let prefix = if action == TEST_AUTHENTICATION {
                "Error when authenticating to LDAP: "
            } else {
                "Error when connecting to LDAP: "
            };
            log_error(&format!("KC-SERVICES0055: {prefix}{}", e.message()));
            Err(e.error_code())
        }
    }
}
