//! `testing/export-import` (`TestingExportImportResource`): the `keycloak.migration.*` system properties
//! `ExportImportConfig` reads, and `ExportImportManager.runImport` / `runExport` over them.
//!
//! The properties are served as Keycloak keeps them (one set per server). `run-import` / `run-export` run
//! `kc.sh export|import`'s engine (`crate::exportimport`) with the `dir` and `singleFile` providers the
//! properties configure; an exception out of it is an uncaught server error.
//!
//! The sub-resource has `GET` and `PUT` methods only: any other method is 405 on every path below it, `HEAD` is served
//! where a `GET` is, `OPTIONS` names the two (oracle).

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use super::{JSON, NOT_FOUND, Params, admits, json_answer, no_content, not_acceptable, uncaught};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::security_headers;

const PREFIX: &str = "keycloak.migration.";
const ACTION: &str = "keycloak.migration.action";
const PROVIDER: &str = "keycloak.migration.provider";
const REALM_NAME: &str = "keycloak.migration.realmName";
const DIR: &str = "keycloak.migration.dir";
const FILE: &str = "keycloak.migration.file";
const USERS_PER_FILE: &str = "keycloak.migration.usersPerFile";
const STRATEGY: &str = "keycloak.migration.strategy";
const USERS_EXPORT_STRATEGY: &str = "keycloak.migration.usersExportStrategy";
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
/// `System.setProperty(key, null)`.
const NPE: &str = "java.lang.NullPointerException";

/// The `keycloak.migration.*` system properties.
static PROPERTIES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
/// `TestingExportImportResource.tempDir`.
static TEST_DIR: OnceLock<String> = OnceLock::new();

fn properties() -> std::sync::MutexGuard<'static, BTreeMap<String, String>> {
    PROPERTIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn get(key: &str) -> Option<String> {
    debug_assert!(key.starts_with(PREFIX));
    properties().get(key).cloned()
}

/// `System.setProperty(key, value)`: the previous value; a null value throws.
fn set(key: &str, value: Option<String>) -> Result<Option<String>, ()> {
    let value = value.ok_or(())?;
    Ok(properties().insert(key.to_owned(), value))
}

/// `ExportImportConfig.setProvider`, `setFile`, `setRealmName` (null removes it) and `setAction` (`None`: the action
/// `Closeable` closed, which removes it), as run-on-server lambdas call them.
pub(super) fn configure(
    provider: Option<&str>,
    file: Option<&str>,
    realm_name: Option<Option<&str>>,
) {
    let mut p = properties();
    if let Some(v) = provider {
        p.insert(PROVIDER.to_owned(), v.to_owned());
    }
    if let Some(v) = file {
        p.insert(FILE.to_owned(), v.to_owned());
    }
    match realm_name {
        Some(Some(v)) => {
            p.insert(REALM_NAME.to_owned(), v.to_owned());
        }
        Some(None) => {
            p.remove(REALM_NAME);
        }
        None => {}
    }
}

/// `ExportImportConfig.setDir(dir)`.
pub(super) fn set_dir(dir: &str) {
    properties().insert(DIR.to_owned(), dir.to_owned());
}

/// `ExportImportConfig.setAction(action)`, or the `Closeable` it returns closed (`None`).
pub(super) fn set_action(action: Option<&str>) {
    let mut p = properties();
    match action {
        Some(a) => p.insert(ACTION.to_owned(), a.to_owned()),
        None => p.remove(ACTION),
    };
}

/// Every system property starting with `ExportImportConfig.PREFIX` removed.
pub(super) fn clear_all() {
    properties().retain(|k, _| !k.starts_with(PREFIX));
}

/// A `String` entity: the text as is, or 204 for null.
fn string(request: &Request, realm: &Realm, value: Option<String>) -> Response {
    let Some(body) = value else {
        return no_content(request, realm);
    };
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}

/// `/realms/{realm}/testing/export-import[/{sub}]`.
pub async fn handle(request: &Request, realm: &Realm, sub: &str) -> Response {
    let params = Params::of(request);
    let method = request.method.as_str();
    let method = if method == "HEAD" { "GET" } else { method };
    let answer = crate::stack::debug_boxed(|| answer(request, realm, &params, method, sub)).await;
    // `@Produces(MediaType.APPLICATION_JSON)` on the methods returning an entity type (upstream/keycloak/testsuite/
    // integration-arquillian/servers/auth-server/services/testsuite-providers/src/main/java/org/keycloak/testsuite/
    // rest/resource/TestingExportImportResource.java): `getUsersPerFile` :75, `getDir` :91, `setDir` :99,
    // `getExportImportTestDirectory` :146. The methods returning `Response` carry it too (`runImport` :58,
    // `runExport` :66, `clear` :156) but never answer 406 (oracle).
    let entity = matches!(
        (method, sub),
        ("GET", "get-users-per-file" | "get-dir" | "get-test-dir") | ("PUT", "set-dir")
    );
    if entity && answer.status != 500 && !admits(request, JSON) {
        return not_acceptable(request, realm);
    }
    answer
}

/// The method `(method, sub)` routes to, run.
async fn answer(
    request: &Request,
    realm: &Realm,
    params: &Params,
    method: &str,
    sub: &str,
) -> Response {
    match (method, sub) {
        ("OPTIONS", _) => {
            crate::admin::automatic_options(request, Some(realm), "HEAD, GET, OPTIONS, PUT")
        }
        ("GET", "run-import") => crate::stack::debug_boxed(|| run(request, realm, false)).await,
        ("GET", "run-export") => crate::stack::debug_boxed(|| run(request, realm, true)).await,
        ("GET", "get-users-per-file") => {
            let value = get(USERS_PER_FILE).unwrap_or_else(|| "50".to_owned());
            match value.trim().parse::<i32>() {
                Ok(n) => string(request, realm, Some(n.to_string())),
                Err(_) => uncaught(
                    realm,
                    &format!(
                        "java.lang.NumberFormatException: For input string: \"{}\"",
                        value.trim()
                    ),
                ),
            }
        }
        ("PUT", "set-users-per-file") => match params.one("usersPerFile").map(|v| v.parse::<i32>())
        {
            Some(Err(_)) => json_answer(Some(realm), 404, NOT_FOUND),
            // `String.valueOf(Integer)`: "null" for a missing parameter.
            value => {
                let text =
                    value.map_or_else(|| "null".to_owned(), |v| v.unwrap_or_default().to_string());
                let _ = set(USERS_PER_FILE, Some(text));
                no_content(request, realm)
            }
        },
        ("GET", "get-dir") => string(request, realm, get(DIR)),
        ("PUT", "set-dir") => match set(DIR, params.one("dir")) {
            Ok(previous) => string(request, realm, previous),
            Err(()) => uncaught(realm, NPE),
        },
        ("PUT", "set-import-strategy") => match params.one("importStrategy").as_deref() {
            None => uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.exportimport.Strategy.name()" because "strategy" is null"#,
            ),
            Some(s @ ("IGNORE_EXISTING" | "OVERWRITE_EXISTING")) => {
                let _ = set(STRATEGY, Some(s.to_owned()));
                no_content(request, realm)
            }
            Some(_) => json_answer(Some(realm), 404, NOT_FOUND),
        },
        ("PUT", "export-import-provider") => {
            set_void(request, realm, PROVIDER, params.one("exportImportProvider"))
        }
        ("PUT", "export-import-file") => set_void(request, realm, FILE, params.one("file")),
        ("PUT", "export-import-action") => {
            set_void(request, realm, ACTION, params.one("exportImportAction"))
        }
        ("PUT", "set-realm-name") => {
            match params.one("realmName") {
                Some(name) => {
                    let _ = set(REALM_NAME, Some(name));
                }
                None => {
                    properties().remove(REALM_NAME);
                }
            }
            no_content(request, realm)
        }
        ("GET", "get-test-dir") => match test_dir() {
            Ok(dir) => string(request, realm, Some(dir)),
            Err(e) => uncaught(realm, &format!("java.io.IOException: {e}")),
        },
        ("GET", "clear") => {
            let mut p = properties();
            for key in [REALM_NAME, PROVIDER, ACTION, FILE] {
                p.remove(key);
            }
            drop(p);
            no_content(request, realm)
        }
        ("GET" | "PUT", _) => json_answer(Some(realm), 404, NOT_FOUND),
        _ => json_answer(Some(realm), 405, METHOD_NOT_ALLOWED),
    }
}

/// A `void` setter: `System.setProperty(key, value)`.
fn set_void(request: &Request, realm: &Realm, key: &str, value: Option<String>) -> Response {
    match set(key, value) {
        Ok(_) => no_content(request, realm),
        Err(()) => uncaught(realm, NPE),
    }
}

/// `Files.createTempDirectory("kc-tests")`, once per server: under `java.io.tmpdir` (`/tmp`, the JVM's Linux default,
/// which ignores `TMPDIR`; as `custom_storage`'s `${java.io.tmpdir}`), named `"kc-tests" +
/// Long.toUnsignedString(random.nextLong())` (JDK 21 `TempFileHelper.generatePath`, 1 to 20 digits), created
/// owner-only (`rwx------`), with a new name when one exists.
fn test_dir() -> Result<String, String> {
    if let Some(dir) = TEST_DIR.get() {
        return Ok(dir.clone());
    }
    loop {
        let suffix =
            u64::from_le_bytes(crate::crypto::random_bytes(8).try_into().unwrap_or([0; 8]));
        let dir = std::path::Path::new("/tmp").join(format!("kc-tests{suffix}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        match builder.create(&dir) {
            Ok(()) => {
                let text = dir.to_string_lossy().into_owned();
                return Ok(TEST_DIR.get_or_init(|| text).clone());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// `new ExportImportManager(session)` then `runImport()` / `runExport()` over the `keycloak.migration.*` properties
/// (`crate::exportimport`), each provider created as its factory does from the properties.
async fn run(request: &Request, realm: &Realm, export: bool) -> Response {
    match crate::stack::debug_boxed(|| manager(export)).await {
        Ok(()) => no_content(request, realm),
        Err(exception) => uncaught(realm, &exception),
    }
}

/// `new ExportImportManager(session).runExport()` (`export`) or `.runImport()`: the exception text of a failure.
pub(super) async fn manager(export: bool) -> Result<(), String> {
    use crate::exportimport as ei;
    let action = get(ACTION);
    let provider = || get(PROVIDER).unwrap_or_else(|| "dir".to_owned());
    let known = |p: &str| p == "dir" || p == "singleFile";
    let ctx = |action_set: bool| ei::Context {
        thread: "executor-thread-1",
        action_set,
    };
    let failed = |f: ei::Failure| Err(f.exception());
    match action.as_deref() {
        Some("export") => {
            let p = provider();
            if !known(&p) {
                return Err(format!(
                    "java.lang.RuntimeException: Export provider '{p}' not found"
                ));
            }
            let settings = match export_settings(&p) {
                Ok(s) => s,
                Err(f) => return failed(f),
            };
            if !export {
                // The manager has an export provider and no import provider: nothing to import.
                return Ok(());
            }
            match crate::stack::debug_boxed(|| ei::export(&settings, ctx(true))).await {
                Ok(()) => Ok(()),
                Err(f) => failed(f),
            }
        }
        Some("import") => {
            let p = provider();
            if !known(&p) {
                return Err(format!(
                    "java.lang.RuntimeException: Import provider '{p}' not found"
                ));
            }
            let settings = match import_settings(&p, None) {
                Ok(s) => s,
                Err(f) => return failed(f),
            };
            let mut prepared = match ei::prepare(&settings, ctx(true)) {
                Ok(p) => p,
                Err(f) => return failed(f),
            };
            if export {
                return export_without_provider();
            }
            match crate::stack::debug_boxed(|| prepared.run(ctx(true))).await {
                Ok(()) => Ok(()),
                Err(f) => failed(f),
            }
        }
        _ => match get(DIR) {
            // Import at startup: strategy `IGNORE_EXISTING`, placeholders replaced, the action set to import; the
            // `dir` provider over the directory and a `singleFile` provider per other JSON file in it.
            Some(dir) => {
                if !std::path::Path::new(&dir).is_dir() {
                    return Err(format!(
                        "java.lang.IllegalStateException: Directory {dir} doesn't exist"
                    ));
                }
                let _ = set(STRATEGY, Some("IGNORE_EXISTING".to_owned()));
                let _ = set(ACTION, Some("import".to_owned()));
                let providers = match ei::startup_providers(&dir, get(REALM_NAME), ctx(true)) {
                    Ok(p) => p,
                    Err(f) => return failed(f),
                };
                if export {
                    return export_without_provider();
                }
                for mut p in providers {
                    if let Err(f) = crate::stack::debug_boxed(|| p.run(ctx(true))).await {
                        return failed(f);
                    }
                }
                Ok(())
            }
            None if export => export_without_provider(),
            None => Ok(()),
        },
    }
}

/// `DirExportProviderFactory.create` / `SingleFileExportProviderFactory.create` from the system properties.
fn export_settings(
    provider: &str,
) -> Result<crate::exportimport::Export, crate::exportimport::Failure> {
    use crate::exportimport as ei;
    let failure = |class: &'static str, message: String| ei::Failure {
        class,
        messages: vec![message],
    };
    if provider == "singleFile" {
        let file = get(FILE).ok_or_else(|| {
            failure(
                "java.lang.NullPointerException",
                "file name not configured".into(),
            )
        })?;
        return Ok(ei::Export::SingleFile {
            file,
            realm: get(REALM_NAME),
        });
    }
    let users = ei::UsersStrategy::parse(
        &get(USERS_EXPORT_STRATEGY).unwrap_or_else(|| "DIFFERENT_FILES".to_owned()),
    )
    .map_err(|m| failure("java.lang.IllegalArgumentException", m))?;
    let per_file = get(USERS_PER_FILE).unwrap_or_else(|| "50".to_owned());
    let users_per_file: i64 = per_file.trim().parse().map_err(|_| {
        failure(
            "java.lang.NumberFormatException",
            format!("For input string: \"{}\"", per_file.trim()),
        )
    })?;
    if users_per_file < 1 {
        return Err(failure(
            "java.lang.IllegalArgumentException",
            "usersPerFile must be greater than 0".into(),
        ));
    }
    Ok(ei::Export::Dir {
        dir: get(DIR),
        realm: get(REALM_NAME),
        users,
        users_per_file,
    })
}

/// `DirImportProviderFactory.create` / `SingleFileImportProviderFactory.create` from the system properties; `file`
/// overrides the file property (the startup import's per-file providers).
fn import_settings(
    provider: &str,
    file: Option<String>,
) -> Result<crate::exportimport::Import, crate::exportimport::Failure> {
    use crate::exportimport as ei;
    let strategy =
        ei::Strategy::parse(&get(STRATEGY).unwrap_or_else(|| "OVERWRITE_EXISTING".to_owned()))
            .map_err(|m| ei::Failure {
                class: "java.lang.IllegalArgumentException",
                messages: vec![m],
            })?;
    if provider == "singleFile" {
        let file = file.or_else(|| get(FILE)).ok_or_else(|| ei::Failure {
            class: "java.lang.IllegalArgumentException",
            messages: vec!["Property file needs to be provided!".into()],
        })?;
        return Ok(ei::Import::SingleFile { file, strategy });
    }
    // `new File((String) null)`.
    let dir = get(DIR).ok_or_else(|| ei::Failure {
        class: "java.lang.NullPointerException",
        messages: vec!["Cannot invoke \"String.length()\" because \"pathname\" is null".into()],
    })?;
    Ok(ei::Import::Dir {
        dir: Some(dir),
        realm: get(REALM_NAME),
        strategy,
    })
}

fn export_without_provider() -> Result<(), String> {
    Err(r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.exportimport.ExportProvider.exportModel()" because "this.exportProvider" is null"#.to_owned())
}
