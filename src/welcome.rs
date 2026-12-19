//! `WelcomeResource` (`upstream/keycloak/services/src/main/java/org/keycloak/services/resources/WelcomeResource.java`):
//! the server root `/`. Once master has a user, the welcome theme's `redirectToAdmin` sends it to the admin console;
//! before that the theme's `index.ftl` offers a local client a form creating the initial admin user (CSRF-checked
//! with the `WELCOME_STATE_CHECKER` cookie) and tells a remote one that local access is needed.
//! `/welcome-content/{path}` serves the welcome theme's resources.

use freemarker::model::{BooleanValue, SimpleHash, SimpleScalar};
use serde_json::{Value, json};

use crate::hostname::{self, UrlType};
use crate::http1::{Request, Response};
use crate::realm::http::html_security_headers;
use crate::realm::{self, Realm};
use crate::theme::{self, ThemeType};

/// `CookieType.WELCOME_CSRF`.
const CSRF_COOKIE: &str = "WELCOME_STATE_CHECKER";
/// `CookieType.WELCOME_CSRF`'s default max age.
const CSRF_MAX_AGE: u32 = 300;
const NOT_ACCEPTABLE: &str =
    r#"{"error":"The accept header value did not match the value in @Produces"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
const INVALID_MEDIA_TYPE: &str =
    r#"{"error":"The content-type header value did not correspond to a valid media type"}"#;
const UNKNOWN_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
/// `CacheControlUtil.noCache()`.
const NO_CACHE: &str = "no-cache, must-revalidate, no-transform, no-store";

/// `WelcomeResource.isLocal`: no `X-Forwarded-For` or `Forwarded` header, and a loopback client
/// (`SecureContextResolver.isLocalAddress`). Upstream also wants the server's own address on loopback; a loopback
/// client can only have reached a loopback address, so the peer decides.
pub fn is_local(request: &Request) -> bool {
    request.header("X-Forwarded-For").is_none()
        && request.header("Forwarded").is_none()
        && request.peer.is_some_and(|p| p.to_canonical().is_loopback())
}

/// The answer for `/` and `/welcome-content/{path}`, or `None` for other paths (and for `OPTIONS /`, which RESTEasy
/// answers itself).
pub async fn handle(request: &Request) -> Option<Response> {
    let path = request.path();
    if let Some(resource) = path.strip_prefix("/welcome-content/") {
        if resource.is_empty() || resource.contains('/') {
            return None;
        }
        return Some(match request.method.as_str() {
            "GET" | "HEAD" if !html_acceptable(request) => not_acceptable(request),
            "GET" | "HEAD" => welcome_content(request, resource),
            // RESTEasy's own answer lists the resource's methods (`POST` included, which then answers 405).
            "OPTIONS" => Response::new(200)
                .header("Allow", "HEAD, POST, GET, OPTIONS")
                .header("content-length", "0"),
            _ => bare_error(request, 405, METHOD_NOT_ALLOWED),
        });
    }
    if path != "/" {
        return None;
    }
    // RESTEasy matches `@Consumes` (415) before `@Produces(TEXT_HTML_UTF_8)` against `Accept`: a header with no
    // range compatible with `text/html` is a 406 (`OPTIONS` is RESTEasy's own answer, `PUT` and the like never reach
    // a method).
    if request.method == "POST" {
        if let Some(r) = unsupported_media_type(request) {
            return Some(r);
        }
    }
    if matches!(request.method.as_str(), "GET" | "HEAD" | "POST") && !html_acceptable(request) {
        return Some(not_acceptable(request));
    }
    Some(match request.method.as_str() {
        "GET" | "HEAD" => {
            let head = request.method == "HEAD";
            let request_uri = format!("{}{}", hostname::request_origin(request), request.target);
            if !request_uri.ends_with('/') {
                // `Response.seeOther(requestUri + "/")`.
                let r = redirect(request, 303, None, format!("{request_uri}/")).reason("See Other");
                if head { without_length(r) } else { r }
            } else {
                let r = welcome_page(request, &Page::default()).await;
                if head { without_length(r) } else { r }
            }
        }
        "POST" => create_user(request).await,
        "OPTIONS" => return None,
        // `KeycloakErrorHandler` renders master's error page for an HTML request, without the realm's headers.
        _ => bare_error(request, 405, METHOD_NOT_ALLOWED),
    })
}

/// The 406 for an `Accept` no `text/html` range satisfies (a `HEAD` answer has no length).
fn not_acceptable(request: &Request) -> Response {
    let r = bare_json(406, NOT_ACCEPTABLE).reason("Not Acceptable");
    if request.method == "HEAD" {
        without_length(r)
    } else {
        r
    }
}

/// `@Consumes(APPLICATION_FORM_URLENCODED)` on `POST /`: a `Content-Type` that is no media type, or one the form type
/// does not satisfy, is a 415; `KeycloakErrorHandler` renders it as master's error page for an HTML request.
fn unsupported_media_type(request: &Request) -> Option<Response> {
    let value = request
        .header("Content-Type")
        .filter(|c| !c.trim().is_empty())?;
    let essence = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let body = match essence.split_once('/') {
        // `MediaType.valueOf("*")` is `*/*`.
        None if essence == "*" => return None,
        None => INVALID_MEDIA_TYPE,
        Some((ty, sub)) => {
            if matches!(ty, "*" | "application") && matches!(sub, "*" | "x-www-form-urlencoded") {
                return None;
            }
            UNSUPPORTED
        }
    };
    Some(bare_error(request, 415, body).reason("Unsupported Media Type"))
}

/// Whether `Accept` is absent or has a range compatible with `text/html` (parameters, `q=0` included, are ignored).
pub fn html_acceptable(request: &Request) -> bool {
    let Some(accept) = request.header("Accept").filter(|a| !a.trim().is_empty()) else {
        return true;
    };
    accept.split(',').any(|range| {
        let range = range
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (ty, sub) = range.split_once('/').unwrap_or((range.as_str(), "*"));
        matches!(ty, "*" | "text") && matches!(sub, "*" | "html")
    })
}

/// [`bare_json`], or master's error page for an HTML request with only the entity headers
/// (`KeycloakErrorHandler` without a session realm).
fn bare_error(request: &Request, status: u16, body: &'static str) -> Response {
    let master = realm::realm(realm::seed::ADMIN_REALM);
    match master.and_then(|m| crate::theme::resources::error_handler_page(request, &m, status)) {
        Some(mut r) => {
            r.headers
                .retain(|(name, _)| matches!(*name, "content-length" | "Content-Type"));
            r
        }
        None => bare_json(status, body),
    }
}

/// What `createWelcomePage(successMessage, errorMessage)` is given.
#[derive(Default)]
struct Page {
    success: Option<&'static str>,
    error: Option<String>,
    /// The `Set-Cookie` that expires the CSRF cookie, after a user was created.
    expire_cookie: Option<String>,
}

/// `WelcomeResource.createUser`.
async fn create_user(request: &Request) -> Response {
    let master = realm::realm(realm::seed::ADMIN_REALM);
    // `getDecodedFormParameters()` first: the form limits, answered by `KeycloakErrorHandler` without a session realm
    // (master's error page for an HTML request, no security headers).
    if let Some(r) = form_refused(request) {
        return r;
    }
    let bootstrap = match should_bootstrap(master.as_deref()).await {
        Ok(b) => b,
        Err(e) => return server_error(master.as_deref(), &e),
    };
    if !bootstrap {
        return welcome_page(request, &Page::default()).await;
    }
    if !is_local(request) {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: "org.keycloak.services",
            logger_class: "org.jboss.logging.DelegatingBasicLogger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: &format!(
                "KC-SERVICES0076: Rejected non-local attempt to create initial user from {}",
                request.remote_host().unwrap_or_default()
            ),
        });
        return json_error(
            request,
            master.as_deref(),
            400,
            r#"{"error":"HTTP 400 Bad Request"}"#,
        );
    }
    let form = crate::oidc::form(request);
    let param = |name: &str| form.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    let cookie = request_cookie(request, CSRF_COOKIE);
    if cookie.is_none() || cookie != param("stateChecker") {
        return json_error(
            request,
            master.as_deref(),
            403,
            r#"{"error":"HTTP 403 Forbidden"}"#,
        );
    }
    let trimmed = |name: &str| param(name).map(|v| v.trim().to_owned());
    let username = trimmed("username");
    let password = param("password");
    let confirmation = param("passwordConfirmation");
    let (first_name, last_name, email) =
        (trimmed("firstName"), trimmed("lastName"), trimmed("email"));
    let failed = |message: &str| Page {
        error: Some(message.to_owned()),
        ..Page::default()
    };
    let Some(username) = username.filter(|u| !u.is_empty()) else {
        return welcome_page(request, &failed("Username is missing")).await;
    };
    let Some(password) = password.filter(|p| !p.is_empty()) else {
        return welcome_page(request, &failed("Password is missing")).await;
    };
    if Some(&password) != confirmation.as_ref() {
        return welcome_page(request, &failed("Password and confirmation doesn't match")).await;
    }
    let Some(master) = master else {
        return server_error(None, "java.lang.NullPointerException");
    };
    if let Err(e) = create_master_realm_user(
        &master,
        &username,
        &password,
        first_name.as_deref(),
        last_name.as_deref(),
        email.as_deref(),
    )
    .await
    {
        return server_error(Some(&master), &e);
    }
    let page = Page {
        success: Some("User created"),
        error: None,
        // `expireCsrfCookie()`: the request carries it (the CSRF check passed).
        expire_cookie: Some(format!(
            "{CSRF_COOKIE}=;Version=1;Path={};Max-Age=0",
            raw_request_path(request)
        )),
    };
    welcome_page(request, &page).await
}

/// `ApplianceBootstrap.isNoMasterUser`: master has no user, service accounts included.
async fn should_bootstrap(master: Option<&Realm>) -> Result<bool, String> {
    let Some(master) = master else {
        return Ok(false);
    };
    let tables =
        crate::admin::clients::stored(&[("user_entity", vec![("realm_id", json!(master.id))])])
            .await?;
    Ok(crate::realm::rows::Staging::stored(tables)
        .rows("user_entity")
        .is_empty())
}

/// `ApplianceBootstrap.createMasterRealmUser(username, password, firstName, lastName, email, false)`: an enabled
/// user with the non-blank names and email, the password and master's `admin` role.
async fn create_master_realm_user(
    master: &Realm,
    username: &str,
    password: &str,
    first_name: Option<&str>,
    last_name: Option<&str>,
    email: Option<&str>,
) -> Result<(), String> {
    let id = master.id.clone();
    let by_realm = || vec![("realm_id", json!(id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(id))]),
        ("keycloak_role", by_realm()),
        ("user_entity", by_realm()),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
    ])
    .await?;
    let mut st = crate::realm::rows::Staging::stored(tables);
    if st
        .find(
            "user_entity",
            &[("realm_id", &id), ("username", &username.to_lowercase())],
        )
        .is_some()
    {
        // The caught `ModelDuplicateException`: nothing created.
        return Ok(());
    }
    let user = crate::realm::import::users::add_user(&mut st, &id, None, username, true);
    let blank = |v: &Option<&str>| v.is_none_or(|v| v.trim().is_empty());
    let mut set = |column: &'static str, value: Value| {
        if let Some(i) = st.position("user_entity", |r| r.str("id") == user) {
            st.set("user_entity", i, column, value);
        }
    };
    set("enabled", json!(true));
    if !blank(&first_name) {
        set("first_name", json!(first_name));
    }
    if !blank(&last_name) {
        set("last_name", json!(last_name));
    }
    if let Some(email) = email.filter(|_| !blank(&email)) {
        // `UserAdapter.setEmail`: lower case, unique per realm unless duplicates are allowed.
        let email = email.to_lowercase();
        set("email", json!(email));
        if !master.column_bool("duplicate_emails_allowed") {
            set("email_constraint", json!(email));
        }
    }
    let policy = crate::credential::PasswordPolicy::parse(master.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    st.insert(
        "credential",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(user)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(10)),
            ("version", json!(0)),
        ],
    );
    let admin = crate::realm::import::roles::realm_role(&st, &id, "admin")
        .ok_or_else(|| "java.lang.NullPointerException".to_owned())?;
    crate::realm::import::users::grant_role(&mut st, &user, &admin);
    let (_, writes) = st.finish();
    crate::store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Info,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.DelegatingBasicLogger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("KC-SERVICES0009: Added user '{username}' to realm 'master'"),
    });
    Ok(())
}

/// `WelcomeResource.createWelcomePage(successMessage, errorMessage)`.
async fn welcome_page(request: &Request, page: &Page) -> Response {
    let theme = theme::theme(&theme::welcome_theme_name(), ThemeType::Welcome);
    let master = realm::realm(realm::seed::ADMIN_REALM);
    let master = master.as_deref();
    let bootstrap = match should_bootstrap(master).await {
        Ok(b) => b,
        Err(e) => return server_error(master, &e),
    };
    let admin_url = format!(
        "{}/admin/",
        hostname::base_url(request, master, UrlType::Admin)
    );
    let redirect_to_admin = theme
        .property("redirectToAdmin")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    // Redirect to the Administration Console if the administrative user already exists.
    if redirect_to_admin && !bootstrap && page.success.is_none() {
        let mut r = redirect(request, 302, master, admin_url);
        if let Some(cookie) = &page.expire_cookie {
            r.headers.insert(0, ("Set-Cookie", cookie.clone()));
        }
        return r;
    }
    let base_url = hostname::try_base_uri(request, master, UrlType::Frontend)
        .unwrap_or_else(|_| format!("{}/", hostname::frontend(request, master)));
    let version = theme::resources_version();
    let common = theme
        .property("common")
        .unwrap_or("common/keycloak")
        .to_owned();
    let local = is_local(request);
    let str_model = |s: &str| SimpleScalar::model(s.to_owned());
    let data = SimpleHash::new();
    data.put("bootstrap", BooleanValue::model(bootstrap));
    data.put("adminConsoleEnabled", BooleanValue::model(true));
    data.put("properties", theme::properties_model(&theme));
    data.put("adminUrl", str_model(&admin_url));
    data.put("baseUrl", str_model(&base_url));
    data.put("productName", str_model("Keycloak"));
    data.put(
        "resourcesPath",
        str_model(&format!(
            "resources/{version}/{}/{}",
            theme.theme_type().lower(),
            theme.name()
        )),
    );
    data.put(
        "resourcesCommonPath",
        str_model(&format!("resources/{version}/{common}")),
    );
    data.put("localUser", BooleanValue::model(local));
    let mut cookie = page.expire_cookie.clone();
    if bootstrap {
        let local_admin =
            hostname::try_base_uri(request, master, UrlType::LocalAdmin).unwrap_or_default();
        data.put("localAdminUrl", str_model(&local_admin));
        data.put(
            "adminUserCreationMessage",
            str_model("or use a bootstrap-admin command"),
        );
        if local {
            // `setCsrfCookie()`.
            let state = crate::crypto::b64url(&crate::crypto::random_bytes(32));
            cookie = Some(csrf_cookie(request, &state));
            data.put("stateChecker", str_model(&state));
        }
    }
    if let Some(success) = page.success {
        data.put("successMessage", str_model(success));
    }
    if let Some(error) = &page.error {
        data.put("errorMessage", str_model(error));
    }
    let html = match theme::process_template(&theme, "index.ftl", data) {
        Ok(html) => html,
        Err(e) => {
            return server_error(
                master,
                &format!(
                    "jakarta.ws.rs.WebApplicationException: org.keycloak.theme.FreeMarkerException: Failed to process template index.ftl <- {}: {}",
                    e.class, e.message
                ),
            );
        }
    };
    let status = if page.error.is_some() { 400 } else { 200 };
    let mut headers = html_security_headers(Response::new(status), master).headers;
    headers.push(("Cache-Control", NO_CACHE.to_owned()));
    headers.push(("Content-Type", "text/html;charset=utf-8".to_owned()));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(status);
    if let Some(cookie) = cookie {
        r = r.header("Set-Cookie", cookie);
    }
    r = r.header("content-length", html.len().to_string());
    r.headers.extend(headers);
    r.body(html)
}

/// The `WELCOME_STATE_CHECKER` cookie (`DefaultCookieProvider.set`): the request path, `Secure` in a secure context,
/// `HttpOnly` and `SameSite=Strict` (internal scope).
fn csrf_cookie(request: &Request, value: &str) -> String {
    let origin = hostname::request_origin(request);
    let secure = crate::java::uri::parse(&origin).is_ok_and(|u| {
        crate::oidc::cookies::secure_context(
            request,
            u.scheme.as_deref().unwrap_or(""),
            u.host.as_deref(),
        )
    });
    format!(
        "{CSRF_COOKIE}={};Version=1;Path={};Max-Age={CSRF_MAX_AGE};{}HttpOnly;SameSite=Strict",
        crate::oidc::cookies::quote(value),
        raw_request_path(request),
        if secure { "Secure;" } else { "" }
    )
}

/// `getRequestUri().getRawPath()`: the `http-relative-path` the listener stripped (`crate::server`), then the path.
fn raw_request_path(request: &Request) -> String {
    format!("{}{}", hostname::root_path(), request.path())
}

/// `WelcomeResource.getResource`: the welcome theme's resource with `MimeTypeUtil`'s type and the default cache
/// control, or a bare 404.
fn welcome_content(request: &Request, path: &str) -> Response {
    let head = request.method == "HEAD";
    let path = crate::realm::http::percent_decode(path);
    let theme = theme::theme(&theme::welcome_theme_name(), ThemeType::Welcome);
    let Some(body) = theme.resource(&path) else {
        let r = crate::admin::security_headers_by_media_type(Response::new(404), request, None);
        return if head {
            r
        } else {
            r.header("content-length", "0")
        };
    };
    let cache_control = match theme::static_max_age() {
        Some(age) => format!("max-age={age}"),
        None => "no-cache".to_owned(),
    };
    let mut r = Response::new(200);
    if !head {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header("Cache-Control", cache_control)
        .header("Content-Type", crate::theme::resources::content_type(&path));
    r = crate::admin::security_headers_by_media_type(r, request, None);
    if head { r } else { r.body(body) }
}

/// A redirect without entity: the security headers the request's media type chooses
/// ([`crate::admin::security_headers_by_media_type`]) and `Location` sorted by name, then `content-length: 0`.
fn redirect(request: &Request, status: u16, realm: Option<&Realm>, location: String) -> Response {
    let mut headers =
        crate::admin::security_headers_by_media_type(Response::new(status), request, realm).headers;
    headers.push(("Location", location));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(status);
    r.headers = headers;
    r.header("content-length", "0")
}

/// The form limits of `createUser`'s form (`http1::form_limit`), as `oidc::form_refused` answers them but without a
/// realm's headers.
fn form_refused(request: &Request) -> Option<Response> {
    let limit = crate::http1::form_limit(request);
    let (status, body) = match limit {
        None => {
            // `FormEncodedDataParser.decodeParameterValue`: a malformed escape is an uncaught `IllegalArgumentException`.
            let token = malformed_escape(request)?;
            crate::oidc::log_uncaught(&format!(
                "java.lang.IllegalArgumentException: Failed to decode URL {token} to UTF-8"
            ));
            (500, UNKNOWN_ERROR)
        }
        Some(limit) => limit_answer(limit),
    };
    Some(bare_error(request, status, body))
}

/// The first name or value of a form body with a `%` not followed by two hex digits.
fn malformed_escape(request: &Request) -> Option<String> {
    let form = request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    });
    if !form {
        return None;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    body.split('&')
        .flat_map(|pair| pair.splitn(2, '='))
        .find(|token| {
            let bytes = token.as_bytes();
            bytes.iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                        && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            })
        })
        .map(str::to_owned)
}

fn limit_answer(limit: crate::http1::FormLimit) -> (u16, &'static str) {
    use crate::http1::FormLimit;
    match limit {
        FormLimit::TooLarge => (413, FormLimit::TOO_LARGE_BODY),
        FormLimit::TooManyParams => {
            crate::oidc::log_uncaught(FormLimit::PARAM_LIMIT_EXCEPTION);
            (500, UNKNOWN_ERROR)
        }
    }
}

/// RESTEasy's own JSON answer, without security headers.
fn bare_json(status: u16, body: &'static str) -> Response {
    Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json")
        .body(body)
}

fn json_error(
    request: &Request,
    realm: Option<&Realm>,
    status: u16,
    body: &'static str,
) -> Response {
    // `KeycloakErrorHandler`: an HTML request gets the login theme's error page with the realm's headers.
    if let Some(page) =
        realm.and_then(|r| crate::theme::resources::error_handler_page(request, r, status))
    {
        return page;
    }
    crate::realm::http::json(realm, status, body)
}

/// `WebApplicationException(e, INTERNAL_SERVER_ERROR)`: logged as uncaught, 500.
fn server_error(realm: Option<&Realm>, exception: &str) -> Response {
    crate::admin::log_uncaught(exception);
    crate::realm::http::json(realm, 500, r#"{"error":"HTTP 500 Internal Server Error"}"#)
}

fn without_length(mut r: Response) -> Response {
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    r.body = Vec::new();
    r
}

/// A request cookie's value (`HttpHeaders.getCookies`).
fn request_cookie(request: &Request, name: &str) -> Option<String> {
    request.cookie_header()?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned())
    })
}
