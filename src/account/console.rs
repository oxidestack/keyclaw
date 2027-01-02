//! The account console page: `AccountLoader.getAccountService` hands a request that is not JSON to the account
//! theme's `AccountResourceProvider`, `AccountConsole` (`getMainPage` on `{path:.*}`, `getIndexHtmlRedirect` on
//! `index.html`), which renders the theme's `index.ftl` with the realm, the locale, the resource URLs and the
//! feature flags the React bundle reads.
//!
//! `AccountConsole.init` authenticates the identity cookie (`authenticateIdentityCookie`, which expires a cookie that
//! does not authenticate); the user it names sets the page's `locale` (the user's `locale` attribute),
//! `deleteAccountAllowed`, `isViewGroupsEnabled` and `isLinkedAccountsEnabled`, and its session the `scope` when the
//! URL has none: the note of the cookie session's `account-console` client session.

use crate::hostname::{self, UrlType};
use crate::http1::{Request, Response};
use crate::oidc::redirect_params::{self, Parts};
use crate::realm::Realm;
use crate::realm::http::html_security_headers;
use crate::realm::model::Client;

use freemarker::model::{BooleanValue, SimpleHash, SimpleScalar, SimpleSequence};

const SERVER_ERROR: &str = super::SERVER_ERROR;

/// `session.theme().getTheme(Theme.Type.ACCOUNT)`: the realm's account theme or the default one.
pub(super) fn account_theme(realm: &Realm) -> crate::theme::Theme {
    let name = realm
        .column_str("account_theme")
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| crate::theme::default_theme_name(crate::theme::ThemeType::Account));
    crate::theme::theme(&name, crate::theme::ThemeType::Account)
}

/// What `AccountConsole.init`'s `Auth` gives the page: the user and the cookie session's requested scopes.
struct Identity {
    user: crate::users::User,
    scope: Option<String>,
    delete_account_allowed: bool,
    view_groups: bool,
    linked_accounts: bool,
}

/// Whether `user.hasRole(role)` for the `account` client's role `name`: a direct or group role, or one a composite
/// reaches.
async fn has_account_role(
    realm: &Realm,
    user: &crate::users::User,
    name: &str,
) -> Result<bool, String> {
    let Some(account) = realm.client_by_client_id("account") else {
        return Ok(false);
    };
    let Some(target) = realm
        .roles
        .values()
        .find(|r| r.client.as_deref() == Some(account.id.as_str()) && r.name == name)
    else {
        return Ok(false);
    };
    let mut queue = user.role_ids.clone();
    for g in &user.groups {
        queue.extend(crate::users::group_role_ids_with_parents(g).await?);
    }
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = queue.pop() {
        if id == target.id {
            return Ok(true);
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(r) = realm.roles.get(&id) {
            queue.extend(r.composites.iter().cloned());
        }
    }
    Ok(false)
}

/// `AccountConsole.isLinkedAccountsEnabled`: an enabled realm-level user-authentication provider, or a provider the
/// user is linked to.
async fn linked_accounts_enabled(realm: &Realm, user: &crate::users::User) -> Result<bool, String> {
    let realm_level = realm.identity_providers.iter().any(|idp| {
        idp.enabled
            && idp.organization_id.as_deref().is_none_or(str::is_empty)
            && (crate::realm::idps::types(&idp.provider_id).contains(&"USER_AUTHENTICATION")
                || (super::social_name(&idp.provider_id).is_some()
                    && crate::realm::idps::known_provider(&idp.provider_id)))
    });
    if realm_level {
        return Ok(true);
    }
    Ok(!crate::store::backend()
        .select(
            "federated_identity",
            &[("user_id", serde_json::json!(user.id))],
        )
        .await?
        .is_empty())
}

/// `AppAuthManager.authenticateIdentityCookie` for an identity cookie that authenticated: "refresh the cookies!". A
/// remember-me session's cookies live as long as the remember-me lifespan and `KEYCLOAK_REMEMBER_ME` is written again
/// (`createRememberMeCookie`); a plain session's remember-me cookie is left alone (unlike a login, which expires it).
pub(super) fn refresh_cookies(
    request: &Request,
    realm: &Realm,
    cookies: &mut crate::oidc::cookies::Cookies<'_>,
    auth: &crate::oidc::identity::AuthResult,
) -> Result<(), String> {
    if auth.session.remember_me {
        crate::oidc::browser::login_cookies(
            request,
            realm,
            cookies,
            &auth.user,
            &auth.session.id,
            auth.state_checker.as_deref(),
            true,
        )
    } else {
        crate::oidc::identity::create_login_cookie(
            request,
            realm,
            cookies,
            &auth.user.id,
            &auth.session.id,
            auth.state_checker.as_deref(),
        )
    }
}

async fn identity(
    request: &Request,
    realm: &Realm,
    cookies: &mut crate::oidc::cookies::Cookies<'_>,
) -> Result<Option<Identity>, String> {
    let Some(auth) = crate::oidc::identity::authenticate(request, realm, cookies).await? else {
        return Ok(None);
    };
    // `authenticateIdentityCookie` sets the context's user session, which `getRequestedScopes` reads.
    auth.session.set_context();
    refresh_cookies(request, realm, cookies, &auth)?;
    let console = realm.client_by_client_id("account-console");
    let scope = match console {
        Some(c) => crate::oidc::session::client_sessions(&auth.session.id, false)
            .await?
            .into_iter()
            .filter(|cs| cs.client_id == c.id)
            .find_map(|cs| cs.note("scope").map(str::to_owned)),
        None => None,
    };
    let delete_account_allowed = has_account_role(realm, &auth.user, "delete-account").await?
        && realm
            .required_actions
            .iter()
            .any(|a| a.alias == "delete_account" && a.enabled);
    let view_groups = has_account_role(realm, &auth.user, "view-groups").await?;
    let linked_accounts = linked_accounts_enabled(realm, &auth.user).await?;
    Ok(Some(Identity {
        user: auth.user,
        scope,
        delete_account_allowed,
        view_groups,
        linked_accounts,
    }))
}

/// The answer of `AccountConsole` for a request `AccountLoader` did not take for the REST API.
pub async fn page(request: &Request, realm: &Realm, rest: &str) -> Response {
    let head = request.method == "HEAD";
    let mut cookies = crate::oidc::cookies::Cookies::new(request, realm);
    let who = match identity(request, realm, &mut cookies).await {
        Ok(who) => who,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::realm::http::json(Some(realm), 500, SERVER_ERROR);
        }
    };
    let mut r = match (rest, request.method.as_str()) {
        ("index.html", "GET" | "HEAD") => redirect(request, realm),
        (_, "GET" | "HEAD") => match without_foreign_answer(&request.target) {
            Some(target) => redirect_to(request, realm, &target),
            None => main_page(request, realm, who.as_ref()),
        },
        _ => crate::realm::http::json(Some(realm), 405, super::METHOD_NOT_ALLOWED),
    };
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        r.headers.insert(i, ("Set-Cookie", c));
    }
    if head && r.status == 200 {
        let mut r = r;
        r.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        r.body(String::new())
    } else {
        r
    }
}

/// `getIndexHtmlRedirect`: the request URI with `../` appended to its path.
fn redirect(request: &Request, realm: &Realm) -> Response {
    let (path, query) = match request.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (request.target.as_str(), None),
    };
    let joined = if path.ends_with('/') {
        format!("{path}../")
    } else {
        format!("{path}/../")
    };
    let mut target = joined;
    if let Some(q) = query {
        target.push('?');
        target.push_str(q);
    }
    redirect_to(request, realm, &target)
}

/// The console's address without an authorization answer it did not ask for (one without a `state`, which its own
/// requests always send), `None` when it carries none. The console signs in with its own address as the redirect URI,
/// which may not hold such parameters. Keycloak's console does this in the page from 26.8.0 on
/// (`stripForeignAuthResponse.ts`); the one served here is 26.5.3's.
fn without_foreign_answer(target: &str) -> Option<String> {
    let mut parts = Parts::of(target);
    if !(parts.query_has("code") || parts.query_has("error")) || parts.query_has("state") {
        return None;
    }
    parts.remove(&redirect_params::RESPONSE_PARAMS);
    parts.remove(&["error_uri"]);
    Some(parts.to_string())
}

fn redirect_to(request: &Request, realm: &Realm, target: &str) -> Response {
    let location = format!("{}{target}", hostname::request_origin(request));
    let mut headers =
        crate::admin::security_headers_by_media_type(Response::new(302), request, Some(realm))
            .headers;
    headers.push(("Location", location));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(302);
    r.headers = headers;
    r.header("content-length", "0")
}

/// `AccountConsole.getReferrer`: the client named by `referrer`, the `referrer_uri` verified against it (else its
/// resolved root and base URL), its name or its client id.
fn referrer(request: &Request, realm: &Realm) -> Option<(String, String, String)> {
    let first = |name: &str| crate::admin::realms::query_param(request, name);
    let name = first("referrer")?;
    let client: &Client = realm.client_by_client_id(&name)?;
    let uri = match first("referrer_uri") {
        Some(uri) => crate::admin::redirect_uri::verify(request, realm, client, &uri),
        None => super::applications::resolve_relative(
            request,
            realm,
            super::applications::text(client, "root_url").as_deref(),
            super::applications::text(client, "base_url"),
        ),
    }?;
    let display = super::applications::text(client, "name")
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| name.clone());
    Some((name, display, uri))
}

/// `AccountConsole.renderAccountConsole`.
fn main_page(request: &Request, realm: &Realm, who: Option<&Identity>) -> Response {
    let server_base_uri = match hostname::try_base_uri(request, Some(realm), UrlType::Frontend) {
        Ok(b) => b,
        Err(e) => {
            crate::oidc::log_uncaught(&e.exception());
            return crate::realm::http::json(Some(realm), 500, SERVER_ERROR);
        }
    };
    let server_base_url = server_base_uri.trim_end_matches('/').to_owned();
    let theme = account_theme(realm);
    let version = crate::theme::resources_version();
    let theme_root = format!("{}/resources/{version}", path_of(&server_base_url));
    let origin = hostname::request_origin(request);
    let secure_context = crate::java::uri::parse(&origin).is_ok_and(|u| {
        crate::oidc::cookies::secure_context(
            request,
            u.scheme.as_deref().unwrap_or(""),
            u.host.as_deref(),
        )
    });
    let enabled = |name: &str| {
        realm
            .attribute(name)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    };
    let dark_mode = theme.property("darkMode") == Some("true")
        && realm
            .attribute("darkMode")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let str_model = |s: &str| SimpleScalar::model(s.to_owned());
    let flag = |b: bool| BooleanValue::model(b);
    let data = SimpleHash::new();
    data.put("isSecureContext", flag(secure_context));
    data.put("serverBaseUrl", str_model(&server_base_url));
    data.put("authUrl", str_model(&format!("{server_base_url}/")));
    data.put("authServerUrl", str_model(&format!("{server_base_url}/")));
    data.put(
        "baseUrl",
        str_model(&format!(
            "{server_base_url}/realms/{}/account/",
            crate::realm::http::path_segment(&realm.name)
        )),
    );
    data.put("realm", realm_model(realm));
    data.put("clientId", str_model("account-console"));
    data.put(
        "resourceUrl",
        str_model(&format!("{theme_root}/account/{}", theme.name())),
    );
    data.put(
        "resourceCommonUrl",
        str_model(&format!("{theme_root}/common/keycloak")),
    );
    data.put("resourceVersion", str_model(&version));
    if let Some(scope) = crate::admin::realms::query_param(request, "scope")
        .or_else(|| who.and_then(|w| w.scope.clone()))
    {
        data.put("scope", str_model(&scope));
    }
    if let Some((name, display, uri)) = referrer(request, realm) {
        data.put("referrer", str_model(&name));
        data.put("referrerName", str_model(&display));
        data.put("referrer_uri", str_model(&uri));
    }
    let locale = locale(realm, request, who);
    data.put("locale", str_model(&locale));
    data.put("properties", crate::theme::properties_model(&theme));
    data.put("darkMode", flag(dark_mode));
    data.put(
        "isAuthorizationEnabled",
        flag(crate::realm::features::enabled("authorization")),
    );
    data.put(
        "isLinkedAccountsEnabled",
        flag(who.is_some_and(|w| w.linked_accounts)),
    );
    data.put(
        "deleteAccountAllowed",
        flag(who.is_some_and(|w| w.delete_account_allowed)),
    );
    data.put(
        "isViewGroupsEnabled",
        flag(who.is_some_and(|w| w.view_groups)),
    );
    data.put(
        "isViewOrganizationsEnabled",
        flag(enabled("organizationsEnabled")),
    );
    data.put(
        "isOid4VciEnabled",
        flag(
            crate::realm::features::enabled("oid4vc-vci")
                && enabled("verifiableCredentialsEnabled"),
        ),
    );
    data.put(
        "updateEmailFeatureEnabled",
        flag(crate::realm::features::enabled("update-email")),
    );
    let update_email_action = crate::realm::features::enabled("update-email")
        && realm
            .required_actions
            .iter()
            .any(|a| a.provider_id == "UPDATE_EMAIL" && a.enabled);
    data.put("updateEmailActionEnabled", flag(update_email_action));
    // `ViteManifest.getEntryChunk()`: the first chunk marked `isEntry`.
    if let Some(manifest) = theme
        .resource(".vite/manifest.json")
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        && let Some(entry) = manifest
            .as_object()
            .and_then(|m| m.values().find(|c| c["isEntry"].as_bool() == Some(true)))
    {
        let list = |key: &str| {
            SimpleSequence::model(
                entry[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str())
                    .map(|v| Some(str_model(v)))
                    .collect(),
            )
        };
        data.put("entryStyles", list("css"));
        if let Some(file) = entry["file"].as_str() {
            data.put("entryScript", str_model(file));
        }
        data.put("entryImports", list("imports"));
    }
    let html = match crate::theme::process_template(&theme, "index.ftl", data) {
        Ok(html) => html,
        Err(e) => {
            crate::oidc::log_uncaught(&format!(
                "org.keycloak.theme.FreeMarkerException: Failed to process template index.ftl <- {}: {}",
                e.class, e.message
            ));
            return crate::realm::http::json(Some(realm), 500, SERVER_ERROR);
        }
    };
    let mut headers = html_security_headers(Response::new(200), Some(realm)).headers;
    headers.push(("Cache-Control", "no-cache".to_owned()));
    headers.push(("Content-Language", "en".to_owned()));
    headers.push(("Content-Type", "text/html; charset=utf-8".to_owned()));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(200).header("content-length", html.len().to_string());
    r.headers.extend(headers);
    r.body(html).length_by_vertx()
}

/// The path of an absolute URL (`scheme://authority/path`), raw.
fn path_of(url: &str) -> &str {
    let after = url.split_once("://").map_or(url, |(_, a)| a);
    let path = after.find('/').map_or("", |i| &after[i..]);
    path.split(['?', '#']).next().unwrap_or("")
}

/// `session.getContext().resolveLocale(null)` as a language tag.
fn locale(realm: &Realm, request: &Request, who: Option<&Identity>) -> String {
    match who {
        Some(w) => crate::admin::console::resolve_locale(realm, &w.user, request),
        None => {
            crate::admin::console::resolve_locale(realm, &crate::users::User::default(), request)
        }
    }
}

/// The `realm` the template reads: its name and the settings `index.ftl` names (`RealmBean`-less: the `RealmModel`).
fn realm_model(realm: &Realm) -> freemarker::model::Model {
    let h = SimpleHash::new();
    h.put("name", SimpleScalar::model(realm.name.clone()));
    h.put(
        "registrationEmailAsUsername",
        BooleanValue::model(realm.column_bool("reg_email_as_username")),
    );
    h.put(
        "editUsernameAllowed",
        BooleanValue::model(realm.column_bool("edit_username_allowed")),
    );
    let i18n = realm.column_bool("internationalization_enabled");
    h.put(
        "isInternationalizationEnabled",
        freemarker::model::FnMethod::model(move |_| Ok(Some(BooleanValue::model(i18n)))),
    );
    h.put(
        "userManagedAccessAllowed",
        BooleanValue::model(realm.column_bool("allow_user_managed_access")),
    );
    std::rc::Rc::new(h)
}

/// `ThemeManager`'s `accountResourceProvider` key (`Theme.ACCOUNT_RESOURCE_PROVIDER_KEY`).
pub(super) const ACCOUNT_RESOURCE_PROVIDER_KEY: &str = "accountResourceProvider";

/// `CustomAccountResourceProviderFactory.ID` of the old suite's testsuite providers JAR.
const CUSTOM_ACCOUNT_CONSOLE: &str = "ext-custom-account-console";

/// `AccountLoader.getAccountResourceProvider` when the account theme names a provider in its `theme.properties`:
/// `session.getProvider(AccountResourceProvider.class, id)`. The testsuite providers JAR's
/// `ext-custom-account-console` is a resource whose one method, `getMainPage`, is a `@GET` on the resource itself
/// (`@NoCache`, `@Produces(TEXT_HTML)`, a fixed page); any other provider id is no provider, the `NotFoundException`.
/// `None` when the theme names none: the theme's default `AccountConsole` serves the page ([`page`]).
pub fn named_resource_provider(request: &Request, realm: &Realm, rest: &str) -> Option<Response> {
    let theme = account_theme(realm);
    let id = theme.property(ACCOUNT_RESOURCE_PROVIDER_KEY)?;
    let not_found = || crate::realm::http::json(Some(realm), 404, super::NOT_FOUND);
    if id != CUSTOM_ACCOUNT_CONSOLE
        || !crate::providers::enabled(crate::providers::Known::TestsuiteProviders)
    {
        return Some(not_found());
    }
    if !rest.is_empty() && rest != "/" {
        return Some(not_found());
    }
    Some(match request.method.as_str() {
        "GET" | "HEAD" => {
            const PAGE: &str = "<html><head><title>Account</title></head><body><h1>Custom Account Console</h1></body></html>";
            let mut headers = html_security_headers(Response::new(200), Some(realm)).headers;
            headers.push(("Cache-Control", "no-cache".to_owned()));
            headers.push(("Content-Type", "text/html;charset=UTF-8".to_owned()));
            headers.sort_by(|a, b| a.0.cmp(b.0));
            // A `HEAD` answers the headers without the length (oracle).
            if request.method == "HEAD" {
                let mut r = Response::new(200);
                r.headers.extend(headers);
                return Some(r);
            }
            let mut r = Response::new(200).header("content-length", PAGE.len().to_string());
            r.headers.extend(headers);
            r.body(PAGE.to_owned())
        }
        _ => crate::realm::http::json(Some(realm), 405, super::METHOD_NOT_ALLOWED),
    })
}
