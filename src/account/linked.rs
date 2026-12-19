//! `/linked-accounts` of the account REST API beyond the deprecated plain listing (`LinkedAccountsResource`): the
//! `linked`, `search`, `first` and `max` parameters, `GET {alias}` (the link URI) and `DELETE {alias}` (the unlink).

use std::collections::BTreeSet;

use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{Auth, LinkedAccount, MANAGE_ACCOUNT, VIEW_PROFILE, social_name};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::idps::IdentityProvider;
use crate::store::{self, Write};

/// `IdentityProviderShowInAccountConsole` of the provider (`ALWAYS` when unset); an unknown value is
/// `IllegalArgumentException` in `getShowInAccountConsole`.
fn show_in_account_console(idp: &IdentityProvider) -> Result<&str, String> {
    match idp.config("showInAccountConsole").unwrap_or("ALWAYS") {
        v @ ("ALWAYS" | "WHEN_LINKED" | "NEVER") => Ok(v),
        other => Err(format!(
            "java.lang.IllegalArgumentException: No enum constant org.keycloak.models.IdentityProviderShowInAccountConsole.{other}"
        )),
    }
}

/// `socialIds.contains(provider.getProviderId())`.
fn is_social(idp: &IdentityProvider) -> bool {
    social_name(&idp.provider_id).is_some() && crate::realm::idps::known_provider(&idp.provider_id)
}

/// `KeycloakModelUtils.getIdentityProviderDisplayName`.
fn display_name(idp: &IdentityProvider, alias: &str) -> String {
    idp.display_name
        .clone()
        .filter(|d| !d.is_empty())
        .or_else(|| social_name(&idp.provider_id).map(str::to_owned))
        .unwrap_or_else(|| alias.to_owned())
}

/// `toLinkedAccount`.
fn account(
    idp: &IdentityProvider,
    alias: &str,
    identity: Option<&Option<String>>,
) -> LinkedAccount {
    let username = identity.cloned().flatten();
    LinkedAccount {
        // `rep.setConnected(fedIdentity != null)`: the username, not the link.
        connected: username.is_some(),
        social: is_social(idp),
        alias: alias.to_owned(),
        display_name: display_name(idp, alias),
        linked_username: username,
        gui_order: idp.config("guiOrder").map(str::to_owned),
    }
}

/// `matchesLinkedProvider`.
/// A search of one `"` or one `*` is `substring(1, 0)`: a `StringIndexOutOfBoundsException`.
fn matches(account: &LinkedAccount, search: Option<&str>) -> Result<bool, String> {
    let Some(search) = search else {
        return Ok(true);
    };
    let (alias, name) = (&account.alias, &account.display_name);
    let inner = || -> Result<&str, String> {
        search
            .get(1..search.len() - 1)
            .filter(|_| search.len() >= 2)
            .ok_or_else(|| {
                format!(
                    "java.lang.StringIndexOutOfBoundsException: begin 1, end {}, length {}",
                    search.len() as i64 - 1,
                    search.len()
                )
            })
    };
    Ok(if search.starts_with('"') && search.ends_with('"') {
        let n = inner()?;
        alias == n || name == n
    } else if search.starts_with('*') && search.ends_with('*') {
        let n = inner()?;
        alias.contains(n) || name.contains(n)
    } else if let Some(n) = search.strip_suffix('*') {
        alias.starts_with(n) || name.starts_with(n)
    } else {
        alias.starts_with(search) || name.starts_with(search)
    })
}

/// An `Integer` query parameter: absent or empty is `null`; unparsable is the 404 of a failed parameter conversion.
pub(super) fn integer_param(request: &Request, name: &str) -> Result<Option<i32>, ()> {
    match crate::admin::realms::query_param(request, name) {
        None => Ok(None),
        Some(v) if v.is_empty() => Ok(None),
        Some(v) => v.parse::<i32>().map(Some).map_err(|_| ()),
    }
}

/// `GET linked-accounts?linked=true|false` with `search`, `first` and `max`.
pub(super) async fn list(
    request: &Request,
    auth: &Auth<'_>,
    linked: bool,
    first: Option<i32>,
    max: Option<i32>,
) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    let search = crate::admin::realms::query_param(request, "search");
    let rows = store::backend()
        .select("federated_identity", &[("user_id", json!(auth.user.id))])
        .await?;
    let mut accounts: Vec<(Option<i32>, LinkedAccount)> = Vec::new();
    if linked {
        for row in rows.iter() {
            let alias = row.str("identity_provider");
            let Some(idp) = auth.realm.identity_provider(alias) else {
                continue;
            };
            if !idp.enabled || show_in_account_console(idp)? == "NEVER" {
                continue;
            }
            let username = row.opt("federated_username").map(str::to_owned);
            let a = account(idp, alias, Some(&username));
            if !matches(&a, search.as_deref())? {
                continue;
            }
            accounts.push((gui_order(&a)?, a));
        }
        // `LinkedAccountRepresentation.compareTo`: by `guiOrder`, those without one last (a stable sort).
        accounts.sort_by(|(a, _), (b, _)| match (a, b) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, _) => std::cmp::Ordering::Greater,
            (_, None) => std::cmp::Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
        });
        let skip = first.filter(|f| *f > 0).unwrap_or(0) as usize;
        let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
        accounts = accounts.into_iter().skip(skip).take(take).collect();
    } else {
        let linked_aliases: BTreeSet<&str> =
            rows.iter().map(|r| r.str("identity_provider")).collect();
        let mut found: Vec<&IdentityProvider> = Vec::new();
        for idp in &auth.realm.identity_providers {
            let Some(alias) = idp.alias.as_deref() else {
                continue;
            };
            let types = crate::realm::idps::types(&idp.provider_id);
            let user_authentication = is_social(idp) || types.contains(&"USER_AUTHENTICATION");
            if !idp.enabled
                || !user_authentication
                || idp.organization_id.is_some()
                || linked_aliases.contains(alias)
                || show_in_account_console(idp)? != "ALWAYS"
            {
                continue;
            }
            if let Some(s) = search.as_deref().filter(|s| !s.trim().is_empty())
                && !crate::admin::identity_providers::search_matches(idp, s)
            {
                continue;
            }
            found.push(idp);
        }
        crate::storage::collation::sort_by_key(&mut found, |i| i.alias.as_deref().unwrap_or(""))
            .await?;
        // `paginateQuery`: a first result without a maximum gets the default maximum.
        let skip = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
        let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
        for idp in found.into_iter().skip(skip).take(take) {
            let alias = idp.alias.clone().unwrap_or_default();
            let a = account(idp, &alias, None);
            accounts.push((None, a));
        }
    }
    let items: Vec<String> = accounts.iter().map(|(_, a)| a.json()).collect();
    Ok(auth.entity(request, format!("[{}]", items.join(",")), false))
}

fn gui_order(a: &LinkedAccount) -> Result<Option<i32>, String> {
    match &a.gui_order {
        None => Ok(None),
        Some(g) => g
            .trim()
            .parse::<i32>()
            .map(Some)
            .map_err(|_| format!("java.lang.NumberFormatException: For input string: \"{g}\"")),
    }
}

/// `ErrorResponse.error(message, status)`.
fn message_error(auth: &Auth<'_>, status: u16, message: &str) -> Response {
    let body = format!(r#"{{"errorMessage":{}}}"#, json_string(message));
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    auth.cors(crate::realm::http::security_headers(r, Some(auth.realm), true).body(body))
}

/// `checkCommonPreconditions` after the role check: the message key, if any.
fn common_preconditions(auth: &Auth<'_>, alias: &str) -> Option<&'static str> {
    if alias.is_empty() {
        return Some("missingIdentityProviderMessage");
    }
    if auth.realm.identity_provider(alias).is_none() {
        return Some("identityProviderNotFoundMessage");
    }
    if !auth.user.enabled {
        return Some("accountDisabledMessage");
    }
    None
}

/// `UriBuilder.queryParam` value encoding as the oracle writes it: alphanumerics and `-._*~` stay, the rest of the
/// UTF-8 bytes are percent-encoded (`URLEncoder`'s set but `~`, a space as `+`).
fn query_value(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `GET {providerAlias}` (`buildLinkedAccountURI`).
async fn link(request: &Request, auth: &Auth<'_>, alias: &str) -> Result<Response, String> {
    if !auth.roles.contains(MANAGE_ACCOUNT) {
        return Ok(auth.error(403, super::FORBIDDEN));
    }
    // A missing `redirectUri` builds an error nobody throws: the request goes on to the preconditions.
    let redirect = crate::admin::realms::query_param(request, "redirectUri");
    if let Some(message) = common_preconditions(auth, alias) {
        return Ok(message_error(auth, 400, message));
    }
    let Some(redirect) = redirect.filter(|r| !r.is_empty()) else {
        // `UriBuilder.queryParam("redirect_uri", null)` throws and the catch answers 500.
        return Ok(message_error(auth, 500, "failedToProcessResponseMessage"));
    };
    let client = "account-console";
    let nonce = crate::crypto::uuid_v4();
    let digest = Sha256::digest(format!("{nonce}{}{client}{alias}", auth.session_id).as_bytes());
    let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let base = crate::oidc::verify::realm_url(request, auth.realm);
    let uri = format!(
        "{base}/broker/{}/link?nonce={nonce}&hash={hash}&client_id={client}&redirect_uri={}",
        query_value(alias),
        query_value(&redirect)
    );
    let body = format!(
        "{{\"accountLinkUri\":{},\"nonce\":{},\"hash\":{}}}",
        json_string(&uri),
        json_string(&nonce),
        json_string(&hash)
    );
    Ok(auth.entity(request, body, false))
}

/// The translated message of the account theme (`translateErrorMessage`).
fn translate(request: &Request, auth: &Auth<'_>, key: &str) -> String {
    super::applications::messages(request, auth)
        .format(key, &[])
        .unwrap_or_else(|_| key.to_owned())
}

/// The aliases of the identity providers of the enabled organizations managing the user that the user is linked to
/// (`Organizations.resolveHomeBroker`).
async fn home_brokers(auth: &Auth<'_>, linked: &[String]) -> Result<Vec<String>, String> {
    let backend = store::backend();
    let managed: Vec<String> = backend
        .select("user_group_membership", &[("user_id", json!(auth.user.id))])
        .await?
        .iter()
        .filter(|m| m.opt("membership_type") == Some("MANAGED"))
        .map(|m| m.str("group_id").to_owned())
        .collect();
    let mut out = Vec::new();
    if managed.is_empty() {
        return Ok(out);
    }
    for org in backend
        .select("org", &[("realm_id", json!(auth.realm.id))])
        .await?
        .iter()
    {
        let enabled = org.value("enabled");
        let enabled = enabled
            .as_bool()
            .unwrap_or_else(|| matches!(enabled.as_str(), Some("true" | "t" | "1")));
        if !enabled || !managed.iter().any(|g| g == org.str("group_id")) {
            continue;
        }
        for idp in &auth.realm.identity_providers {
            if idp.organization_id.as_deref() == Some(org.str("id"))
                && let Some(alias) = idp.alias.as_deref()
                && linked.iter().any(|l| l == alias)
            {
                out.push(alias.to_owned());
            }
        }
    }
    Ok(out)
}

/// `DELETE {providerAlias}` (`removeLinkedAccount`).
async fn unlink(request: &Request, auth: &Auth<'_>, alias: &str) -> Result<Response, String> {
    if !auth.roles.contains(MANAGE_ACCOUNT) {
        return Ok(auth.error(403, super::FORBIDDEN));
    }
    if let Some(message) = common_preconditions(auth, alias) {
        return Ok(message_error(auth, 400, message));
    }
    let rows = store::backend()
        .select("federated_identity", &[("user_id", json!(auth.user.id))])
        .await?;
    let Some(link) = rows.iter().find(|r| r.str("identity_provider") == alias) else {
        let m = translate(request, auth, "federatedIdentityLinkNotActiveMessage");
        return Ok(message_error(auth, 400, &m));
    };
    let linked: Vec<String> = rows
        .iter()
        .map(|r| r.str("identity_provider").to_owned())
        .collect();
    if home_brokers(auth, &linked)
        .await?
        .iter()
        .any(|a| a == alias)
    {
        let m = translate(request, auth, "federatedIdentityBoundOrganization");
        return Ok(message_error(auth, 400, &m));
    }
    // Removing the last provider is refused for a user who can not authenticate otherwise.
    let password_set = auth.user.credentials.iter().any(|c| c.kind == "password");
    if !(linked.len() > 1 || auth.user.federation_link.is_some() || password_set) {
        let m = translate(
            request,
            auth,
            "federatedIdentityRemovingLastProviderMessage",
        );
        return Ok(message_error(auth, 400, &m));
    }
    let username = link.opt("federated_username").map(str::to_owned);
    store::backend()
        .execute(&[Write::Delete {
            table: "federated_identity",
            key: vec![
                ("identity_provider", json!(alias)),
                ("user_id", json!(auth.user.id)),
            ],
        }])
        .await?;
    let mut event = crate::oidc::event::EventBuilder::new(auth.realm, request);
    event
        .event("REMOVE_FEDERATED_IDENTITY")
        .client(Some(super::ACCOUNT_CLIENT))
        .user(Some(&auth.user.id))
        .detail("username", Some(&auth.user.username))
        .detail("identity_provider", Some(alias))
        .detail("identity_provider_identity", username.as_deref());
    event.success();
    event.flush().await;
    let r = Response::new(204);
    Ok(auth.cors(crate::admin::security_headers_by_media_type(
        r,
        request,
        Some(auth.realm),
    )))
}

/// The paths of `linked-accounts/{alias}`.
pub(super) async fn alias(
    request: &Request,
    auth: &Auth<'_>,
    alias: &str,
) -> Result<Response, String> {
    let alias = crate::realm::http::percent_decode(alias);
    match request.method.as_str() {
        "GET" | "HEAD" => link(request, auth, &alias).await,
        "DELETE" => unlink(request, auth, &alias).await,
        _ => Ok(auth.error(405, super::METHOD_NOT_ALLOWED)),
    }
}
