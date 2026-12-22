//! Info and error pages without authentication session in a realm with internationalization:
//!
//! - `DetachedInfoStateChecker` (`upstream/keycloak/services/src/main/java/org/keycloak/forms/login/freemarker/
//!   DetachedInfoStateChecker.java`): the page's message, type, status and client kept in the `KC_STATE_CHECKER`
//!   cookie (`DetachedInfoStateCookie`, an internal token: an `HS512` JWS of the realm's active key, `SameSite=Strict`,
//!   `Max-Age` the realm's `accessCodeLifespanUserAction`), with the state of the current URL (`st1`) and of the
//!   rendered language links (`st2`).
//! - `GET login-actions/detached-info` (`LoginActionsService.detachedInfo`): the page again, in the language the link
//!   chose (`kc_locale`, `LocaleUtil.processLocaleParam` without authentication session), when the
//!   `kc_state_checker` parameter is one of the cookie's states; otherwise the `expiredActionTokenNoSessionMessage`
//!   error page.

use serde_json::Value;

use super::super::cookies::{self, Cookies};
use super::super::jose;
use crate::http1::{Request, Response};
use crate::json::ObjectWriter;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::theme::login_forms::{MessageType, Page};
use crate::theme::messages::locale;
use crate::theme::resources::{self, DetachedPage};

/// `CookieType.AUTH_DETACHED`.
pub const AUTH_DETACHED: &str = "KC_STATE_CHECKER";
/// `DetachedInfoStateChecker.STATE_CHECKER_PARAM`.
pub const STATE_CHECKER_PARAM: &str = "kc_state_checker";

/// `DetachedInfoStateCookie`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateCookie {
    /// `mky`
    pub message_key: Option<String>,
    /// `mty`: a `MessageType` name.
    pub message_type: Option<String>,
    /// `mpar`
    pub message_parameters: Option<Vec<String>>,
    /// `stat`
    pub status: Option<u16>,
    /// `clid`: the client's internal id.
    pub client_uuid: Option<String>,
    /// `st1`: the state checker of the URL the page was rendered for.
    pub current_url_state: Option<String>,
    /// `st2`: the state checker of the page's language links.
    pub rendered_url_state: Option<String>,
}

impl StateCookie {
    /// The JSON as Jackson writes it (fields in declaration order, nulls left out).
    fn to_json(&self) -> String {
        let mut w = ObjectWriter::new();
        w.str("mky", self.message_key.as_deref())
            .str("mty", self.message_type.as_deref());
        if let Some(params) = &self.message_parameters {
            let items: Vec<String> = params.iter().map(|p| crate::json::json_string(p)).collect();
            w.raw("mpar", &format!("[{}]", items.join(",")));
        }
        w.num("stat", self.status.map(i64::from))
            .str("clid", self.client_uuid.as_deref())
            .str("st1", self.current_url_state.as_deref())
            .str("st2", self.rendered_url_state.as_deref())
            .finish()
    }

    fn from_json(v: &Value) -> Option<StateCookie> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        Some(StateCookie {
            message_key: s("mky"),
            message_type: s("mty"),
            message_parameters: match v.get("mpar") {
                Some(Value::Array(items)) => Some(
                    items
                        .iter()
                        .map(|i| i.as_str().map_or_else(|| i.to_string(), str::to_owned))
                        .collect(),
                ),
                _ => None,
            },
            status: v
                .get("stat")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok()),
            client_uuid: s("clid"),
            current_url_state: s("st1"),
            rendered_url_state: s("st2"),
        })
    }
}

/// `MessageType.toString()`.
pub fn message_type_name(ty: MessageType) -> &'static str {
    match ty {
        MessageType::Success => "SUCCESS",
        MessageType::Warning => "WARNING",
        MessageType::Error => "ERROR",
        MessageType::Info => "INFO",
    }
}

fn message_type_of(name: &str) -> Option<MessageType> {
    Some(match name {
        "SUCCESS" => MessageType::Success,
        "WARNING" => MessageType::Warning,
        "ERROR" => MessageType::Error,
        "INFO" => MessageType::Info,
        _ => return None,
    })
}

/// `generateAndSetCookie`: the cookie of the page about to render, its `renderedUrlState` returned for the links.
#[allow(clippy::too_many_arguments)]
pub fn generate_and_set_cookie(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    message_key: &str,
    message_type: MessageType,
    status: Option<u16>,
    client_uuid: Option<&str>,
    message_parameters: &[String],
) -> Result<String, String> {
    let q = super::query(request);
    let rendered = crate::crypto::uuid_v4();
    let cookie = StateCookie {
        message_key: Some(message_key.to_owned()),
        message_type: Some(message_type_name(message_type).to_owned()),
        // `messageParameters != null`: every page passes an array, empty or not.
        message_parameters: Some(message_parameters.to_vec()),
        status,
        client_uuid: client_uuid.map(str::to_owned),
        current_url_state: q.first(STATE_CHECKER_PARAM).map(str::to_owned),
        rendered_url_state: Some(rendered.clone()),
    };
    let key = crate::realm::keys::active_or_fallback_blocking(realm, "SIG", "HS512")?;
    let encoded = jose::sign(&key, "HS512", "JWT", &cookie.to_json())
        .ok_or("cannot sign the detached info state cookie")?;
    cookies.set_with(
        AUTH_DETACHED,
        &encoded,
        Some(realm.column_i64("user_action_lifespan")),
        crate::oidc::cookies::Scope::Internal,
    );
    Ok(rendered)
}

/// `session.tokens().decode(value, DetachedInfoStateCookie.class)`: the cookie when a realm key of the header's `kid`
/// (the active key of its algorithm without one) verifies it.
fn decode(realm: &Realm, value: &str) -> Option<StateCookie> {
    let header = value.split('.').next()?;
    let header: Value = serde_json::from_slice(&crate::crypto::b64url_decode(header)?).ok()?;
    let alg = header.get("alg")?.as_str()?;
    let key = match header.get("kid").and_then(Value::as_str) {
        Some(kid) => realm.keys.iter().find(|k| k.kid == kid)?,
        None => realm.active_key("SIG", alg)?,
    };
    let (_, payload) = jose::verify(value, key)?;
    StateCookie::from_json(&payload)
}

/// `verifyStateCheckerParameter`: the cookie whose current or rendered state is the parameter, or why not.
pub fn verify_state_checker_parameter(
    request: &Request,
    realm: &Realm,
    param: Option<&str>,
) -> Result<StateCookie, String> {
    let value = crate::oidc::identity::request_cookie(request, AUTH_DETACHED)
        .filter(|v| !v.is_empty())
        .ok_or("State checker cookie is empty")?;
    let param = param
        .filter(|p| !p.is_empty())
        .ok_or("State checker parameter is empty")?;
    let cookie = decode(realm, &value).ok_or("Failed to verify DetachedInfoStateCookie")?;
    if cookie.current_url_state.as_deref() == Some(param)
        || cookie.rendered_url_state.as_deref() == Some(param)
    {
        Ok(cookie)
    } else {
        Err(format!(
            "Failed to verify state. StateCheckerParameter: {param}, cookie current state checker: {}, Cookie rendered state checker: {}",
            cookie.current_url_state.as_deref().unwrap_or("null"),
            cookie.rendered_url_state.as_deref().unwrap_or("null")
        ))
    }
}

/// `GET /realms/{realm}/login-actions/detached-info`, or `None` for any other request.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/detached-info" || request.method != "GET" {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    if let Some(e) = crate::oidc::uri_failure(request, &realm) {
        crate::oidc::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    Some(detached_info(request, &realm))
}

fn detached_info(request: &Request, realm: &Realm) -> Response {
    let q = super::query(request);
    let mut cookies = Cookies::new(request, realm);
    let page = match verify_state_checker_parameter(request, realm, q.first(STATE_CHECKER_PARAM)) {
        Err(reason) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.services.resources.LoginActionsService",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &reason,
            });
            // `ErrorPage.error(session, null, BAD_REQUEST, EXPIRED_ACTION_TOKEN_NO_SESSION)`.
            DetachedPage::error(400, "expiredActionTokenNoSessionMessage", Vec::new())
        }
        Ok(cookie) => {
            // `processLocaleParam(null)`: the session attribute and the locale cookie.
            let mut user_requested = None;
            if realm.column_bool("internationalization_enabled")
                && let Some(l) = q.first(locale::KC_LOCALE_PARAM)
            {
                user_requested = Some(l.to_owned());
                cookies.set(cookies::LOCALE, l);
            }
            let client = cookie
                .client_uuid
                .as_deref()
                .and_then(|id| realm.any_client_by_id(&id));
            let skip_link = client.is_none_or(|c| is_system_client(realm, c));
            let message_type = cookie
                .message_type
                .as_deref()
                .and_then(message_type_of)
                .unwrap_or(MessageType::Error);
            DetachedPage {
                client,
                page: if message_type == MessageType::Error {
                    Page::Error
                } else {
                    Page::Info
                },
                message_type,
                status: if message_type == MessageType::Error {
                    Some(cookie.status.unwrap_or(400))
                } else {
                    None
                },
                message: cookie.message_key.clone().unwrap_or_default(),
                parameters: cookie.message_parameters.clone().unwrap_or_default(),
                skip_link,
                user_requested,
                attributes: Vec::new(),
                execution: None,
                no_message: false,
                header: None,
            }
        }
    };
    let mut r = resources::detached_page(realm, request, &mut cookies, &page);
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        r.headers.insert(i, ("Set-Cookie", c));
    }
    r.headers.insert(
        0,
        (
            "Cache-Control",
            super::super::browser::NO_BACK_BUTTON.to_owned(),
        ),
    );
    r
}

/// Whether `client` is `SystemClientUtil.getSystemClient(realm)`: the `account` client when it is enabled, else
/// `_system` (which it would create when missing; then it is not `client`).
fn is_system_client(realm: &Realm, client: &crate::realm::model::Client) -> bool {
    match realm.clients.iter().find(|c| c.client_id == "account") {
        Some(account) if account.enabled => account.id == client.id,
        _ => client.client_id == "_system",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_json_in_declaration_order_without_nulls() {
        let c = StateCookie {
            message_key: Some("invalidParameterMessage".into()),
            message_type: Some("ERROR".into()),
            message_parameters: Some(vec!["redirect_uri".into()]),
            status: Some(400),
            client_uuid: None,
            current_url_state: None,
            rendered_url_state: Some("st".into()),
        };
        let json = c.to_json();
        assert_eq!(
            json,
            r#"{"mky":"invalidParameterMessage","mty":"ERROR","mpar":["redirect_uri"],"stat":400,"st2":"st"}"#
        );
        let back = StateCookie::from_json(&serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back, c);
    }
}
