//! `POST /admin/realms/{realm}/testSMTPConnection`: `RealmAdminResource.testSMTPConnection`, the JSON
//! variant and the deprecated form variant (`config` = the settings as JSON), sending the test mail to the calling
//! admin through the SMTP sender.
//!
//! The mail is `FreeMarkerEmailTemplateProvider.sendSmtpTestEmail` ([`crate::email::templates::smtp_test`]):
//! subject `emailTestSubject`, the text part `text/email-test.ftl` and the HTML part `html/email-test.ftl` of the
//! target realm's email theme, in the calling admin's locale as `session.getContext().resolveLocale(user)` resolves it
//! there, with the realm's localization overrides.

use super::auth::AdminAuth;
use crate::json::{self, BindError, Json, Shape};
use super::{FORBIDDEN, SERVER_ERROR, error, error_message_in, no_content_with};
use crate::email::{RealmContext, SmtpConfig};
use crate::http1::{Request, Response};
use crate::realm::Realm;

/// `ComponentRepresentation.SECRET_VALUE`.
const SECRET_VALUE: &str = "**********";

static STRING_MAP: Shape = Shape::Map(&Shape::Str);

fn is_form(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

/// The settings map; `Ok(None)` for a `null` body.
fn settings(body: &[u8]) -> Result<Option<SmtpConfig>, Response> {
    match json::bind_shape(body, STRING_MAP, "HashMap") {
        Ok(Json::Object(members)) => {
            let mut config = SmtpConfig::default();
            for (k, v) in members {
                let v = match v {
                    Json::String(s) | Json::Number(s) => Some(s),
                    Json::Bool(b) => Some(b.to_string()),
                    _ => None,
                };
                config.0.insert(k, v);
            }
            Ok(Some(config))
        }
        Ok(_) | Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

/// `reuseConfiguredAuthenticationForSmtp`: the same authenticator, host, port and user as the stored configuration.
fn reuse_stored(settings: &SmtpConfig, stored: &SmtpConfig, kind: &str) -> bool {
    let truthy = |v: Option<&str>| v.is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let stored_or = |key: &str, default: &str| -> Option<String> {
        match stored.0.get(key) {
            Some(v) => v.clone(),
            None => Some(default.to_owned()),
        }
    };
    truthy(settings.get("auth"))
        && truthy(stored.get("auth"))
        && settings
            .get("authType")
            .unwrap_or("BASIC")
            .eq_ignore_ascii_case(kind)
        && stored_or("authType", "BASIC").is_some_and(|t| t.eq_ignore_ascii_case(kind))
        && Some(settings.get("host").unwrap_or("").to_owned()) == stored_or("host", "")
        && Some(settings.get("port").unwrap_or("25").to_owned()) == stored_or("port", "25")
        && Some(settings.get("user").unwrap_or("").to_owned()) == stored_or("user", "")
}

pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, super::NOT_FOUND);
    }
    if request.method != "POST" {
        return error(Some(target), 405, super::METHOD_NOT_ALLOWED);
    }
    // RESTEasy's form reader for the `@FormParam` variant.
    if let Some(refused) = crate::oidc::form_refused(request, target) {
        return refused;
    }
    let parsed = if is_form(request) {
        // `readValue(config, Map<String, String>)` outside the method's try: a missing or unreadable `config` fails
        // the request.
        let form = crate::oidc::form(request);
        let Some((_, config)) = form.iter().find(|(k, _)| k == "config") else {
            // No record on the oracle either (probed, wave 119).
            return error(None, 500, SERVER_ERROR);
        };
        match settings(config.as_bytes()) {
            Ok(s) => s,
            // `readValue(config, Map)` of the form field: any parse failure maps to `unknown_error` (oracle, wave 119).
            Err(_) => return BindError::Mapping.response("HashMap"),
        }
    } else {
        match settings(&request.body) {
            Ok(s) => s,
            Err(r) => return r,
        }
    };
    // `auth.realm().requireManageRealm()`.
    if !auth.can_manage_realm(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    let failed = || error_message_in(Some(target), 500, "Failed to send email");
    let Some(email) = auth.user.email.clone() else {
        // `ErrorResponse.error("Logged in user does not have an e-mail.", INTERNAL_SERVER_ERROR)`, whose cause is null.
        log_failure(
            "null: org.keycloak.services.ErrorResponseException: HTTP 500 Internal Server Error",
        );
        return failed();
    };
    // A `null` map throws on `settings.get` inside the try.
    let Some(mut settings) = parsed else {
        log_failure(
            "null: java.lang.NullPointerException: Cannot invoke \"java.util.Map.get(Object)\" because \"settings\" is null",
        );
        return failed();
    };
    let stored = SmtpConfig::from_pairs(target.rows.smtp.iter().map(|(k, v)| (k, v)));
    if settings.get("password") == Some(SECRET_VALUE) && reuse_stored(&settings, &stored, "BASIC") {
        settings.0.insert(
            "password".into(),
            stored.0.get("password").cloned().flatten(),
        );
    }
    if settings.get("authTokenClientSecret") == Some(SECRET_VALUE)
        && reuse_stored(&settings, &stored, "TOKEN")
    {
        settings.0.insert(
            "authTokenClientSecret".into(),
            stored.0.get("authTokenClientSecret").cloned().flatten(),
        );
    }
    let realm = RealmContext {
        id: &target.id,
        name: &target.name,
    };
    // `session.getProvider(EmailTemplateProvider.class).setRealm(realm).setUser(user).sendSmtpTestEmail(...)`, inside
    // the same try: a template failure is logged and answered as a send failure.
    let view = match crate::email::templates::realm_view(target).await {
        Ok(v) => v,
        Err(e) => {
            log_failure(&e);
            return failed();
        }
    };
    let locale = crate::email::templates::Locale::for_language_tag(
        &super::console::resolve_locale(target, &auth.user, request),
    );
    let mail = match crate::email::templates::smtp_test(
        view,
        crate::email::templates::EmailUser::of(&auth.user),
        locale,
    ) {
        Ok(m) => m,
        Err(f) => {
            // `EmailException("Failed to template email", cause)`: the cause, then the exception.
            log_failure(&format!(
                "{}: org.keycloak.email.EmailException: {}",
                f.cause, f.message
            ));
            return failed();
        }
    };
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &settings,
            &realm,
            &email,
            &mail.subject,
            Some(&mail.text),
            Some(&mail.html),
        )
    });
    match sent {
        // A form request's answer carries the HTML security headers (`DefaultSecurityHeadersProvider.isHtml`).
        Ok(()) => no_content_with(request, Some(target), true),
        Err(failure) => {
            log_failure(&send_failure_detail(&failure));
            failed()
        }
    }
}

/// The detail of [`log_failure`] for a sender failure: `e.getCause()` (or `null`), then `e` with its `Caused by:`
/// lines. `e` is the `EmailException`, or a runtime exception escaping the provider as it is.
fn send_failure_detail(failure: &crate::email::Failure) -> String {
    let exception = match &failure.error {
        crate::email::Error::Email(m) => format!("org.keycloak.email.EmailException: {m}"),
        crate::email::Error::Unexpected(m) => m.clone(),
    };
    match &failure.cause {
        Some(cause) => format!(
            "{}: {exception}\nCaused by: {}",
            cause.first().map_or("null", String::as_str),
            crate::email::chain_text(cause)
        ),
        None => format!("null: {exception}"),
    }
}

/// `logger.errorf(e, "Failed to send email \n %s", e.getCause())` of `RealmAdminResource`: `detail` is the cause and,
/// for a null one, `null` followed by the exception.
fn log_failure(detail: &str) {
    super::log_error_in(
        super::REALM_ADMIN_RESOURCE,
        &format!("Failed to send email \n {detail}"),
    );
}
