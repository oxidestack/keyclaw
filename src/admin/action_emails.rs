//! `UserResource.executeActionsEmail`, `sendVerifyEmail` and `resetPasswordEmail`: the parameter checks
//! of `verifySendEmailParams`, the action token in a `login-actions/action-token` link, the mail built by
//! `FreeMarkerEmailTemplateProvider` ([`crate::email::templates`]) and sent over the realm's `smtpServer`, and the
//! `ACTION` admin event. Accepting the emailed link is the browser side.

use serde_json::{Value, json};

use super::{REQUIRED_ACTION_IDS, event, relative_path, server_error};
use crate::admin::auth::AdminAuth;
use crate::admin::events::Operation;
use crate::json::{self, BindError, Shape};
use crate::admin::users::int_param;
use crate::admin::{NOT_FOUND, error, error_message_in};
use crate::email::templates::{
    Attribute, EmailTemplate, EmailTemplates, EmailUser, Locale, TemplateFailure,
};
use crate::email::{RealmContext, SmtpConfig};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::path_segment;
use crate::store::Write;
use crate::users::User;

/// `Constants.ACCOUNT_MANAGEMENT_CLIENT_ID`.
const ACCOUNT: &str = "account";

/// `SystemClientUtil.SYSTEM_CLIENT_ID`.
const SYSTEM_CLIENT: &str = "_system";

/// `RealmAdapter.getActionTokenGeneratedByAdminLifespan` default: 12 hours.
const DEFAULT_ADMIN_LIFESPAN: i64 = 12 * 60 * 60;

/// What `verifySendEmailParams` hands back, plus the `_system` client `getSystemClient` creates on the way.
struct SendEmailParams {
    redirect_uri: Option<String>,
    client_id: String,
    lifespan: i32,
    created: Vec<Write>,
}

/// The mail an endpoint sends.
enum Mail {
    ExecuteActions(Vec<String>),
    VerifyEmail,
}

/// `PUT users/{id}/execute-actions-email`.
pub(super) async fn execute_actions_email(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    static STRINGS: Shape = Shape::Str;
    let actions = match json::bind_shape(&request.body, Shape::List(&STRINGS), "ArrayList") {
        Ok(json::Json::Array(items)) => Some(items),
        Ok(_) => Some(Vec::new()),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    send(request, auth, target, user, Some(actions)).await
}

/// `PUT users/{id}/reset-password-email`: `executeActionsEmail(redirectUri, clientId, null, [UPDATE_PASSWORD])`.
pub(super) async fn reset_password_email(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let actions = vec![json::Json::String("UPDATE_PASSWORD".to_owned())];
    send(request, auth, target, user, Some(Some(actions))).await
}

/// `PUT users/{id}/send-verify-email`.
pub(super) async fn send_verify_email(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    send(request, auth, target, user, None).await
}

/// The shared body: `actions` is `Some` for execute-actions (itself `None` for a null list), `None` for verify-email.
async fn send(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    actions: Option<Option<Vec<json::Json>>>,
) -> Response {
    let reset = request.path().ends_with("/reset-password-email");
    let redirect_uri = crate::admin::realms::query_param(request, "redirect_uri");
    let client_id = crate::admin::realms::query_param(request, "client_id");
    // `@QueryParam("lifespan") Integer` (reset-password-email has none): a conversion failure is a 404.
    let lifespan = if reset {
        None
    } else {
        match int_param(request, "lifespan") {
            Ok(l) => l,
            Err(()) => return error(Some(target), 404, NOT_FOUND),
        }
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    let params = match verify_params(request, target, user, redirect_uri, client_id, lifespan) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mail = match actions {
        Some(list) => {
            let list = list.unwrap_or_default();
            // `RequiredActionsValidator.validRequiredActions`: each a registered `RequiredActionProvider` id.
            let names: Vec<Option<String>> = list
                .iter()
                .map(|a| match a {
                    json::Json::String(s) => Some(s.clone()),
                    json::Json::Number(n) => Some(n.clone()),
                    json::Json::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect();
            if names.iter().any(|n| {
                !n.as_deref()
                    .is_some_and(|n| REQUIRED_ACTION_IDS.contains(&n))
            }) {
                return error_message_in(Some(target), 400, "Provided invalid required actions");
            }
            Mail::ExecuteActions(names.into_iter().flatten().collect())
        }
        None => Mail::VerifyEmail,
    };
    let email = user.email.as_deref().unwrap_or_default();
    // `int expiration = Time.currentTime() + result.lifespan`.
    let expiration = i64::from((crate::clock::current_time() as i32).wrapping_add(params.lifespan));
    let issuer = crate::hostname::realm_issuer(request, target);
    let token = match &mail {
        Mail::ExecuteActions(actions) => crate::action_token::ExecuteActions {
            user_id: &user.id,
            email: Some(email),
            expiration,
            required_actions: actions,
            redirect_uri: params.redirect_uri.as_deref(),
            client_id: &params.client_id,
        }
        .serialize(target, &issuer),
        Mail::VerifyEmail => crate::action_token::VerifyEmail {
            user_id: &user.id,
            email: Some(email),
            expiration,
            redirect_uri: params.redirect_uri.as_deref(),
            client_id: &params.client_id,
        }
        .serialize(target, &issuer),
    };
    let token = match token {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    // `LoginActionsService.actionTokenProcessor(uri).queryParam("key", token).build(realm)`.
    let link = format!(
        "{}/realms/{}/login-actions/action-token?key={token}",
        crate::hostname::frontend(request, Some(target)),
        path_segment(&target.name)
    );
    // `TimeUnit.SECONDS.toMinutes(lifespan)`.
    let minutes = i64::from(params.lifespan / 60);

    // `catch (EmailException e)`: `message` is `e.getMessage()`, `detail` the logged exception.
    let failed = |message: &str, detail: &str| match &mail {
        Mail::ExecuteActions(_) => {
            crate::admin::log_error_in(
                "org.keycloak.services",
                &format!("KC-SERVICES0088: Failed to send execute actions email: {detail}"),
            );
            error_message_in(
                Some(target),
                500,
                &format!("Failed to send execute actions email: {message}"),
            )
        }
        Mail::VerifyEmail => {
            crate::admin::log_error_in(
                "org.keycloak.services",
                &format!("KC-SERVICES0029: Failed to send email: {detail}"),
            );
            error_message_in(Some(target), 500, "Failed to send verify email")
        }
    };
    let view = match crate::email::templates::realm_view(target).await {
        Ok(v) => v,
        Err(e) => return server_error(&e),
    };
    let locale = Locale::for_language_tag(&match &mail {
        // `IGNORE_ACCEPT_LANGUAGE_HEADER`: the user's locale, the locale cookie, else the realm default.
        Mail::ExecuteActions(_) => {
            let without = Request {
                method: request.method.clone(),
                target: request.target.clone(),
                headers: request
                    .headers
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("Accept-Language"))
                    .cloned()
                    .collect(),
                body: Vec::new(),
                peer: request.peer,
                forwarded_for: request.forwarded_for.clone(),
            };
            crate::admin::console::resolve_locale(target, user, &without)
        }
        Mail::VerifyEmail => crate::admin::console::resolve_locale(target, user, request),
    });
    let mut templates = EmailTemplates::new(view, EmailUser::of(user), locale);
    let rendered: Result<EmailTemplate, TemplateFailure> = match &mail {
        Mail::ExecuteActions(actions) => templates
            .set_attribute("requiredActions", Attribute::Strings(actions.clone()))
            .execute_actions(&link, minutes),
        Mail::VerifyEmail => templates.verify_email(&link, minutes),
    };
    let rendered = match rendered {
        Ok(m) => m,
        Err(f) => {
            return failed(
                &f.message,
                &format!(
                    "org.keycloak.email.EmailException: {}: {}",
                    f.message, f.cause
                ),
            );
        }
    };
    let config = SmtpConfig::from_pairs(target.rows.smtp.iter().map(|(k, v)| (k, v)));
    let realm = RealmContext {
        id: &target.id,
        name: &target.name,
    };
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &config,
            &realm,
            email,
            &rendered.subject,
            Some(&rendered.text),
            Some(&rendered.html),
        )
    });
    match sent {
        Ok(()) => {}
        Err(crate::email::Failure {
            error: crate::email::Error::Email(m),
            cause,
        }) => {
            // The `EmailException` and its `Caused by:` chain (the exception the provider wrapped).
            let mut detail = format!("org.keycloak.email.EmailException: {m}");
            if let Some(cause) = cause {
                detail = format!("{detail}\nCaused by: {}", crate::email::chain_text(&cause));
            }
            return failed(&m, &detail);
        }
        Err(crate::email::Failure {
            error: crate::email::Error::Unexpected(m),
            ..
        }) => return server_error(&m),
    }
    let ev = event(
        request,
        auth,
        target,
        "USER",
        Operation::Action,
        &relative_path(request, target),
    );
    if let Err(r) = crate::admin::clients::commit(target, params.created, Some(&ev)).await {
        return r;
    }
    crate::admin::no_content(request, Some(target))
}

/// `verifySendEmailParams(redirectUri, clientId, lifespan)`.
fn verify_params(
    request: &Request,
    target: &Realm,
    user: &User,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    lifespan: Option<i64>,
) -> Result<SendEmailParams, Response> {
    let bad = |m: &str| error_message_in(Some(target), 400, m);
    if user.email.is_none() {
        return Err(bad("User email missing"));
    }
    if !user.enabled {
        return Err(bad("User is disabled"));
    }
    if redirect_uri.is_some() && client_id.is_none() {
        return Err(bad("Client id missing"));
    }
    let mut created = Vec::new();
    let client = match client_id.as_deref() {
        Some(id) => target
            .client_by_client_id(id)
            .map(|c| (c.client_id.clone(), c.enabled, Some(c))),
        None => Some(system_client(target, &mut created)),
    };
    let Some((client_id, enabled, model)) = client else {
        return Err(bad("Client doesn't exist"));
    };
    if !enabled {
        return Err(bad("Client is not enabled"));
    }
    let redirect_uri = match redirect_uri {
        None => None,
        Some(r) => {
            // A created `_system` client has no redirect URIs.
            let verified =
                model.and_then(|c| crate::admin::redirect_uri::verify(request, target, c, &r));
            match verified {
                Some(v) => Some(v),
                None => return Err(bad("Invalid redirect uri.")),
            }
        }
    };
    let lifespan = match lifespan {
        Some(l) => l as i32,
        None => target
            .attribute("actionTokenGeneratedByAdminLifespan")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_ADMIN_LIFESPAN) as i32,
    };
    Ok(SendEmailParams {
        redirect_uri,
        client_id,
        lifespan,
        created,
    })
}

/// `SystemClientUtil.getSystemClient(realm)`: an enabled `account` client, else `_system`, created (`addClient`,
/// `setName`) when the realm has none.
fn system_client<'a>(
    target: &'a Realm,
    created: &mut Vec<Write>,
) -> (String, bool, Option<&'a crate::realm::model::Client>) {
    if let Some(c) = target.client_by_client_id(ACCOUNT).filter(|c| c.enabled) {
        return (c.client_id.clone(), true, Some(c));
    }
    if let Some(c) = target.client_by_client_id(SYSTEM_CLIENT) {
        return (c.client_id.clone(), c.enabled, Some(c));
    }
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.models.utils.SystemClientUtil",
        logger_class: "org.jboss.logging.Logger",
        thread_id: 0,
        thread: &crate::realm::import::log_thread(),
        message: &format!(
            "Client '{ACCOUNT}' not available. Creating system client '{SYSTEM_CLIENT}' for system operations"
        ),
    });
    created.push(Write::Insert {
        table: "client",
        values: system_client_row(&target.id),
    });
    (SYSTEM_CLIENT.to_owned(), true, None)
}

/// `JpaRealmProvider.addClient(realm, null, "_system")` then `setName("_system")`: the bare `ClientEntity`.
fn system_client_row(realm_id: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("id", json!(crate::crypto::uuid_v4())),
        ("enabled", json!(true)),
        ("full_scope_allowed", json!(false)),
        ("client_id", json!(SYSTEM_CLIENT)),
        ("not_before", json!(0)),
        ("public_client", json!(false)),
        ("secret", Value::Null),
        ("base_url", Value::Null),
        ("bearer_only", json!(false)),
        ("management_url", Value::Null),
        ("surrogate_auth_required", json!(false)),
        ("realm_id", json!(realm_id)),
        ("protocol", Value::Null),
        ("node_rereg_timeout", json!(0)),
        ("frontchannel_logout", json!(false)),
        ("consent_required", json!(false)),
        ("name", json!(SYSTEM_CLIENT)),
        ("service_accounts_enabled", json!(false)),
        ("client_authenticator_type", Value::Null),
        ("root_url", Value::Null),
        ("description", Value::Null),
        ("registration_token", Value::Null),
        ("standard_flow_enabled", json!(true)),
        ("implicit_flow_enabled", json!(false)),
        ("direct_access_grants_enabled", json!(false)),
        ("always_display_in_console", json!(false)),
    ]
}
