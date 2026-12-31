//! `auth-password-form` (`PasswordForm`) in the first broker login flow: the password-only
//! re-authentication of the user an earlier execution set (`idp-auto-link`), as
//! `BrokerRunOnServerUtil.configureBrokerFlowToReAuthenticationWithPasswordForm` builds it.
//!
//! - `authenticate`: `login-password.ftl` (`createLoginPassword`) for the flow's user, the passkeys conditional UI
//!   when the user has a passkey; no user is `UNKNOWN_USER` (`requiresUser`).
//! - `action`: `cancel` cancels the login; otherwise `validatePassword` without clearing the user: an empty or wrong
//!   password answers the page with `invalidPasswordMessage` on the password field, a brute-force lock its message
//!   on the username field; a valid one succeeds.

use super::existing::{self, PASSWORD_VALIDATED};
use super::{Challenge, Run, Walked, mark_completed};
use crate::http1::Response;
use crate::oidc::Params;
use crate::realm::model::Execution;
use crate::theme::login_forms::{FormMessage, MessageType, Page};
use crate::users::User;

/// `PasswordForm.getDefaultChallengeMessage`.
const INVALID_PASSWORD: &str = "invalidPasswordMessage";

/// `DefaultAuthenticationFlow.processSingleFlowExecutionModel` for an authenticator that `requiresUser`: the flow's
/// user, `UNKNOWN_USER` without one.
async fn user(run: &Run<'_>) -> Result<User, String> {
    crate::stack::debug_boxed(|| existing::flow_user(run))
        .await?
        .ok_or_else(|| "AuthenticationFlowException: UNKNOWN_USER".to_owned())
}

/// `PasswordForm.authenticate`.
pub(super) async fn authenticate(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let user = crate::stack::debug_boxed(|| user(run)).await?;
    if !user.credentials.iter().any(|c| c.kind == "password") && !existing::passkeys_enabled(run) {
        // `configuredFor` false and the factory allows no setup: `CREDENTIAL_SETUP_REQUIRED`.
        return Err(super::flow_exception(
            super::FlowError::CredentialSetupRequired,
            "",
        ));
    }
    let response = crate::stack::debug_boxed(|| page(run, e, &user, None)).await?;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `login-password.ftl` for the flow's user (`form_page` shows its username); `error` is the field and message of a
/// failed post.
///
/// `auth-username-password-form` (`UsernamePasswordForm`) with the user already set is this form on `login.ftl` with
/// `usernameHidden` and `registrationDisabled`.
async fn page(
    run: &mut Run<'_>,
    e: &Execution,
    user: &User,
    error: Option<(&str, &str)>,
) -> Result<Response, String> {
    // `isConditionalPasskeysEnabled(context.getUser())`.
    let passkeys = crate::stack::debug_boxed(|| existing::conditional_ui(run, Some(user))).await?;
    let login = e.authenticator.as_deref() == Some("auth-username-password-form");
    let providers = if login {
        // `IdentityProviderBean.getExistingIDP`: the provider the user came with is left out.
        let alias = run.context.alias();
        crate::oidc::browser::login_providers(run.realm)
            .into_iter()
            .filter(|p| p.alias != alias)
            .collect()
    } else {
        Vec::new()
    };
    let username = user.username.clone();
    Ok(crate::stack::debug_boxed(|| {
        super::form_page(
            run,
            &e.id,
            if login {
                Page::Login
            } else {
                Page::LoginPassword
            },
            |forms| {
                if login {
                    forms.attributes.push((
                        "usernameHidden".into(),
                        crate::theme::login_forms::AttributeValue::Bool(true),
                    ));
                    forms.attributes.push((
                        "registrationDisabled".into(),
                        crate::theme::login_forms::AttributeValue::Bool(true),
                    ));
                    forms.auth.show_username = true;
                    forms.auth.attempted_username = Some(username);
                    forms.identity_providers = providers;
                }
                forms.attributes.extend(passkeys);
                if let Some((field, message)) = error {
                    forms.messages = vec![FormMessage {
                        field: Some(field.to_owned()),
                        message: message.to_owned(),
                        parameters: Vec::new(),
                    }];
                    forms.message_type = MessageType::Error;
                }
            },
        )
    })
    .await)
}

/// `UsernamePasswordForm.action` with `PasswordForm.validateForm` (`validatePassword(context, user, formData,
/// false)`): `Some` page for a failed validation; otherwise the execution succeeded. The caller handles `cancel`.
pub(super) async fn action(run: &mut Run<'_>, e: &Execution) -> Result<Option<Challenge>, String> {
    if e.authenticator.as_deref() == Some("auth-username-password-form")
        && crate::stack::debug_boxed(|| existing::flow_user(run))
            .await?
            .is_none()
    {
        return crate::stack::debug_boxed(|| action_without_user(run, e)).await;
    }
    let user = crate::stack::debug_boxed(|| user(run)).await?;
    let posted = Params(crate::oidc::form(run.request));
    let failed = match crate::stack::debug_boxed(|| validate(run, &user, &posted)).await? {
        None => {
            mark_completed(run.state, &e.id);
            return Ok(None);
        }
        Some(failed) => failed,
    };
    let response = crate::stack::debug_boxed(|| page(run, e, &user, Some(failed))).await?;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `AbstractUsernameFormAuthenticator.validatePassword`: `None` when the password is valid, else the field and
/// message of the challenge.
async fn validate(
    run: &mut Run<'_>,
    user: &User,
    posted: &Params,
) -> Result<Option<(&'static str, &'static str)>, String> {
    let realm = run.realm;
    let pass = posted.first("password").unwrap_or_default();
    if pass.is_empty() {
        // `badPasswordHandler` of an empty password: `forceChallenge`, no failure counted.
        run.event
            .user(Some(&user.id))
            .error("invalid_user_credentials");
        return Ok(Some(("password", INVALID_PASSWORD)));
    }
    if let Some(error) = existing::brute_force_error(run, user) {
        // `isDisabledByBruteForce`.
        run.event.user(Some(&user.id)).error(error);
        let message = if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        };
        return Ok(Some(("username", message)));
    }
    let (valid, rehash) = crate::stack::debug_boxed(|| {
        crate::oidc::password::validate_password(realm, user, Some(pass))
    })
    .await?;
    if !valid {
        // `badPasswordHandler`: `failureChallenge(INVALID_CREDENTIALS)`, whose `logFailure` counts it.
        run.event
            .user(Some(&user.id))
            .error("invalid_user_credentials");
        crate::stack::debug_boxed(|| existing::log_failure(run, &user.id)).await?;
        return Ok(Some(("password", INVALID_PASSWORD)));
    }
    if let Some(w) = rehash {
        crate::store::backend().execute(&[w]).await?;
    }
    run.state.set_note(PASSWORD_VALIDATED, "true");
    Ok(None)
}

/// `UsernamePasswordForm.authenticate` with no user in the flow: `login.ftl` with the username field, the realm's
/// registration link, the brokers but the one being brokered (the first broker login's `getExistingIDP`).
pub(super) async fn authenticate_without_user(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Walked, String> {
    run.state.remove_note(USER_SET_BEFORE);
    let response = crate::stack::debug_boxed(|| page_without_user(run, e, None)).await?;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `USER_SET_BEFORE_USERNAME_PASSWORD_AUTH`.
const USER_SET_BEFORE: &str = "USER_SET_BEFORE_USERNAME_PASSWORD_AUTH";

async fn page_without_user(
    run: &mut Run<'_>,
    e: &Execution,
    error: Option<(&str, &str)>,
) -> Result<Response, String> {
    let passkeys = crate::stack::debug_boxed(|| existing::conditional_ui(run, None)).await?;
    let alias = run.context.alias();
    let first = run.path != super::post_broker::PATH;
    let providers: Vec<_> = crate::oidc::browser::login_providers(run.realm)
        .into_iter()
        .filter(|p| !first || p.alias != alias)
        .collect();
    let mut typed: Vec<(String, String)> = Vec::new();
    for (k, v) in crate::oidc::form(run.request) {
        if k != "password" && !typed.iter().any(|(t, _)| *t == k) {
            typed.push((k, v));
        }
    }
    Ok(crate::stack::debug_boxed(|| {
        super::form_page(run, &e.id, Page::Login, |forms| {
            forms.attributes.extend(passkeys);
            forms.identity_providers = providers;
            if error.is_some() {
                forms.form_data.extend(typed);
            }
            if let Some((field, message)) = error {
                forms.messages = vec![FormMessage {
                    field: Some(field.to_owned()),
                    message: message.to_owned(),
                    parameters: Vec::new(),
                }];
                forms.message_type = MessageType::Error;
            }
        })
    })
    .await)
}

/// `UsernamePasswordForm.action` with no user in the flow (`validateUserAndPassword`): `Some` page for a failed
/// validation; otherwise the form's user is the flow's and the execution succeeded. The caller handles `cancel`.
async fn action_without_user(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let posted = Params(crate::oidc::form(run.request));
    let (field, message) =
        match crate::stack::debug_boxed(|| existing::validate(run, &posted)).await? {
            Ok(user) => {
                run.state.user_id = Some(user.id);
                mark_completed(run.state, &e.id);
                return Ok(None);
            }
            Err(failed) => failed,
        };
    run.challenge_once = field == "global" && message.ends_with("ExistsMessage");
    let response =
        crate::stack::debug_boxed(|| page_without_user(run, e, Some((field, message)))).await?;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}
