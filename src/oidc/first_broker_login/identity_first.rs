//! `auth-username-form` (`UsernameForm`) and `reset-credentials-choose-user` (`ResetCredentialChooseUser`) in a first
//! or post broker login flow, as the oracle answers them.
//!
//! - `auth-username-form`: a flow user that is linked to no other identity provider than the one being brokered skips
//!   the form (`hasLinkedBrokers`: a post broker login flow has no `BROKERED_CONTEXT` note, so every link counts);
//!   otherwise `login-username.ftl`, with the username hidden when the user was set before it. The action validates
//!   the username (`getUserFromForm`; the flow's user when it was set before the form, whatever is posted) and
//!   `cancel` cancels the login.
//! - `reset-credentials-choose-user`: the `EXISTING_USER_INFO` user (a first broker login that found one) or the
//!   identity cookie's user is set without a page; otherwise `login-reset-password.ftl`. The action sets the user
//!   the username or email names; a missing or disabled user clears the flow's user and succeeds.
//!
//! A flow that ends without a user is `UNKNOWN_USER` (`AuthenticationProcessor.authenticateOnly`), which [`super`]'s
//! `drive` raises.

use super::existing::{self, EXISTING_USER_INFO};
use super::{Challenge, FlowError, Run, Walked, flow_exception, mark_completed};
use crate::oidc::Params;
use crate::oidc::browser;
use crate::realm::model::Execution;
use crate::theme::login_forms::{AttributeValue, FormMessage, MessageType, Page};
use crate::users::User;

/// `AbstractUsernameFormAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH`.
const USER_SET_BEFORE: &str = "USER_SET_BEFORE_USERNAME_PASSWORD_AUTH";

/// `UsernameForm.hasLinkedBrokers`: the user is linked to a provider of the realm other than the one the flow
/// brokers (any, in a post broker login flow, whose context note is another).
async fn has_linked_brokers(run: &Run<'_>, user: &User) -> Result<bool, String> {
    let existing = (run.path != super::post_broker::PATH).then(|| run.context.alias());
    let links = crate::store::backend()
        .select(
            "federated_identity",
            &[("user_id", serde_json::json!(user.id))],
        )
        .await?;
    Ok(links.iter().any(|l| {
        let alias = l.str("identity_provider");
        super::provider(run.realm, alias).is_some() && existing.as_deref() != Some(alias)
    }))
}

/// `UsernameForm.authenticate`.
pub(super) async fn username_authenticate(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Walked, String> {
    let user = crate::stack::debug_boxed(|| existing::flow_user(run)).await?;
    if let Some(user) = &user {
        if !crate::stack::debug_boxed(|| has_linked_brokers(run, user)).await? {
            mark_completed(run.state, &e.id);
            return Ok(Walked::Successful);
        }
        run.state.set_note(USER_SET_BEFORE, "true");
    } else {
        run.state.remove_note(USER_SET_BEFORE);
    }
    let response = crate::stack::debug_boxed(|| username_page(run, e, None)).await?;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `UsernameForm.challenge`: `login-username.ftl`; `error` is the field and message of a failed post.
async fn username_page(
    run: &mut Run<'_>,
    e: &Execution,
    error: Option<(&str, &str)>,
) -> Result<crate::http1::Response, String> {
    let hidden = run.state.note(USER_SET_BEFORE) == Some("true");
    let alias = run.context.alias();
    let first = run.path != super::post_broker::PATH;
    let providers: Vec<_> = browser::login_providers(run.realm)
        .into_iter()
        .filter(|p| !first || p.alias != alias)
        .collect();
    let login_hint = run
        .tab
        .note("login_hint")
        .filter(|h| !h.is_empty())
        .map(str::to_owned);
    // `UsernameForm.challenge`: the posted form's data (the first value of each field but the password).
    let mut typed: Vec<(String, String)> = Vec::new();
    for (k, v) in crate::oidc::form(run.request) {
        if k != "password" && !typed.iter().any(|(t, _)| *t == k) {
            typed.push((k, v));
        }
    }
    Ok(crate::stack::debug_boxed(|| {
        super::form_page(run, &e.id, Page::LoginUsername, |forms| {
            if hidden {
                forms
                    .attributes
                    .push(("usernameHidden".into(), AttributeValue::Bool(true)));
                forms
                    .attributes
                    .push(("registrationDisabled".into(), AttributeValue::Bool(true)));
            } else if let Some(hint) = login_hint {
                forms.form_data.insert("username".into(), hint);
            }
            if error.is_some() {
                forms.form_data.clear();
                forms.form_data.extend(typed);
            }
            forms.identity_providers = providers;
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

/// `UsernameForm.action` (`cancel` is the caller's): `Some` page for a failed validation, `None` when the execution
/// succeeded with the form's user the flow's.
pub(super) async fn username_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let posted = Params(crate::oidc::form(run.request));
    let failed = match crate::stack::debug_boxed(|| validate_user(run, &posted)).await? {
        Ok(user) => {
            super::select_user(run, user.id)?;
            mark_completed(run.state, &e.id);
            return Ok(None);
        }
        Err(failed) => failed,
    };
    let response = crate::stack::debug_boxed(|| username_page(run, e, Some(failed))).await?;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `validateUser(context, formData)`: `getUser` (the user set before the form, else `getUserFromForm`), then
/// `enabledUser` and remember me.
async fn validate_user(
    run: &mut Run<'_>,
    posted: &Params,
) -> Result<Result<User, (&'static str, &'static str)>, String> {
    // `UsernameForm.getDefaultChallengeMessage`.
    let invalid = if run.realm.column_bool("login_with_email_allowed") {
        "invalidUsernameOrEmailMessage"
    } else {
        "invalidUsernameMessage"
    };
    let user = if run.state.note(USER_SET_BEFORE) == Some("true") {
        match crate::stack::debug_boxed(|| existing::flow_user(run)).await? {
            Some(user) => user,
            None => {
                // `testInvalidUser`.
                crate::oidc::password::dummy_hash(run.realm);
                run.event.error("user_not_found");
                return Ok(Err(("username", invalid)));
            }
        }
    } else {
        match crate::stack::debug_boxed(|| existing::lookup_user(run, posted, invalid)).await? {
            Ok(user) => user,
            Err(failed) => return Ok(Err(failed)),
        }
    };
    // `enabledUser`.
    if let Some(error) = existing::brute_force_error(run, &user) {
        run.event.user(Some(&user.id)).error(error);
        let message = if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        };
        return Ok(Err(("username", message)));
    }
    if !user.enabled {
        run.event.user(Some(&user.id)).error("user_disabled");
        return Ok(Err(("global", "accountDisabledMessage")));
    }
    let remember = run.realm.column_bool("remember_me")
        && posted
            .first("rememberMe")
            .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    if remember {
        run.event.detail("remember_me", Some("true"));
        run.state.set_note(existing::REMEMBER_ME, "true");
    } else {
        run.state.remove_note(existing::REMEMBER_ME);
    }
    Ok(Ok(user))
}

/// `ResetCredentialChooseUser.authenticate`.
pub(super) async fn choose_authenticate(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Walked, String> {
    if run.state.note(EXISTING_USER_INFO).is_some() {
        // The re-authentication after a first broker login: the existing user, the page prefilled with it.
        let user = match crate::stack::debug_boxed(|| existing::existing_user(run)).await? {
            Ok(user) => user,
            Err(failure) => return Err(failure),
        };
        super::select_user(run, user.id)?;
        let response = crate::stack::debug_boxed(|| choose_page(run, e, None)).await?;
        return Ok(Walked::Challenge(Challenge {
            execution: e.id.clone(),
            response,
        }));
    }
    // `authenticateIdentityCookie(session, realm, true)`: an SSO session skips the user choice.
    let mut cookies = crate::oidc::cookies::Cookies::new(run.request, run.realm);
    let sso = crate::stack::debug_boxed(|| {
        crate::oidc::identity::authenticate(run.request, run.realm, &mut cookies)
    })
    .await?;
    run.set_cookies.extend(cookies.into_headers());
    if let Some(sso) = sso {
        run.tab.attempted_username = Some(sso.user.username.clone());
        super::select_user(run, sso.user.id)?;
        mark_completed(run.state, &e.id);
        return Ok(Walked::Successful);
    }
    let response = crate::stack::debug_boxed(|| choose_page(run, e, None)).await?;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `createPasswordReset`: `login-reset-password.ftl`; `error` is the field and message of a failed post.
async fn choose_page(
    run: &mut Run<'_>,
    e: &Execution,
    error: Option<(&str, &str)>,
) -> Result<crate::http1::Response, String> {
    // The login hint is the attempted username.
    if let Some(hint) = run.tab.note("login_hint").filter(|h| !h.is_empty()) {
        run.tab.attempted_username = Some(hint.to_owned());
    }
    Ok(crate::stack::debug_boxed(|| {
        super::form_page(run, &e.id, Page::LoginResetPassword, |forms| {
            forms.auth.show_username = false;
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

/// `ResetCredentialChooseUser.action`: `Some` page for a missing username, `None` when the execution succeeded (with
/// the user the username names, or without one).
pub(super) async fn choose_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let posted = Params(crate::oidc::form(run.request));
    let Some(username) = posted.first("username").filter(|u| !u.is_empty()) else {
        run.event.error("username_missing");
        let response = crate::stack::debug_boxed(|| {
            choose_page(run, e, Some(("username", "missingUsernameMessage")))
        })
        .await?;
        return Ok(Some(Challenge {
            execution: e.id.clone(),
            response,
        }));
    };
    let username = username.trim().to_owned();
    // `getUserByUsername`, then `getUserByEmail`; a `ModelDuplicateException` is not caught.
    let mut user =
        match crate::stack::debug_boxed(|| crate::users::lookup_username(&run.realm.id, &username))
            .await
        {
            Ok(user) => user,
            Err(crate::users::UserError::Duplicate(d)) => {
                return Err(super::plain_exception(&d.to_string()));
            }
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
    if user.is_none() && run.realm.column_bool("login_with_email_allowed") && username.contains('@')
    {
        user = match crate::stack::debug_boxed(|| {
            crate::users::lookup_email(&run.realm.id, &username)
        })
        .await
        {
            Ok(Ok(u)) => u,
            Ok(Err(())) => {
                return Err(super::plain_exception(&format!(
                    "org.keycloak.models.ModelDuplicateException: Multiple users are using the email {username}"
                )));
            }
            Err(crate::users::UserError::Duplicate(d)) => {
                return Err(super::plain_exception(&d.to_string()));
            }
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
    }
    run.tab.attempted_username = Some(username.clone());
    let selected = run.state.user_id.is_some();
    match user {
        None => {
            run.event.send_copy(|c| {
                c.detail("username", Some(&username));
                c.error("user_not_found");
            });
            no_user(selected)?;
        }
        Some(u) if !u.enabled => {
            run.event.send_copy(|c| {
                c.detail("username", Some(&username)).user(Some(&u.id));
                c.error("user_disabled");
            });
            no_user(selected)?;
        }
        Some(u) => super::select_user(run, u.id)?,
    }
    mark_completed(run.state, &e.id);
    Ok(None)
}

/// A username that names no usable user: the execution succeeds without one, but a user the flow selected already is
/// not cleared, and the flow ends here as one that named nobody.
fn no_user(selected: bool) -> Result<(), String> {
    if selected {
        return Err(flow_exception(FlowError::UnknownUser, ""));
    }
    Ok(())
}
