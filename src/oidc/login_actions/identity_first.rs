//! The identity-first forms of the browser flow: `auth-username-form` (`UsernameForm.action`:
//! `validateUser`, `login-username.ftl`) and `auth-password-form` (`PasswordForm.action`: `validatePassword` of the
//! flow's user, `login-password.ftl`) as separate steps. A form that validates ends its execution and the flow goes on
//! with the user ([`super::continue_flow`]); one that does not renders its page again with the error.

use std::collections::BTreeMap;

use super::{required_actions, save};
use crate::admin::attack_detection;
use crate::http1::{Request, Response};
use crate::oidc::auth_session::{AuthSession, RootSession};
use crate::oidc::browser::{self, Form, FormState, Headers};
use crate::oidc::cookies::Cookies;
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::{Params, password};
use crate::realm::Realm;
use crate::realm::model::{Client, Execution};
use crate::store;
use crate::users::{Duplicate, User, UserError};

/// A form's failed validation: the field of the error (`None`: the page's global message) and the message key.
type Failure = (Option<&'static str>, &'static str);

/// Why `UsernameForm.action` did not validate a user.
enum Rejected {
    /// The username form again, with the error.
    Form(Failure),
    /// `setDuplicateUserChallenge` (a `ModelDuplicateException` from `getUser`): the global message key
    /// on `createLoginUsernamePassword`, the username/password page (`login.ftl`), not the username form.
    Duplicate(&'static str),
    /// `failureChallenge`'s `logFailure` looked the attempted username up again and its `ModelDuplicateException`
    /// escaped: `handleBrowserException`'s 400 page.
    Thrown(String),
    /// The form names another user than the flow's (`USER_CONFLICT`): `handleBrowserException`'s generic answer.
    Conflict,
}

impl From<Failure> for Rejected {
    fn from(failure: Failure) -> Self {
        Rejected::Form(failure)
    }
}

/// `UsernameForm.action`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn username_form(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    flow: &[Execution],
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    match crate::stack::debug_boxed(|| {
        validate_user(request, realm, &root.id, &mut tab, posted, event)
    })
    .await?
    {
        Ok(user) => {
            let mut state = required_actions::state(&root.id, &tab.tab_id);
            state.user_id = Some(user.id.clone());
            required_actions::put_state(&root.id, &tab.tab_id, state);
            let mut executions = super::script_authenticator::scripts_done(&root.id, &tab.tab_id);
            executions.extend(super::completed_executions(&root.id, &tab.tab_id));
            executions.extend(tab.execution.iter().cloned());
            executions.dedup();
            Box::pin(super::continue_flow(
                request, realm, client, root, tab, flow, user, "", posted, executions, cookies,
                headers, event,
            ))
            .await
        }
        Err(rejected) => {
            let (form, field, message) = match rejected {
                Rejected::Form((field, message)) => (Form::Username, field, message),
                Rejected::Duplicate(message) => (Form::UsernamePassword, None, message),
                Rejected::Conflict => {
                    headers.cookies(cookies);
                    let response = crate::stack::debug_boxed(|| {
                        browser::unknown_user_page(
                            request, realm, client, &root.id, &tab, headers, true, event,
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    return Ok(response);
                }
                Rejected::Thrown(exception) => {
                    headers.cookies(cookies);
                    let response = crate::stack::debug_boxed(|| {
                        browser::thrown_page(
                            request, realm, client, &root.id, &tab, headers, true, event,
                            &exception,
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    return Ok(response);
                }
            };
            // `UsernameForm.challenge`: the posted form's data.
            let form_data: BTreeMap<String, String> = posted
                .0
                .iter()
                .filter(|(k, _)| k != "password")
                .fold(BTreeMap::new(), |mut m, (k, v)| {
                    m.entry(k.clone()).or_insert_with(|| v.clone());
                    m
                });
            let state = FormState {
                error: Some((field.unwrap_or("global").to_owned(), message.to_owned())),
                form_data,
                replace_history: true,
                ..FormState::default()
            };
            headers.cookies(cookies);
            let response = crate::stack::debug_boxed(|| {
                browser::form_page(
                    request, realm, client, &root.id, &mut tab, form, state, headers,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
    }
}

/// `PasswordForm.action`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn password_form(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    flow: &[Execution],
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    let user = match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let Some(user) = user else {
        return Err("the password form's tab has no authenticated user".into());
    };
    match crate::stack::debug_boxed(|| {
        validate_password(request, realm, &root.id, &tab, &user, posted, event)
    })
    .await?
    {
        None => {
            let mut executions = super::script_authenticator::scripts_done(&root.id, &tab.tab_id);
            executions.extend(super::completed_executions(&root.id, &tab.tab_id));
            executions.extend(tab.execution.iter().cloned());
            executions.dedup();
            Box::pin(super::continue_flow(
                request, realm, client, root, tab, flow, user, "password", posted, executions,
                cookies, headers, event,
            ))
            .await
        }
        Some((field, message)) => {
            let state = FormState {
                error: Some((field.unwrap_or("global").to_owned(), message.to_owned())),
                replace_history: true,
                ..FormState::default()
            };
            headers.cookies(cookies);
            let response = crate::stack::debug_boxed(|| {
                browser::form_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    &mut tab,
                    Form::Password,
                    state,
                    headers,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
    }
}

/// `AbstractUsernameFormAuthenticator.validateUser`: `getUser` (the username or email of the form), `enabledUser`
/// (brute force, then disabled), then remember me.
async fn validate_user(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    tab: &mut AuthSession,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Result<User, Rejected>, String> {
    // `UsernameForm.getDefaultChallengeMessage`.
    let invalid = if realm.column_bool("login_with_email_allowed") {
        "invalidUsernameOrEmailMessage"
    } else {
        "invalidUsernameMessage"
    };
    // `getUser`: the user set before this form (a re-authentication of a user with a linked identity provider).
    if let Some(id) = browser::user_set_before_password_form(root_id, &tab.tab_id) {
        let Some(mut user) =
            crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, &id)).await?
        else {
            // `testInvalidUser`.
            password::dummy_hash(realm);
            event.error("user_not_found");
            return Ok(Err((Some("username"), invalid).into()));
        };
        if crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, &user)).await? {
            user.enabled = false;
        }
        return Ok(enabled_user(realm, root_id, tab, user, posted, event).map_err(Rejected::from));
    }
    let username = posted.first("username").unwrap_or_default();
    if username.is_empty() {
        event.error("user_not_found");
        // `failureChallenge`: `logFailure` counts it against the username of an earlier attempt.
        crate::stack::debug_boxed(|| super::log_failure(request, realm, root_id, tab, event))
            .await?;
        return Ok(Err((Some("username"), invalid).into()));
    }
    let username = username.trim();
    event.detail(details::USERNAME, Some(username));
    tab.attempted_username = Some(username.to_owned());
    // `getUser`'s `catch (ModelDuplicateException)`: two local users with the email, or an `ldap` import's duplicate
    // , logged, then `setDuplicateUserChallenge` by the exception's field.
    let found = match crate::stack::debug_boxed(|| password::find_user(realm, username)).await {
        Ok(found) => found.map_err(|()| Duplicate::Email),
        Err(UserError::Duplicate(d)) => {
            crate::ldap::log_model_duplicate(&d);
            Err(d.field)
        }
        Err(UserError::Failed(e)) => return Err(e),
    };
    let mut user = match found {
        Ok(Some(u)) => u,
        Ok(None) => {
            // `testInvalidUser`.
            password::dummy_hash(realm);
            event.error("user_not_found");
            return Ok(Err((Some("username"), invalid).into()));
        }
        // `logFailure` of an email conflict finds the user the failed import left behind (`addUser` before the mapper's
        // `ModelDuplicateException`, committed with the challenge), so nothing escapes; keyclaw leaves no such user
        // (`docs/divergences.md`), and counts no failure.
        Err(Duplicate::Email) => {
            event.error("email_in_use");
            return Ok(Err(Rejected::Duplicate("emailExistsMessage")));
        }
        Err(Duplicate::Username) => {
            event.error("username_in_use");
            // `failureChallenge`: `logFailure` looks the attempted username up again.
            return Ok(Err(
                match crate::stack::debug_boxed(|| {
                    super::log_failure(request, realm, root_id, tab, event)
                })
                .await
                {
                    Err(UserError::Duplicate(d)) => Rejected::Thrown(d.to_string()),
                    Err(UserError::Failed(e)) => return Err(e),
                    Ok(()) => Rejected::Duplicate("usernameExistsMessage"),
                },
            ));
        }
    };
    if required_actions::state(root_id, &tab.tab_id).has_other_user(&user.id) {
        return Ok(Err(Rejected::Conflict));
    }
    if crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, &user)).await? {
        user.enabled = false;
    }
    Ok(enabled_user(realm, root_id, tab, user, posted, event).map_err(Rejected::from))
}

/// `validateUser(context, user, inputData)`: `enabledUser` (brute force, then disabled), then remember me.
fn enabled_user(
    realm: &Realm,
    root_id: &str,
    tab: &AuthSession,
    user: User,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<User, Failure> {
    if let Some(failure) = brute_force(realm, &user, event) {
        return Err(failure);
    }
    if !user.enabled {
        event.user(Some(&user.id));
        event.error("user_disabled");
        return Err((None, "accountDisabledMessage"));
    }
    let remember = realm.column_bool("remember_me")
        && posted
            .first("rememberMe")
            .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    if remember {
        event.detail("remember_me", Some("true"));
    }
    browser::set_remember_me(root_id, &tab.tab_id, remember);
    Ok(user)
}

/// `AbstractUsernameFormAuthenticator.validatePassword(context, user, formData, false)` with `PasswordForm`'s
/// challenge message (`invalidPasswordMessage`).
async fn validate_password(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    tab: &AuthSession,
    user: &User,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Option<Failure>, String> {
    const INVALID: &str = "invalidPasswordMessage";
    let pass = posted.first("password").unwrap_or_default();
    // `badPasswordHandler` of an empty password: a forced challenge, no failure counted.
    if pass.is_empty() {
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        return Ok(Some((Some("password"), INVALID)));
    }
    if let Some(failure) = brute_force(realm, user, event) {
        return Ok(Some(failure));
    }
    crate::stack::debug_boxed(|| password::kerberos_password_check(realm, user)).await?;
    let (valid, rehash) =
        crate::stack::debug_boxed(|| password::validate_password(realm, user, Some(pass))).await?;
    if !valid {
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        // `failureChallenge`: `logFailure`.
        crate::stack::debug_boxed(|| {
            attack_detection::failed_login_after(realm, request, &user.id, event)
        })
        .await?;
        return Ok(Some((Some("password"), INVALID)));
    }
    if let Some(w) = rehash {
        store::backend().execute(&[w]).await?;
    }
    required_actions::set_password_validated(root_id, &tab.tab_id);
    Ok(None)
}

/// `isDisabledByBruteForce`: the event and the message on the username field.
fn brute_force(realm: &Realm, user: &User, event: &mut EventBuilder) -> Option<Failure> {
    let error = attack_detection::disabled_error(realm, user)?;
    event.user(Some(&user.id));
    event.error(error);
    Some((
        Some("username"),
        if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        },
    ))
}

/// `SetUserAttributeAuthenticator.authenticate` (the test providers' `set-attribute`) of each execution: the configured
/// value (`attr_name`, `attr_value`) added to the user's attribute unless it holds it already.
pub(super) async fn set_attributes(
    realm: &Realm,
    user: &User,
    executions: &[&Execution],
    configs: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
) -> Result<(), String> {
    let mut writes = Vec::new();
    let mut added: Vec<(String, String)> = Vec::new();
    for e in executions {
        let Some(config) = configs.get(&e.id) else {
            continue;
        };
        let (Some(name), Some(value)) = (config.get("attr_name"), config.get("attr_value")) else {
            continue;
        };
        let held = user
            .attribute_values(name)
            .iter()
            .flatten()
            .any(|v| v == value)
            || added.iter().any(|(n, v)| n == name && v == value);
        if !held {
            writes.push(store::Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(&user.id, name, value),
            });
            added.push((name.clone(), value.clone()));
        }
    }
    let _ = realm;
    if !writes.is_empty() {
        crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    }
    Ok(())
}
