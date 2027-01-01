//! First broker login with an existing account: `IdpCreateUserIfUniqueAuthenticator`'s duplicate path
//! and the default flow's handle-existing-account sub-flow.
//!
//! - The duplicate (`checkExistingUser`: the brokered email unless duplicate emails are allowed, then the username)
//!   is kept as `EXISTING_USER_INFO`; a `REQUIRED` `idp-create-user-if-unique` answers it with the `409`
//!   `federatedIdentityExistsMessage` page, an `ALTERNATIVE` one is attempted.
//! - `idp-confirm-link` (`IdpConfirmLinkAuthenticator`): `login-idp-link-confirm.ftl`; `linkAccount` succeeds,
//!   `updateProfile` resets the flow with the review page enforced.
//! - `idp-email-verification` (`IdpEmailVerificationAuthenticator`): attempted without SMTP or after a review that
//!   changed the username or email; otherwise the `IdpVerifyAccountLinkActionToken` link is mailed
//!   (`identity-provider-link.ftl`) and `login-idp-link-email.ftl` shown until the link
//!   ([`crate::oidc::action_token`]) sets `VERIFY_ACCOUNT_IDP_USERNAME`.
//! - `idp-username-password-form` (`IdpUsernamePasswordForm`): `login.ftl` with the existing user's username, the
//!   `federatedIdentityConfirmReauthenticateMessage` info and no registration; the post validated as
//!   `UsernamePasswordForm` does without a user set before it.

use serde_json::{Value, json};

use super::{
    Challenge, FlowError, PATH, Run, Walked, completed, find, flow_exception, mark_completed,
};
use crate::admin::attack_detection;
use crate::http1::Response;
use crate::oidc::Params;
use crate::oidc::browser;
use crate::oidc::login_actions::otp_form as otp_form_impl;
use crate::oidc::login_actions::required_actions;
use crate::oidc::login_actions::reset_credentials;
use crate::realm::model::Execution;
use crate::theme::login_forms::{AttributeValue, AuthView, FormMessage, MessageType, Page};
use crate::users::User;

/// `AbstractIdpAuthenticator.EXISTING_USER_INFO`: the serialized `ExistingUserInfo`.
pub(super) const EXISTING_USER_INFO: &str = "EXISTING_USER_INFO";
/// `AbstractIdentityProvider.UPDATE_PROFILE_USERNAME_CHANGED` / `UPDATE_PROFILE_EMAIL_CHANGED`.
const USERNAME_CHANGED: &str = "UPDATE_PROFILE_USERNAME_CHANGED";
const EMAIL_CHANGED: &str = "UPDATE_PROFILE_EMAIL_CHANGED";
/// `IdpEmailVerificationAuthenticator.VERIFY_ACCOUNT_IDP_USERNAME`: the brokered username whose link was followed.
pub(crate) const VERIFY_ACCOUNT_IDP_USERNAME: &str = "VERIFY_ACCOUNT_IDP_USERNAME";
/// `Constants.VERIFY_EMAIL_KEY`: the address the last link went to.
const VERIFY_EMAIL_KEY: &str = "VERIFY_EMAIL_KEY";
/// `AuthenticationManager.PASSWORD_VALIDATED` (as `required_actions` keeps it).
pub(super) const PASSWORD_VALIDATED: &str = "PASSWORD_VALIDATED";
/// `Details.REMEMBER_ME` as the browser flow keeps it in the tab's state.
pub(super) const REMEMBER_ME: &str = "remember_me";

/// `ExistingUserInfo`.
struct ExistingUserInfo {
    user_id: String,
    attribute: String,
    value: String,
}

impl ExistingUserInfo {
    fn serialize(&self) -> String {
        json!({
            "existingUserId": self.user_id,
            "duplicateAttributeName": self.attribute,
            "duplicateAttributeValue": self.value,
        })
        .to_string()
    }

    fn read(run: &Run<'_>) -> Option<ExistingUserInfo> {
        let v: Value = serde_json::from_str(run.state.note(EXISTING_USER_INFO)?).ok()?;
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        Some(ExistingUserInfo {
            user_id: text("existingUserId")?,
            attribute: text("duplicateAttributeName")?,
            value: text("duplicateAttributeValue")?,
        })
    }
}

pub(super) fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.DelegatingBasicLogger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

// ---------------------------------------------------------------------------------------------------------------
// idp-create-user-if-unique: the duplicate
// ---------------------------------------------------------------------------------------------------------------

/// `IdpCreateUserIfUniqueAuthenticator.checkExistingUser`.
async fn check_existing_user(
    run: &Run<'_>,
    username: &str,
) -> Result<Option<ExistingUserInfo>, String> {
    let realm = run.realm;
    if let Some(email) = run.context.text("email")
        && !realm.column_bool("duplicate_emails_allowed")
    {
        match crate::stack::debug_boxed(|| crate::users::by_email(&realm.id, &email)).await? {
            Ok(Some(u)) => {
                return Ok(Some(ExistingUserInfo {
                    user_id: u.id,
                    attribute: crate::user_profile::EMAIL.to_owned(),
                    value: u.email.unwrap_or_default(),
                }));
            }
            Ok(None) => {}
            Err(()) => {
                return Err("ModelDuplicateException: more than one user with the email".into());
            }
        }
    }
    Ok(
        crate::stack::debug_boxed(|| crate::users::by_username(&realm.id, username))
            .await?
            .map(|u| ExistingUserInfo {
                user_id: u.id,
                attribute: crate::user_profile::USERNAME.to_owned(),
                value: u.username,
            }),
    )
}

/// The duplicate path of `authenticateImpl`: `None` when there is no existing user (the caller creates one).
/// `runIfUserVerified` (a user verified by the email link) is not ported: nothing sets its key.
pub(super) async fn duplicate(
    run: &mut Run<'_>,
    e: &Execution,
    username: &str,
) -> Result<Option<Walked>, String> {
    let Some(info) = crate::stack::debug_boxed(|| check_existing_user(run, username)).await? else {
        return Ok(None);
    };
    // `runIfUserVerified`: the account link was confirmed in another browser, so the existing user, no sub-flow.
    if super::verified::take(&info.user_id, &run.context.alias()) {
        run.state.user_id = Some(info.user_id);
        super::mark_completed(run.state, &e.id);
        return Ok(Some(Walked::Successful));
    }
    run.state.set_note(EXISTING_USER_INFO, &info.serialize());
    if e.requirement != 0 {
        return Ok(Some(Walked::NotSuccessful));
    }
    // `setError(FEDERATED_IDENTITY_EXISTS, ...).createErrorPage(CONFLICT)`, then the event without the
    // `auth_method` / `auth_type` details, as an error; `brokerLoginFlow`'s `success()` sends it once more.
    crate::stack::debug_boxed(|| run.event.flush()).await;
    *run.event = run.no_auth_method.clone();
    run.event
        .user(Some(&info.user_id))
        .detail(&format!("existing_{}", info.attribute), Some(&info.value))
        .error("federated_identity_account_exists");
    let mut headers = browser::Headers::default();
    headers.push("Cache-Control", browser::NO_BACK_BUTTON);
    let response = browser::tab_error_page(
        run.request,
        run.realm,
        run.client,
        &run.root_id,
        run.tab,
        headers,
        false,
        409,
        "federatedIdentityExistsMessage",
        &[&info.attribute, &info.value],
    )
    .await;
    Ok(Some(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    })))
}

/// `IdpDetectExistingBrokerUserAuthenticator.authenticateImpl` after the recorded check: the existing user is kept as
/// `EXISTING_USER_INFO` and the execution succeeds; with none the 401 `federatedIdentityUnavailableMessage` page and a
/// `user_not_found` error event without the `auth_method` / `auth_type` details.
pub(super) async fn detect(
    run: &mut Run<'_>,
    e: &Execution,
    username: &str,
) -> Result<Walked, String> {
    let Some(info) = crate::stack::debug_boxed(|| check_existing_user(run, username)).await? else {
        let alias = run.context.alias();
        let response = {
            let mut headers = browser::Headers::default();
            headers.push("Cache-Control", browser::NO_BACK_BUTTON);
            browser::tab_error_page(
                run.request,
                run.realm,
                run.client,
                &run.root_id,
                run.tab,
                headers,
                false,
                401,
                "federatedIdentityUnavailableMessage",
                &[username, &alias],
            )
            .await
        };
        crate::stack::debug_boxed(|| run.event.flush()).await;
        *run.event = run.no_auth_method.clone();
        run.event
            .detail("authenticator", Some("DetectExistingBrokerUser"))
            .error("user_not_found");
        return Ok(Walked::Challenge(Challenge {
            execution: e.id.clone(),
            response,
        }));
    };
    run.state.set_note(EXISTING_USER_INFO, &info.serialize());
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `IdpAutoLinkAuthenticator.authenticateImpl`: the existing user is the flow's and the execution succeeds.
pub(super) async fn auto_link(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let user = crate::stack::debug_boxed(|| existing_user(run)).await??;
    run.state.user_id = Some(user.id);
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `authenticateImpl`'s first check: a duplicate already recorded makes the execution attempted.
pub(super) fn recorded(run: &Run<'_>) -> bool {
    run.state.note(EXISTING_USER_INFO).is_some()
}

/// `AbstractIdpAuthenticator.getExistingUser`.
/// The inner `Err` is the flow exception (`INTERNAL_ERROR`, `INVALID_USER` or `USER_DISABLED`).
pub(super) async fn existing_user(run: &Run<'_>) -> Result<Result<User, String>, String> {
    let Some(info) = ExistingUserInfo::read(run) else {
        return Ok(Err(flow_exception(
            FlowError::InternalError,
            "Unexpected state. There is no existing duplicated user identified in ClientSession",
        )));
    };
    let user =
        crate::stack::debug_boxed(|| crate::users::by_id_in(&run.realm.id, &info.user_id)).await?;
    Ok(match user {
        None => Err(flow_exception(
            FlowError::InvalidUser,
            &format!("User with ID '{}' not found.", info.user_id),
        )),
        Some(u) if !u.enabled => Err(flow_exception(
            FlowError::UserDisabled,
            &format!(
                "User with ID '{}', username '{}' disabled.",
                info.user_id, u.username
            ),
        )),
        Some(u) => Ok(u),
    })
}

// ---------------------------------------------------------------------------------------------------------------
// idp-confirm-link
// ---------------------------------------------------------------------------------------------------------------

/// `FreeMarkerLoginFormsProvider` for the link pages: `idpAlias` capitalized, `idpDisplayName` the provider's display
/// name or that.
pub(super) fn idp_names(run: &Run<'_>) -> (String, String) {
    let alias = run.context.alias();
    let mut chars = alias.chars();
    let capitalized = match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    };
    let display = super::provider(run.realm, &alias)
        .and_then(|i| i.display_name.clone())
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| capitalized.clone());
    (capitalized, display)
}

/// `IdpConfirmLinkAuthenticator.authenticateImpl`.
pub(super) async fn confirm_link(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let Some(info) = ExistingUserInfo::read(run) else {
        warn("KC-SERVICES0019: No duplication detected.");
        return Ok(Walked::NotSuccessful);
    };
    // "hide the review button if the idp review execution was not successfully executed before".
    let reviewed = completed(run.state).iter().any(|id| {
        find(run.flow, id).and_then(|x| x.authenticator.as_deref()) == Some("idp-review-profile")
    });
    let (alias, display) = idp_names(run);
    let response = crate::stack::debug_boxed(|| {
        super::form_page(run, &e.id, Page::LoginIdpLinkConfirm, |forms| {
            forms
                .attributes
                .push(("idpAlias".into(), AttributeValue::Str(alias)));
            forms
                .attributes
                .push(("idpDisplayName".into(), AttributeValue::Str(display)));
            if !reviewed {
                forms
                    .attributes
                    .push(("hideReviewButton".into(), AttributeValue::Bool(true)));
            }
            forms.messages = vec![FormMessage {
                field: None,
                message: "federatedIdentityConfirmLinkMessage".into(),
                parameters: vec![info.attribute, info.value],
            }];
            forms.message_type = MessageType::Error;
        })
    })
    .await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// What the confirm link action leaves the flow to do.
pub(super) enum ConfirmAction {
    /// `linkAccount`: the execution succeeded, the flow goes on.
    Linked,
    /// `updateProfile`: `resetFlow`; the flow starts over with the review page enforced.
    Reset,
}

/// `IdpConfirmLinkAuthenticator.actionImpl`.
pub(super) fn confirm_link_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<ConfirmAction, String> {
    let posted = Params(crate::oidc::form(run.request));
    match posted.first("submitAction") {
        Some("updateProfile") => {
            // `AuthenticationProcessor.resetFlow`: the execution statuses, the user and the auth notes go; the
            // listener saves the brokered context again and enforces the review page.
            run.state.remove_note(super::COMPLETED);
            run.state.remove_note(super::selection::ATTEMPTED);
            run.state.remove_note(super::CHALLENGED);
            run.state.remove_note(EXISTING_USER_INFO);
            run.state.remove_note(USERNAME_CHANGED);
            run.state.remove_note(EMAIL_CHANGED);
            run.state.remove_note(super::BROKER_REGISTERED_NEW_USER);
            run.state.remove_note(PASSWORD_VALIDATED);
            run.state.remove_note(super::override_link::OVERRIDE_LINK);
            run.state.user_id = None;
            run.state.set_note(super::ENFORCE_UPDATE_PROFILE, "true");
            run.tab.execution = None;
            Ok(ConfirmAction::Reset)
        }
        Some("linkAccount") => {
            mark_completed(run.state, &e.id);
            Ok(ConfirmAction::Linked)
        }
        other => Err(flow_exception(
            FlowError::InternalError,
            &format!("Unknown action: {}", other.unwrap_or("null")),
        )),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// idp-email-verification
// ---------------------------------------------------------------------------------------------------------------

/// `IdpEmailVerificationAuthenticator.authenticateImpl`: attempted without SMTP or after a review that changed the
/// username or email; the existing user once the link was followed (`VERIFY_ACCOUNT_IDP_USERNAME` is the brokered
/// username); else the link mailed once per address (`VERIFY_EMAIL_KEY`) and the email sent page.
pub(super) async fn email_verification(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    if run.realm.rows.smtp.is_empty() {
        warn(
            "KC-SERVICES0023: Smtp is not configured for the realm. Ignoring email verification authenticator",
        );
        return Ok(Walked::NotSuccessful);
    }
    if run.state.note(USERNAME_CHANGED) == Some("true")
        || run.state.note(EMAIL_CHANGED) == Some("true")
    {
        // "Email or username changed on review. Ignoring email verification authenticator." (debug)
        return Ok(Walked::NotSuccessful);
    }
    let broker_username = run.context.broker_username();
    let user = crate::stack::debug_boxed(|| existing_user(run)).await??;
    if run.state.note(VERIFY_ACCOUNT_IDP_USERNAME) == broker_username.as_deref() {
        // "User '%s' confirmed that wants to link with identity provider '%s' ." (debug)
        run.state.user_id = Some(user.id);
        mark_completed(run.state, &e.id);
        return Ok(Walked::Successful);
    }
    let email = user.email.clone().unwrap_or_default();
    // "Do not allow resending e-mail by simple page refresh".
    if run.state.note(VERIFY_EMAIL_KEY) != Some(email.as_str()) {
        run.state.set_note(VERIFY_EMAIL_KEY, &email);
        if let Some(failed) = crate::stack::debug_boxed(|| {
            send_verify_email(run, e, &user, broker_username.as_deref())
        })
        .await?
        {
            return Ok(Walked::Challenge(Challenge {
                execution: e.id.clone(),
                response: failed,
            }));
        }
    }
    Ok(Walked::Challenge(
        crate::stack::debug_boxed(|| email_sent_page(run, e, broker_username)).await,
    ))
}

/// `IdpEmailVerificationAuthenticator.actionImpl`: the resend link; the mail may go again.
pub(super) async fn email_verification_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Walked, String> {
    run.state.remove_note(VERIFY_EMAIL_KEY);
    crate::stack::debug_boxed(|| email_verification(run, e)).await
}

/// `realm.getActionTokenGeneratedByUserLifespan(type)`: the token type's own attribute, else the realm's, else
/// `accessCodeLifespanUserAction`.
fn user_action_lifespan(run: &Run<'_>, token_type: &str) -> i64 {
    let attr = |name: &str| {
        run.realm
            .attribute(name)
            .and_then(|v| v.trim().parse::<i64>().ok())
    };
    attr(&format!("actionTokenGeneratedByUserLifespan.{token_type}"))
        .or_else(|| attr("actionTokenGeneratedByUserLifespan"))
        .unwrap_or_else(|| match run.realm.column_i64("user_action_lifespan") {
            n if n > 0 => n,
            _ => 300,
        })
}

/// `sendVerifyEmail`: the `IdpVerifyAccountLinkActionToken` link (with the execution) in the identity-provider-link
/// mail, the session's `VERIFY_EMAIL` required action and the `SEND_IDENTITY_PROVIDER_LINK` event (a copy of the
/// flow's without `auth_method`). `Some` error page when the mail fails (`EMAIL_SENT_ERROR`).
async fn send_verify_email(
    run: &mut Run<'_>,
    e: &Execution,
    user: &User,
    broker_username: Option<&str>,
) -> Result<Option<Response>, String> {
    let token_type = crate::action_token::IDP_VERIFY_ACCOUNT;
    let lifespan = user_action_lifespan(run, token_type);
    let email = user.email.clone().unwrap_or_default();
    let alias = run.context.alias();
    let compound = format!("{}.{}.{}", run.root_id, run.tab.tab_id, run.tab.client_uuid);
    let issuer = crate::oidc::verify::realm_url(run.request, run.realm);
    let token = crate::action_token::IdpVerifyAccountLink {
        user_id: &user.id,
        email: &email,
        expiration: crate::clock::current_time() + lifespan,
        compound_session_id: &compound,
        idp_username: broker_username.unwrap_or_default(),
        idp_alias: &alias,
        client_id: &run.tab.client_id,
    }
    .serialize(run.realm, &issuer)?;
    let enc = crate::theme::login_forms::encode_query;
    let link = format!(
        "{}?key={}&client_id={}&tab_id={}&client_data={}&execution={}",
        crate::oidc::verify::realm_base(run.request, run.realm).join("/login-actions/action-token"),
        enc(&token),
        enc(&run.tab.client_id),
        enc(&run.tab.tab_id),
        enc(&run.tab.client_data),
        enc(&e.id)
    );
    let display = super::provider(run.realm, &alias).and_then(|i| i.display_name.clone());
    let sent = crate::stack::debug_boxed(|| {
        send_link_mail(
            run,
            user,
            &alias,
            display.as_deref(),
            broker_username,
            &link,
            lifespan / 60,
        )
    })
    .await?;
    // `event.clone().event(SEND_IDENTITY_PROVIDER_LINK)...removeDetail(AUTH_METHOD)`: the flow's event as it stood
    // before `auth_method`, sent on its own.
    let mut copy = run.no_auth_method.clone();
    copy.event("SEND_IDENTITY_PROVIDER_LINK")
        .user(Some(&user.id))
        .detail("username", Some(&user.username))
        .detail("email", Some(&email))
        .detail("code_id", Some(&run.root_id));
    match sent {
        Ok(()) => {
            run.state.add_required_action("VERIFY_EMAIL");
            copy.success();
            crate::stack::debug_boxed(|| copy.flush()).await;
            Ok(None)
        }
        Err(cause) => {
            copy.error("email_send_failed");
            crate::stack::debug_boxed(|| copy.flush()).await;
            crate::admin::log_error_in(
                "org.keycloak.services",
                &format!(
                    "KC-SERVICES0021: Failed to send email to confirm identity broker linking: {cause}"
                ),
            );
            // `context.form().setError(EMAIL_SENT_ERROR).createErrorPage(INTERNAL_SERVER_ERROR)`: the flow's
            // form, so the page keeps the try another way link of the execution's alternatives.
            Ok(Some(
                crate::stack::debug_boxed(|| {
                    super::form_page_status(run, &e.id, Page::Error, 500, |forms| {
                        forms.messages = vec![FormMessage {
                            field: None,
                            message: "emailSendErrorMessage".into(),
                            parameters: Vec::new(),
                        }];
                        forms.message_type = MessageType::Error;
                        forms.status = Some(500);
                    })
                })
                .await,
            ))
        }
    }
}

/// `EmailTemplateProvider.setRealm(realm).setAuthenticationSession(authSession).setUser(existingUser)
/// .sendConfirmIdentityBrokerLink(link, minutes)`: `Err` with the `EmailException` for a failed mail.
#[allow(clippy::too_many_arguments)]
async fn send_link_mail(
    run: &Run<'_>,
    user: &User,
    alias: &str,
    display_name: Option<&str>,
    broker_username: Option<&str>,
    link: &str,
    minutes: i64,
) -> Result<Result<(), String>, String> {
    let view = crate::stack::debug_boxed(|| crate::email::templates::realm_view(run.realm)).await?;
    let mut forms = crate::theme::login_forms::LoginForms::new(
        crate::theme::login_forms::RealmView::of(run.realm),
    );
    forms.locale_inputs = browser::locale_inputs(run.request, Some(run.tab), Some(user));
    let locale = forms.locale();
    let templates = crate::email::templates::EmailTemplates::new(
        view,
        crate::email::templates::EmailUser::of(user),
        locale,
    );
    let rendered =
        match templates.identity_provider_link(alias, display_name, broker_username, link, minutes)
        {
            Ok(m) => m,
            Err(f) => {
                return Ok(Err(format!(
                    "org.keycloak.email.EmailException: {}: {}",
                    f.message, f.cause
                )));
            }
        };
    let config =
        crate::email::SmtpConfig::from_pairs(run.realm.rows.smtp.iter().map(|(k, v)| (k, v)));
    let realm = crate::email::RealmContext {
        id: &run.realm.id,
        name: &run.realm.name,
    };
    let to = user.email.clone().unwrap_or_default();
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &config,
            &realm,
            &to,
            &rendered.subject,
            Some(&rendered.text),
            Some(&rendered.html),
        )
    });
    match sent {
        Ok(()) => Ok(Ok(())),
        Err(failure) => match &failure.error {
            crate::email::Error::Email(_) => Ok(Err(crate::email::failure_text(&failure))),
            crate::email::Error::Unexpected(m) => Err(m.clone()),
        },
    }
}

/// `showEmailSentPage` (`createIdpLinkEmailPage`): `login-idp-link-email.ftl` with the brokered identity, the
/// `linkIdpMessage` warning and, where the execution has alternatives, the try another way link.
async fn email_sent_page(
    run: &mut Run<'_>,
    e: &Execution,
    broker_username: Option<String>,
) -> Challenge {
    let (alias, display) = idp_names(run);
    let response = crate::stack::debug_boxed(|| {
        super::form_page(run, &e.id, Page::LoginIdpLinkEmail, |forms| {
            forms.attributes.push((
                "brokerContext".into(),
                AttributeValue::Hash(
                    broker_username
                        .into_iter()
                        .map(|u| ("username".to_owned(), u))
                        .collect(),
                ),
            ));
            forms
                .attributes
                .push(("idpAlias".into(), AttributeValue::Str(alias)));
            forms.attributes.push((
                "idpDisplayName".into(),
                AttributeValue::Str(display.clone()),
            ));
            forms.messages = vec![FormMessage {
                field: None,
                message: "linkIdpMessage".into(),
                parameters: vec![display],
            }];
            forms.message_type = MessageType::Warning;
        })
    })
    .await;
    Challenge {
        execution: e.id.clone(),
        response,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// idp-username-password-form
// ---------------------------------------------------------------------------------------------------------------

/// `IdpUsernamePasswordForm.setupForm` and `createLoginUsernamePassword`: `login.ftl` with `form_data`, the
/// re-authentication info unless there is an error, no registration, the realm's brokers but the one being linked.
async fn login_page(
    run: &mut Run<'_>,
    execution: &str,
    existing: Option<&User>,
    error: Option<(&str, &str)>,
    typed: Option<String>,
) -> Result<Response, String> {
    let alias = run.context.alias();
    let display = super::provider(run.realm, &alias)
        .and_then(|i| i.display_name.clone())
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| alias.clone());
    let realm = run.realm;
    let first_broker_path = run.path;
    // `UsernamePasswordForm.authenticate` fills the conditional UI for the flow's user (none here) before
    // `setupForm` asks about the existing user; a failed post's `challenge(context, error, field)` asks only the
    // latter.
    // A duplicate's page (`typed`) is `setDuplicateUserChallenge`'s own `context.form()`: no passkeys on it.
    let passkeys = if typed.is_some() {
        Default::default()
    } else {
        crate::stack::debug_boxed(|| {
            conditional_ui(run, if error.is_none() { None } else { existing })
        })
        .await?
    };
    // `setupForm`: a nested first broker login's provider and user are told as an error, once.
    let nested = run
        .state
        .note(crate::oidc::broker::NESTED_FIRST_BROKER_CONTEXT)
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .map(|c| {
            let text = |k: &str| {
                c.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned()
            };
            (text("identityProviderId"), text("brokerUsername"))
        });
    run.state
        .remove_note(crate::oidc::broker::NESTED_FIRST_BROKER_CONTEXT);
    // A duplicate's challenge is `context.form()`'s, which carries the posted form: the typed username stays.
    let username = typed.or_else(|| existing.map(|u| u.username.clone()));
    Ok(crate::stack::debug_boxed(|| {
        super::form_page(run, execution, Page::Login, |forms| {
            if let Some(u) = username {
                forms.form_data.insert("username".into(), u);
            }
            forms.attributes.extend(passkeys);
            forms
                .attributes
                .push(("registrationDisabled".into(), AttributeValue::Bool(true)));
            // `IdentityProviderBean.getExistingIDP`: on the first broker login path (not in another flow that holds the
            // authenticator, the reset credentials one) the provider the user came with is left out.
            forms.identity_providers = browser::login_providers(realm)
                .into_iter()
                .filter(|p| first_broker_path != PATH || p.alias != alias)
                .collect();
            match error {
                Some((field, message)) => {
                    forms.messages = vec![FormMessage {
                        field: Some(field.to_owned()),
                        message: message.to_owned(),
                        parameters: Vec::new(),
                    }];
                    forms.message_type = MessageType::Error;
                }
                None => match nested {
                    Some((alias, username)) => {
                        forms.messages = vec![FormMessage {
                            field: None,
                            message: "nestedFirstBrokerFlowMessage".into(),
                            parameters: vec![alias, username],
                        }];
                        forms.message_type = MessageType::Error;
                    }
                    None => {
                        forms.messages = vec![FormMessage {
                            field: None,
                            message: "federatedIdentityConfirmReauthenticateMessage".into(),
                            parameters: vec![display],
                        }];
                        forms.message_type = MessageType::Info;
                    }
                },
            }
        })
    })
    .await)
}

/// `UsernamePasswordForm.authenticate` (no user in the context) with `IdpUsernamePasswordForm.challenge`.
pub(super) async fn password_form(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let existing = crate::stack::debug_boxed(|| existing_user(run)).await?.ok();
    // `removeAuthNote(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH)`: never set on this path.
    let response =
        crate::stack::debug_boxed(|| login_page(run, &e.id, existing.as_ref(), None, None)).await?;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `UsernamePasswordForm.action` with `IdpUsernamePasswordForm.validateForm`: `Some` page for a failed validation;
/// otherwise the form's user is the flow's and the execution succeeded.
pub(super) async fn password_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let posted = Params(crate::oidc::form(run.request));
    if passkeys_enabled(run)
        && posted
            .0
            .iter()
            .any(|(k, _)| k == "authenticatorData" || k == "error")
    {
        // `webauthnAuth.action(context)`.
        return crate::stack::debug_boxed(|| passkey_action(run, e, &posted)).await;
    }
    let existing = crate::stack::debug_boxed(|| existing_user(run)).await?.ok();
    let (field, message) = match crate::stack::debug_boxed(|| validate(run, &posted)).await? {
        Ok(user) => {
            run.state.user_id = Some(user.id);
            mark_completed(run.state, &e.id);
            return Ok(None);
        }
        Err(failed) => failed,
    };
    let typed = (field == "global" && message.ends_with("ExistsMessage"))
        .then(|| posted.first("username").unwrap_or_default().to_owned());
    // An email's duplicate stores its error once, a username's with the challenge's second one.
    run.challenge_once = message == "emailExistsMessage";
    let response = crate::stack::debug_boxed(|| {
        login_page(run, &e.id, existing.as_ref(), Some((field, message)), typed)
    })
    .await?;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `WebAuthnConstants.AUTH_CHALLENGE_NOTE`.
const AUTH_CHALLENGE_NOTE: &str = "WEBAUTH_CHALLENGE";
/// `WebAuthnCredentialModel.TYPE_PASSWORDLESS`.
const PASSWORDLESS: &str = "webauthn-passwordless";

/// `WebAuthnConditionalUIAuthenticator.action` on the re-authentication form: a verified passkey makes its user the
/// flow's (`context.setUser`, `context.success(webauthn-passwordless)`); a failure answers the form's login page
/// with the error (`createLoginForm`, the superclass's: no re-authentication info and no registration switch, the
/// brokers but the one being linked).
async fn passkey_action(
    run: &mut Run<'_>,
    e: &Execution,
    posted: &Params,
) -> Result<Option<Challenge>, String> {
    use crate::oidc::login_actions::passkeys;
    attempted_typed_username(run, posted);
    let tab_state = run.state.clone();
    let outcome = crate::stack::debug_boxed(|| {
        passkeys::action(run.request, run.realm, &tab_state, posted, run.event)
    })
    .await?;
    // The challenge note the assertion was checked against is spent.
    let (case, user) = match outcome {
        passkeys::Action::Success(user) => {
            set_passkey_user(run, &user)?;
            mark_completed(run.state, &e.id);
            return Ok(None);
        }
        // `context.attempted()`: a typed username that names no usable user.
        passkeys::Action::Attempted(message) => {
            attempted(run, e, message);
            return Ok(None);
        }
        passkeys::Action::Failed(case) => {
            crate::stack::debug_boxed(|| log_attempted_failure(run)).await?;
            (case, None)
        }
        passkeys::Action::FailedUser(case, user) => {
            crate::stack::debug_boxed(|| failed_passkey_user(run, &user)).await?;
            (case, Some(*user))
        }
    };
    let typed = user
        .as_ref()
        .and_then(|_| posted.first("username"))
        .map(|u| u.trim().to_owned());
    let attributes = crate::stack::debug_boxed(|| conditional_ui(run, user.as_ref())).await?;
    let linked = match &user {
        Some(user) => crate::stack::debug_boxed(|| linked_aliases(run.realm, &user.id)).await?,
        None => None,
    };
    let realm = run.realm;
    let alias = run.context.alias();
    let first_broker_path = run.path;
    let has_user = user.is_some();
    let response = super::form_page(run, &e.id, Page::Login, |forms| {
        forms.attributes.extend(attributes);
        if let Some(typed) = typed {
            forms.form_data.insert("username".into(), typed);
        }
        // The superclass's `createLoginForm` (`IdentityProviderBean`): with a user its linked brokers
        // (`getLinkedBrokerAliases`), else all but the one the user came with (`getExistingIDP`).
        forms.identity_providers = browser::login_providers(realm)
            .into_iter()
            .filter(|p| match &linked {
                Some(linked) => linked.contains(&p.alias),
                None => has_user || first_broker_path != PATH || p.alias != alias,
            })
            .collect();
        forms.messages = vec![FormMessage {
            field: None,
            message: case.to_owned(),
            parameters: vec![String::new()],
        }];
        forms.message_type = MessageType::Error;
    })
    .await;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `UsernameForm.validateUser`: a username typed next to the assertion is the attempted one, found or not.
fn attempted_typed_username(run: &mut Run<'_>, posted: &Params) {
    if let Some(typed) = posted
        .first("username")
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        run.tab.attempted_username = Some(typed.to_owned());
    }
}

/// `context.attempted()` of a passkey form: an empty post, or a typed username that names no usable user, whose
/// message stays on the request's form.
fn attempted(run: &mut Run<'_>, e: &Execution, message: Option<&'static str>) {
    // A duplicated email is only an `ldap` import's (the realm switches login with email off for duplicate emails),
    // and that refused import leaves the request's second error event unstored.
    let email = message == Some("emailExistsMessage");
    run.ldap_email_refused |= email;
    run.challenge_once |= email;
    run.pending_error = message;
    super::selection::mark_attempted(run, &e.id);
}

/// `AuthenticationProcessor.logFailure` of a failure that names no user itself: in a brute-force realm, one failure of
/// the flow's user, else of the attempted username's (`lookupUserForBruteForceLog`). A username two users answer to
/// escapes as the `ModelDuplicateException`, also one left by an earlier request.
async fn log_attempted_failure(run: &mut Run<'_>) -> Result<(), String> {
    let realm = run.realm;
    if !attack_detection::brute_force_protected(realm) {
        return Ok(());
    }
    let user_id = match (&run.state.user_id, &run.tab.attempted_username) {
        (Some(id), _) => id.clone(),
        (None, Some(name)) => {
            let found =
                crate::stack::debug_boxed(|| crate::oidc::password::find_user(realm, name)).await;
            match found {
                Ok(Ok(Some(u))) => u.id,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(())) => {
                    return Err(super::plain_exception(
                        "ModelDuplicateException: more than one user with the email",
                    ));
                }
                Err(crate::users::UserError::Duplicate(d)) => {
                    return Err(super::plain_exception(&d.to_string()));
                }
                Err(crate::users::UserError::Failed(e)) => return Err(e),
            }
        }
        (None, None) => return Ok(()),
    };
    crate::stack::debug_boxed(|| log_failure(run, &user_id)).await
}

/// `logFailure` right after an `ldap` import of `username` was refused for its email: Keycloak's import has added the
/// local user by then, this second lookup of the request finds it, and the failure counted for it keeps it: the
/// username as the only attribute, no federation link.
async fn log_refused_import_failure(run: &mut Run<'_>, username: &str) -> Result<(), String> {
    let realm = run.realm;
    if !attack_detection::brute_force_protected(realm) {
        return Ok(());
    }
    let id = crate::crypto::uuid_v4();
    let name = crate::user_profile::java_lower(username);
    let writes = crate::stack::debug_boxed(|| {
        super::new_user_writes(realm, &id, &name, None, None, None, None)
    })
    .await?;
    crate::stack::debug_boxed(|| crate::store::backend().execute(&writes)).await?;
    crate::stack::debug_boxed(|| log_failure(run, &id)).await
}

/// `IdentityProviderBean.getLinkedBrokerAliases` of `user_id`: `None` when every provider is offered.
async fn linked_aliases(
    realm: &crate::realm::Realm,
    user_id: &str,
) -> Result<Option<Vec<String>>, String> {
    let links = crate::store::backend()
        .select(
            "federated_identity",
            &[("user_id", serde_json::json!(user_id))],
        )
        .await?;
    let aliases: Vec<String> = links
        .iter()
        .map(|l| l.str("identity_provider").to_owned())
        .collect();
    let organizations = crate::oidc::organization::enabled(realm);
    Ok((!aliases.is_empty() || !organizations).then_some(aliases))
}

/// `AuthenticationProcessor.setAutheticatedUser` of a verified passkey's user: `validateUser` refuses a disabled one.
fn set_passkey_user(run: &mut Run<'_>, user: &User) -> Result<(), String> {
    if !user.enabled {
        run.event
            .user(Some(&user.id))
            .detail("username", Some(&user.username));
        return Err(flow_exception(FlowError::UserDisabled, ""));
    }
    run.state.user_id = Some(user.id.clone());
    Ok(())
}

/// A refused assertion of a context that has a user: `processor.logFailure`; `validateUser` had set the context's
/// user before the assertion failed.
async fn failed_passkey_user(run: &mut Run<'_>, user: &User) -> Result<(), String> {
    attack_detection::failed_login_after(run.realm, run.request, &user.id, run.event).await?;
    run.state.user_id = Some(user.id.clone());
    Ok(())
}

/// `WebAuthnConditionalUIAuthenticator.isPasskeysEnabled`: the feature and the realm's passwordless policy.
pub(super) fn passkeys_enabled(run: &Run<'_>) -> bool {
    crate::realm::features::enabled("passkeys")
        && run
            .realm
            .attribute("webAuthnPolicyPasskeysEnabledPasswordless")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `isConditionalPasskeysEnabled(user)` (no user, or one with a passkey), then `WebAuthnConditionalUIAuthenticator.fillContextForm`
/// (`WebAuthnAuthenticator.fillContextForm` over the passwordless policy): a new challenge kept as an auth note, the
/// relying party, the policy's timeout and user verification, and the flow user's passkeys when it has one.
pub(super) async fn conditional_ui(
    run: &mut Run<'_>,
    existing: Option<&User>,
) -> Result<Vec<(String, AttributeValue)>, String> {
    if !passkeys_enabled(run)
        || existing.is_some_and(|u| !u.credentials.iter().any(|c| c.kind == PASSWORDLESS))
    {
        return Ok(Vec::new());
    }
    let mut out = vec![(
        "enableWebAuthnConditionalUI".to_owned(),
        AttributeValue::Bool(true),
    )];
    // `DefaultChallenge`: 16 random bytes.
    let challenge = crate::crypto::b64url(&crate::crypto::random_bytes(16));
    run.state.set_note(AUTH_CHALLENGE_NOTE, &challenge);
    out.push(("challenge".into(), AttributeValue::Str(challenge)));
    let attr = |name: &str| {
        run.realm
            .attribute(name)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let rp_id = attr("webAuthnPolicyRpIdPasswordless")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            // `getUriInfo().getBaseUri().getHost()`.
            let base = crate::oidc::verify::realm_base(run.request, run.realm).prefix;
            let authority = base
                .split_once("://")
                .map_or(base.as_str(), |(_, rest)| rest);
            let authority = authority.split('/').next().unwrap_or_default();
            match authority.strip_prefix('[') {
                Some(v6) => format!("[{}]", v6.split(']').next().unwrap_or_default()),
                None => authority.split(':').next().unwrap_or_default().to_owned(),
            }
        });
    out.push(("rpId".into(), AttributeValue::Str(rp_id)));
    let timeout = attr("webAuthnPolicyCreateTimeoutPasswordless")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    out.push(("createTimeout".into(), AttributeValue::Int(timeout)));
    let user = crate::stack::debug_boxed(|| flow_user(run)).await?;
    let authenticators: Vec<Vec<(String, String)>> = user
        .iter()
        .flat_map(|u| u.credentials.iter().filter(|c| c.kind == PASSWORDLESS))
        .map(|c| {
            let data: Value = serde_json::from_str(&c.credential_data).unwrap_or(Value::Null);
            // `Base64Url.encodeBase64ToBase64Url`.
            let id = data
                .get("credentialId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_owned();
            let label = c
                .user_label
                .clone()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| "label missing".into());
            vec![("credentialId".to_owned(), id), ("label".to_owned(), label)]
        })
        .collect();
    let identified = user.is_some() && !authenticators.is_empty();
    if identified {
        out.push((
            "authenticators".into(),
            AttributeValue::BeanLists(vec![("authenticators".into(), authenticators)]),
        ));
    }
    out.push((
        "isUserIdentified".into(),
        AttributeValue::Str(identified.to_string()),
    ));
    let verification = attr("webAuthnPolicyUserVerificationRequirementPasswordless")
        .unwrap_or("required")
        .to_owned();
    out.push(("userVerification".into(), AttributeValue::Str(verification)));
    out.push((
        "shouldDisplayAuthenticators".into(),
        AttributeValue::Bool(user.is_some()),
    ));
    Ok(out)
}

/// Whether the re-authentication form posted `cancel` (`UsernamePasswordForm.action`).
pub(super) fn cancelled(run: &Run<'_>) -> bool {
    crate::oidc::form(run.request)
        .iter()
        .any(|(k, _)| k == "cancel")
}

/// `AuthenticationFlowContext.cancelLogin`: the `rejected_by_user` error and `OIDCLoginProtocol.sendError
/// (CANCELLED_BY_USER)`: the client's redirect URI with `access_denied`, the tab removed with the restart cookie; the
/// error goes twice (`brokerLoginFlow` ends with `success()`), the second time with the response type and mode.
pub(super) fn cancel_login(run: &mut Run<'_>) -> Response {
    run.event.error("rejected_by_user");
    let (response, fragment) = cancelled_redirect(run);
    // `buildRedirectUri`'s details, then `brokerLoginFlow`'s trailing `success()` sends the error once more.
    let response_type = run.tab.note("response_type").unwrap_or("code").to_owned();
    run.event
        .detail("response_type", Some(&response_type))
        .detail(
            "response_mode",
            Some(if fragment { "fragment" } else { "query" }),
        );
    run.event.success();
    response
}

/// `cancelLogin` in another flow (the reset credentials one): the error event once, the redirect of
/// [`cancel_login`] without the first broker login's trailing `success()`.
pub(super) fn cancel_login_in_other(run: &mut Run<'_>) -> Response {
    run.event.error("rejected_by_user");
    cancelled_redirect(run).0
}

/// The `access_denied` redirect to the client, the tab removed with the restart cookie; whether it is a fragment.
fn cancelled_redirect(run: &mut Run<'_>) -> (Response, bool) {
    let mut cookies = crate::oidc::cookies::Cookies::new(run.request, run.realm);
    cookies.expire(crate::oidc::cookies::AUTH_RESTART);
    let mut headers = browser::Headers::default();
    headers.push("Cache-Control", browser::NO_BACK_BUTTON);
    headers.cookies(cookies);
    crate::oidc::auth_session::remove_tab(&run.root_id, &run.tab.tab_id);
    required_actions::remove_state(&run.root_id, &run.tab.tab_id);
    let issuer = crate::oidc::verify::realm_url(run.request, run.realm);
    let fragment = matches!(run.tab.note("response_mode"), Some("fragment"));
    let mut params: Vec<(&str, &str)> = vec![("error", "access_denied")];
    if let Some(s) = run.tab.note("state") {
        params.push(("state", s));
    }
    params.push(("iss", &issuer));
    let location = browser::redirect_with(&run.tab.redirect_uri, fragment, &params);
    (headers.redirect(run.realm, &location, true), fragment)
}

/// `isDisabledByBruteForce`'s event error for `user`, when the brute force detector locks it (for
/// [`super::password_form`], through the one use of the detector here).
pub(super) fn brute_force_error(run: &Run<'_>, user: &User) -> Option<&'static str> {
    attack_detection::disabled_error(run.realm, user)
}

/// `failureChallenge`'s `logFailure` of `user_id` (for [`super::password_form`]).
pub(super) async fn log_failure(run: &mut Run<'_>, user_id: &str) -> Result<(), String> {
    crate::stack::debug_boxed(|| {
        attack_detection::failed_login_after(run.realm, run.request, user_id, run.event)
    })
    .await?;
    Ok(())
}

/// `getUserFromForm` (`AbstractUsernameFormAuthenticator`): the user the form's username or email names, or the field
/// and message of the challenge (`invalid` is the authenticator's `getDefaultChallengeMessage`); a read-only user
/// federation's user is disabled.
pub(super) async fn lookup_user(
    run: &mut Run<'_>,
    posted: &Params,
    invalid: &'static str,
) -> Result<Result<User, (&'static str, &'static str)>, String> {
    let realm = run.realm;
    let username = posted.first("username").unwrap_or_default();
    if username.is_empty() {
        run.event.error("user_not_found");
        // `failureChallenge`: `logFailure` of an earlier attempted username.
        crate::stack::debug_boxed(|| log_attempted_failure(run)).await?;
        return Ok(Err(("username", invalid)));
    }
    let username = username.trim();
    run.event.detail("username", Some(username));
    run.tab.attempted_username = Some(username.to_owned());
    // `getUserFromForm`'s `catch (ModelDuplicateException)`: two local users with the email, or an `ldap` import's
    // duplicate (logged), then `setDuplicateUserChallenge` by the exception's field.
    let mut refused_import = false;
    let found =
        match crate::stack::debug_boxed(|| crate::oidc::password::find_user(realm, username)).await
        {
            Ok(found) => found.map_err(|()| crate::users::Duplicate::Email),
            Err(crate::users::UserError::Duplicate(d)) => {
                crate::ldap::log_model_duplicate(&d);
                refused_import = d.field == crate::users::Duplicate::Email;
                Err(d.field)
            }
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
    let mut user = match found {
        Ok(Some(u)) => u,
        Ok(None) => {
            crate::oidc::password::dummy_hash(realm);
            run.event.error("user_not_found");
            return Ok(Err(("username", invalid)));
        }
        Err(crate::users::Duplicate::Email) => {
            run.event.error("email_in_use");
            if refused_import {
                crate::stack::debug_boxed(|| log_refused_import_failure(run, username)).await?;
            }
            return Ok(Err(("global", "emailExistsMessage")));
        }
        Err(crate::users::Duplicate::Username) => {
            run.event.error("username_in_use");
            // `failureChallenge`: `logFailure` looks the attempted username up again, and the duplicate escapes to
            // `handleBrowserException`.
            crate::stack::debug_boxed(|| log_attempted_failure(run)).await?;
            return Ok(Err(("global", "usernameExistsMessage")));
        }
    };
    if crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, &user)).await? {
        user.enabled = false;
    }
    Ok(Ok(user))
}

/// `validateUserAndPassword` without a user set before the form (`getUserFromForm`, `validatePassword`,
/// `validateUser`): the user, or the field and message of the challenge.
pub(super) async fn validate(
    run: &mut Run<'_>,
    posted: &Params,
) -> Result<Result<User, (&'static str, &'static str)>, String> {
    const INVALID_USER: &str = "invalidUserMessage";
    let realm = run.realm;
    let user = match crate::stack::debug_boxed(|| lookup_user(run, posted, INVALID_USER)).await? {
        Ok(user) => user,
        Err(failed) => return Ok(Err(failed)),
    };
    let pass = posted.first("password").unwrap_or_default();
    if pass.is_empty() {
        run.event
            .user(Some(&user.id))
            .error("invalid_user_credentials");
        return Ok(Err(("password", INVALID_USER)));
    }
    if let Some(error) = attack_detection::disabled_error(realm, &user) {
        run.event.user(Some(&user.id)).error(error);
        let message = if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        };
        return Ok(Err(("username", message)));
    }
    crate::stack::debug_boxed(|| crate::oidc::password::kerberos_password_check(realm, &user))
        .await?;
    let (valid, rehash) = crate::stack::debug_boxed(|| {
        crate::oidc::password::validate_password(realm, &user, Some(pass))
    })
    .await?;
    if !valid {
        run.event
            .user(Some(&user.id))
            .error("invalid_user_credentials");
        crate::stack::debug_boxed(|| {
            attack_detection::failed_login_after(realm, run.request, &user.id, run.event)
        })
        .await?;
        return Ok(Err(("password", INVALID_USER)));
    }
    if let Some(w) = rehash {
        crate::store::backend().execute(&[w]).await?;
    }
    run.state.set_note(PASSWORD_VALIDATED, "true");
    if !user.enabled {
        run.event.user(Some(&user.id)).error("user_disabled");
        return Ok(Err(("global", "accountDisabledMessage")));
    }
    let remember = realm.column_bool("remember_me")
        && posted
            .first("rememberMe")
            .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    if remember {
        run.event.detail("remember_me", Some("true"));
        run.state.set_note(REMEMBER_ME, "true");
    } else {
        run.state.remove_note(REMEMBER_ME);
    }
    Ok(Ok(user))
}

// ---------------------------------------------------------------------------------------------------------------
// The re-authentication's conditional 2FA
// ---------------------------------------------------------------------------------------------------------------

/// `isConditionalSubflowDisabled` of a conditional sub-flow over the user the flow has (the browser flow's
/// conditions, `browser::walk_flow`): `false` when it is left out (or would succeed without a page), `true` when it
/// runs to the OTP form (`auth-otp-form` of a user with OTP, [`otp_form`]).
pub(super) async fn conditional_subflow_runs(
    run: &Run<'_>,
    flow: &Execution,
) -> Result<bool, String> {
    let user = crate::stack::debug_boxed(|| flow_user(run)).await?;
    let facts = user.map(|u| browser::UserFacts::of(run.realm, &u, &["password"]));
    let ctx = browser::Ctx {
        completed: &[],
        user: facts.as_ref(),
        configs: run.configs,
        organizations: Some(crate::oidc::organization::enabled(run.realm)),
        redirector: None,
        organization: None,
        headers: Some(&run.request.headers),
        pass_through: None,
    };
    match browser::walk_flow(std::slice::from_ref(flow), &ctx) {
        Some(browser::Walked::NotSuccessful | browser::Walked::Successful) => Ok(false),
        // The conditions held and a form (or the denial) would answer: the sub-flow runs, its executions are the
        // walker's own.
        Some(browser::Walked::Challenge(..)) => Ok(true),
        None => Err(format!(
            "the first broker login conditional sub-flow {} is not supported",
            flow.id
        )),
    }
}

/// The flow's user (`context.getUser()`), when it has one.
pub(super) async fn flow_user(run: &Run<'_>) -> Result<Option<User>, String> {
    Ok(match &run.state.user_id {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&run.realm.id, id)).await?,
        None => None,
    })
}

/// `OTPFormAuthenticator.authenticate` (`requiresUser`): the OTP form for a user with OTP; an alternative not
/// configured for the user is attempted, a required one would need `CONFIGURE_TOTP`, which is not ported here.
pub(super) async fn otp_form(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let Some(user) = crate::stack::debug_boxed(|| flow_user(run)).await? else {
        return Err("AuthenticationFlowException: the OTP form without a user".into());
    };
    if !browser::UserFacts::of(run.realm, &user, &[]).otp {
        // `DefaultAuthenticationFlow.processSingleFlowExecutionModel`: a `REQUIRED` form the user has no
        // credential for sets up through `setRequiredActions` (`CONFIGURE_TOTP` on the tab) and succeeds; any other
        // execution (an alternative) throws `CREDENTIAL_SETUP_REQUIRED`, which an alternative catches (attempted).
        if e.requirement != 2 && !browser::UserFacts::of(run.realm, &user, &[]).otp_setup_disabled {
            if !run
                .state
                .required_actions
                .iter()
                .any(|a| a == "CONFIGURE_TOTP")
            {
                run.state.required_actions.push("CONFIGURE_TOTP".into());
            }
            super::mark_completed(run.state, &e.id);
            return Ok(Walked::Successful);
        }
        return Err(super::flow_exception(
            super::FlowError::CredentialSetupRequired,
            "",
        ));
    }
    let response = crate::stack::debug_boxed(|| otp_page(run, &e.id, &user, None, None)).await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `login-otp.ftl` (`createLoginTotp`): the user's OTP credentials, the attempted username, an error on the code.
async fn otp_page(
    run: &mut Run<'_>,
    execution: &str,
    user: &User,
    selected: Option<&str>,
    error: Option<&str>,
) -> Response {
    let view = otp_form_impl::login_view(user, selected);
    let attempted = run.tab.attempted_username.clone();
    crate::stack::debug_boxed(|| {
        super::form_page(run, execution, Page::LoginTotp, |forms| {
            forms.otp_login = Some(view);
            forms.auth = AuthView {
                // `getAttemptedUsername`: the attempted username, else the flow user's (set by `form_page`).
                attempted_username: attempted.or(forms.auth.attempted_username.take()),
                show_username: true,
                show_try_another_way_link: forms.auth.show_try_another_way_link,
                ..AuthView::default()
            };
            if let Some(message) = error {
                forms.messages = vec![FormMessage {
                    field: Some("totp".into()),
                    message: message.to_owned(),
                    parameters: Vec::new(),
                }];
                forms.message_type = MessageType::Error;
            }
        })
    })
    .await
}

/// `OTPFormAuthenticator.action` (`validateOTP`): `Some` page for a missing or wrong code, else the execution
/// succeeded.
pub(super) async fn otp_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let Some(user) = crate::stack::debug_boxed(|| flow_user(run)).await? else {
        return Err("AuthenticationFlowException: the OTP form without a user".into());
    };
    let posted = Params(crate::oidc::form(run.request));
    // `otp_form::action` keeps its `SESSION_INVALID` note in the stored state: store the run's first, read it back.
    required_actions::put_state(&run.root_id, &run.tab.tab_id, run.state.clone());
    let outcome = crate::stack::debug_boxed(|| {
        otp_form_impl::action(
            run.request,
            run.realm,
            &run.root_id,
            &run.tab.tab_id,
            &user,
            &posted,
            run.event,
        )
    })
    .await?;
    *run.state = required_actions::state(&run.root_id, &run.tab.tab_id);
    match outcome {
        otp_form_impl::Outcome::Success => {
            mark_completed(run.state, &e.id);
            Ok(None)
        }
        otp_form_impl::Outcome::Challenge { message, selected } => {
            if message.is_none() {
                run.event.rollback();
            }
            let response =
                crate::stack::debug_boxed(|| otp_page(run, &e.id, &user, Some(&selected), message))
                    .await;
            Ok(Some(Challenge {
                execution: e.id.clone(),
                response,
            }))
        }
    }
}

/// The flow's user for a second factor, `requiresUser`.
async fn second_factor_user(run: &Run<'_>, id: &str) -> Result<User, String> {
    flow_user(run)
        .await?
        .ok_or_else(|| format!("AuthenticationFlowException: {id} without a user"))
}

/// `DefaultAuthenticationFlow.processSingleFlowExecutionModel` for a second factor the user has no credential for: a
/// `REQUIRED` form whose setup is allowed adds the required action to the tab and succeeds; any other execution (an
/// alternative, or a setup the realm disabled) throws `CREDENTIAL_SETUP_REQUIRED`, which an alternative catches.
fn setup_required(
    run: &mut Run<'_>,
    e: &Execution,
    action: &str,
    enabled: bool,
) -> Result<Walked, String> {
    if e.requirement == 0 && enabled {
        if !run.state.required_actions.iter().any(|a| a == action) {
            run.state.required_actions.push(action.to_owned());
        }
        mark_completed(run.state, &e.id);
        return Ok(Walked::Successful);
    }
    Err(flow_exception(FlowError::CredentialSetupRequired, ""))
}

/// `WebAuthnAuthenticator.authenticate` (`webauthn-authenticate.ftl`) for the flow's user who has a `webauthn`
/// credential.
pub(super) async fn webauthn_form(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let user = second_factor_user(run, &e.id).await?;
    let response = webauthn_page(run, &e.id, Some(&user), false, None, None).await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `WebAuthnPasswordlessAuthenticator.authenticate` (`webauthn-authenticate.ftl` over the passwordless policy): no
/// `requiresUser`, so the flow has no user or one with a passkey.
pub(super) async fn passwordless_form(
    run: &mut Run<'_>,
    e: &Execution,
    user: Option<&User>,
) -> Result<Walked, String> {
    let response =
        crate::stack::debug_boxed(|| webauthn_page(run, &e.id, user, true, None, None)).await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `WebAuthnPasswordlessAuthenticator.action` (after its `cancel` check): a verified passkey makes its user the
/// flow's, a refused assertion answers `webauthn-error.ftl`, and an empty post or a typed username that names no
/// usable user is `attempted`.
pub(super) async fn passwordless_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    use crate::oidc::login_actions::passkeys;
    let posted = Params(crate::oidc::form(run.request));
    let user = crate::stack::debug_boxed(|| flow_user(run)).await?;
    attempted_typed_username(run, &posted);
    // `processAction` lists the selections before the authenticator runs, which may give the flow its user.
    let another_way =
        crate::stack::debug_boxed(|| super::selection::show_try_another_way(run, &e.id)).await?;
    let outcome = crate::stack::debug_boxed(|| {
        passkeys::passwordless_action(
            run.request,
            run.realm,
            run.state,
            &posted,
            run.event,
            user.clone(),
        )
    })
    .await?;
    let (case, user) = match outcome {
        passkeys::Action::Success(user) => {
            set_passkey_user(run, &user)?;
            mark_completed(run.state, &e.id);
            return Ok(None);
        }
        passkeys::Action::Attempted(message) => {
            attempted(run, e, message);
            return Ok(None);
        }
        passkeys::Action::Failed(case) => (case, user),
        passkeys::Action::FailedUser(case, user) => {
            crate::stack::debug_boxed(|| failed_passkey_user(run, &user)).await?;
            (case, Some(*user))
        }
    };
    let response = crate::stack::debug_boxed(|| {
        webauthn_page(
            run,
            &e.id,
            user.as_ref(),
            true,
            Some(case),
            Some(another_way),
        )
    })
    .await;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `webauthn-authenticate.ftl` with a new challenge, or `webauthn-error.ftl` for a refused assertion.
async fn webauthn_page(
    run: &mut Run<'_>,
    execution: &str,
    user: Option<&User>,
    passwordless: bool,
    error: Option<&'static str>,
    another_way: Option<bool>,
) -> Response {
    use crate::oidc::login_actions::passkeys;
    let attributes = if error.is_some() {
        passkeys::error_attributes(user, passwordless)
    } else {
        passkeys::authenticate_attributes(run.request, run.realm, run.state, user, passwordless)
    };
    let attempted = run.tab.attempted_username.clone();
    let username = user.map(|u| u.username.clone());
    let page = if error.is_some() {
        Page::LoginWebauthnError
    } else {
        Page::LoginWebauthn
    };
    super::form_page(run, execution, page, |forms| {
        if let Some(shown) = another_way {
            forms.auth.show_try_another_way_link = shown;
        }
        forms.attributes.extend(attributes);
        if let Some(username) = username {
            forms.auth = AuthView {
                // `getAttemptedUsername`: the attempted username, else the flow user's.
                attempted_username: attempted.or(Some(username)),
                show_username: true,
                show_try_another_way_link: forms.auth.show_try_another_way_link,
                ..AuthView::default()
            };
        }
        if let Some(case) = error {
            // `setError(errorCase, "")`: the message's `{0}` is the empty string.
            forms.messages = vec![FormMessage {
                field: None,
                message: case.to_owned(),
                parameters: vec![String::new()],
            }];
            forms.message_type = MessageType::Error;
        }
    })
    .await
}

/// `WebAuthnAuthenticator.action` as the second factor: a refused assertion answers `webauthn-error.ftl`, a verified
/// one completes the execution.
pub(super) async fn webauthn_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    use crate::oidc::login_actions::passkeys;
    let user = second_factor_user(run, &e.id).await?;
    let posted = Params(crate::oidc::form(run.request));
    let outcome = passkeys::second_factor_action(
        run.request,
        run.realm,
        run.state,
        &posted,
        run.event,
        user.clone(),
    )
    .await?;
    match outcome {
        passkeys::Action::Success(_) => {
            mark_completed(run.state, &e.id);
            Ok(None)
        }
        passkeys::Action::Failed(case) | passkeys::Action::FailedUser(case, _) => {
            let response = webauthn_page(run, &e.id, Some(&user), false, Some(case), None).await;
            Ok(Some(Challenge {
                execution: e.id.clone(),
                response,
            }))
        }
        passkeys::Action::Attempted(_) => Err("the webauthn form attempted without a user".into()),
    }
}

/// `RecoveryAuthnCodesFormAuthenticator.authenticate`: `login-recovery-authn-code-input.ftl` for a user with
/// recovery codes; a `REQUIRED` form for a user without them sets up through `CONFIGURE_RECOVERY_AUTHN_CODES`.
pub(super) async fn recovery_form(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let user = second_factor_user(run, &e.id).await?;
    if reset_credentials::recovery_credential(&user).is_none() {
        let enabled = browser::required_action_enabled(run.realm, "CONFIGURE_RECOVERY_AUTHN_CODES");
        return setup_required(run, e, "CONFIGURE_RECOVERY_AUTHN_CODES", enabled);
    }
    let response = recovery_page(run, &e.id, &user, None).await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `login-recovery-authn-code-input.ftl`: the number of the user's next code, an error on the input.
async fn recovery_page(
    run: &mut Run<'_>,
    execution: &str,
    user: &User,
    error: Option<(&str, &str)>,
) -> Response {
    let number = reset_credentials::recovery_credential(user)
        .and_then(|c| reset_credentials::next_recovery_code_number(&c.secret_data));
    let attempted = run.tab.attempted_username.clone();
    let username = user.username.clone();
    let error = error.map(|(f, m)| (f.to_owned(), m.to_owned()));
    super::form_page(run, execution, Page::LoginRecoveryAuthnCodeInput, |forms| {
        forms.recovery_input_number = number;
        forms.auth = AuthView {
            attempted_username: attempted.or(Some(username)),
            show_username: true,
            show_try_another_way_link: forms.auth.show_try_another_way_link,
            ..AuthView::default()
        };
        if let Some((field, message)) = error {
            forms.messages = vec![FormMessage {
                field: Some(field),
                message,
                parameters: Vec::new(),
            }];
            forms.message_type = MessageType::Error;
        }
    })
    .await
}

/// `RecoveryAuthnCodesFormAuthenticator.action`: a wrong or blank code renders the form again with its error.
pub(super) async fn recovery_action(
    run: &mut Run<'_>,
    e: &Execution,
) -> Result<Option<Challenge>, String> {
    let mut user = second_factor_user(run, &e.id).await?;
    let posted = Params(crate::oidc::form(run.request));
    let answer = reset_credentials::recovery_codes_action(
        run.realm,
        run.request,
        run.state,
        &mut user,
        &posted,
        run.event,
    )
    .await?;
    let Some(messages) = answer else {
        mark_completed(run.state, &e.id);
        return Ok(None);
    };
    let first = messages.into_iter().next();
    let field = match first.as_ref().and_then(|m| m.field.as_deref()) {
        Some("username") => "username",
        _ => "recoveryCodeInput",
    };
    let message = first.map(|m| m.message).unwrap_or_default();
    let response = recovery_page(run, &e.id, &user, Some((field, &message))).await;
    Ok(Some(Challenge {
        execution: e.id.clone(),
        response,
    }))
}
