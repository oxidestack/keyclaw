//! Browser-flow authenticators of the realm that a first or post broker login flow can hold besides the brokered
//! ones, as the oracle answers them without a Kerberos federation, a client certificate, a WebAuthn
//! credential or an `Authorization` header on the request. Configurations and requests that would take another
//! path are not ported and stay the server error.
//!
//! - `auth-x509-client-username-form`: attempted. `http-basic-authenticator`: attempted without credentials of the
//!   `Authorization` header or for an unknown user; a valid one makes its user the flow's (`setAuthenticatedUser`: no
//!   conflict check), a wrong password or disabled user is the 401 `WWW-Authenticate: Basic` answer.
//! - `identity-provider-redirector`: the request's `kc_idp_hint`, else the configuration's `defaultProvider`, is a
//!   `303` to the provider's broker login endpoint (an unknown or disabled one is attempted).
//! - `auth-spnego`: the 401 `Negotiate` page; with an `Authorization` header attempted.
//! - `webauthn-authenticator` for a user without such a credential: set up through the required action when the
//!   realm enables it, else `CREDENTIAL_SETUP_REQUIRED`; `webauthn-authenticator-passwordless`: always
//!   `CREDENTIAL_SETUP_REQUIRED`.
//! - `auth-username-password-form` with the flow's user already set: the password form; without one the login form
//!   ([`super::password_form`]).
//! - `auth-conditional-otp-form`: the OTP form's rules, a configured one decided by its votes
//!   ([`crate::oidc::conditional_otp`]).
//! - `direct-grant-validate-username`: the posted `username` is looked up (the 401 JSON `invalid_request` without
//!   one).
//! - `registration-page-form`, `set-attribute` without a configuration, `cli-username-password`: a runtime
//!   exception (`unexpectedErrorHandlingRequestMessage`).

use super::{Challenge, Headers, Run, Walked, mark_completed};
use crate::oidc::browser;
use crate::realm::model::Execution;

/// The authenticators of this module.
pub(super) fn handles(_run: &Run<'_>, id: &str) -> bool {
    matches!(
        id,
        "http-basic-authenticator"
            | "auth-x509-client-username-form"
            | "identity-provider-redirector"
            | "auth-spnego"
            | "webauthn-authenticator"
            | "webauthn-authenticator-passwordless"
            | "auth-conditional-otp-form"
            | "direct-grant-validate-username"
            | "registration-page-form"
            | "set-attribute"
            | "cli-username-password"
            | "auth-username-password-form"
    )
}

fn unsupported(id: &str, why: &str) -> String {
    format!("the first broker login authenticator {id} {why} is not supported")
}

pub(super) async fn authenticate(
    run: &mut Run<'_>,
    e: &Execution,
    id: &str,
) -> Result<Walked, String> {
    let config = run.configs.get(&e.id).filter(|c| !c.is_empty());
    match id {
        "http-basic-authenticator" => http_basic(run, e).await,
        "identity-provider-redirector" => redirector(run, e).await,
        "auth-x509-client-username-form" => Ok(Walked::NotSuccessful),
        "auth-spnego" if run.request.header("authorization").is_some() => Ok(Walked::NotSuccessful),
        "auth-spnego" => negotiate(run, e).await,
        "webauthn-authenticator" => webauthn(run, e, id, "webauthn").await,
        "webauthn-authenticator-passwordless" => {
            webauthn(run, e, id, "webauthn-passwordless").await
        }
        "auth-username-password-form" => match super::existing::flow_user(run).await? {
            Some(_) => Box::pin(super::password_form::authenticate(run, e)).await,
            None => Box::pin(super::password_form::authenticate_without_user(run, e)).await,
        },
        "auth-conditional-otp-form" => conditional_otp(run, e, config).await,
        "direct-grant-validate-username" => direct_grant_username(run, e).await,
        "registration-page-form" | "cli-username-password" => Err(super::plain_exception(
            &format!("the authenticator {id} cannot run in this flow"),
        )),
        "set-attribute" if config.is_none() => Err(super::plain_exception(
            "the authenticator set-attribute has no configuration",
        )),
        other => Err(unsupported(other, "with this configuration")),
    }
}

/// `IdentityProviderAuthenticator.authenticate`: a `303` (`forceChallenge`) to the provider's broker login endpoint,
/// or attempted.
async fn redirector(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let query = crate::oidc::login_actions::query(run.request);
    let hint = query.first("kc_idp_hint").map(str::to_owned);
    let Some(location) =
        browser::idp_redirect_location(run.request, run.realm, run.tab, e, hint.as_deref()).await?
    else {
        return Ok(Walked::NotSuccessful);
    };
    let mut headers = Headers::default();
    headers.push("Cache-Control", super::NO_BACK_BUTTON);
    let response = headers.redirect_with(run.realm, 303, &location, false);
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `HttpBasicAuthenticator.authenticate`.
async fn http_basic(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    use base64::Engine;
    let Some(header) = run.request.header("authorization") else {
        return Ok(Walked::NotSuccessful);
    };
    let mut credentials = None;
    if header.starts_with("Basic ") {
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 2 {
            return Ok(Walked::NotSuccessful);
        }
        credentials = Some(parts[1].to_owned());
    }
    // A header that is not `Basic` leaves `credentials` null: `Base64.decode(null)`.
    let Some(credentials) = credentials else {
        return Err(super::plain_exception(
            "java.lang.NullPointerException: Cannot invoke \"String.getBytes\" because \"src\" is null",
        ));
    };
    // `Base64.getMimeDecoder()`: characters outside the alphabet are skipped.
    let clean: String = credentials
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+/".contains(*c))
        .collect();
    let padded = credentials.chars().filter(|c| *c == '=').count();
    let Ok(raw) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean) else {
        return Err(super::plain_exception(
            "java.lang.RuntimeException: Failed to parse credentials.",
        ));
    };
    if padded > 2 {
        return Err(super::plain_exception(
            "java.lang.RuntimeException: Failed to parse credentials.",
        ));
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (username, password) = match text.split_once(':') {
        Some((u, p)) => (u.to_owned(), Some(p.to_owned())),
        None => (text.clone(), None),
    };
    let user = crate::users::by_username(&run.realm.id, &username).await?;
    run.event.detail("username", Some(&username));
    run.tab.attempted_username = Some(username);
    let Some(user) = user else {
        return Ok(Walked::NotSuccessful);
    };
    let Some(password) = password else {
        return Err(super::plain_exception(
            "java.lang.ArrayIndexOutOfBoundsException: Index 1 out of bounds for length 1",
        ));
    };
    let (valid, rehash) =
        crate::oidc::password::validate_password(run.realm, &user, Some(&password)).await?;
    if !valid {
        run.event.user(Some(&user.id));
        run.event.error("invalid_user_credentials");
        return Ok(basic_failure(run, e));
    }
    if let Some(w) = rehash {
        crate::store::backend().execute(&[w]).await?;
    }
    if let Some(error) = super::existing::brute_force_error(run, &user)
        && error == "user_temporarily_disabled"
    {
        run.event.user(Some(&user.id));
        run.event.error(error);
        return Ok(basic_failure(run, e));
    }
    if !user.enabled {
        run.event.user(Some(&user.id));
        run.event.error("user_disabled");
        return Ok(basic_failure(run, e));
    }
    // `setAuthenticatedUser`: no `USER_CONFLICT`.
    run.state.user_id = Some(user.id);
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `context.failure(INVALID_USER, 401 with WWW-Authenticate)`: the response is the answer.
fn basic_failure(run: &mut Run<'_>, e: &Execution) -> Walked {
    let mut headers = Headers::default();
    headers.push("Cache-Control", super::NO_BACK_BUTTON);
    let mut response = headers.redirect_with(run.realm, 401, "", false);
    response.headers.retain(|(k, _)| *k != "Location");
    let at = response
        .headers
        .iter()
        .position(|(k, _)| {
            *k > "WWW-Authenticate" && k.starts_with(|c: char| c.is_ascii_uppercase())
        })
        .unwrap_or(response.headers.len());
    response.headers.insert(
        at,
        (
            "WWW-Authenticate",
            format!("Basic realm=\"{}\"", run.realm.name),
        ),
    );
    Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    })
}

/// `ConditionalOtpFormAuthenticator`: a user without an OTP credential is not configured, so a `REQUIRED` execution
/// sets `CONFIGURE_TOTP` up when `isOTPRequired` holds over the realm's conditional configurations, any other
/// is `CREDENTIAL_SETUP_REQUIRED`; with a credential the votes decide between the form and success.
async fn conditional_otp(
    run: &mut Run<'_>,
    e: &Execution,
    config: Option<&std::collections::HashMap<String, String>>,
) -> Result<Walked, String> {
    use crate::oidc::conditional_otp as cond;
    let Some(user) = super::existing::flow_user(run).await? else {
        return Err("AuthenticationFlowException: the OTP form without a user".into());
    };
    let facts = browser::UserFacts::of(run.realm, &user, &[]);
    let headers: Vec<(String, String)> = run.request.headers.clone();
    let empty = std::collections::HashMap::new();
    let config = config.unwrap_or(&empty);
    if facts.otp {
        let votes = cond::votes(&user, |r| facts.has_role(r), &headers, config);
        if !cond::show(votes, config) {
            mark_completed(run.state, &e.id);
            return Ok(Walked::Successful);
        }
        return boxed_otp(run, e).await;
    }
    if e.requirement == 2 || facts.otp_setup_disabled {
        return Err(super::flow_exception(
            super::FlowError::CredentialSetupRequired,
            "",
        ));
    }
    let required = cond::required(run.configs.values(), |c| {
        cond::votes(&user, |r| facts.has_role(r), &headers, c)
    });
    if required
        && !run
            .state
            .required_actions
            .iter()
            .any(|a| a == "CONFIGURE_TOTP")
    {
        run.state.required_actions.push("CONFIGURE_TOTP".into());
    }
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

async fn boxed_otp(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    Box::pin(super::existing::otp_form(run, e)).await
}

/// `SpnegoAuthenticator.authenticate` with no Kerberos federation: `Response.status(401).header(WWW_AUTHENTICATE,
/// "Negotiate")` with the `kerberosNotSetUp` error page (the oracle's challenge, as the reset credentials flow's).
async fn negotiate(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let mut headers = Headers::default();
    headers.push("Cache-Control", super::NO_BACK_BUTTON);
    let url = (run.replace_history || run.refresh_history).then(|| {
        super::session_checks::flow_url(run.request, run.realm, run.tab, run.path, Some(&e.id))
    });
    let mut response = browser::tab_error_page_with(
        run.request,
        run.realm,
        run.client,
        &run.root_id,
        run.tab,
        headers,
        url.is_some(),
        401,
        "kerberosNotSetUp",
        &[],
        true,
        url.as_deref(),
    )
    .await;
    // Among the sorted trailing headers.
    let at = response
        .headers
        .iter()
        .position(|(k, _)| {
            *k > "WWW-Authenticate" && k.starts_with(|c: char| c.is_ascii_uppercase())
        })
        .unwrap_or(response.headers.len());
    response
        .headers
        .insert(at, ("WWW-Authenticate", "Negotiate".to_owned()));
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `WebAuthnAuthenticator.authenticate` for a user with no credential of `kind`: the execution is not configured for
/// the user, so (as for OTP) a `REQUIRED` one whose required action the realm enables sets it up on the flow and
/// succeeds, any other throws `CREDENTIAL_SETUP_REQUIRED` (an alternative catches it, attempted).
async fn webauthn(
    run: &mut Run<'_>,
    e: &Execution,
    id: &str,
    kind: &str,
) -> Result<Walked, String> {
    let user = crate::stack::debug_boxed(|| super::existing::flow_user(run)).await?;
    let configured = user
        .as_ref()
        .is_some_and(|u| u.credentials.iter().any(|c| c.kind == kind));
    // The passwordless form requires no user; with one it needs that user's passkey.
    if kind == "webauthn-passwordless" && (user.is_none() || configured) {
        return crate::stack::debug_boxed(|| {
            super::existing::passwordless_form(run, e, user.as_ref())
        })
        .await;
    }
    if user.is_none() {
        return Err(unsupported(id, "without a user"));
    }
    if configured {
        return crate::stack::debug_boxed(|| super::existing::webauthn_form(run, e)).await;
    }
    // The passwordless factory allows no setup (`isUserSetupAllowed`).
    let action = "webauthn-register";
    if kind == "webauthn"
        && e.requirement == 0
        && browser::required_action_enabled(run.realm, action)
    {
        if !run.state.required_actions.iter().any(|a| a == action) {
            run.state.required_actions.push(action.to_owned());
        }
        mark_completed(run.state, &e.id);
        return Ok(Walked::Successful);
    }
    Err(super::flow_exception(
        super::FlowError::CredentialSetupRequired,
        "",
    ))
}

/// `ValidateUsername.authenticate` (`direct-grant-validate-username`): the posted `username` (the form, not the
/// query) names the flow's user; the answers are the direct grant's 401 JSON.
async fn direct_grant_username(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let posted = crate::oidc::Params(crate::oidc::form(run.request));
    let answer = |run: &Run<'_>, status: u16, error: &str, description: &str| {
        let mut headers = Headers::default();
        headers.push("Cache-Control", super::NO_BACK_BUTTON);
        headers.json(
            run.request,
            run.realm,
            status,
            format!(r#"{{"error":"{error}","error_description":"{description}"}}"#),
        )
    };
    let challenge = |run: &Run<'_>, response| {
        Ok(Walked::Challenge(Challenge {
            execution: e.id.clone(),
            response: {
                let _ = run;
                response
            },
        }))
    };
    let Some(username) = posted.first("username").map(str::to_owned) else {
        run.event.error("user_not_found");
        let response = answer(run, 401, "invalid_request", "Missing parameter: username");
        return challenge(run, response);
    };
    run.event.detail("username", Some(&username));
    run.tab.attempted_username = Some(username.clone());
    let found = match crate::oidc::password::find_user(run.realm, &username).await {
        Ok(found) => found,
        Err(crate::users::UserError::Duplicate(d)) => {
            crate::ldap::log_model_duplicate(&d);
            let response = answer(run, 401, "invalid_request", "Invalid user credentials");
            return challenge(run, response);
        }
        Err(crate::users::UserError::Failed(e)) => return Err(e),
    };
    let user = match found {
        Ok(Some(u)) => u,
        Ok(None) | Err(()) => {
            crate::oidc::password::dummy_hash(run.realm);
            run.event.error("user_not_found");
            let response = answer(run, 401, "invalid_grant", "Invalid user credentials");
            return challenge(run, response);
        }
    };
    if user.service_account_client_link.is_some() {
        crate::oidc::password::dummy_hash(run.realm);
        run.event
            .detail("reason", Some("User is a service account"));
        run.event.error("invalid_user");
        let response = answer(run, 401, "invalid_grant", "Invalid user credentials");
        return challenge(run, response);
    }
    if let Some(error) = super::existing::brute_force_error(run, &user) {
        crate::oidc::password::dummy_hash(run.realm);
        run.event.user(Some(&user.id));
        run.event.error(error);
        let response = answer(run, 401, "invalid_grant", "Invalid user credentials");
        return challenge(run, response);
    }
    if !user.enabled {
        run.event.user(Some(&user.id));
        run.event.error("user_disabled");
        let response = answer(run, 400, "invalid_grant", "Account disabled");
        return challenge(run, response);
    }
    if run.state.user_id.as_ref().is_some_and(|id| *id != user.id) {
        return Err(super::flow_exception(super::FlowError::UserConflict, ""));
    }
    run.state.user_id = Some(user.id);
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}
