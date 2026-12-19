//! Browser-flow authenticators of the realm that a first or post broker login flow can hold besides the brokered
//! ones, as the oracle answers them without a Kerberos federation, a client certificate, a WebAuthn
//! credential or an `Authorization` header on the request. Configurations and requests that would take another
//! path are not ported and stay the server error.
//!
//! - `http-basic-authenticator`, `auth-x509-client-username-form`, `identity-provider-redirector` without a default
//!   provider: attempted.
//! - `auth-spnego`: the 401 `Negotiate` page; with an `Authorization` header attempted.
//! - `webauthn-authenticator` for a user without such a credential: set up through the required action when the
//!   realm enables it, else `CREDENTIAL_SETUP_REQUIRED`; `webauthn-authenticator-passwordless`: always
//!   `CREDENTIAL_SETUP_REQUIRED`.
//! - `auth-username-password-form` with the flow's user already set: the password form.
//! - `auth-conditional-otp-form` without a configuration: the OTP form's rules.
//! - `direct-grant-validate-username` without `username`: the 401 JSON `invalid_request`.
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
        "http-basic-authenticator" if run.request.header("authorization").is_some() => {
            Err(unsupported(id, "with an Authorization header"))
        }
        // `IdentityProviderAuthenticator.authenticate`: no default provider, no (processed) hint.
        "identity-provider-redirector"
            if config.is_some_and(|c| c.get("defaultProvider").is_some_and(|p| !p.is_empty())) =>
        {
            Err(unsupported(id, "with a default provider"))
        }
        "http-basic-authenticator"
        | "auth-x509-client-username-form"
        | "identity-provider-redirector" => Ok(Walked::NotSuccessful),
        "auth-spnego" if run.request.header("authorization").is_some() => Ok(Walked::NotSuccessful),
        "auth-spnego" => negotiate(run, e).await,
        "webauthn-authenticator" => webauthn(run, e, id, "webauthn").await,
        "webauthn-authenticator-passwordless" => {
            webauthn(run, e, id, "webauthn-passwordless").await
        }
        "auth-username-password-form" => match super::existing::flow_user(run).await? {
            Some(_) => Box::pin(super::password_form::authenticate(run, e)).await,
            None => Err(unsupported(id, "without a user")),
        },
        "auth-conditional-otp-form" if config.is_none() => boxed_otp(run, e).await,
        "direct-grant-validate-username" => direct_grant_username(run, e, id),
        "registration-page-form" | "cli-username-password" => Err(super::plain_exception(
            &format!("the authenticator {id} cannot run in this flow"),
        )),
        "set-attribute" if config.is_none() => Err(super::plain_exception(
            "the authenticator set-attribute has no configuration",
        )),
        other => Err(unsupported(other, "with this configuration")),
    }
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
    let Some(user) = super::existing::flow_user(run).await? else {
        return Err(unsupported(id, "without a user"));
    };
    if user.credentials.iter().any(|c| c.kind == kind) {
        return Err(unsupported(id, "for a user with such a credential"));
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

/// `ValidateUsername.authenticate` (`direct-grant-validate-username`) without a `username` parameter:
/// `Response` 401 `invalid_request` `Missing parameter: username`, the event `user_not_found`.
fn direct_grant_username(run: &mut Run<'_>, e: &Execution, id: &str) -> Result<Walked, String> {
    let q = crate::oidc::login_actions::query(run.request);
    let posted = crate::oidc::Params(crate::oidc::form(run.request));
    if q.first("username").is_some() || posted.first("username").is_some() {
        return Err(unsupported(id, "with a username"));
    }
    run.event.error("user_not_found");
    let mut headers = Headers::default();
    headers.push("Cache-Control", super::NO_BACK_BUTTON);
    let response = headers.json(
        run.request,
        run.realm,
        401,
        r#"{"error":"invalid_request","error_description":"Missing parameter: username"}"#
            .to_owned(),
    );
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}
