//! `AuthenticationSelectionResolver` over the first broker login flow: the options a form's try another
//! way link leads to, the select-authenticator page (`createSelectAuthenticatorsScreen`) and the switch to the option
//! the user picked (`processAction`'s `authenticationExecution`).
//!
//! The resolver is the browser flow's (`crate::oidc::browser::selection`), over this flow's statuses. An execution is
//! processed (`DefaultAuthenticationFlow.isProcessed`) when it succeeded ([`super::COMPLETED`]) or was attempted
//! ([`ATTEMPTED`]): `SKIPPED` and `SETUP_REQUIRED` do not occur on this flow.

use std::collections::HashMap;

use super::{Challenge, Run, completed, conditions_match, form_page};
use crate::oidc::browser;
use crate::oidc::browser::selection::{Walk, resolve, view};
use crate::realm::model::Execution;
use crate::theme::login_forms::{Page, SelectionView};

/// The authenticators of the flow that were attempted (`ExecutionStatus.ATTEMPTED`; keyclaw's own note beside
/// [`super::COMPLETED`]), space-separated.
pub(super) const ATTEMPTED: &str = "FIRST_BROKER_LOGIN_ATTEMPTED";
/// `AuthenticationProcessor.AUTHENTICATION_SELECTOR_SCREEN_DISPLAYED`: the execution the select page was opened for.
pub(super) const SELECTOR_SCREEN: &str = "auth.selector.screen.rendered";

fn attempted(run: &Run<'_>) -> Vec<String> {
    run.state
        .note(ATTEMPTED)
        .map(|c| {
            c.split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn mark_attempted(run: &mut Run<'_>, id: &str) {
    super::unmark_challenged(run.state, id);
    let mut done = attempted(run);
    if !done.iter().any(|d| d == id) {
        done.push(id.to_owned());
    }
    run.state.set_note(ATTEMPTED, &done.join(" "));
}

/// Whether the execution's status is `ATTEMPTED`.
pub(super) fn is_attempted(run: &Run<'_>, id: &str) -> bool {
    attempted(run).iter().any(|c| c == id)
}

pub(super) fn processed(run: &Run<'_>, e: &Execution) -> bool {
    completed(run.state).iter().any(|c| *c == e.id) || is_attempted(run, &e.id)
}

pub(super) use crate::oidc::browser::selection::path;

/// The run's statuses and, evaluated up front (`conditions_match` is async), which `CONDITIONAL` executions run and
/// the flow user's credential types (`getStoredCredentialsStream` order).
struct RunWalk<'a, 'b> {
    run: &'a Run<'b>,
    conditional: HashMap<String, bool>,
    credentials: Option<Vec<String>>,
}

impl<'a, 'b> RunWalk<'a, 'b> {
    async fn of(run: &'a Run<'b>, executions: &[Execution]) -> Result<Self, String> {
        fn conditionals<'f>(executions: &'f [Execution], into: &mut Vec<&'f Execution>) {
            for e in executions {
                if e.requirement == 1 {
                    into.push(e);
                }
                conditionals(&e.children, into);
            }
        }
        let mut found = Vec::new();
        conditionals(executions, &mut found);
        let mut conditional = HashMap::new();
        for e in found {
            conditional.insert(e.id.clone(), conditions_match(run, e).await?);
        }
        let credentials = super::existing::flow_user(run)
            .await?
            .map(|u| browser::UserFacts::of(run.realm, &u, &[]).order);
        Ok(RunWalk {
            run,
            conditional,
            credentials,
        })
    }
}

impl Walk for RunWalk<'_, '_> {
    fn processed(&self, e: &Execution) -> bool {
        processed(self.run, e)
    }

    fn conditional_enabled(&self, e: &Execution) -> Option<bool> {
        self.conditional.get(&e.id).copied()
    }

    fn user_known(&self) -> bool {
        self.run.state.user_id.is_some()
    }

    fn credentialed(&self, e: &Execution) -> bool {
        // `createAuthenticationSelectionList`: a credential based option is listed for a user who has a credential
        // of its `CredentialValidator`'s type (the password form `password`, the OTP forms `otp`).
        let kind = match e.authenticator.as_deref() {
            Some("auth-password-form") => "password",
            Some("webauthn-authenticator") => "webauthn",
            Some("webauthn-authenticator-passwordless") => "webauthn-passwordless",
            Some("auth-recovery-authn-code-form") => "recovery-authn-codes",
            _ => "otp",
        };
        match &self.credentials {
            Some(kinds) => kinds.iter().any(|k| k == kind),
            None => true,
        }
    }

    fn credential_order(&self) -> Vec<String> {
        self.credentials.clone().unwrap_or_default()
    }
}

/// `createAuthenticationSelectionList(model)` over the first broker login flow ([`resolve`]): the OTP form runs only
/// for a user with an OTP credential, it requires a user.
pub(super) async fn selections<'f>(
    run: &Run<'_>,
    flow: &'f [Execution],
    id: &str,
) -> Result<Vec<&'f Execution>, String> {
    let walk = RunWalk::of(run, flow).await?;
    Ok(resolve(flow, &walk, id))
}

/// `AuthenticationContextBean.showTryAnotherWayLink` of a form of the execution `id`.
pub(super) async fn show_try_another_way(run: &Run<'_>, id: &str) -> Result<bool, String> {
    let flow = run.flow;
    Ok(selections(run, flow, id).await?.len() > 1)
}

/// `createSelectAuthenticatorsScreen`: select-authenticator.ftl with the options of the execution `id`, the form of
/// that execution.
pub(super) async fn screen(run: &mut Run<'_>, id: &str) -> Result<Challenge, String> {
    let flow = run.flow;
    let options: Vec<SelectionView> = selections(run, flow, id)
        .await?
        .into_iter()
        .map(|e| view(e))
        .collect();
    let response = form_page(run, id, Page::SelectAuthenticator, |forms| {
        forms.auth.authentication_selections = options;
        // `showTryAnotherWayLink` is off on the selection page itself.
        forms.auth.show_try_another_way_link = false;
    })
    .await;
    Ok(Challenge {
        execution: id.to_owned(),
        response,
    })
}

/// `processAction`'s `authenticationExecution`: the option must be one of the execution's; `Err` with the flow
/// exception otherwise.
pub(super) async fn chosen<'f>(
    run: &Run<'_>,
    flow: &'f [Execution],
    id: &str,
    chosen: &str,
) -> Result<&'f Execution, String> {
    selections(run, flow, id)
        .await?
        .into_iter()
        .find(|e| e.id == chosen)
        .ok_or_else(|| {
            "AuthenticationFlowException: Requested authentication execution is not allowed".into()
        })
}
