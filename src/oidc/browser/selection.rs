//! `AuthenticationSelectionResolver` over the browser flow: the options of a form's try another way
//! link, the select-authenticator page's options, and the per-tab `CHALLENGED` execution statuses
//! (`AuthenticationSessionModel.getExecutionStatus`) that `SessionCodeChecks` reads.
//!
//! The resolver is shared: [`Walk`] is what a flow's run offers it. The browser walk's [`Ctx`] is adapted here; the
//! first broker login (`first_broker_login/selection.rs`) and reset credentials adapt their own run state. In the
//! browser flow an execution is processed (`DefaultAuthenticationFlow.isProcessed`) when it succeeded (the context's
//! `completed`) or was attempted: the cookie, identity-provider redirector and organization authenticators attempt on
//! every walk that reaches them before the challenging form (the organization's own forms show no link); one stored
//! after that form has no status, so it is an option.

use super::{Ctx, Execution, is_condition, subflow_disabled};
use crate::oidc::login_actions::required_actions::TabState;
use crate::theme::login_forms::SelectionView;

/// The executions whose status is `CHALLENGED` (keyclaw's own note; the other statuses are derived from the walk),
/// space-separated: the executions that challenged last and have not succeeded, and the sub-flows above them.
pub const CHALLENGED: &str = "BROWSER_FLOW_CHALLENGED";
/// `AuthenticationProcessor.AUTHENTICATION_SELECTOR_SCREEN_DISPLAYED`: the execution whose next render is the select page
/// ([`selector_shown`]).
pub const SELECTOR_SCREEN: &str = "browser.auth.selector.screen.rendered";

/// The other stored statuses (`AuthenticationSessionModel.ExecutionStatus`), as `id=STATUS` pairs, space-separated:
/// keyclaw's own note. `SUCCESS` is the completed executions' note, `CHALLENGED` [`CHALLENGED`]. `SKIPPED` is
/// `FormAuthenticationFlow`'s (a form action that is not applicable), which the registration flow applies only as it
/// succeeds: no execution of the browser flow is `SKIPPED`.
pub const STATUSES: &str = "BROWSER_FLOW_STATUSES";
pub const ATTEMPTED: &str = "ATTEMPTED";
pub const SETUP_REQUIRED: &str = "SETUP_REQUIRED";
pub const SKIPPED: &str = "SKIPPED";

/// `CredentialTypeMetadata.DEFAULT_ICON_CSS_CLASS`.
const DEFAULT_ICON: &str = "kcAuthenticatorDefaultClass";

/// Whether the select page is shown for the execution `id`: `note` is the tab's [`SELECTOR_SCREEN`], which names the
/// execution the page was opened for (`DefaultAuthenticationFlow.processFlow` of Keycloak 26.8.4).
pub fn selector_shown(note: Option<&str>, id: &str) -> bool {
    note.is_some_and(|n| n.eq_ignore_ascii_case(id))
}

/// The stored statuses, `None` before any form of the tab was challenged.
pub fn stored(state: &TabState) -> Option<Vec<&str>> {
    state
        .note(CHALLENGED)
        .map(|c| c.split(' ').filter(|s| !s.is_empty()).collect())
}

fn put(state: &mut TabState, ids: &[String]) {
    // An empty list stays a (blank) note: the tab has stored statuses, none of them `CHALLENGED`.
    state.set_note(CHALLENGED, &ids.join(" "));
}

/// The stored status of `id` among `ATTEMPTED`, `SETUP_REQUIRED` and `SKIPPED`; `None` when the tab stored none for it.
pub fn status<'s>(state: &'s TabState, id: &str) -> Option<&'s str> {
    state
        .note(STATUSES)?
        .split(' ')
        .filter_map(|p| p.split_once('='))
        .find(|(i, _)| *i == id)
        .map(|(_, s)| s)
}

/// `setExecutionStatus(id, status)` of one of those statuses.
pub fn set_status(state: &mut TabState, id: &str, status: &str) {
    let mut pairs: Vec<String> = state
        .note(STATUSES)
        .unwrap_or_default()
        .split(' ')
        .filter(|p| !p.is_empty() && p.split_once('=').is_some_and(|(i, _)| i != id))
        .map(str::to_owned)
        .collect();
    pairs.push(format!("{id}={status}"));
    state.set_note(STATUSES, &pairs.join(" "));
}

/// The sub-flow executions from the top of `flow` down to the one holding `id` (outermost first), and the execution.
pub fn path<'f>(flow: &'f [Execution], id: &str) -> Option<(Vec<&'f Execution>, &'f Execution)> {
    for e in flow {
        if e.id == id {
            return Some((Vec::new(), e));
        }
        if let Some((mut above, found)) = path(&e.children, id) {
            above.insert(0, e);
            return Some((above, found));
        }
    }
    None
}

/// `setExecutionStatus(id, CHALLENGED)` of an authenticator and of every sub-flow the challenge passes through
/// (`DefaultAuthenticationFlow.java:139,418`).
pub fn mark_challenged(state: &mut TabState, flow: &[Execution], id: &str) {
    let mut ids: Vec<String> = stored(state)
        .unwrap_or_default()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut add = |x: &str| {
        if !ids.iter().any(|i| i == x) {
            ids.push(x.to_owned());
        }
    };
    if let Some((above, e)) = path(flow, id) {
        for a in above {
            add(&a.id);
        }
        add(&e.id);
    }
    put(state, &ids);
}

/// Any other status replaces `CHALLENGED` (`SUCCESS`, `ATTEMPTED`).
pub fn unmark_challenged(state: &mut TabState, id: &str) {
    if let Some(ids) = stored(state) {
        let ids: Vec<String> = ids
            .into_iter()
            .filter(|i| *i != id)
            .map(str::to_owned)
            .collect();
        put(state, &ids);
    }
}

/// The flow starts over (`resetFlow`, a restart): no statuses.
pub fn reset(state: &mut TabState) {
    state.remove_note(CHALLENGED);
    state.remove_note(STATUSES);
    state.remove_note(SELECTOR_SCREEN);
}

/// `getFlowIdOfTheHighestUsefulFlow`: the executions of the flow whose options count, `None` for the execution on
/// its own.
fn highest_useful_flow<'f>(flow: &'f [Execution], e: &'f Execution) -> Option<&'f [Execution]> {
    let (above, _) = path(flow, &e.id)?;
    let mut x = e;
    let mut level = above.len();
    let mut found: Option<&'f [Execution]> = None;
    loop {
        let parent: &'f [Execution] = if level == 0 {
            flow
        } else {
            &above[level - 1].children
        };
        match x.requirement {
            2 => found = Some(parent),
            0 | 1 => {
                if x.authenticator.is_none() {
                    found = Some(&x.children);
                }
                // The first execution of its flow lets the parent flow count as well.
                if parent.iter().position(|p| p.id == x.id) != Some(0) {
                    return found;
                }
                found = Some(parent);
            }
            _ => return found,
        }
        if level == 0 {
            return found;
        }
        level -= 1;
        x = above[level];
    }
}

/// What the resolver asks of a flow's run: the three flows that offer a try another way link (the browser flow, the
/// first broker login, reset credentials) keep their statuses in their own state.
pub trait Walk {
    /// `DefaultAuthenticationFlow.isProcessed`: the execution succeeded or was attempted.
    fn processed(&self, e: &Execution) -> bool;
    /// Whether the `CONDITIONAL` execution runs (a sub-flow whose conditions match); `None` for a condition the walk
    /// cannot evaluate.
    fn conditional_enabled(&self, e: &Execution) -> Option<bool>;
    /// The flow has a user (`getAuthenticatedUser() != null`).
    fn user_known(&self) -> bool;
    /// The user has a credential of the execution's type (`getStoredCredentialsStream` filtered by the
    /// `CredentialValidator`s' types); flows that do not track it keep every credential based option.
    fn credentialed(&self, _e: &Execution) -> bool {
        true
    }
    /// The user's credential types in `getStoredCredentialsStream` order: the credential based options follow it
    /// (`createAuthenticationSelectionList`). Empty: the flow's order.
    fn credential_order(&self) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Default)]
struct Collected<'f> {
    credential: Vec<&'f Execution>,
    other: Vec<&'f Execution>,
}

/// `addSimpleAuthenticationExecution`: the OTP form, `reset-otp`, the password form and the recovery-code form are the
/// credential based executions (`CredentialValidator`: `OTPFormAuthenticator`, `ResetOTP`, `PasswordForm`,
/// `RecoveryAuthnCodesFormAuthenticator`) the flows know; the others are not.
fn add_simple<'f>(walk: &impl Walk, e: &'f Execution, into: &mut Collected<'f>) {
    if walk.processed(e) {
        return;
    }
    if matches!(
        e.authenticator.as_deref(),
        Some(
            "auth-otp-form"
                | crate::oidc::conditional_otp::PROVIDER_ID
                | "reset-otp"
                | "auth-password-form"
                | "auth-recovery-authn-code-form"
                | "webauthn-authenticator"
                | "webauthn-authenticator-passwordless"
        )
    ) {
        into.credential.push(e);
    } else {
        into.other.push(e);
    }
}

/// `addAllExecutionsFromSubflow`: the first required execution (a conditional one whose conditions match), else
/// every alternative not yet processed, sub-flows recursively; `None` when a condition cannot be evaluated.
fn add_all<'f>(
    walk: &impl Walk,
    executions: &'f [Execution],
    into: &mut Collected<'f>,
) -> Option<bool> {
    let listed: Vec<&Execution> = executions
        .iter()
        .filter(|e| !is_condition(e) && e.requirement != 3)
        .collect();
    let required: Vec<&Execution> = listed
        .iter()
        .copied()
        .filter(|e| matches!(e.requirement, 0 | 1))
        .collect();
    if !required.is_empty() {
        let mut first = None;
        for e in required {
            if e.requirement == 0 || walk.conditional_enabled(e)? {
                first = Some(e);
                break;
            }
        }
        let Some(e) = first else {
            return Some(false);
        };
        if walk.processed(e) {
            return Some(false);
        }
        if e.authenticator.is_none() {
            return add_all(walk, &e.children, into);
        }
        add_simple(walk, e, into);
        return Some(true);
    }
    let mut any = false;
    for e in listed.into_iter().filter(|e| e.requirement == 2) {
        if walk.processed(e) {
            continue;
        }
        if e.authenticator.is_none() {
            any |= add_all(walk, &e.children, into)?;
        } else {
            add_simple(walk, e, into);
            any = true;
        }
    }
    Some(any)
}

/// `createAuthenticationSelectionList(model)` of the execution `id`: with a user the credential based options first,
/// then the others; without one only the others. Empty when the flow holds a condition the walk cannot evaluate.
pub fn resolve<'f>(flow: &'f [Execution], walk: &impl Walk, id: &str) -> Vec<&'f Execution> {
    let Some((_, e)) = path(flow, id) else {
        return Vec::new();
    };
    let mut collected = Collected::default();
    let ok = match highest_useful_flow(flow, e) {
        None => {
            add_simple(walk, e, &mut collected);
            Some(true)
        }
        Some(executions) => add_all(walk, executions, &mut collected),
    };
    if ok.is_none() {
        return Vec::new();
    }
    if walk.user_known() {
        let order = walk.credential_order();
        let mut credential = collected.credential;
        if !order.is_empty() {
            let rank = |e: &Execution| {
                super::credential_kind(e)
                    .and_then(|k| order.iter().position(|o| o == k))
                    .unwrap_or(usize::MAX)
            };
            credential.sort_by_key(|e| rank(e));
        }
        credential
            .into_iter()
            .filter(|e| walk.credentialed(e))
            .chain(collected.other)
            .collect()
    } else {
        // No user: the credential based authenticators that do not require one (`!requiresUser()`, the passwordless
        // WebAuthn execution) follow the others.
        let userless = collected
            .credential
            .into_iter()
            .filter(|e| e.authenticator.as_deref() == Some("webauthn-authenticator-passwordless"));
        collected.other.into_iter().chain(userless).collect()
    }
}

/// The browser walk's context, the tab's stored statuses and whether the tab has a user.
struct CtxWalk<'a, 'c>(&'a Ctx<'c>, &'a TabState, bool);

/// The cookie, `auth-spnego`, identity-provider redirector and organization authenticators: on a walk that reaches them before a
/// form they do not succeed (no SSO cookie, no `kc_idp_hint` or default provider, no organization), and the walk
/// stores them `ATTEMPTED`.
fn attempts_by_name(e: &Execution) -> bool {
    matches!(
        e.authenticator.as_deref(),
        Some(
            "auth-cookie"
                | "auth-spnego"
                | "identity-provider-redirector"
                | "organization"
                | super::X509_BROWSER
        )
    )
}

/// The [`attempts_by_name`] executions the walk reaches before the execution `challenged` (`DefaultAuthenticationFlow`
/// runs a level's executions in order and stops at the challenge, so the ones stored after it are never processed):
/// those standing before it in the flow's order, sub-flows depth first. All of them when `challenged` is not in the
/// flow.
fn attempted_before<'f>(flow: &'f [Execution], challenged: &str) -> Vec<&'f Execution> {
    fn each<'f>(flow: &'f [Execution], challenged: &str, out: &mut Vec<&'f Execution>) -> bool {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            if e.id == challenged {
                return true;
            }
            if attempts_by_name(e) {
                out.push(e);
            }
            if each(&e.children, challenged, out) {
                return true;
            }
        }
        false
    }
    let mut out = Vec::new();
    each(flow, challenged, &mut out);
    out
}

impl Walk for CtxWalk<'_, '_> {
    fn processed(&self, e: &Execution) -> bool {
        // `isProcessed`: `SUCCESS`, `SKIPPED`, `ATTEMPTED` or `SETUP_REQUIRED` (the attempted ones the walk reached are
        // among the stored statuses: [`derived_statuses`]).
        self.0.completed.contains(&e.id.as_str()) || status(self.1, &e.id).is_some()
    }

    fn conditional_enabled(&self, e: &Execution) -> Option<bool> {
        Some(e.authenticator.is_some() || !subflow_disabled(e, self.0, None)?)
    }

    fn user_known(&self) -> bool {
        self.2
    }

    fn credential_order(&self) -> Vec<String> {
        self.0.user().map(|u| u.order.clone()).unwrap_or_default()
    }

    fn credentialed(&self, e: &Execution) -> bool {
        // The WebAuthn forms are listed for a user who holds a credential of their type (`getStoredCredentialsStream`
        // against the `CredentialValidator`'s types); the other forms keep every option.
        match (e.authenticator.as_deref(), self.0.user()) {
            (Some("webauthn-authenticator"), Some(user)) => user.webauthn,
            (Some("webauthn-authenticator-passwordless"), Some(user)) => user.webauthn_passwordless,
            _ => true,
        }
    }
}

/// The executions the walk over `ctx` to the execution `challenged` leaves `ATTEMPTED` or `SETUP_REQUIRED` (stored per
/// tab where a form challenges): the cookie, redirector and organization authenticators before it, an OTP alternative
/// the user has no credential for (`CREDENTIAL_SETUP_REQUIRED` caught by the alternatives' loop), a required one
/// (`SETUP_REQUIRED`).
pub fn derived_statuses<'f>(
    flow: &'f [Execution],
    ctx: &Ctx<'_>,
    challenged: &str,
) -> Vec<(&'f Execution, &'static str)> {
    fn each<'f>(
        flow: &'f [Execution],
        ctx: &Ctx<'_>,
        out: &mut Vec<(&'f Execution, &'static str)>,
    ) {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            if matches!(
                e.authenticator.as_deref(),
                Some("auth-otp-form" | crate::oidc::conditional_otp::PROVIDER_ID)
            ) && e.requirement == 2
                && ctx.user().is_some_and(|u| !u.otp)
            {
                out.push((e, ATTEMPTED));
            } else if e.authenticator.as_deref() == Some("auth-recovery-authn-code-form")
                && e.requirement == 2
                && ctx.user().is_some_and(|u| !u.recovery)
            {
                out.push((e, ATTEMPTED));
            }
            each(&e.children, ctx, out);
        }
    }
    let mut out: Vec<(&'f Execution, &'static str)> = attempted_before(flow, challenged)
        .into_iter()
        .map(|e| (e, ATTEMPTED))
        .collect();
    each(flow, ctx, &mut out);
    for e in super::setup_required(flow, ctx) {
        out.push((e, SETUP_REQUIRED));
    }
    out
}

/// [`resolve`] over the browser walk's context and the tab's stored statuses.
pub fn selections<'f>(
    flow: &'f [Execution],
    ctx: &Ctx<'_>,
    state: &TabState,
    user_known: bool,
    id: &str,
) -> Vec<&'f Execution> {
    // `OrganizationAuthenticator` renders its forms (identity-first, select-organization, the unknown user) with
    // `OrganizationAwareAuthenticationContextBean(…, showTryAnotherWayLink = false)`
    // (`OrganizationAuthenticator.java:249,350,407`): no link on them, whatever the flow offers.
    if path(flow, id).is_some_and(|(_, e)| e.authenticator.as_deref() == Some("organization")) {
        return Vec::new();
    }
    let walk = CtxWalk(ctx, state, user_known);
    let options = resolve(flow, &walk, id);
    if options.len() > 1 {
        return options;
    }
    // `processSingleFlowExecutionModel` of a level's first alternative authenticator switches to the first option of
    // that authenticator's selection list, which can sit in an alternative sub-flow (the password form under a
    // conditional sub-flow beside an OTP form): the challenge keeps that list (`setAuthenticationSelections`).
    // The select-authenticator page lists the current execution's own options (`createSelectAuthenticatorsScreen`).
    if selector_shown(state.note(SELECTOR_SCREEN), id) {
        return options;
    }
    if let Some((above, e)) = path(flow, id)
        && e.requirement != 2
        && let Some(at) = above.iter().rposition(|a| a.requirement == 2)
    {
        let level: &[Execution] = if at == 0 {
            flow
        } else {
            &above[at - 1].children
        };
        let first = level
            .iter()
            .filter(|x| x.requirement == 2 && !is_condition(x))
            .find(|x| !walk.processed(x));
        if let Some(first) = first.filter(|f| f.authenticator.is_some()) {
            let switched = resolve(flow, &walk, &first.id);
            if switched.iter().any(|x| x.id == id) {
                return switched;
            }
        }
    }
    options
}

/// The browser walk's context alone (the executions that succeeded or were attempted), for the walk's own choice.
struct WalkOnly<'a, 'c>(&'a Ctx<'c>);

impl Walk for WalkOnly<'_, '_> {
    fn processed(&self, e: &Execution) -> bool {
        self.0
            .completed
            .iter()
            .any(|c| *c == e.id.as_str() || c.strip_prefix(super::ATTEMPTED) == Some(e.id.as_str()))
    }

    fn conditional_enabled(&self, e: &Execution) -> Option<bool> {
        Some(e.authenticator.is_some() || !subflow_disabled(e, self.0, None)?)
    }

    fn user_known(&self) -> bool {
        self.0.user().is_some()
    }
}

/// `addAllExecutionsFromSubflow` over one level of the flow: its credential based options in the flow's order (sub-flows
/// included), not yet processed.
pub(super) fn level_credential_options<'f>(
    ctx: &Ctx<'_>,
    level: &'f [Execution],
) -> Vec<&'f Execution> {
    let mut collected = Collected::default();
    match add_all(&WalkOnly(ctx), level, &mut collected) {
        Some(_) => collected.credential,
        None => Vec::new(),
    }
}

/// `AuthenticationSelectionOption` as the page reads it.
pub fn view(e: &Execution) -> SelectionView {
    let authenticator = e.authenticator.clone().unwrap_or_default();
    if matches!(
        authenticator.as_str(),
        "auth-otp-form" | "reset-otp" | crate::oidc::conditional_otp::PROVIDER_ID
    ) {
        // `OTPCredentialProvider.getCredentialTypeMetadata`.
        return SelectionView {
            auth_exec_id: e.id.clone(),
            display_name: "otp-display-name".into(),
            help_text: "otp-help-text".into(),
            icon_css_class: "kcAuthenticatorOTPClass".into(),
        };
    }
    if authenticator == "auth-password-form" {
        // `PasswordCredentialProvider.getCredentialTypeMetadata`.
        return SelectionView {
            auth_exec_id: e.id.clone(),
            display_name: "password-display-name".into(),
            help_text: "password-help-text".into(),
            icon_css_class: "kcAuthenticatorPasswordClass".into(),
        };
    }
    if let Some((name, help, icon)) = match authenticator.as_str() {
        // `WebAuthnCredentialProvider` / `WebAuthnPasswordlessCredentialProvider.getCredentialTypeMetadata`.
        "webauthn-authenticator" => Some((
            "webauthn-display-name",
            "webauthn-help-text",
            "kcAuthenticatorWebAuthnClass",
        )),
        "webauthn-authenticator-passwordless" => Some((
            "webauthn-passwordless-display-name",
            "webauthn-passwordless-help-text",
            "kcAuthenticatorWebAuthnPasswordlessClass",
        )),
        _ => None,
    } {
        return SelectionView {
            auth_exec_id: e.id.clone(),
            display_name: name.into(),
            help_text: help.into(),
            icon_css_class: icon.into(),
        };
    }
    if authenticator == "auth-recovery-authn-code-form" {
        // `RecoveryAuthnCodesCredentialProvider.getCredentialTypeMetadata`.
        return SelectionView {
            auth_exec_id: e.id.clone(),
            display_name: "recovery-authn-codes-display-name".into(),
            help_text: "recovery-authn-codes-help-text".into(),
            icon_css_class: "kcAuthenticatorRecoveryAuthnCodesClass".into(),
        };
    }
    SelectionView {
        auth_exec_id: e.id.clone(),
        display_name: format!("{authenticator}-display-name"),
        help_text: format!("{authenticator}-help-text"),
        icon_css_class: DEFAULT_ICON.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::selector_shown;

    /// The note names the execution the screen was opened for (Keycloak 26.8.4).
    #[test]
    fn the_selection_screen_is_of_the_execution_it_was_opened_for() {
        assert!(selector_shown(Some("a1"), "a1"));
        assert!(selector_shown(Some("A1"), "a1"));
        assert!(!selector_shown(Some("a1"), "b2"));
        assert!(!selector_shown(Some("true"), "a1"));
        assert!(!selector_shown(None, "a1"));
    }
}
