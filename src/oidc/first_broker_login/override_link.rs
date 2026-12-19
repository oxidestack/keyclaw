//! `idp-confirm-override-link` (`IdpConfirmOverrideLinkAuthenticator`): the existing user already has a
//! link to the brokered identity's provider, so the user confirms replacing it.
//!
//! - `authenticateImpl`: no link to the provider succeeds; otherwise `login-idp-link-confirm-override.ftl` (200) with
//!   the `federatedIdentityConfirmOverrideMessage` error.
//! - `actionImpl`: `confirmOverride` sets the `OVERRIDE_LINK` auth note and succeeds; any other `submitAction` is the
//!   `Unknown action` flow exception.
//! - `IdentityBrokerService.checkOverrideLink` ([`previous_link`]): after the flow, the old link goes before the new
//!   one is added, with a `FEDERATED_IDENTITY_OVERRIDE_LINK` event.

use serde_json::json;

use super::existing;
use super::{Challenge, FlowError, Run, Walked, flow_exception, mark_completed};
use crate::oidc::Params;
use crate::realm::model::Execution;
use crate::store;
use crate::theme::login_forms::{AttributeValue, FormMessage, MessageType, Page};

/// `IdpConfirmOverrideLinkAuthenticator.OVERRIDE_LINK`.
pub(super) const OVERRIDE_LINK: &str = "OVERRIDE_LINK";

/// The `federated_username` of the user's link to `alias`, when there is one (`getFederatedIdentity`); the outer
/// `Option` is the link, the inner its username.
async fn link_username(user_id: &str, alias: &str) -> Result<Option<Option<String>>, String> {
    let rows = store::backend()
        .select(
            "federated_identity",
            &[
                ("identity_provider", json!(alias)),
                ("user_id", json!(user_id)),
            ],
        )
        .await?;
    Ok(rows
        .iter()
        .next()
        .map(|row| row.opt("federated_username").map(str::to_owned)))
}

/// `IdpConfirmOverrideLinkAuthenticator.authenticateImpl`.
pub(super) async fn authenticate(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let user = existing::existing_user(run).await??;
    let alias = run.context.alias();
    let Some(old) = link_username(&user.id, &alias).await? else {
        mark_completed(run.state, &e.id);
        return Ok(Walked::Successful);
    };
    let new = run.context.broker_username().unwrap_or_default();
    let (capitalized, display) = existing::idp_names(run);
    let response = super::form_page(run, &e.id, Page::LoginIdpLinkConfirmOverride, |forms| {
        forms
            .attributes
            .push(("idpAlias".into(), AttributeValue::Str(capitalized)));
        forms
            .attributes
            .push(("idpDisplayName".into(), AttributeValue::Str(display)));
        forms.messages = vec![FormMessage {
            field: None,
            message: "federatedIdentityConfirmOverrideMessage".into(),
            parameters: vec![
                user.username.clone(),
                alias.clone(),
                new,
                alias.clone(),
                old.unwrap_or_default(),
            ],
        }];
        forms.message_type = MessageType::Error;
    })
    .await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `IdpConfirmOverrideLinkAuthenticator.actionImpl`: any `submitAction` but `confirmOverride` is the `Unknown action`
/// flow exception (`INTERNAL_ERROR`).
pub(super) fn action(run: &mut Run<'_>, e: &Execution) -> Result<(), String> {
    let posted = Params(crate::oidc::form(run.request));
    let action = posted.first("submitAction");
    if action != Some("confirmOverride") {
        return Err(flow_exception(
            FlowError::InternalError,
            &format!("Unknown action: {}", action.unwrap_or("null")),
        ));
    }
    run.state.set_note(OVERRIDE_LINK, "true");
    mark_completed(run.state, &e.id);
    Ok(())
}

/// `IdentityBrokerService.checkOverrideLink`: with the `OVERRIDE_LINK` note, the user's link to `alias` that the new
/// one replaces, as its `federated_username`; `None` when there is nothing to remove.
pub(super) async fn previous_link(
    state: &crate::oidc::login_actions::required_actions::TabState,
    user_id: &str,
    alias: &str,
) -> Result<Option<Option<String>>, String> {
    if !state
        .note(OVERRIDE_LINK)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return Ok(None);
    }
    link_username(user_id, alias).await
}
