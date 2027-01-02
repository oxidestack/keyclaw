//! Passkeys on the username/password form: `WebAuthnConditionalUIAuthenticator` as
//! `UsernamePasswordForm` embeds it.
//!
//! - [`conditional_ui`] is `fillContextForm`: when the feature and the realm's passwordless policy allow passkeys, the
//!   login page carries the conditional UI (`passkeys.ftl`): a new challenge kept in the tab's auth note, the
//!   relying party, the policy's timeout and user verification, and the passkeys of the flow's user when it has one.
//! - [`action`] is `WebAuthnPasswordlessAuthenticator.action` -> `WebAuthnAuthenticator.action` for a post that
//!   carries `authenticatorData` or `error`: the user comes from the assertion's user handle, the credential from its
//!   id, and `WebAuthnCredentialProvider.isValid` is [`webauthn_assertion::verify`](super::reset_credentials).

use base64::Engine;
use serde_json::{Value, json};

use super::required_actions::TabState;
use super::reset_credentials::webauthn_assertion;
use crate::http1::Request;
use crate::oidc::Params;
use crate::oidc::event::{EventBuilder, details};
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::theme::login_forms::AttributeValue;
use crate::users::User;

/// `WebAuthnConstants.AUTH_CHALLENGE_NOTE`.
pub const CHALLENGE_NOTE: &str = "WEBAUTH_CHALLENGE";
/// `WebAuthnCredentialModel.TYPE_PASSWORDLESS`.
pub const PASSWORDLESS: &str = "webauthn-passwordless";

/// `WebAuthnConditionalUIAuthenticator.isPasskeysEnabled`: the feature and the realm's passwordless policy.
pub fn enabled(realm: &Realm) -> bool {
    crate::realm::features::enabled("passkeys")
        && realm
            .attribute("webAuthnPolicyPasskeysEnabledPasswordless")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// Whether a post is a passkey form submission (`UsernamePasswordForm.action`: `authenticatorData` or `error`).
pub fn posted(posted: &Params) -> bool {
    posted
        .0
        .iter()
        .any(|(k, _)| k == "authenticatorData" || k == "error")
}

/// `isConditionalPasskeysEnabled(user)`: passkeys are on and the flow has no user, or one with a passkey.
pub fn conditional_for(realm: &Realm, user: Option<&User>) -> bool {
    enabled(realm) && user.is_none_or(|u| u.credentials.iter().any(|c| c.kind == PASSWORDLESS))
}

/// `WebAuthnConditionalUIAuthenticator.fillContextForm` (`WebAuthnAuthenticator.fillContextForm` over the
/// passwordless policy), for the flow's `user` when it has one; empty unless [`conditional_for`].
pub fn conditional_ui(
    request: &Request,
    realm: &Realm,
    state: &mut TabState,
    user: Option<&User>,
) -> Vec<(String, AttributeValue)> {
    if !conditional_for(realm, user) {
        return Vec::new();
    }
    let mut out = vec![(
        "enableWebAuthnConditionalUI".to_owned(),
        AttributeValue::Bool(true),
    )];
    // `DefaultChallenge`: 16 random bytes.
    let challenge = crate::crypto::b64url(&crate::crypto::random_bytes(16));
    state.set_note(CHALLENGE_NOTE, &challenge);
    out.push(("challenge".into(), AttributeValue::Str(challenge)));
    out.push((
        "rpId".into(),
        AttributeValue::Str(rp_id(request, realm, true)),
    ));
    let timeout = attribute(realm, "webAuthnPolicyCreateTimeoutPasswordless")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    out.push(("createTimeout".into(), AttributeValue::Int(timeout)));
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
    let verification = attribute(
        realm,
        "webAuthnPolicyUserVerificationRequirementPasswordless",
    )
    .unwrap_or("required")
    .to_owned();
    out.push(("userVerification".into(), AttributeValue::Str(verification)));
    out.push((
        "shouldDisplayAuthenticators".into(),
        AttributeValue::Bool(user.is_some()),
    ));
    out
}

/// `WebAuthnAuthenticator.fillContextForm` of the standalone executions (`webauthn-authenticator` for the flow's
/// user, `webauthn-authenticator-passwordless` for none or the flow's): a new challenge kept in the tab's note, the
/// policy's relying party id, timeout and user verification, and the user's authenticators.
pub fn authenticate_attributes(
    request: &Request,
    realm: &Realm,
    state: &mut TabState,
    user: Option<&User>,
    passwordless: bool,
) -> Vec<(String, AttributeValue)> {
    let challenge = crate::crypto::b64url(&crate::crypto::random_bytes(16));
    state.set_note(CHALLENGE_NOTE, &challenge);
    let kind = credential_type(passwordless);
    let authenticators: Vec<_> = user
        .iter()
        .flat_map(|u| u.credentials.iter().filter(|c| c.kind == kind))
        .map(super::reset_credentials::webauthn_authenticator_view)
        .collect();
    let timeout = policy(realm, passwordless, "CreateTimeout")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut out = vec![
        ("challenge".to_owned(), AttributeValue::Str(challenge)),
        (
            "rpId".into(),
            AttributeValue::Str(rp_id(request, realm, passwordless)),
        ),
        ("createTimeout".into(), AttributeValue::Int(timeout)),
    ];
    if user.is_some() {
        out.push((
            "authenticators".into(),
            AttributeValue::WebAuthnAuthenticators(authenticators),
        ));
    }
    out.push((
        "isUserIdentified".into(),
        AttributeValue::Str(user.is_some().to_string()),
    ));
    out.push((
        "userVerification".into(),
        AttributeValue::Str(
            policy(realm, passwordless, "UserVerificationRequirement")
                .unwrap_or(if passwordless {
                    "required"
                } else {
                    "not specified"
                })
                .to_owned(),
        ),
    ));
    // `WebAuthnPasswordlessAuthenticator.shouldDisplayAuthenticators`: never.
    out.push((
        "shouldDisplayAuthenticators".into(),
        AttributeValue::Bool(user.is_some() && !passwordless),
    ));
    out
}

/// `createErrorResponse`'s attribute: the user's authenticators, when there is a user.
pub fn error_attributes(user: Option<&User>, passwordless: bool) -> Vec<(String, AttributeValue)> {
    let kind = credential_type(passwordless);
    user.map(|u| {
        let list: Vec<_> = u
            .credentials
            .iter()
            .filter(|c| c.kind == kind)
            .map(super::reset_credentials::webauthn_authenticator_view)
            .collect();
        vec![(
            "authenticators".to_owned(),
            AttributeValue::WebAuthnAuthenticators(list),
        )]
    })
    .unwrap_or_default()
}

fn attribute<'r>(realm: &'r Realm, name: &str) -> Option<&'r str> {
    realm
        .attribute(name)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The realm's WebAuthn policy attribute `webAuthnPolicy<name>` (`Passwordless` suffix for the passwordless policy).
fn policy<'r>(realm: &'r Realm, passwordless: bool, name: &str) -> Option<&'r str> {
    let suffix = if passwordless { "Passwordless" } else { "" };
    attribute(realm, &format!("webAuthnPolicy{name}{suffix}"))
}

/// `WebAuthnCredentialModel.TYPE_TWOFACTOR` / `TYPE_PASSWORDLESS`.
pub fn credential_type(passwordless: bool) -> &'static str {
    if passwordless {
        PASSWORDLESS
    } else {
        "webauthn"
    }
}

/// `WebAuthnAuthenticator.getRpID`: the policy's, else the host of the base URI.
fn rp_id(request: &Request, realm: &Realm, passwordless: bool) -> String {
    policy(realm, passwordless, "RpId")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            // `getUriInfo().getBaseUri().getHost()`.
            let base = crate::oidc::verify::realm_base(request, realm).prefix;
            let authority = base
                .split_once("://")
                .map_or(base.as_str(), |(_, rest)| rest);
            let authority = authority.split('/').next().unwrap_or_default();
            match authority.strip_prefix('[') {
                Some(v6) => format!("[{}]", v6.split(']').next().unwrap_or_default()),
                None => authority.split(':').next().unwrap_or_default().to_owned(),
            }
        })
}

/// What [`action`] decided.
pub enum Action {
    /// `context.setUser(user)` and `context.success(webauthn-passwordless)`.
    Success(Box<User>),
    /// `context.failure(error, response)` with the login page and this error message.
    Failed(&'static str),
    /// [`Action::Failed`] of a standalone execution whose context has a user (the flow's, or the one a typed username
    /// named): the error page shows it and lists its authenticators.
    FailedUser(&'static str, Box<User>),
    /// `context.attempted()`: an empty form without a user handle, or a typed username that names no usable user,
    /// with the message `UsernameForm.validateUser` had already put on the request's form.
    Attempted(Option<&'static str>),
}

/// `setDuplicateUserChallenge`'s message for the duplicated field.
fn exists_message(field: crate::users::Duplicate) -> &'static str {
    match field {
        crate::users::Duplicate::Email => "emailExistsMessage",
        crate::users::Duplicate::Username => "usernameExistsMessage",
    }
}

/// `WebAuthnPasswordlessAuthenticator.action` for a post that [`posted`] recognised (the passkey form of the
/// username/password form), with the flow's user when it has one.
pub async fn action(
    request: &Request,
    realm: &Realm,
    state: &TabState,
    posted: &Params,
    event: &mut EventBuilder,
    context_user: Option<User>,
) -> Result<Action, String> {
    passwordless_action(request, realm, state, posted, event, context_user).await
}

/// `WebAuthnPasswordlessAuthenticator.action` (after its `cancel` check) with the flow's user (`context.getUser()`),
/// when one is set: only without one is a username typed next to the assertion looked up, and its user the flow's
/// (`UsernameForm.validateUser`; the order is Keycloak 26.8.4's); without a username the form must name a user handle.
pub async fn passwordless_action(
    request: &Request,
    realm: &Realm,
    state: &TabState,
    posted: &Params,
    event: &mut EventBuilder,
    context_user: Option<User>,
) -> Result<Action, String> {
    let mut flow_user: Option<User> = context_user;
    let username = posted.first("username").map(str::trim).unwrap_or_default();
    if !username.is_empty() && flow_user.is_some() {
        // The selected user is the one the assertion has to be of.
    } else if !username.is_empty() {
        event.detail(details::USERNAME, Some(username));
        // `getUser`'s `catch (ModelDuplicateException)`: an `ldap` import's duplicate is logged, then
        // `setDuplicateUserChallenge` (by the exception's field).
        let found = match crate::oidc::password::find_user(realm, username).await {
            Ok(found) => found,
            Err(crate::users::UserError::Duplicate(d)) => {
                crate::ldap::log_model_duplicate(&d);
                event.error(match d.field {
                    crate::users::Duplicate::Email => "email_in_use",
                    crate::users::Duplicate::Username => "username_in_use",
                });
                return Ok(Action::Attempted(Some(exists_message(d.field))));
            }
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
        if let Ok(Some(user)) = &found
            && let Some(error) = crate::admin::attack_detection::disabled_error(realm, user)
        {
            // `AbstractUsernameFormAuthenticator.enabledUser`: `isDisabledByBruteForce` (a lockout), then
            // `context.attempted()`.
            event.user(Some(&user.id));
            event.error(error);
            return Ok(Action::Attempted(Some(
                if error == "user_temporarily_disabled" {
                    "accountTemporarilyDisabledMessage"
                } else {
                    "accountPermanentlyDisabledMessage"
                },
            )));
        }
        match found {
            Ok(Some(user)) if user.enabled => flow_user = Some(user),
            Ok(None) => {
                // `testInvalidUser`, then `context.attempted()`.
                crate::oidc::password::dummy_hash(realm);
                event.error("user_not_found");
                return Ok(Action::Attempted(Some(
                    if realm.column_bool("login_with_email_allowed") {
                        "invalidUsernameOrEmailMessage"
                    } else {
                        "invalidUsernameMessage"
                    },
                )));
            }
            Ok(Some(user)) => {
                // `AbstractUsernameFormAuthenticator.enabledUser`: the `user_disabled` error (with the user), then
                // `context.attempted()`.
                event.user(Some(&user.id));
                event.error("user_disabled");
                return Ok(Action::Attempted(Some("accountDisabledMessage")));
            }
            Err(()) => {
                // `setDuplicateUserChallenge` (`ModelDuplicateException`, an email in two users), then
                // `context.attempted()`. The oracle cannot reach it: duplicate emails switch login with email off.
                event.error("email_in_use");
                return Ok(Action::Attempted(Some("emailExistsMessage")));
            }
        }
    } else if posted.first("userHandle").is_none() {
        return Ok(Action::Attempted(None));
    }
    let outcome = assertion(
        request,
        realm,
        state,
        posted,
        event,
        true,
        flow_user.clone(),
    )
    .await?;
    Ok(match (outcome, flow_user) {
        (Action::Failed(case), Some(user)) => Action::FailedUser(case, Box::new(user)),
        (other, _) => other,
    })
}

/// `WebAuthnAuthenticator.action` as the second factor: the flow's user is the one the form must authenticate.
pub async fn second_factor_action(
    request: &Request,
    realm: &Realm,
    state: &TabState,
    posted: &Params,
    event: &mut EventBuilder,
    user: User,
) -> Result<Action, String> {
    assertion(request, realm, state, posted, event, false, Some(user)).await
}

/// `WebAuthnAuthenticator.action`: the assertion of the browser API against the flow's user (`flow_user`) or the
/// user its handle names.
async fn assertion(
    request: &Request,
    realm: &Realm,
    state: &TabState,
    posted: &Params,
    event: &mut EventBuilder,
    passwordless: bool,
    flow_user: Option<User>,
) -> Result<Action, String> {
    let blank = |name: &str| posted.first(name).is_none_or(|v| v.trim().is_empty());
    event.detail("credential_type", Some(credential_type(passwordless)));
    let fail = |event: &mut EventBuilder, case: &'static str, error: &str, detail: Option<&str>| {
        event.detail("web_authn_authentication_error", Some(case));
        if let Some(detail) = detail {
            event.detail("web_authn_authentication_error_detail", Some(detail));
        }
        event.error(error);
        Ok(Action::Failed(case))
    };
    if let Some(message) = posted.first("error").filter(|v| !v.trim().is_empty()) {
        return fail(
            event,
            "webauthn-error-api-get",
            "not_allowed",
            Some(message),
        );
    }
    if blank("credentialId")
        || blank("clientDataJSON")
        || blank("authenticatorData")
        || blank("signature")
    {
        return fail(
            event,
            "webauthn-error-api-get",
            "not_allowed",
            Some("Missing compulsory webauthn parameters"),
        );
    }
    let decode =
        |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v.trim_end_matches('='));
    let handle = posted.first("userHandle").unwrap_or_default();
    let user = if handle.trim().is_empty() {
        // No resident key: the user of a previous step, if any.
        match flow_user {
            Some(user) => user,
            None => {
                return fail(
                    event,
                    "webauthn-error-user-not-found",
                    "user_not_found",
                    None,
                );
            }
        }
    } else {
        // The user handle is the user's id, as `WebAuthnRegister` encoded it.
        let user_id = decode(handle)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or("java.lang.IllegalArgumentException: Illegal base64 character")?;
        if let Some(first) = &flow_user
            && first.id != user_id
        {
            event.detail("first_authenticated_user_id", Some(&first.id));
            event.detail("web_authn_authenticated_user_id", Some(&user_id));
            return fail(
                event,
                "webauthn-error-different-user",
                "different_user_authenticated",
                None,
            );
        }
        match crate::users::by_id_in(&realm.id, &user_id).await? {
            Some(user) => user,
            None => {
                event.detail("web_authn_authenticated_user_id", Some(&user_id));
                return fail(
                    event,
                    "webauthn-error-user-not-found",
                    "user_not_found",
                    None,
                );
            }
        }
    };
    let credential_id = posted.first("credentialId").unwrap_or_default();
    let held = user
        .credentials
        .iter()
        .filter(|c| c.kind == credential_type(passwordless))
        .find(|c| {
            serde_json::from_str::<Value>(&c.credential_data)
                .ok()
                .and_then(|d| d["credentialId"].as_str().map(str::to_owned))
                .is_some_and(|id| id.trim_end_matches('=') == credential_id.trim_end_matches('='))
        })
        .cloned();
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(decode(credential_id).unwrap_or_default());
    let Some(credential) = held else {
        event.detail("web_authn_authenticated_user_id", Some(&user.id));
        event.detail("public_key_credential_id", Some(&encoded));
        return fail(
            event,
            "webauthn-error-user-not-found",
            "user_not_found",
            None,
        );
    };
    let verified = match (
        decode(posted.first("clientDataJSON").unwrap_or_default()),
        decode(posted.first("authenticatorData").unwrap_or_default()),
        decode(posted.first("signature").unwrap_or_default()),
    ) {
        (Ok(client_data), Ok(authenticator_data), Ok(signature)) => verify(
            request,
            realm,
            passwordless,
            state,
            &credential,
            &client_data,
            &authenticator_data,
            &signature,
        ),
        _ => Err("illegal base64 character".to_owned()),
    };
    if let Err(detail) = verified {
        return fail(
            event,
            "webauthn-error-auth-verification",
            "invalid_user_credentials",
            Some(&detail),
        );
    }
    // `WebAuthnCredentialProvider.isValid`: the stored counter (when it counts) grows by one, whatever the
    // authenticator presented.
    let data: Value =
        serde_json::from_str(&credential.credential_data).map_err(|e| e.to_string())?;
    let stored = data["counter"].as_u64().unwrap_or(0);
    if stored > 0 {
        // The document keeps its members' order: only the number changes.
        let data = credential.credential_data.replacen(
            &format!("\"counter\":{stored}"),
            &format!("\"counter\":{}", stored + 1),
            1,
        );
        let writes = [Write::Update {
            table: "credential",
            key: vec![("id", json!(credential.id))],
            set: vec![
                ("credential_data", json!(data)),
                ("version", json!(credential.version + 1)),
            ],
        }];
        store::backend().execute(&writes).await?;
    }
    // `context.setUser(user)` comes before these details and refuses a disabled user
    // (`AuthenticationProcessor.validateUser`).
    if user.enabled {
        event.detail(
            "web_authn_authenticator_user_verification_checked",
            Some(&user_verification_required(realm, passwordless).to_string()),
        );
        event.detail("public_key_credential_id", Some(&encoded));
    }
    Ok(Action::Success(Box::new(user)))
}

/// `isUVFlagChecked`: the policy requires user verification (the passwordless default does).
fn user_verification_required(realm: &Realm, passwordless: bool) -> bool {
    policy(realm, passwordless, "UserVerificationRequirement").unwrap_or(if passwordless {
        "required"
    } else {
        "not specified"
    }) == "required"
}

/// `WebAuthnCredentialProvider.isValid` for one stored credential: the server property (the request's origin and the
/// policy's extra origins, the relying party id, the tab's challenge) against the posted assertion.
fn verify(
    request: &Request,
    realm: &Realm,
    passwordless: bool,
    state: &TabState,
    credential: &crate::users::Credential,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let data: Value =
        serde_json::from_str(&credential.credential_data).map_err(|e| e.to_string())?;
    let mut origins = vec![crate::hostname::origin_of(request)];
    origins.extend(
        policy(realm, passwordless, "ExtraOrigins")
            .iter()
            .flat_map(|v| v.split(',').map(str::to_owned)),
    );
    let challenge = state
        .note(CHALLENGE_NOTE)
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
        .ok_or("no challenge")?;
    webauthn_assertion::verify(
        &webauthn_assertion::Expected {
            origins: &origins,
            rp_id: &rp_id(request, realm, passwordless),
            challenge: &challenge,
            user_verification_required: user_verification_required(realm, passwordless),
        },
        &webauthn_assertion::Stored {
            credential_public_key: data["credentialPublicKey"].as_str().unwrap_or_default(),
            counter: data["counter"].as_u64().unwrap_or(0),
        },
        &webauthn_assertion::Assertion {
            authenticator_data,
            client_data_json,
            signature,
        },
    )
}
