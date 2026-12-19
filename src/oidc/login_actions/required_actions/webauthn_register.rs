//! The `webauthn-register` and `webauthn-register-passwordless` required actions (`WebAuthnRegister`,
//! `WebAuthnPasswordlessRegister`): `webauthn-register.ftl` with the creation options of the realm's two-factor or
//! passwordless WebAuthn policy, and the registration the browser posts back, verified as webauthn4j's
//! `WebAuthnRegistrationManager` verifies it (module [`registration`]) and stored as a `webauthn` /
//! `webauthn-passwordless` credential.

use base64::Engine;
use serde_json::json;

use super::{
    AttributeValue, EventBuilder, FormMessage, Page, Params, Phase, Response, action_form, blank,
    logout_other_sessions,
};
use crate::oidc::browser::Headers;
use crate::store;

pub mod registration;

/// `WebAuthnConstants.AUTH_CHALLENGE_NOTE`.
const CHALLENGE_NOTE: &str = "WEBAUTH_CHALLENGE";
/// `Messages.WEBAUTHN_ERROR_REGISTER_VERIFICATION`.
const ERROR_REGISTER_VERIFICATION: &str = "webauthn-error-register-verification";
/// `Messages.WEBAUTHN_ERROR_REGISTRATION`.
const ERROR_REGISTRATION: &str = "webauthn-error-registration";
/// `Messages.WEBAUTHN_REGISTER_TITLE`.
const REGISTER_TITLE: &str = "webauthn-registration-title";

/// Whether `provider_id` is one of the two WebAuthn registration actions.
pub fn handles(provider_id: &str) -> bool {
    matches!(
        provider_id,
        "webauthn-register" | "webauthn-register-passwordless"
    )
}

/// `getCredentialType()`: `WebAuthnCredentialModel.TYPE_TWOFACTOR` or `TYPE_PASSWORDLESS`.
pub fn credential_type(provider_id: &str) -> &'static str {
    if provider_id == "webauthn-register-passwordless" {
        "webauthn-passwordless"
    } else {
        "webauthn"
    }
}

/// `RealmAdapter.getWebAuthnPolicy(attributePrefix)`: the realm attributes (suffix `Passwordless` for the passwordless
/// policy) with the defaults of `WebAuthnPolicyTwoFactorDefaults` / `WebAuthnPolicyPasswordlessDefaults`.
pub struct Policy {
    pub rp_entity_name: String,
    pub signature_algorithms: Vec<String>,
    pub rp_id: String,
    pub attestation_conveyance_preference: String,
    pub authenticator_attachment: String,
    pub require_resident_key: String,
    pub user_verification_requirement: String,
    pub create_timeout: i64,
    pub avoid_same_authenticator_register: bool,
    pub acceptable_aaguids: Vec<String>,
    pub extra_origins: Vec<String>,
}

impl Policy {
    pub fn of(realm: &crate::realm::Realm, passwordless: bool) -> Policy {
        let attr = |name: &str| {
            crate::oidc::login_actions::reset_credentials::webauthn_policy_attribute(
                realm,
                passwordless,
                name,
            )
        };
        let split = |v: Option<String>| -> Vec<String> {
            v.map(|v| v.split(',').map(str::to_owned).collect())
                .unwrap_or_default()
        };
        let not_specified = || "not specified".to_owned();
        Policy {
            rp_entity_name: attr("RpEntityName").unwrap_or_else(|| "keycloak".into()),
            signature_algorithms: attr("SignatureAlgorithms")
                .map(|v| split(Some(v)))
                .unwrap_or_else(|| vec!["ES256".into(), "RS256".into()]),
            rp_id: attr("RpId").unwrap_or_default(),
            attestation_conveyance_preference: attr("AttestationConveyancePreference")
                .unwrap_or_else(not_specified),
            authenticator_attachment: attr("AuthenticatorAttachment").unwrap_or_else(not_specified),
            require_resident_key: attr("RequireResidentKey").unwrap_or_else(|| {
                if passwordless {
                    "Yes".into()
                } else {
                    not_specified()
                }
            }),
            user_verification_requirement: attr("UserVerificationRequirement").unwrap_or_else(
                || {
                    if passwordless {
                        "required".into()
                    } else {
                        not_specified()
                    }
                },
            ),
            create_timeout: attr("CreateTimeout")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0),
            avoid_same_authenticator_register: attr("AvoidSameAuthenticatorRegister")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            acceptable_aaguids: split(attr("AcceptableAaguids")),
            extra_origins: split(attr("ExtraOrigins")),
        }
    }
}

/// `convertSignatureAlgorithms`: the COSE identifiers of the policy's algorithms, unknown names left out.
fn cose_algorithms(names: &[String]) -> Vec<i64> {
    names
        .iter()
        .filter_map(|s| match s.as_str() {
            "ES256" => Some(-7),
            "RS256" => Some(-257),
            "ES384" => Some(-35),
            "RS384" => Some(-258),
            "ES512" => Some(-36),
            "RS512" => Some(-259),
            "Ed25519" => Some(-8),
            "RS1" => Some(-65535),
            _ => None,
        })
        .collect()
}

/// `context.getUriInfo().getBaseUri()`: its origin (`UriUtils.getOrigin`) and host.
fn base_origin(phase: &Phase<'_>) -> (String, String) {
    let base = crate::hostname::frontend(phase.request, Some(phase.realm));
    let (scheme, rest) = base.split_once("://").unwrap_or(("http", base.as_str()));
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default().to_owned()
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(h, _)| h)
            .to_owned()
    };
    (format!("{scheme}://{authority}"), host)
}

/// `isFormDataRequest`: a form-encoded request's `isSetRetry`.
fn posted_retry(phase: &Phase<'_>) -> Option<String> {
    let form_request = phase.request.header("content-type").is_some_and(|t| {
        t.to_ascii_lowercase()
            .starts_with("application/x-www-form-urlencoded")
    });
    if !form_request {
        return None;
    }
    Params(crate::oidc::form(phase.request))
        .first("isSetRetry")
        .map(str::to_owned)
}

/// `requiredActionChallenge` with `kc_action_parameter` `skip_if_exists` and a stored credential of the type: `true`,
/// the action succeeds without a page.
pub fn skips(phase: &Phase<'_>, provider_id: &str) -> bool {
    let kind = credential_type(provider_id);
    phase.tab.note(super::KC_ACTION_PARAMETER) == Some("skip_if_exists")
        && phase.user.credentials.iter().any(|c| c.kind == kind)
}

/// `requiredActionChallenge`: a new challenge (kept in the session's notes) and `webauthn-register.ftl` with the
/// policy's creation options.
pub async fn challenge(
    phase: &mut Phase<'_>,
    provider_id: &str,
    is_set_retry: Option<String>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    use rand::RngCore;
    let passwordless = provider_id == "webauthn-register-passwordless";
    let kind = credential_type(provider_id);
    let user_id = crate::crypto::b64url(phase.user.id.as_bytes());
    // `DefaultChallenge()`: 16 random bytes.
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let challenge = crate::crypto::b64url(&bytes);
    phase.state.set_note(CHALLENGE_NOTE, &challenge);
    let policy = Policy::of(phase.realm, passwordless);
    let rp_id = if policy.rp_id.is_empty() {
        base_origin(phase).1
    } else {
        policy.rp_id.clone()
    };
    let exclude = if policy.avoid_same_authenticator_register {
        phase
            .user
            .credentials
            .iter()
            .filter(|c| c.kind == kind)
            .filter_map(|c| {
                let data: serde_json::Value = serde_json::from_str(&c.credential_data).ok()?;
                // `Base64Url.encodeBase64ToBase64Url` of the stored standard base64.
                let id = data["credentialId"].as_str()?;
                Some(id.trim_end_matches('=').replace('+', "-").replace('/', "_"))
            })
            .collect::<Vec<_>>()
            .join(",")
    } else {
        String::new()
    };
    let mut attributes = vec![
        ("challenge".to_owned(), AttributeValue::Str(challenge)),
        ("userid".to_owned(), AttributeValue::Str(user_id)),
        (
            "username".to_owned(),
            AttributeValue::Str(phase.user.username.clone()),
        ),
        (
            "rpEntityName".to_owned(),
            AttributeValue::Str(policy.rp_entity_name.clone()),
        ),
        (
            "signatureAlgorithms".to_owned(),
            AttributeValue::LongList(cose_algorithms(&policy.signature_algorithms)),
        ),
        ("rpId".to_owned(), AttributeValue::Str(rp_id)),
        (
            "attestationConveyancePreference".to_owned(),
            AttributeValue::Str(policy.attestation_conveyance_preference.clone()),
        ),
        (
            "authenticatorAttachment".to_owned(),
            AttributeValue::Str(policy.authenticator_attachment.clone()),
        ),
        (
            "requireResidentKey".to_owned(),
            AttributeValue::Str(policy.require_resident_key.clone()),
        ),
        (
            "userVerificationRequirement".to_owned(),
            AttributeValue::Str(policy.user_verification_requirement.clone()),
        ),
        (
            "createTimeout".to_owned(),
            AttributeValue::Int(policy.create_timeout),
        ),
        (
            "excludeCredentialIds".to_owned(),
            AttributeValue::Str(exclude),
        ),
    ];
    if let Some(retry) = is_set_retry {
        attributes.push(("isSetRetry".to_owned(), AttributeValue::Str(retry)));
    }
    action_form(
        phase,
        provider_id,
        Page::WebauthnRegister,
        Vec::new(),
        attributes,
        headers,
        replace_history,
    )
    .await
}

/// The challenge of a request that reaches the action without a post of its own (the first page, a GET): its form
/// `isSetRetry` when it is a form post.
pub async fn first_challenge(
    phase: &mut Phase<'_>,
    provider_id: &str,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let retry = posted_retry(phase);
    challenge(phase, provider_id, retry, headers, replace_history).await
}

/// What `processAction` ended in.
pub enum Outcome {
    /// `isSetRetry`: the challenge again, with that value.
    Retry(String),
    /// `setErrorResponse` (its events sent): the error page with the message key and its parameter.
    Failed(&'static str, String),
    /// The credential is stored: `context.success()`.
    Success,
}

/// `processAction`.
pub async fn process(
    phase: &mut Phase<'_>,
    provider_id: &str,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Outcome, String> {
    let passwordless = provider_id == "webauthn-register-passwordless";
    let kind = credential_type(provider_id);
    if let Some(retry) = posted.first("isSetRetry").filter(|v| !v.is_empty()) {
        return Ok(Outcome::Retry(retry.to_owned()));
    }
    let original = event.event_type().unwrap_or_default().to_owned();
    event
        .event("UPDATE_CREDENTIAL")
        .detail("credential_type", Some(kind));
    // The error of `navigator.credentials.create()`.
    if let Some(message) = posted.first("error").filter(|v| !v.is_empty()) {
        let message = message.to_owned();
        error_events(ERROR_REGISTER_VERIFICATION, &message, &original, event);
        return Ok(Outcome::Failed(ERROR_REGISTER_VERIFICATION, message));
    }
    let policy = Policy::of(phase.realm, passwordless);
    let (origin, host) = base_origin(phase);
    let rp_id = if policy.rp_id.is_empty() {
        host
    } else {
        policy.rp_id.clone()
    };
    let label = posted.first("authenticatorLabel").map(str::to_owned);
    // `Base64.getUrlDecoder().decode(null)` throws before the verification's `try`.
    let decode = |name: &str| -> Result<Vec<u8>, String> {
        let Some(v) = posted.first(name) else {
            return Err("java.lang.NullPointerException".into());
        };
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(v.trim_end_matches('='))
            .map_err(|e| format!("java.lang.IllegalArgumentException: {e}"))
    };
    let client_data_json = decode("clientDataJSON")?;
    let attestation_object = decode("attestationObject")?;
    let public_key_credential_id = posted.first("publicKeyCredentialId").map(str::to_owned);
    let mut origins = policy.extra_origins.clone();
    origins.push(origin);
    let challenge = phase.state.note(CHALLENGE_NOTE).map(str::to_owned);
    let transports: Vec<String> = posted
        .first("transports")
        .filter(|t| !blank(Some(t)))
        .map(|t| {
            let mut seen = Vec::new();
            for t in t.split(',') {
                if !seen.iter().any(|s: &String| s == t) {
                    seen.push(t.to_owned());
                }
            }
            seen
        })
        .unwrap_or_default();
    if posted.first("logout-sessions") == Some("on") {
        let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
        logout_other_sessions(
            phase.request,
            phase.realm,
            &user_id,
            &root_id,
            event,
            ("logout_triggered_by_required_action", provider_id),
        )
        .await?;
    }
    let trust_anchors: Vec<Vec<u8>> = crate::outgoing::trust()
        .certificates
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    let expected = registration::Expected {
        origins: &origins,
        rp_id: &rp_id,
        challenge: challenge.as_deref(),
        user_verification_required: policy.user_verification_requirement == "required",
        none_allowed: matches!(
            policy.attestation_conveyance_preference.as_str(),
            "not specified" | "none"
        ),
        trust_anchors: &trust_anchors,
    };
    let registered = registration::verify(&expected, &client_data_json, &attestation_object)
        .and_then(|r| {
            if policy.acceptable_aaguids.is_empty()
                || policy.acceptable_aaguids.iter().any(|a| *a == r.aaguid)
            {
                Ok(r)
            } else {
                Err(format!("not acceptable aaguid = {}", r.aaguid))
            }
        });
    let registered = match registered {
        Ok(r) => r,
        Err(message) => {
            error_events(ERROR_REGISTRATION, &message, &original, event);
            return Ok(Outcome::Failed(ERROR_REGISTRATION, message));
        }
    };
    // `WebAuthnCredentialProvider.getCredentialModelFromCredentialInput` and `createCredential`.
    let credential_data = credential_data(&registered, &transports);
    let priority = phase
        .user
        .credentials
        .iter()
        .map(|c| c.priority)
        .max()
        .map_or(10, |p| p + 10);
    let id = crate::crypto::uuid_v4();
    store::backend()
        .execute(&[store::Write::Insert {
            table: "credential",
            values: vec![
                ("id", json!(id)),
                ("type", json!(kind)),
                ("user_id", json!(phase.user.id)),
                ("created_date", json!(crate::clock::current_time_millis())),
                ("user_label", json!(label)),
                ("secret_data", json!("{}")),
                ("credential_data", json!(credential_data)),
                ("priority", json!(priority)),
                ("version", json!(0)),
            ],
        }])
        .await?;
    if let Some(stored) = crate::users::by_id(&phase.user.id).await? {
        phase.user.credentials = stored.credentials;
    }
    event
        .detail(
            "public_key_credential_id",
            public_key_credential_id.as_deref(),
        )
        .detail("public_key_credential_label", label.as_deref())
        .detail("public_key_credential_aaguid", Some(&registered.aaguid));
    // `context.getEvent().clone().event(originalEventType).success()`, before the engine's `UPDATE_CREDENTIAL`.
    event.send_copy(|deprecated| {
        deprecated.event(&original);
        deprecated.success();
    });
    phase.state.remove_note(CHALLENGE_NOTE);
    Ok(Outcome::Success)
}

/// `WebAuthnCredentialData` as `WebAuthnCredentialModel.create` serialises it: the credential id in standard padded
/// base64, the COSE key base64url (`CredentialPublicKeyConverter`), no attestation statement.
fn credential_data(r: &registration::Registered, transports: &[String]) -> String {
    format!(
        "{{\"aaguid\":{},\"credentialId\":{},\"counter\":{},\"credentialPublicKey\":{},\"attestationStatementFormat\":{},\"transports\":{}}}",
        json!(r.aaguid),
        json!(base64::engine::general_purpose::STANDARD.encode(&r.credential_id)),
        r.sign_count,
        json!(crate::crypto::b64url(&r.cose_key)),
        json!(r.attestation_format),
        json!(transports),
    )
}

/// `setErrorResponse`'s events: the error and its deprecated clone of the original event type.
fn error_events(case: &str, message: &str, original: &str, event: &mut EventBuilder) {
    let error = if case == ERROR_REGISTER_VERIFICATION {
        "invalid_user_credentials"
    } else {
        "invalid_registration"
    };
    event
        .detail("web_authn_registration_error", Some(case))
        // An exception without a message (a `BufferUnderflowException`, shown as `null`) sets no detail.
        .detail(
            "web_authn_registration_error_detail",
            (message != "null").then_some(message),
        );
    // `WEBAUTHN_ERROR_REGISTER_VERIFICATION` sends the event before its deprecated clone,
    // `WEBAUTHN_ERROR_REGISTRATION` the clone first.
    let deprecated = |e: &mut EventBuilder| {
        e.event(original);
        e.error(error);
    };
    if case == ERROR_REGISTER_VERIFICATION {
        event.send_copy(|e| e.error(error));
        event.send_copy(deprecated);
    } else {
        event.send_copy(deprecated);
        event.send_copy(|e| e.error(error));
    }
}

/// `setErrorResponse`'s page: `webauthn-error.ftl` with the message and `webAuthnTitle`.
pub async fn error_page(
    phase: &mut Phase<'_>,
    provider_id: &str,
    case: &str,
    message: &str,
    headers: Headers,
) -> Response {
    let errors = vec![FormMessage {
        field: None,
        message: case.to_owned(),
        parameters: vec![message.to_owned()],
    }];
    action_form(
        phase,
        provider_id,
        Page::LoginWebauthnError,
        errors,
        vec![(
            "webAuthnTitle".to_owned(),
            AttributeValue::Str(REGISTER_TITLE.to_owned()),
        )],
        headers,
        true,
    )
    .await
}
