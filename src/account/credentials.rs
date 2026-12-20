//! `/credentials` of the account REST API (`AccountCredentialResource`): the credential types of the realm's flows
//! with the user's credentials, `PUT {id}/label` and the deprecated `DELETE {id}`.
//!
//! The credential providers are the built-in five (`AuthenticatorUtil.getCredentialProviders`): `password`, `otp`,
//! `webauthn`, `webauthn-passwordless` and `recovery-authn-codes`. A type is offered when an enabled execution of an
//! enabled flow has an authenticator whose reference category it is (`getEnabledCredentialTypes`).

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{Auth, MANAGE_ACCOUNT, NOT_FOUND, VIEW_PROFILE};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::store::{self, Write};

const METHOD_NOT_ALLOWED: &str = super::METHOD_NOT_ALLOWED;
const DISABLED: i64 = 3;

/// `CredentialTypeMetadata` of a provider, in `CredentialContainer`'s JSON order.
struct TypeMetadata {
    kind: &'static str,
    /// `Category.order`: basic authentication 1, two factor 2, passwordless 3.
    order: u8,
    category: &'static str,
    display_name: &'static str,
    help_text: &'static str,
    icon: &'static str,
    create_action: Option<&'static str>,
    update_action: Option<&'static str>,
    removeable: bool,
}

/// `CredentialProvider.getCredentialTypeMetadata` of the built-in providers; `configured` is
/// `credentialManager().isConfiguredFor(type)` (the password provider's create or update action).
/// `CredentialTypeMetadataBuilder.build` keeps a create or update action only when the realm has that required action
/// registered and enabled, and the type removeable only when `delete_credential` is.
fn metadata(realm: &crate::realm::Realm, kind: &str, configured: bool) -> Option<TypeMetadata> {
    let mut m = provider_metadata(kind, configured)?;
    // `verifyRequiredAction`: an enabled required action of that provider id.
    let enabled = |id: &str| {
        realm
            .required_actions
            .iter()
            .any(|a| a.enabled && a.provider_id == id)
    };
    m.create_action = m.create_action.filter(|a| enabled(a));
    m.update_action = m.update_action.filter(|a| enabled(a));
    m.removeable = m.removeable && enabled("delete_credential");
    Some(m)
}

fn provider_metadata(kind: &str, configured: bool) -> Option<TypeMetadata> {
    Some(match kind {
        "password" => TypeMetadata {
            kind: "password",
            order: 1,
            category: "basic-authentication",
            display_name: "password-display-name",
            help_text: "password-help-text",
            icon: "kcAuthenticatorPasswordClass",
            create_action: (!configured).then_some("UPDATE_PASSWORD"),
            update_action: configured.then_some("UPDATE_PASSWORD"),
            removeable: false,
        },
        "otp" => TypeMetadata {
            kind: "otp",
            order: 2,
            category: "two-factor",
            display_name: "otp-display-name",
            help_text: "otp-help-text",
            icon: "kcAuthenticatorOTPClass",
            create_action: Some("CONFIGURE_TOTP"),
            update_action: None,
            removeable: true,
        },
        "webauthn" => TypeMetadata {
            kind: "webauthn",
            order: 2,
            category: "two-factor",
            display_name: "webauthn-display-name",
            help_text: "webauthn-help-text",
            icon: "kcAuthenticatorWebAuthnClass",
            create_action: Some("webauthn-register"),
            update_action: None,
            removeable: true,
        },
        "recovery-authn-codes" => TypeMetadata {
            kind: "recovery-authn-codes",
            order: 2,
            category: "two-factor",
            display_name: "recovery-authn-codes-display-name",
            help_text: "recovery-authn-codes-help-text",
            icon: "kcAuthenticatorRecoveryAuthnCodesClass",
            create_action: Some("CONFIGURE_RECOVERY_AUTHN_CODES"),
            update_action: None,
            removeable: true,
        },
        "webauthn-passwordless" => TypeMetadata {
            kind: "webauthn-passwordless",
            order: 3,
            category: "passwordless",
            display_name: "webauthn-passwordless-display-name",
            help_text: "webauthn-passwordless-help-text",
            icon: "kcAuthenticatorWebAuthnPasswordlessClass",
            create_action: Some("webauthn-register-passwordless"),
            update_action: None,
            removeable: true,
        },
        _ => return None,
    })
}

const PROVIDERS: [&str; 5] = [
    "password",
    "otp",
    "webauthn",
    "webauthn-passwordless",
    "recovery-authn-codes",
];

/// `AuthenticatorFactory.getReferenceCategory` of the built-in authenticators whose category is a credential type.
fn reference_category(authenticator: &str) -> Option<&'static str> {
    Some(match authenticator {
        "auth-username-password-form"
        | "auth-username-form"
        | "auth-password-form"
        | "registration-password-action" => "password",
        "auth-otp-form" | "auth-conditional-otp-form" => "otp",
        "webauthn-authenticator" => "webauthn",
        "webauthn-authenticator-passwordless" => "webauthn-passwordless",
        "auth-recovery-authn-code-form" => "recovery-authn-codes",
        _ => return None,
    })
}

fn truthy(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "t" | "1")))
}

fn int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

/// `getEnabledCredentialTypes`: the credential types the realm's flows, not effectively disabled, can authenticate
/// with.
async fn enabled_credential_types(auth: &Auth<'_>) -> Result<BTreeSet<&'static str>, String> {
    let backend = store::backend();
    let flows = backend
        .select("authentication_flow", &[("realm_id", json!(auth.realm.id))])
        .await?;
    let executions = backend
        .select(
            "authentication_execution",
            &[("realm_id", json!(auth.realm.id))],
        )
        .await?;
    // The execution that holds a sub-flow (`getAuthenticationExecutionByFlowId`).
    let holder = |flow_id: &str| {
        executions
            .iter()
            .find(|e| e.opt("auth_flow_id") == Some(flow_id))
    };
    let top_level = |flow_id: &str| {
        flows
            .iter()
            .find(|f| f.str("id") == flow_id)
            .is_some_and(|f| truthy(f.value("top_level")))
    };
    // `isFlowEffectivelyDisabled`.
    let disabled = |flow_id: &str| -> bool {
        let mut flow_id = flow_id.to_owned();
        while !top_level(&flow_id) {
            let Some(execution) = holder(&flow_id) else {
                return false;
            };
            if int(execution.value("requirement")) == DISABLED {
                return true;
            }
            match execution.opt("flow_id") {
                Some(parent) if flows.iter().any(|f| f.str("id") == parent) => {
                    flow_id = parent.to_owned()
                }
                _ => return false,
            }
        }
        false
    };
    let passkeys = crate::oidc::login_actions::passkeys::enabled(auth.realm);
    let mut out = BTreeSet::new();
    for flow in flows.iter() {
        if disabled(flow.str("id")) {
            continue;
        }
        for e in executions.iter() {
            if e.opt("flow_id") != Some(flow.str("id")) || int(e.value("requirement")) == DISABLED {
                continue;
            }
            let Some(authenticator) = e.opt("authenticator") else {
                continue;
            };
            if let Some(kind) = reference_category(authenticator) {
                out.insert(kind);
            }
            // `getOptionalReferenceCategories`: the username(-password) forms and the organization authenticator
            // offer passkeys when they are on (`WebAuthnConditionalUIAuthenticator.isPasskeysEnabled`).
            if matches!(
                authenticator,
                "auth-username-password-form" | "auth-username-form" | "organization"
            ) && passkeys
            {
                out.insert("webauthn-passwordless");
            }
        }
    }
    Ok(out)
}

/// `CredentialRepresentation` of a stored credential without its secret data.
fn credential_json(c: &crate::users::Credential, threshold: i64) -> String {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&c.id)),
        format!("\"type\":{}", json_string(&c.kind)),
    ];
    if let Some(l) = &c.user_label {
        parts.push(format!("\"userLabel\":{}", json_string(l)));
    }
    if let Some(d) = c.created_date {
        parts.push(format!("\"createdDate\":{d}"));
    }
    // `WebAuthnCredentialProvider.getCredentialMetadata`: the presentation data's provider and transports.
    let (data, provider) = crate::credential::webauthn_presentation(&c.kind, &c.credential_data);
    parts.push(format!("\"credentialData\":{}", json_string(&data)));
    let mut info: Vec<String> = Vec::new();
    if provider.is_some() || matches!(c.kind.as_str(), "webauthn" | "webauthn-passwordless") {
        let property = |key: &str, value: &str| {
            format!(
                "{{\"key\":{},\"parameters\":[{}]}}",
                json_string(key),
                json_string(value)
            )
        };
        if let Some(p) = &provider {
            info.push(property("webauthn-authenticator-provider", p));
        }
        let transports: Vec<String> = serde_json::from_str::<serde_json::Value>(&data)
            .ok()
            .and_then(|v| {
                v.get("transports")?.as_array().map(|a| {
                    a.iter()
                        .filter_map(|t| t.as_str().map(str::to_owned))
                        .collect()
                })
            })
            .unwrap_or_default();
        if !transports.is_empty() {
            info.push(property("webauthn-transports", &transports.join(", ")));
        }
    }
    let message = |key: &str, parameter: &str| {
        format!(
            "{{\"key\":{},\"parameters\":[{}]}}",
            json_string(key),
            json_string(parameter)
        )
    };
    // `RecoveryAuthnCodesCredentialProvider.getCredentialMetadata`: the codes used, and a warning below the threshold.
    let mut head = String::new();
    let mut warning = String::new();
    if c.kind == "recovery-authn-codes"
        && let Ok(v) = serde_json::from_str::<Value>(&c.credential_data)
    {
        let total = v.get("totalCodes").and_then(Value::as_i64).unwrap_or(0);
        let remaining = v.get("remainingCodes").and_then(Value::as_i64).unwrap_or(0);
        head = format!(
            "\"infoMessage\":{},",
            message(
                "recovery-codes-number-used",
                &format!("{}/{total}", total - remaining)
            )
        );
        if remaining < threshold {
            warning = format!(
                "\"warningMessageTitle\":{},\"warningMessageDescription\":{{\"key\":\"recovery-codes-generate-new-codes\"}},",
                message("recovery-codes-number-remaining", &remaining.to_string())
            );
        }
    }
    let info = if info.is_empty() {
        String::new()
    } else {
        format!("\"infoProperties\":[{}],", info.join(","))
    };
    format!(
        "{{{head}{info}{warning}\"credential\":{{{}}}}}",
        parts.join(",")
    )
}

/// `RecoveryAuthnCodesCredentialProvider.getWarningThreshold`: the `warning_threshold` of the realm's
/// `CONFIGURE_RECOVERY_AUTHN_CODES` action, else the deprecated password policy term, else 4.
async fn recovery_codes_warning_threshold(auth: &Auth<'_>) -> Result<i64, String> {
    let backend = store::backend();
    if let Some(action) = auth
        .realm
        .required_actions
        .iter()
        .find(|a| a.provider_id == "CONFIGURE_RECOVERY_AUTHN_CODES")
    {
        let providers = backend
            .select(
                "required_action_provider",
                &[
                    ("realm_id", json!(auth.realm.id)),
                    ("alias", json!(action.alias)),
                ],
            )
            .await?;
        if let Some(p) = providers.iter().last() {
            let config = backend
                .select(
                    "required_action_config",
                    &[
                        ("required_action_id", json!(p.str("id"))),
                        ("name", json!("warning_threshold")),
                    ],
                )
                .await?;
            if let Some(v) = config.iter().next().and_then(|c| c.opt("value")) {
                return v.parse().map_err(|_| {
                    format!("java.lang.NumberFormatException: For input string: \"{v}\"")
                });
            }
        }
    }
    let policy = crate::credential::PasswordPolicy::parse(auth.realm.column_str("password_policy"));
    Ok(policy
        .terms
        .iter()
        .find(|(n, _)| n == "recoveryCodesWarningThreshold")
        .and_then(|(_, v)| v.as_deref()?.parse().ok())
        .unwrap_or(4))
}

fn query(request: &Request, name: &str) -> Option<String> {
    crate::admin::realms::query_param(request, name)
}

/// `GET credentials`.
async fn list(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    let kind = query(request, "type");
    // `Boolean.valueOf` of the parameter: only `true` (any case) is true; absent or empty means true.
    let include = query(request, "user-credentials")
        .is_none_or(|v| v.is_empty() || v.eq_ignore_ascii_case("true"));
    let enabled = enabled_credential_types(auth).await?;
    // `getCredentials()` ends with the user storage provider's own (`LDAPStorageProvider.getCredentials`).
    let federated = if include {
        crate::ldap::federated_credentials(auth.realm, &auth.user).await?
    } else {
        Vec::new()
    };
    let mut items: Vec<(u8, &str, String)> = Vec::new();
    for provider in PROVIDERS {
        if kind.as_deref().is_some_and(|k| k != provider) || !enabled.contains(provider) {
            continue;
        }
        let owned: Vec<&crate::users::Credential> = auth
            .user
            .credentials
            .iter()
            .filter(|c| c.kind == provider)
            .collect();
        // `user.credentialManager().isConfiguredFor(type)`: the stored credentials, or the user's storage provider.
        let configured = crate::admin::users::credential_configured(
            auth.realm,
            &auth.user,
            provider,
            !owned.is_empty() || (provider == "password" && !federated.is_empty()),
        );
        let Some(m) = metadata(auth.realm, provider, configured) else {
            continue;
        };
        let held = !owned.is_empty() || (provider == "password" && !federated.is_empty());
        if include && !held && m.create_action.is_none() && m.update_action.is_none() {
            continue;
        }
        let mut parts = vec![
            format!("\"type\":{}", json_string(m.kind)),
            format!("\"category\":{}", json_string(m.category)),
            format!("\"displayName\":{}", json_string(m.display_name)),
            format!("\"helptext\":{}", json_string(m.help_text)),
            format!("\"iconCssClass\":{}", json_string(m.icon)),
        ];
        if let Some(a) = m.create_action {
            parts.push(format!("\"createAction\":{}", json_string(a)));
        }
        if let Some(a) = m.update_action {
            parts.push(format!("\"updateAction\":{}", json_string(a)));
        }
        parts.push(format!("\"removeable\":{}", m.removeable));
        if include {
            let threshold = if provider == "recovery-authn-codes" {
                recovery_codes_warning_threshold(auth).await?
            } else {
                0
            };
            let mut list: Vec<String> = owned
                .iter()
                .map(|c| credential_json(c, threshold))
                .collect();
            if provider == "password" {
                // `ModelToRepresentation.toRepresentation` of a model without id, label or data.
                list.extend(federated.iter().map(|f| {
                    format!(
                        "{{\"credential\":{{\"type\":\"password\",\"createdDate\":{}}}}}",
                        f.created_date
                    )
                }));
            }
            if list.is_empty() && configured {
                // `createUserStorageCredentialRepresentation`: a dummy credential for what the user storage holds.
                list.push(format!(
                    "{{\"credential\":{{\"id\":{},\"type\":{},\"createdDate\":-1,\"priority\":0}}}}",
                    json_string(&format!("{}-id", m.kind)),
                    json_string(m.kind)
                ));
            }
            parts.push(format!("\"userCredentialMetadatas\":[{}]", list.join(",")));
        }
        items.push((m.order, m.kind, format!("{{{}}}", parts.join(","))));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let body = format!(
        "[{}]",
        items
            .into_iter()
            .map(|(_, _, s)| s)
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(auth.entity(request, body, true))
}

/// A `WebApplicationException` with a message: `{"error": message}`.
fn exception(auth: &Auth<'_>, status: u16, message: &str) -> Response {
    let body = format!(r#"{{"error":{}}}"#, json_string(message));
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    auth.cors(crate::realm::http::security_headers(r, Some(auth.realm), true).body(body))
}

fn no_content(request: &Request, auth: &Auth<'_>) -> Response {
    let r = Response::new(204).header("Cache-Control", "no-cache");
    auth.cors(crate::admin::security_headers_by_media_type(
        r,
        request,
        Some(auth.realm),
    ))
}

/// `Jackson.readValue(text, String.class)`: a string, or a scalar Jackson coerces to its text, or `null`; `Err` for
/// anything unreadable (syntax, no content, an object or an array).
fn read_label(body: &[u8]) -> Result<Option<String>, ()> {
    let text = std::str::from_utf8(body).map_err(|_| ())?;
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    match stream.next().ok_or(())?.map_err(|_| ())? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        // The token's own text; a number written with an exponent or trailing zeros prints normalised.
        v @ (Value::Bool(_) | Value::Number(_)) => Ok(Some(v.to_string())),
        _ => Err(()),
    }
}

/// `PUT {credentialId}/label`.
async fn label(request: &Request, auth: &Auth<'_>, id: &str) -> Result<Response, String> {
    if !super::profile::consumes_json(request) {
        return Ok(
            exception(auth, 415, super::profile::UNSUPPORTED).reason("Unsupported Media Type")
        );
    }
    if !auth.roles.contains(MANAGE_ACCOUNT) {
        return Ok(auth.error(403, super::FORBIDDEN));
    }
    let Some(credential) = auth.user.credentials.iter().find(|c| c.id == id) else {
        return Ok(exception(auth, 404, "Credential not found"));
    };
    let Ok(label) = read_label(&request.body) else {
        return Ok(error_message(auth, 400, "invalidRequestMessage"));
    };
    // `JpaUserCredentialStore.validateDuplicateCredential`: another credential of the type with that label (ignoring
    // case, the new one trimmed) is a `ModelDuplicateException`, 409.
    if let Some(l) = &label
        && auth.user.credentials.iter().any(|c| {
            c.id != id
                && c.kind == credential.kind
                && c.user_label
                    .as_deref()
                    .is_some_and(|e| java_equals_ignore_case(e, l.trim()))
        })
    {
        let body = r#"{"error":"conflict","error_description":"Device already exists with the same name"}"#;
        return Ok(auth.error(409, body));
    }
    let mut writes = vec![Write::Update {
        table: "credential",
        key: vec![("id", json!(id))],
        set: vec![
            ("user_label", label.map_or(Value::Null, Value::String)),
            ("version", json!(credential.version + 1)),
        ],
    }];
    if crate::providers::custom_storage::storage_id(&auth.user.id).is_some() {
        writes =
            crate::providers::custom_storage::federate(&auth.user.realm_id, &auth.user.id, writes);
    }
    store::backend().execute(&writes).await?;
    Ok(no_content(request, auth))
}

/// `ErrorResponse.error(message, status)`: `{"errorMessage": message}`.
fn error_message(auth: &Auth<'_>, status: u16, message: &str) -> Response {
    let body = format!(r#"{{"errorMessage":{}}}"#, json_string(message));
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    auth.cors(crate::realm::http::security_headers(r, Some(auth.realm), true).body(body))
}

/// `getCurrentAuthenticatedLevel`: the token's `acr` through the client's (else the realm's) `acr.loa.map`, else as a
/// number. `Err` is the `ForbiddenException`.
fn current_level(auth: &Auth<'_>) -> Result<i64, &'static str> {
    let Some(acr) = auth.acr.as_deref() else {
        return Err("No LoA on the token");
    };
    if let Some((_, level)) = auth.loa_map.iter().find(|(k, _)| k == acr) {
        return Ok(*level);
    }
    // `Integer.parseInt`: an optional sign and decimal digits, in the `int` range.
    let digits = acr.strip_prefix(['+', '-']).unwrap_or(acr);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Unsupported acr on the token");
    }
    acr.parse::<i32>()
        .map(i64::from)
        .map_err(|_| "Unsupported acr on the token")
}

/// `CredentialDeleteHelper.checkIfCanBeRemoved`: `Err((status, message))` is the exception.
async fn check_removable(auth: &Auth<'_>, kind: &str) -> Result<Result<(), (u16, String)>, String> {
    let Some(m) = metadata(auth.realm, kind, false) else {
        return Ok(Err((404, "Credential provider not found".into())));
    };
    if !m.removeable {
        return Ok(Err((400, "Credential type cannot be removed".into())));
    }
    let flow = crate::oidc::browser::browser_flow(auth.realm).await?;
    let configs = crate::oidc::browser::execution_configs(auth.realm).await?;
    // The level of the type in the browser flow (`LoAUtil.getCredentialTypesToLoAMap`).
    let requested = crate::oidc::acr::credential_types_to_loa(&flow, &configs)
        .get(kind)
        .copied()
        .unwrap_or(crate::oidc::acr::NO_LOA);
    let current = match current_level(auth) {
        Ok(l) => l,
        Err(m) => return Ok(Err((403, m.into()))),
    };
    if current < requested {
        return Ok(Err((
            403,
            format!(
                "Insufficient level of authentication for removing credential of type '{kind}'."
            ),
        )));
    }
    Ok(Ok(()))
}

/// `DELETE {credentialId}`.
async fn remove(request: &Request, auth: &Auth<'_>, id: &str) -> Result<Response, String> {
    if !auth.roles.contains(MANAGE_ACCOUNT) {
        return Ok(auth.error(403, super::FORBIDDEN));
    }
    let user = &auth.user;
    let Some(credential) = user.credentials.iter().find(|c| c.id == id) else {
        // The placeholder id of a federated credential (`otp-id`): checked, and nothing is stored to remove.
        return match id.strip_suffix("-id") {
            Some(kind) => match check_removable(auth, kind).await? {
                Ok(()) => Ok(no_content(request, auth)),
                Err((status, m)) => Ok(exception(auth, status, &m)),
            },
            None => Ok(exception(auth, 404, "Credential not found")),
        };
    };
    if let Err((status, m)) = check_removable(auth, &credential.kind).await? {
        return Ok(exception(auth, status, &m));
    }
    // `JpaUserCredentialStore.removeCredentialEntity`: the credentials after it move up one place.
    let mut writes: Vec<Write> = user
        .credentials
        .iter()
        .filter(|c| c.priority > credential.priority)
        .map(|c| Write::Update {
            table: "credential",
            key: vec![("id", json!(c.id))],
            set: vec![
                ("priority", json!(c.priority - 10)),
                ("version", json!(c.version + 1)),
            ],
        })
        .collect();
    writes.push(Write::Delete {
        table: "credential",
        key: vec![("id", json!(id))],
    });
    if crate::providers::custom_storage::storage_id(&user.id).is_some() {
        writes = crate::providers::custom_storage::federate(&user.realm_id, &user.id, writes);
    }
    store::backend().execute(&writes).await?;
    let mut event = crate::oidc::event::EventBuilder::new(auth.realm, request);
    event
        .event("REMOVE_CREDENTIAL")
        .client(Some(super::ACCOUNT_CLIENT))
        .user(Some(&user.id))
        .detail("credential_type", Some(&credential.kind))
        .detail("selected_credential_id", Some(id))
        .detail("credential_user_label", credential.user_label.as_deref());
    if credential.kind == "otp" {
        event.send_copy(|e| {
            e.event("REMOVE_TOTP");
            e.success();
        });
    }
    event.success();
    event.flush().await;
    Ok(no_content(request, auth))
}

/// The paths of `credentials/**`: `rest` follows `credentials`.
pub(super) async fn handle(
    request: &Request,
    auth: &Auth<'_>,
    rest: &str,
) -> Result<Response, String> {
    let get = matches!(request.method.as_str(), "GET" | "HEAD");
    let segments: Vec<&str> = rest.split('/').collect();
    // A path no resource method of the request's method answers: `POST` is the 405 (the one method the matched
    // paths share with the resource's other locators), any other method the 404.
    let other = || {
        if request.method == "POST" {
            auth.error(405, METHOD_NOT_ALLOWED)
        } else {
            auth.error(404, NOT_FOUND)
        }
    };
    match segments.as_slice() {
        [""] if get => list(request, auth).await,
        [id, "label"] if !id.is_empty() && request.method == "PUT" => {
            label(request, auth, &crate::realm::http::percent_decode(id)).await
        }
        [id] if !id.is_empty() && request.method == "DELETE" => {
            remove(request, auth, &crate::realm::http::percent_decode(id)).await
        }
        [""] | [_] | [_, "label"] => Ok(other()),
        _ => Ok(auth.error(404, NOT_FOUND)),
    }
}

/// `String.equalsIgnoreCase`: same length, and each pair of characters equal, equal upper-cased, or equal lower-cased
/// after upper-casing (single-character case mappings, as `Character.toUpperCase` / `toLowerCase`).
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    fn single(mut it: impl Iterator<Item = char>, c: char) -> char {
        match (it.next(), it.next()) {
            (Some(m), None) => m,
            _ => c,
        }
    }
    let upper = |c: char| single(c.to_uppercase(), c);
    let lower = |c: char| single(c.to_lowercase(), c);
    a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
}
