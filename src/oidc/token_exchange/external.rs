//! External-to-internal token exchange of v1 (`AbstractTokenExchangeProvider.exchangeExternalToken`): a token an
//! external identity provider of the realm issued (an ID token, a JWT or an opaque access token) is validated by the
//! provider (`OIDCIdentityProvider.exchangeExternalTokenV1Impl`: signature, or the user info endpoint), the identity
//! it names is imported as a user (`importUserFromExternalIdentity`: the provider's mappers, `updateFederatedIdentity`
//! for a user that is already linked) and a user session of it is the subject of the exchange.
//!
//! Only the `oidc` and `keycloak-oidc` providers validate external tokens here (`supportsExternalExchange`); another
//! provider answers `invalid_issuer` (the social providers that validate through their user info are not ported).

use serde_json::{Value, json};

use super::super::broker::{self, Identity};
use super::super::client_jws::Jws;
use super::super::session::{self, NewSession};
use super::{
    ACCESS_TOKEN_TYPE, Answer, Client, CorsMode, EventBuilder, Exchanged, JWT_TOKEN_TYPE, Params,
    Realm, Stop, details, refuse, server_error,
};
use crate::realm::idps::IdentityProvider;
use crate::store::{self, Write};
use crate::users;

const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
/// `OIDCIdentityProvider.EXCHANGE_PROVIDER`, `FEDERATED_ID_TOKEN` and the user session notes of
/// `AbstractOAuth2IdentityProvider.FEDERATED_ACCESS_TOKEN`, `UserAuthenticationIdentityProvider.EXTERNAL_IDENTITY_PROVIDER`.
const EXCHANGE_PROVIDER: &str = "EXCHANGE_PROVIDER";
const FEDERATED_ID_TOKEN: &str = "FEDERATED_ID_TOKEN";
const FEDERATED_ACCESS_TOKEN: &str = "FEDERATED_ACCESS_TOKEN";
const EXTERNAL_IDENTITY_PROVIDER: &str = "EXTERNAL_IDENTITY_PROVIDER";
/// `OIDCIdentityProvider.SUPPORTED_TOKEN_TYPES`: the `typ` claims a validated token may have.
const SUPPORTED_TOKEN_TYPES: [&str; 4] = ["ID", "Bearer", "at+jwt", "application/at+jwt"];

/// A refusal that is not a `CorsErrorResponseException`: `ErrorResponseException`, answered without CORS headers.
fn fail<'a>(
    event: &mut EventBuilder,
    reason: Option<&str>,
    event_error: Option<&str>,
    error: &str,
    description: &str,
) -> Stop<'a> {
    if let Some(r) = reason {
        event.detail(details::REASON, Some(r));
    }
    if let Some(e) = event_error {
        event.error(e);
    }
    Stop::Answer(Answer::error(400, error, description, CorsMode::None))
}

fn invalid_token<'a>(event: &mut EventBuilder, reason: &str) -> Stop<'a> {
    fail(
        event,
        Some(reason),
        Some("invalid_token"),
        "invalid_token",
        "invalid token",
    )
}

/// `locateExchangeExternalTokenByAlias`: the provider whose alias is `alias`, else the first one (by alias) that lists
/// `alias` as a trusted issuer (`isIssuer`).
fn locate<'r>(realm: &'r Realm, alias: &str, params: &Params) -> Option<&'r IdentityProvider> {
    let by_alias = realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias));
    // An `ExchangeExternalToken` by alias: every OAuth2 family provider; one that does not validate answers null later.
    if let Some(i) = by_alias.filter(|i| is_oauth2_family(i)) {
        return Some(i);
    }
    let requested = params.first("subject_issuer").unwrap_or(alias);
    let mut candidates: Vec<&IdentityProvider> = realm
        .identity_providers
        .iter()
        .filter(|i| is_oauth2_family(i))
        .collect();
    candidates.sort_by(|a, b| a.alias.cmp(&b.alias));
    candidates
        .into_iter()
        .find(|i| supports_external_exchange(i) && is_issuer(i, requested))
}

/// The providers whose factories are `ExchangeExternalToken` (`AbstractOAuth2IdentityProvider`).
fn is_oauth2_family(idp: &IdentityProvider) -> bool {
    crate::realm::idps::is_oidc_broker(&idp.provider_id) || idp.provider_id == "oauth2"
}

/// `OIDCIdentityProvider.supportsExternalExchange`.
fn supports_external_exchange(idp: &IdentityProvider) -> bool {
    crate::realm::idps::is_oidc_broker(&idp.provider_id)
}

/// `OIDCIdentityProvider.isIssuer`: the alias, or one of the comma separated trusted issuers.
fn is_issuer(idp: &IdentityProvider, requested: &str) -> bool {
    if idp.alias.as_deref() == Some(requested) {
        return true;
    }
    idp.issuer()
        .filter(|i| !i.is_empty())
        .is_some_and(|trusted| trusted.split(',').any(|t| requested == t.trim()))
}

/// `getJsonProperty`: the text of a non-null value, empty as null.
fn property(v: &Value, key: &str) -> Option<String> {
    match v.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(other) => Some(other.to_string()),
    }
}

fn is_access_token_jwt(idp: &IdentityProvider) -> bool {
    crate::realm::idps::is_keycloak_oidc(&idp.provider_id)
        || broker::config_true(idp, "isAccessTokenJWT")
}

/// `AbstractOAuth2IdentityProvider.validateExternalTokenThroughUserInfo` with the OIDC provider's override.
fn validate_through_user_info<'a>(
    realm: &Realm,
    idp: &IdentityProvider,
    event: &mut EventBuilder,
    subject_token: &str,
    subject_token_type: &str,
) -> Result<Identity, Stop<'a>> {
    event.detail("validation_method", Some("user info"));
    // `getProfileEndpointForValidation`.
    let url = idp.config("userInfoUrl").filter(|u| !u.is_empty());
    let Some(url) = url.filter(|_| !broker::config_true(idp, "disableUserInfo")) else {
        return Err(invalid_token(event, "user info service disabled"));
    };
    let auth = format!("Bearer {subject_token}");
    let answer =
        crate::outgoing::blocking(|| crate::outgoing::get(url, &[("Authorization", &auth)]));
    let answer = match answer {
        Ok(a) if a.status == 200 => a,
        _ => return Err(invalid_token(event, "user info call failure")),
    };
    let Ok(profile) = serde_json::from_slice::<Value>(&answer.body) else {
        return Err(invalid_token(event, "user info call failure"));
    };
    // `OIDCIdentityProvider.extractIdentityFromProfile`.
    let Some(id) = property(&profile, "sub") else {
        return Err(invalid_token(
            event,
            "sub claim is null from user info json",
        ));
    };
    let alias = idp.alias.clone().unwrap_or_default();
    let name = property(&profile, "name");
    let given = property(&profile, "given_name");
    let family = property(&profile, "family_name");
    let email = property(&profile, "email");
    let (first_name, last_name) = if given.is_none() && family.is_none() {
        match name.as_deref() {
            None => (None, None),
            Some(n) => match n.rfind(' ') {
                Some(i) => (Some(n[..i].to_owned()), Some(n[i + 1..].to_owned())),
                None => (Some(n.to_owned()), None),
            },
        }
    } else {
        (given, family)
    };
    let username = property(&profile, "preferred_username")
        .or_else(|| email.clone())
        .unwrap_or_else(|| id.clone());
    let mut identity = Identity {
        broker_user_id: format!("{alias}.{id}"),
        broker_session_id: None,
        name: None,
        first_name,
        last_name,
        email,
        username,
        id,
        token_response: Value::Null,
        token: None,
        id_token: Value::Null,
        saml: None,
        model_username: None,
        attributes: Vec::new(),
        user_info: Some(profile),
        access_token: None,
        oauth2_access_token: None,
    };
    let id_token_type = subject_token_type == ID_TOKEN_TYPE;
    if id_token_type || (subject_token_type == ACCESS_TOKEN_TYPE && is_access_token_jwt(idp)) {
        let Ok(parsed) = broker::validate_token_with(realm, idp, Some(subject_token), true) else {
            return Err(invalid_token(event, "token validation failure"));
        };
        if id_token_type {
            identity.id_token = parsed;
        } else {
            identity.access_token = Some(parsed);
        }
    }
    Ok(identity)
}

/// `OIDCIdentityProvider.validateJwt`.
fn validate_jwt<'a>(
    realm: &Realm,
    idp: &IdentityProvider,
    event: &mut EventBuilder,
    subject_token: &str,
    subject_token_type: &str,
) -> Result<Identity, Stop<'a>> {
    if !broker::config_true(idp, "validateSignature") {
        return validate_through_user_info(realm, idp, event, subject_token, subject_token_type);
    }
    event.detail("validation_method", Some("signature"));
    if broker::config_true(idp, "useJwksUrl") {
        if idp.config("jwksUrl").is_none() {
            return Err(fail(
                event,
                Some("jwks url unset"),
                Some("invalid_config"),
                "invalid_config",
                "Invalid server config",
            ));
        }
    } else if idp.config("publicKeySignatureVerifier").is_none() {
        return Err(fail(
            event,
            Some("public key unset"),
            Some("invalid_config"),
            "invalid_config",
            "Invalid server config",
        ));
    }
    // `JOSEParser.parse` of something that is no token fails in the JSON binding (`KeycloakErrorHandler`).
    if subject_token.split('.').count() != 5 && Jws::parse(subject_token).is_err() {
        crate::oidc::log_uncaught(
            "com.fasterxml.jackson.core.JsonParseException: Unrecognized token for the subject_token",
        );
        return Err(Stop::Answer(Answer::error(
            500,
            "invalid_request",
            "Cannot parse the JSON",
            CorsMode::None,
        )));
    }
    let Ok(parsed) = broker::validate_token_with(realm, idp, Some(subject_token), true) else {
        return Err(invalid_token(event, "token validation failure"));
    };
    if !broker::config_true(idp, "disableTypeClaimCheck")
        && !parsed
            .get("typ")
            .and_then(Value::as_str)
            .is_some_and(|t| SUPPORTED_TOKEN_TYPES.contains(&t))
    {
        return Err(Stop::Answer(Answer::error(
            400,
            "invalid_token",
            "token type not supported",
            CorsMode::None,
        )));
    }
    let id_token_type = subject_token_type == ID_TOKEN_TYPE;
    let access = (!id_token_type).then_some(subject_token);
    let Ok(mut identity) = broker::extract_identity(realm, idp, &Value::Null, access, &parsed)
    else {
        return Err(invalid_token(
            event,
            "Unable to extract identity from identity token",
        ));
    };
    if !id_token_type {
        identity.access_token = Some(parsed);
    }
    Ok(identity)
}

/// `OIDCIdentityProvider.exchangeExternalTokenV1Impl`.
fn validate<'a>(
    realm: &Realm,
    idp: &IdentityProvider,
    event: &mut EventBuilder,
    params: &Params,
    subject_token: &str,
) -> Result<Identity, Stop<'a>> {
    let subject_token_type = params
        .first("subject_token_type")
        .unwrap_or(ACCESS_TOKEN_TYPE);
    // `KeycloakOIDCIdentityProvider.exchangeExternalTokenV1Impl`: every token type goes through `validateJwt`.
    if crate::realm::idps::is_keycloak_oidc(&idp.provider_id)
        || subject_token_type == JWT_TOKEN_TYPE
        || subject_token_type == ID_TOKEN_TYPE
    {
        validate_jwt(realm, idp, event, subject_token, subject_token_type)
    } else if subject_token_type == ACCESS_TOKEN_TYPE {
        validate_through_user_info(realm, idp, event, subject_token, subject_token_type)
    } else {
        Err(fail(
            event,
            Some("subject_token_type invalid"),
            Some("invalid_token_type"),
            "invalid_token",
            "invalid token type",
        ))
    }
}

/// `AbstractTokenExchangeProvider.exchangeExternalToken` up to the user session: the subject of the exchange.
pub(super) async fn exchange<'a>(
    request: &crate::http1::Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    subject_issuer: &str,
    subject_token: &str,
) -> Result<Exchanged, Stop<'a>> {
    let invalid_issuer = |event: &mut EventBuilder| {
        event.error("invalid_issuer");
        Stop::Answer(Answer::error(
            400,
            "invalid_issuer",
            "Invalid subject_issuer parameter",
            CorsMode::Client(client),
        ))
    };
    let Some(idp) = locate(realm, subject_issuer, params) else {
        return Err(invalid_issuer(event));
    };
    let allowed = super::can_exchange_to_idp(realm, client, idp)
        .await
        .map_err(|e| server_error(&e))?;
    if !allowed {
        return Err(refuse(
            event,
            Some("client not allowed to exchange subject_issuer"),
            "not_allowed",
            403,
            "access_denied",
            "Client not allowed to exchange",
            client,
        )
        .into());
    }
    if !supports_external_exchange(idp) {
        return Err(invalid_issuer(event));
    }
    // Keycloak 27.0: a link-only provider serves account linking alone.
    if idp.link_only == Some(true) {
        return Err(refuse(
            event,
            Some("identity provider is not allowed to perform a login"),
            "not_allowed",
            403,
            "access_denied",
            "Identity provider not allowed to exchange",
            client,
        )
        .into());
    }
    let mut identity = validate(realm, idp, event, params, subject_token)?;
    let alias = idp.alias.clone().unwrap_or_default();

    let (user, notes) = import_user(realm, client, idp, event, &mut identity).await?;

    // `createUserSession(.., "external-exchange", ..)`, then `exchangeExternalComplete` and the notes of the exchange.
    let sid = crate::crypto::secure_id_b64(18);
    let now = crate::clock::current_time();
    let mut user_notes = crate::json::JMap::new();
    if !identity.id_token.is_null() {
        user_notes.insert(
            FEDERATED_ID_TOKEN.to_owned(),
            crate::json::JValue::str(subject_token),
        );
    }
    user_notes.insert(
        EXCHANGE_PROVIDER.to_owned(),
        crate::json::JValue::str(&alias),
    );
    user_notes.insert(
        EXTERNAL_IDENTITY_PROVIDER.to_owned(),
        crate::json::JValue::str(&alias),
    );
    user_notes.insert(
        FEDERATED_ACCESS_TOKEN.to_owned(),
        crate::json::JValue::str(subject_token),
    );
    // `context.addSessionNotesToUserSession`: the mappers' notes.
    for (name, value) in &notes {
        user_notes.insert(name.clone(), crate::json::JValue::str(value));
    }
    let new_session = NewSession {
        broker_session_id: None,
        broker_user_id: None,
        id: sid.clone(),
        user_id: user.id.clone(),
        realm_id: realm.id.clone(),
        started: now,
        ip_address: request.remote_host().unwrap_or_default(),
        auth_method: "external-exchange",
        state: None,
        remember_me: false,
        user_notes,
        client_internal_id: String::new(),
        client_notes: crate::json::JMap::new(),
    };
    // The user session row only: the client sessions follow in `exchangeClientToOIDCClient`.
    let writes: Vec<Write> = new_session.writes("0").into_iter().take(1).collect();
    store::backend()
        .execute(&writes)
        .await
        .map_err(|e| server_error(&e))?;
    let stored = session::load(&sid, false, &client.id)
        .await
        .map_err(|e| server_error(&e))?
        .ok_or_else(|| server_error("the external exchange's user session is gone"))?;
    Ok(Exchanged {
        claims: json!({ "sid": sid }),
        user,
        session: stored,
        external: true,
        transient_client: false,
    })
}

/// `AbstractTokenExchangeProvider.importUserFromExternalIdentity`: the user the identity belongs to, and the user
/// session notes the mappers set.
async fn import_user<'a>(
    realm: &'a Realm,
    client: &'a Client,
    idp: &IdentityProvider,
    event: &mut EventBuilder,
    identity: &mut Identity,
) -> Result<(users::User, Vec<(String, String)>), Stop<'a>> {
    let alias = idp.alias.clone().unwrap_or_default();
    let store_err = |e: String| server_error(&e);
    // The mappers' `preprocessFederatedIdentity`, then `getUsername` (lower case unless the provider keeps the case).
    crate::oidc::broker_mappers::preprocess(realm, &alias, identity);
    if !broker::config_true(idp, "caseSensitiveOriginalUsername") {
        identity.username = identity.username.to_lowercase();
    }
    let found = broker::user_by_federated_identity(realm, &alias, &identity.id)
        .await
        .map_err(store_err)?;
    let invalid = |event: &mut EventBuilder, error: &str, description: &str| {
        event.error(error);
        Stop::Answer(Answer::error(
            400,
            "invalid_token",
            description,
            CorsMode::Client(client),
        ))
    };
    let context = broker::brokered_context(realm, identity, idp);
    let mut notes = crate::oidc::broker_mappers::session_notes(
        realm,
        &alias,
        &context,
        crate::oidc::broker_mappers::NoteStep::Preprocess,
    );
    use crate::oidc::broker_mappers as mappers;
    let user = match found {
        None => {
            let model_username = context["modelUsername"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_owned();
            // `session.users().getUserByEmail` / `getUserByUsername`: an existing user is refused.
            if let Some(email) = identity.email.as_deref().filter(|e| !e.is_empty())
                && !realm.column_bool("duplicate_emails_allowed")
                && users::by_email(&realm.id, &email.to_lowercase())
                    .await
                    .map_err(store_err)?
                    .map_err(|()| server_error("duplicate email"))?
                    .is_some()
            {
                return Err(invalid(
                    event,
                    "federated_identity_account_exists",
                    "User already exists",
                ));
            }
            let username = crate::user_profile::java_lower(&model_username);
            if users::by_username(&realm.id, &username)
                .await
                .map_err(store_err)?
                .is_some()
            {
                return Err(invalid(
                    event,
                    "federated_identity_account_exists",
                    "User already exists",
                ));
            }
            let id = crate::crypto::uuid_v4();
            let mut writes = super::super::first_broker_login::new_user_writes(
                realm,
                &id,
                &username,
                identity.email.clone(),
                identity.first_name.clone(),
                identity.last_name.clone(),
                None,
            )
            .await
            .map_err(store_err)?;
            writes.push(Write::Insert {
                table: "federated_identity",
                values: vec![
                    ("identity_provider", json!(alias)),
                    ("realm_id", json!(realm.id)),
                    ("federated_user_id", json!(identity.id)),
                    ("federated_username", json!(model_username)),
                    ("token", Value::Null),
                    ("user_id", json!(id)),
                ],
            });
            if idp.trust_email == Some(true)
                && identity
                    .email
                    .as_deref()
                    .is_some_and(|e| !e.trim().is_empty())
            {
                writes.push(Write::Update {
                    table: "user_entity",
                    key: vec![("id", json!(id))],
                    set: vec![("email_verified", json!(true))],
                });
            }
            store::backend().execute(&writes).await.map_err(store_err)?;
            let user = users::by_id(&id)
                .await
                .map_err(store_err)?
                .ok_or_else(|| server_error("the imported user is gone"))?;
            // `importNewUser` of the provider's mappers.
            let mapper_writes = mappers::import_new_user(realm, &alias, &context, &user)
                .await
                .map_err(|e| match e {
                    mappers::Failure::Store(e) | mappers::Failure::Mapper(e) => server_error(&e),
                })?;
            store::backend()
                .execute(&mapper_writes)
                .await
                .map_err(store_err)?;
            notes.extend(mappers::session_notes(
                realm,
                &alias,
                &context,
                mappers::NoteStep::Import,
            ));
            event.send_copy(|c| {
                c.event("REGISTER")
                    .user(Some(&user.id))
                    .detail("register_method", Some("token-exchange"))
                    .detail("email", user.email.as_deref())
                    .detail("identity_provider", Some(&alias));
                c.success();
            });
            user
        }
        Some(user) => {
            if let Some(error) = broker::user_disabled_error(realm, &user) {
                return Err(invalid(event, error, "Invalid Token"));
            }
            // `updateBrokeredUser` of the provider and `delegateUpdateBrokeredUser` of its mappers.
            let writes =
                mappers::update_brokered_user_with(realm, idp, &context, &user, None, false)
                    .await
                    .map_err(|e| match e {
                        mappers::Failure::Store(e) | mappers::Failure::Mapper(e) => {
                            server_error(&e)
                        }
                    })?;
            store::backend().execute(&writes).await.map_err(store_err)?;
            notes.extend(mappers::session_notes(
                realm,
                &alias,
                &context,
                mappers::NoteStep::Update(idp),
            ));
            users::by_id(&user.id)
                .await
                .map_err(store_err)?
                .unwrap_or(user)
        }
    };
    // The context's attributes, by name, but the username (`user.setAttribute`).
    let mut attributes = identity.attributes.clone();
    attributes.sort_by(|a, b| a.0.cmp(&b.0));
    let mut writes = Vec::new();
    for (name, values) in &attributes {
        if name.eq_ignore_ascii_case("username") {
            continue;
        }
        writes.push(Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(user.id)), ("name", json!(name))],
        });
        for v in values.iter().filter(|v| !v.is_empty()) {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(&user.id, name, v),
            });
        }
    }
    let user = if writes.is_empty() {
        user
    } else {
        store::backend().execute(&writes).await.map_err(store_err)?;
        users::by_id(&user.id)
            .await
            .map_err(store_err)?
            .unwrap_or(user)
    };
    Ok((user, notes))
}
