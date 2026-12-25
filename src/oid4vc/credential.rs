//! The credential endpoint of `OID4VCIssuerEndpoint` (26.5.3): `POST .../protocol/oid4vc/credential`
//! (`requestCredential`). The bearer token is checked, the credential is found by configuration id or by the
//! credential identifier of a redeemed offer, the realm's `oid4vc` mappers of its client scope fill the claims, the
//! format's builder and signer make the credential, and `jwt` proofs bind it to the holder's key.
//!
//! Request and response encryption are [`super::encryption`]'s. Attestation proofs are [`super::attestation`]'s.

use std::collections::HashSet;

use serde_json::Value;

use super::offer::{self, Cors, OID4VCI_ENABLED, Origins};
use super::{
    BuildConfig, CredentialBody, VerifiableCredential, issuer_metadata, role_mapper, sdjwt, signing,
};
use crate::http1::{Request, Response};
use crate::json::{Json, json_string, parse};
use crate::oidc::verify;
use crate::realm::http::percent_decode;
use crate::realm::model::{Client, ProtocolMapper};
use crate::realm::{ClientScope, Realm};

const UNKNOWN_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
const WRONG_CONTENT_TYPE: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
/// `PreAuthorizedCodeGrantType.VC_ISSUANCE_FLOW` and the grant's type.
const VC_ISSUANCE_FLOW: &str = "VC-Issuance-Flow";
const PRE_AUTHORIZED_GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
/// `JwtProofValidator.PROOF_JWT_TYP`.
const PROOF_JWT_TYP: &str = "openid4vci-proof+jwt";

/// What a request ends with before a credential is made: the answer, or an exception to log (the 500).
enum Stop {
    Answer(Response),
    Uncaught(String),
}

impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Uncaught(e)
    }
}

impl From<signing::SignError> for Stop {
    fn from(e: signing::SignError) -> Stop {
        Stop::Uncaught(match e {
            signing::SignError::Signer(m) | signing::SignError::Unported(m) => {
                format!(
                    "org.keycloak.protocol.oid4vc.issuance.signing.CredentialSignerException: {m}"
                )
            }
        })
    }
}

/// `POST credential` of the realm `name`.
pub async fn credential(request: &Request, name: &str) -> Option<Response> {
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(super::http::realm_not_found());
    };
    let realm = &*realm;
    match request.method.as_str() {
        "POST" => {}
        "GET" | "OPTIONS" => return None,
        _ => {
            return Some(super::http::error(
                Some(realm),
                405,
                r#"{"error":"HTTP 405 Method Not Allowed"}"#,
            ));
        }
    }
    if let Some(ct) = request.header("Content-Type") {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media != "application/json" && media != "application/jwt" {
            return Some(
                super::http::error(Some(realm), 415, WRONG_CONTENT_TYPE)
                    .reason("Unsupported Media Type"),
            );
        }
    }
    Some(match run(request, realm).await {
        Ok(r) | Err(Stop::Answer(r)) => r,
        Err(Stop::Uncaught(e)) => {
            crate::oidc::log_uncaught(&e);
            super::http::error(Some(realm), 500, UNKNOWN_ERROR)
        }
    })
}

/// What `requestCredential` raises instead of returning: a `WebApplicationException` (its response) or an uncaught
/// exception (its text).
pub(crate) enum Raised {
    Answer(Response),
    Uncaught(String),
}

/// `OID4VCIssuerEndpoint.requestCredential(payload)` called in process (the old suite's run-on-server lambdas): the
/// request carries the bearer token, the payload and its content type.
pub(crate) async fn request_credential(
    request: &Request,
    realm: &Realm,
) -> Result<Response, Raised> {
    match run(request, realm).await {
        Ok(r) => Ok(r),
        Err(Stop::Answer(r)) => Err(Raised::Answer(r)),
        Err(Stop::Uncaught(e)) => Err(Raised::Uncaught(e)),
    }
}

/// `getErrorResponse(type, description)` as a `BadRequestException(Response)`.
fn bad(request: &Request, realm: &Realm, error: &str, description: Option<&str>) -> Stop {
    let body = match description {
        Some(d) => format!(
            r#"{{"error":{},"error_description":{}}}"#,
            json_string(error),
            json_string(d)
        ),
        None => format!(r#"{{"error":{}}}"#, json_string(error)),
    };
    let none = Cors {
        origins: Origins::None,
        auth: true,
    };
    Stop::Answer(offer::entity(
        request,
        realm,
        none,
        400,
        "application/json",
        body.into_bytes(),
    ))
}

/// A plain `BadRequestException(message)`: `{"error": message}`.
fn bad_message(realm: &Realm, message: &str) -> Stop {
    Stop::Answer(super::http::error(
        Some(realm),
        400,
        &format!(r#"{{"error":{}}}"#, json_string(message)),
    ))
}

/// `CorsErrorResponseException` of the endpoint's `Cors` (no allowed origin is set on it, so no CORS headers).
fn cors_failure(
    request: &Request,
    realm: &Realm,
    status: u16,
    error: &str,
    description: &str,
) -> Stop {
    let none = Cors {
        origins: Origins::None,
        auth: true,
    };
    Stop::Answer(offer::cors_error(
        request,
        realm,
        none,
        status,
        error,
        description,
    ))
}

fn member<'j>(v: &'j Json, name: &str) -> Option<&'j Json> {
    v.members()?.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// A `String` property as Jackson binds it: strings, and numbers and booleans as their text.
fn text(v: &Json) -> Result<Option<String>, ()> {
    match v {
        Json::Null => Ok(None),
        Json::String(s) => Ok(Some(s.clone())),
        Json::Number(n) => Ok(Some(n.clone())),
        Json::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(()),
    }
}

/// A `List<String>` property.
fn texts(v: &Json) -> Result<Option<Vec<String>>, ()> {
    match v {
        Json::Null => Ok(None),
        Json::Array(items) => items
            .iter()
            .map(|i| text(i).map(|t| t.unwrap_or_default()))
            .collect::<Result<Vec<_>, ()>>()
            .map(Some),
        _ => Err(()),
    }
}

/// `CredentialRequest`, normalized (`normalizeProofFields`): the legacy `proof` folded into `proofs`.
#[derive(Default)]
struct CredentialRequest {
    configuration_id: Option<String>,
    identifier: Option<String>,
    jwt_proofs: Vec<String>,
    attestation_proofs: Vec<String>,
    encryption: Option<super::encryption::Params>,
}

/// Why a request body is not a `CredentialRequest`.
enum ParseFail {
    /// Jackson's message (the `JsonProcessingException`).
    Json(String),
    /// `normalizeProofFields`'s `BadRequestException`: the error type and description.
    Normalize(&'static str, &'static str),
}

/// `JsonSerialization.mapper.readValue(payload, CredentialRequest.class)` and `normalizeProofFields`.
fn parse_request_inner(payload: &str, bytes: bool) -> Result<CredentialRequest, ParseFail> {
    let invalid = ParseFail::Json;
    let location = "\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]";
    let Some(root) = parse(payload) else {
        return Err(invalid(
            super::encryption::json_syntax_error(payload, bytes).unwrap_or_else(|| {
                "Unrecognized token: was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')".to_owned()
            }),
        ));
    };
    let Json::Object(members) = &root else {
        return Err(match &root {
            Json::Array(_) => invalid(format!(
                "Cannot deserialize value of type `org.keycloak.protocol.oid4vc.model.CredentialRequest` from Array value (token `JsonToken.START_ARRAY`){location}"
            )),
            Json::String(s) => invalid(format!(
                "Cannot construct instance of `org.keycloak.protocol.oid4vc.model.CredentialRequest` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('{s}'){location}"
            )),
            other => invalid(format!(
                "Cannot construct instance of `org.keycloak.protocol.oid4vc.model.CredentialRequest` (although at least one Creator exists): no int/Int-argument constructor/factory method to deserialize from {}{location}",
                other.to_text()
            )),
        });
    };
    let mismatch = |field: &str| {
        invalid(format!(
            "Cannot deserialize value of `{field}` of the credential request{location}"
        ))
    };
    let mut out = CredentialRequest::default();
    let mut proof = None;
    let mut proofs = None;
    for (key, value) in members {
        match key.as_str() {
            "credential_configuration_id" => {
                out.configuration_id = text(value).map_err(|()| mismatch(key))?;
            }
            "credential_identifier" => {
                out.identifier = text(value).map_err(|()| mismatch(key))?;
            }
            "proofs" => match value {
                Json::Null => {}
                Json::Object(_) => proofs = Some(value),
                _ => return Err(mismatch(key)),
            },
            "proof" => match value {
                Json::Null => {}
                Json::Object(_) => proof = Some(value),
                _ => return Err(mismatch(key)),
            },
            "credential_response_encryption" => {
                out.encryption =
                    super::encryption::parse_params(value, payload).map_err(invalid)?;
            }
            _ => {}
        }
    }
    // `normalizeProofFields`.
    if proof.is_some() && proofs.is_some() {
        return Err(ParseFail::Normalize(
            "INVALID_CREDENTIAL_REQUEST",
            "Both 'proof' and 'proofs' must not be present at the same time",
        ));
    }
    if let Some(p) = proof {
        match member(p, "proof_type") {
            Some(Json::String(t)) if t == "jwt" => {
                if let Some(jwt) = member(p, "jwt").and_then(|j| text(j).ok().flatten()) {
                    out.jwt_proofs.push(jwt);
                }
            }
            Some(Json::String(t)) if t == "attestation" => {
                if let Some(a) = member(p, "attestation").and_then(|j| text(j).ok().flatten()) {
                    out.attestation_proofs.push(a);
                }
            }
            _ => return Err(mismatch("proof")),
        }
    }
    if let Some(p) = proofs {
        for (field, list) in [
            ("jwt", &mut out.jwt_proofs),
            ("attestation", &mut out.attestation_proofs),
        ] {
            if let Some(v) = member(p, field) {
                *list = texts(v).map_err(|()| mismatch(field))?.unwrap_or_default();
            }
        }
    }
    if !out.jwt_proofs.is_empty() && !out.attestation_proofs.is_empty() {
        return Err(ParseFail::Normalize(
            "INVALID_PROOF",
            "The 'proofs' object must not contain multiple proof types.",
        ));
    }
    Ok(out)
}

/// [`parse_request_inner`] of a request body, its failures as the answers.
fn parse_request(
    request: &Request,
    realm: &Realm,
    payload: &str,
) -> Result<CredentialRequest, Stop> {
    parse_request_inner(payload, false).map_err(|fail| match fail {
        ParseFail::Json(detail) => bad(
            request,
            realm,
            "INVALID_CREDENTIAL_REQUEST",
            Some(&format!("Failed to parse JSON request: {detail}")),
        ),
        ParseFail::Normalize(error, description) => bad(request, realm, error, Some(description)),
    })
}

/// `validateRequestEncryption`: the request the payload is, decrypted when it is a JWE.
fn validate_request_encryption(
    request: &Request,
    realm: &Realm,
    payload: &str,
    meta: Option<&super::encryption::RequestMetadata>,
) -> Result<CredentialRequest, Stop> {
    let jwt_content = request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/jwt")
    });
    let required = meta.is_some_and(|m| m.required);
    if required || jwt_content {
        let Some(meta) = meta else {
            return Err(bad(
                request,
                realm,
                "INVALID_ENCRYPTION_PARAMETERS",
                Some(
                    "Received JWT content-type request, but credential_request_encryption is not supported.",
                ),
            ));
        };
        let decrypted =
            super::encryption::decrypt_request(realm, payload, meta).and_then(|bytes| {
                let content = String::from_utf8_lossy(&bytes).into_owned();
                parse_request_inner(&content, true).map_err(|fail| match fail {
                    ParseFail::Json(detail) => {
                        format!("Failed to parse decrypted JWE payload: {detail}")
                    }
                    ParseFail::Normalize(..) => "HTTP 400 Bad Request".to_owned(),
                })
            });
        match decrypted {
            Ok(req) => return Ok(req),
            Err(message) if required => {
                return Err(bad(
                    request,
                    realm,
                    "INVALID_ENCRYPTION_PARAMETERS",
                    Some(&format!(
                        "Encryption is required but request is not a valid JWE: {message}"
                    )),
                ));
            }
            Err(message) => {
                return Err(bad(
                    request,
                    realm,
                    "INVALID_ENCRYPTION_PARAMETERS",
                    Some(&format!(
                        "Request has JWT content-type but is not a valid JWE: {message}"
                    )),
                ));
            }
        }
    }
    parse_request(request, realm, payload)
}

/// An encryption step's failure as the answer.
fn encryption_stop(request: &Request, realm: &Realm, failure: super::encryption::Failure) -> Stop {
    use super::encryption::Failure;
    match failure {
        Failure::Invalid(description) => bad(
            request,
            realm,
            "INVALID_ENCRYPTION_PARAMETERS",
            Some(&description),
        ),
        Failure::Description(description) => {
            let none = Cors {
                origins: Origins::None,
                auth: true,
            };
            Stop::Answer(offer::entity(
                request,
                realm,
                none,
                400,
                "application/json",
                format!(r#"{{"error_description":{}}}"#, json_string(&description)).into_bytes(),
            ))
        }
        Failure::Uncaught(text) => Stop::Uncaught(text),
    }
}

/// `getClientScopes(false)`: the client's optional scopes by name.
fn optional_scope<'a>(realm: &'a Realm, client: &Client, name: &str) -> Option<&'a ClientScope> {
    client
        .scopes
        .iter()
        .filter(|(_, default)| !default)
        .filter_map(|(id, _)| realm.client_scope(id))
        .find(|s| s.name == name)
}

async fn run(request: &Request, realm: &Realm) -> Result<Response, Stop> {
    let payload = String::from_utf8_lossy(&request.body).into_owned();
    if payload.trim().is_empty() {
        return Err(bad(
            request,
            realm,
            "INVALID_CREDENTIAL_REQUEST",
            Some("Request payload is null or empty."),
        ));
    }
    // `getConfig` fails for a required request encryption the realm has no key for.
    let meta = super::encryption::request_metadata(realm).map_err(Stop::Uncaught)?;
    let req = validate_request_encryption(request, realm, &payload, meta.as_ref())?;

    // `getAuthResult`.
    let invalid_token = || {
        cors_failure(
            request,
            realm,
            400,
            "INVALID_TOKEN",
            "Invalid or missing token",
        )
    };
    // An `Authorization` header that is not `Bearer <token>` is RESTEasy's plain 401.
    if let Some(header) = request.header("Authorization") {
        let mut parts = header.split_whitespace();
        let well_formed = matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(scheme), Some(_), None)
                if scheme.eq_ignore_ascii_case("bearer") || scheme == "DPoP"
        );
        if !well_formed {
            return Err(Stop::Answer(
                super::http::error(Some(realm), 401, r#"{"error":"HTTP 401 Unauthorized"}"#)
                    .reason("Unauthorized"),
            ));
        }
    }
    let Some(auth) = offer::authenticate(request, realm).await? else {
        return Err(invalid_token());
    };
    // Encryption required by the issuer, then the parameters the request gave.
    if super::well_known::encryption_required(realm) && req.encryption.is_none() {
        return Err(bad(
            request,
            realm,
            "INVALID_ENCRYPTION_PARAMETERS",
            Some(
                "Response encryption is required by the Credential Issuer, but no encryption parameters were provided.",
            ),
        ));
    }
    if let Some(params) = &req.encryption {
        super::encryption::validate_response(realm, params)
            .map_err(|f| encryption_stop(request, realm, f))?;
    }
    // `checkClientEnabled`.
    let Some(client_session) = auth.session.client.as_ref() else {
        return Err(invalid_token());
    };
    if !auth
        .client
        .attributes
        .get(OID4VCI_ENABLED)
        .is_some_and(|v| offer::java_boolean(v))
    {
        return Err(cors_failure(
            request,
            realm,
            403,
            "invalid_client",
            "Client not enabled for OID4VCI",
        ));
    }

    if req.identifier.is_none() && req.configuration_id.is_none() {
        return Err(bad(
            request,
            realm,
            "MISSING_CREDENTIAL_IDENTIFIER_AND_CONFIGURATION_ID",
            None,
        ));
    }
    let scope: &ClientScope;
    if let Some(identifier) = &req.identifier {
        let Some(state) = offer::find_by_credential_id(identifier) else {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_IDENTIFIER",
                Some(&format!(
                    "No credential offer state for credential id: {identifier}"
                )),
            ));
        };
        let config_id = state
            .authorization_details
            .as_ref()
            .map(|d| d.configuration_id.clone());
        let Some(config_id) = config_id else {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                Some("No credential_configuration_id in AuthorizationDetails"),
            ));
        };
        let supported = issuer_metadata::configurations(realm);
        let Some((_, config)) = supported.iter().find(|(id, _)| *id == config_id) else {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                Some(&format!(
                    "Mapped credential configuration not found: {config_id}"
                )),
            ));
        };
        if state.user_id.as_deref() != Some(auth.user.id.as_str()) {
            return Err(bad(
                request,
                realm,
                "INVALID_CREDENTIAL_REQUEST",
                Some(&format!("Unexpected login user: {}", auth.user.username)),
            ));
        }
        if let Some(offer_client) = &state.client_id
            && *offer_client != auth.client.client_id
        {
            return Err(bad(
                request,
                realm,
                "INVALID_CREDENTIAL_REQUEST",
                Some(&format!(
                    "Unexpected login client: {}",
                    auth.client.client_id
                )),
            ));
        }
        let scope_name = match member(config, "scope") {
            Some(Json::String(s)) => s.clone(),
            _ => String::new(),
        };
        let Some(s) = optional_scope(realm, auth.client, &scope_name) else {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                Some(&format!("Client scope not found: {scope_name}")),
            ));
        };
        scope = s;
    } else {
        let config_id = req.configuration_id.clone().unwrap_or_default();
        let found = realm.client_scopes.iter().find(|s| {
            s.protocol.as_deref() == Some("oid4vc")
                && s.attributes.get("vc.credential_configuration_id") == Some(&config_id)
        });
        let Some(s) = found else {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                Some(&format!(
                    "Credential scope not found for configuration id: {config_id}"
                )),
            ));
        };
        scope = s;
    }

    // `checkScope`.
    if client_session.note(VC_ISSUANCE_FLOW) != Some(PRE_AUTHORIZED_GRANT) {
        let in_token = auth
            .token
            .text("scope")
            .unwrap_or("")
            .split(' ')
            .any(|t| t == scope.name);
        if !in_token {
            return Err(cors_failure(
                request,
                realm,
                400,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                "Scope check failure",
            ));
        }
    } else {
        // `clientSession.removeNote(VC_ISSUANCE_FLOW)`.
        let mut notes = client_session.notes.clone();
        notes.remove(VC_ISSUANCE_FLOW);
        crate::store::backend()
            .execute(
                &auth
                    .session
                    .refresh_writes(crate::clock::current_time(), Some(&notes)),
            )
            .await?;
    }

    let supported = issuer_metadata::configurations(realm);
    let config_id = scope
        .attributes
        .get("vc.credential_configuration_id")
        .cloned()
        .unwrap_or_else(|| scope.name.clone());

    // `getClientScopeModel` over the client's optional scopes.
    let Some(scope) = optional_scope(realm, auth.client, &scope.name) else {
        return Err(bad_message(
            realm,
            &format!(
                "Client scope not found for the specified scope: {}",
                scope.name
            ),
        ));
    };
    let _ = &supported;
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map_err(|e| e.exception())?
        .to_string();

    let proofs: Vec<(&str, &String)> = if !req.jwt_proofs.is_empty() {
        req.jwt_proofs.iter().map(|p| ("jwt", p)).collect()
    } else {
        req.attestation_proofs
            .iter()
            .map(|p| ("attestation", p))
            .collect()
    };
    let mut credentials = Vec::new();
    if proofs.is_empty() {
        credentials.push(issue(request, realm, &auth, scope, &config_id, &issuer, None).await?);
    } else {
        for (kind, proof) in proofs {
            credentials.push(
                issue(
                    request,
                    realm,
                    &auth,
                    scope,
                    &config_id,
                    &issuer,
                    Some((kind, proof)),
                )
                .await?,
            );
        }
    }
    let list: Vec<String> = credentials
        .iter()
        .map(|c| format!(r#"{{"credential":{}}}"#, c.to_text()))
        .collect();
    let body = format!(r#"{{"credentials":[{}]}}"#, list.join(","));
    let none = Cors {
        origins: Origins::None,
        auth: false,
    };
    if let Some(params) = &req.encryption {
        let jwe = super::encryption::encrypt_response(realm, params, &body)
            .map_err(|f| encryption_stop(request, realm, f))?;
        return Ok(offer::entity(
            request,
            realm,
            none,
            200,
            "application/jwt",
            jwe.into_bytes(),
        ));
    }
    Ok(offer::entity(
        request,
        realm,
        none,
        200,
        "application/json;charset=UTF-8",
        body.into_bytes(),
    ))
}

/// The scope's attribute.
fn attr<'a>(scope: &'a ClientScope, name: &str) -> Option<&'a str> {
    scope.attributes.get(name).map(String::as_str)
}

/// `CredentialBuildConfig.parse`.
fn build_config(scope: &ClientScope, config_id: &str, issuer: &str) -> BuildConfig {
    let split = |s: &str| s.split(',').map(str::to_owned).collect::<Vec<_>>();
    BuildConfig {
        credential_id: Some(config_id.to_owned()),
        credential_issuer: Some(attr(scope, "vc.issuer_did").unwrap_or(issuer).to_owned()),
        credential_type: Some(
            attr(scope, "vc.verifiable_credential_type")
                .unwrap_or(&scope.name)
                .to_owned(),
        ),
        token_jws_type: Some(
            attr(scope, "vc.credential_build_config.token_jws_type")
                .unwrap_or("JWS")
                .to_owned(),
        ),
        hash_algorithm: Some(
            attr(scope, "vc.credential_build_config.hash_algorithm")
                .unwrap_or("SHA-256")
                .to_owned(),
        ),
        number_of_decoys: attr(scope, "vc.sd_jwt.number_of_decoys")
            .and_then(|v| v.parse().ok())
            .unwrap_or(10),
        sd_jwt_visible_claims: split(
            attr(scope, "vc.credential_build_config.sd_jwt.visible_claims")
                .unwrap_or("id,iat,nbf,exp,jti"),
        ),
        signing_key_id: attr(scope, "vc.signing_key_id").map(str::to_owned),
        signing_algorithm: Some(
            attr(scope, "vc.credential_signing_alg")
                .filter(|a| !a.trim().is_empty())
                .unwrap_or(issuer_metadata::ASYMMETRIC_ALGORITHMS[0])
                .to_owned(),
        ),
        override_key_id: None,
        ldp_proof_type: None,
    }
}

type Claims = Vec<(String, Json)>;

fn put(claims: &mut Claims, name: &str, value: Json) {
    match claims.iter_mut().find(|(k, _)| k == name) {
        Some(slot) => slot.1 = value,
        None => claims.push((name.to_owned(), value)),
    }
}

/// `TimeClaimNormalizer` applied as the mapper does, over epoch seconds.
fn normalized(realm: &Realm, seconds: i64) -> i64 {
    super::normalize_time(realm, seconds)
}

/// One `OID4VCMapper` of the scope with its `setClaim(Map, UserSession)`.
fn claim_mapper(
    realm: &Realm,
    user: &crate::users::User,
    role_ids: &[String],
    mapper: &ProtocolMapper,
    claims: &mut Claims,
) {
    let config = |n: &str| mapper.config(n);
    match mapper.mapper.as_str() {
        "oid4vc-user-attribute-mapper" => {
            let name = config("claim.name").or_else(|| config("userAttribute"));
            let (Some(name), Some(attribute)) = (name, config("userAttribute")) else {
                return;
            };
            let aggregate =
                config("aggregateAttributes").is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let values: Vec<String> = user
                .resolve_attribute(attribute, aggregate)
                .into_iter()
                .flatten()
                .collect();
            if !values.is_empty() {
                put(claims, name, Json::String(values.join(",")));
            }
        }
        "oid4vc-static-claim-mapper" => {
            if let Some(name) = config("claim.name").or_else(|| config("userAttribute")) {
                put(
                    claims,
                    name,
                    config("staticValue").map_or(Json::Null, |v| Json::String(v.to_owned())),
                );
            }
        }
        "oid4vc-generated-id-mapper" => {
            let name = config("claim.name").unwrap_or("id");
            put(
                claims,
                name,
                Json::String(format!("urn:uuid:{}", crate::crypto::uuid_v4())),
            );
        }
        "oid4vc-subject-id-mapper" => {
            let value = config("claim.name").map_or_else(
                || format!("urn:uuid:{}", crate::crypto::uuid_v4()),
                str::to_owned,
            );
            put(claims, "id", Json::String(value));
        }
        "oid4vc-target-role-mapper" => {
            let cfg: Vec<(String, String)> = mapper
                .config
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            role_mapper::set_claim(claims, &cfg, realm, role_ids);
        }
        _ => {}
    }
    let _ = user;
}

/// The mappers of the scope that are `OID4VCMapper`s, in their stored order.
fn oid4vc_mappers(scope: &ClientScope) -> Vec<&ProtocolMapper> {
    scope
        .mappers
        .iter()
        .filter(|m| m.protocol == "oid4vc")
        .filter(|m| {
            matches!(
                m.mapper.as_str(),
                "oid4vc-user-attribute-mapper"
                    | "oid4vc-static-claim-mapper"
                    | "oid4vc-generated-id-mapper"
                    | "oid4vc-subject-id-mapper"
                    | "oid4vc-target-role-mapper"
                    | "oid4vc-issued-at-time-claim-mapper"
                    | "oid4vc-context-mapper"
                    | "oid4vc-vc-type-mapper"
            )
        })
        .collect()
}

/// `ChronoUnit.truncatedTo` of epoch seconds for the units a day is a multiple of.
fn truncate(seconds: i64, unit: &str) -> Result<i64, String> {
    let size = match unit {
        "NANOS" | "MICROS" | "MILLIS" | "SECONDS" => 1,
        "MINUTES" => 60,
        "HOURS" => 3_600,
        "HALF_DAYS" => 43_200,
        "DAYS" => 86_400,
        "WEEKS" | "MONTHS" | "YEARS" | "DECADES" | "CENTURIES" | "MILLENNIA" | "ERAS"
        | "FOREVER" => {
            return Err(format!(
                "java.time.temporal.UnsupportedTemporalTypeException: Unit is too large to be used for truncation"
            ));
        }
        other => {
            return Err(format!(
                "java.lang.IllegalArgumentException: No enum constant java.time.temporal.ChronoUnit.{other}"
            ));
        }
    };
    Ok(seconds.div_euclid(size) * size)
}

/// `setClaim(VerifiableCredential, UserSession)` of the mappers that change the credential itself or put a claim in
/// after the subject claims were set.
fn credential_mapper(
    realm: &Realm,
    now: i64,
    vc: &mut VerifiableCredential,
    mapper: &ProtocolMapper,
) -> Result<(), String> {
    match mapper.mapper.as_str() {
        "oid4vc-issued-at-time-claim-mapper" => {
            let name = mapper.config("claim.name").unwrap_or("iat");
            let compute = mapper.config("valueSource") == Some("COMPUTE");
            let iat = if compute {
                now
            } else {
                vc.issuance_date.unwrap_or(now)
            };
            let iat = normalized(realm, iat);
            let iat = match mapper
                .config("truncateToTimeUnit")
                .filter(|v| !v.is_empty())
            {
                Some(unit) => truncate(iat, unit)?,
                None => iat,
            };
            put(&mut vc.subject, name, Json::Number(iat.to_string()));
        }
        "oid4vc-context-mapper" => {
            if let Some(context) = mapper.config("context")
                && !vc.context.iter().any(|c| c == context)
            {
                vc.context.push(context.to_owned());
            }
        }
        "oid4vc-vc-type-mapper" => {
            let ty = mapper
                .config("vcTypeProperty")
                .unwrap_or("VerifiableCredential");
            if !vc.types.iter().any(|t| t == ty) {
                vc.types.push(ty.to_owned());
            }
        }
        _ => {}
    }
    Ok(())
}

/// `OID4VCMapper.getMetadataAttributePath` and `includeInMetadata`, with `vc.mandatory`.
fn metadata_claims(scope: &ClientScope, format: &str) -> Vec<(Vec<String>, bool)> {
    scope
        .mappers
        .iter()
        .filter(|m| m.protocol == "oid4vc")
        .filter_map(|m| issuer_metadata::mapper_metadata(m, format).map(|(inc, p)| (m, inc, p)))
        .filter(|(_, included, _)| *included)
        .map(|(m, _, path)| {
            (
                path,
                m.config("vc.mandatory")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            )
        })
        .collect()
}

/// `setClaimWithMetadataPrefix`: the mapper's claim under its metadata path.
fn prefixed(claims: &Claims, mappers: &[&ProtocolMapper], format: &str) -> Json {
    let mut root = Json::Object(Vec::new());
    for m in mappers {
        let Some((_, path)) = issuer_metadata::mapper_metadata(m, format) else {
            continue;
        };
        let Some(last) = path.last() else { continue };
        let Some((_, value)) = claims.iter().find(|(k, _)| k == last) else {
            continue;
        };
        if matches!(value, Json::Null) {
            continue;
        }
        let mut current = &mut root;
        for (i, part) in path.iter().enumerate() {
            let Json::Object(members) = current else {
                break;
            };
            if i + 1 == path.len() {
                put(members, part, value.clone());
                break;
            }
            if !members.iter().any(|(k, _)| k == part) {
                members.push((part.clone(), Json::Object(Vec::new())));
            }
            let slot = members.iter_mut().find(|(k, _)| k == part).map(|(_, v)| v);
            let Some(slot) = slot else { break };
            current = slot;
        }
    }
    root
}

/// `ClaimsPathPointer.processClaimsPathPointer`: whether `path` selects something in `root` (strings into objects,
/// integers into arrays, `null` selects all the elements of an array), else why not.
fn select(root: &Json, path: &[Json]) -> Result<(), &'static str> {
    let mut current = vec![root];
    for component in path {
        if current.is_empty() {
            return Err("No elements currently selected, cannot process further");
        }
        let mut next = Vec::new();
        for c in current {
            match (component, c) {
                (Json::String(key), Json::Object(m)) => {
                    next.extend(
                        m.iter()
                            .find(|(k, _)| k == key)
                            .map(|(_, v)| v)
                            .filter(|v| !matches!(v, Json::Null)),
                    );
                }
                (Json::Number(n), Json::Array(items)) => {
                    next.extend(n.parse::<usize>().ok().and_then(|i| items.get(i)));
                }
                (Json::Null, Json::Array(items)) => next.extend(items.iter()),
                _ => {}
            }
        }
        current = next;
    }
    if current.is_empty() {
        return Err("No elements selected after processing claims path pointer");
    }
    Ok(())
}

/// `getClaimsFromAuthzDetails`: the claims descriptions a token request stored in the user session for the
/// configuration (`OID4VCAuthorizationDetailsProcessor.buildAuthorizationDetailResponse`), as paths and `mandatory`.
fn stored_claims(
    session: &crate::oidc::session::StoredSession,
    config_id: &str,
) -> Vec<(Vec<Json>, bool)> {
    let key = format!("{}{config_id}", crate::oidc::code_details::CLAIMS_PREFIX);
    let Some(Json::Array(claims)) = session
        .notes
        .get(&key)
        .and_then(Value::as_str)
        .and_then(parse)
    else {
        return Vec::new();
    };
    claims
        .iter()
        .filter_map(|c| {
            let path = c.members()?.iter().find(|(k, _)| k == "path")?;
            let Json::Array(path) = &path.1 else {
                return None;
            };
            let mandatory = c
                .members()?
                .iter()
                .any(|(k, v)| k == "mandatory" && matches!(v, Json::Bool(true)));
            Some((path.clone(), mandatory))
        })
        .collect()
}

/// `getCredential`: the claims, the builder, the proof, the signer.
async fn issue(
    request: &Request,
    realm: &Realm,
    auth: &offer::Authenticated<'_>,
    scope: &ClientScope,
    config_id: &str,
    issuer: &str,
    proof: Option<(&str, &String)>,
) -> Result<Json, Stop> {
    let format = attr(scope, "vc.format").unwrap_or("dc+sd-jwt");
    let mappers = oid4vc_mappers(scope);
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    let issued = normalized(realm, now);
    let expiry = attr(scope, "vc.expiry_in_seconds")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(31_536_000);
    let expires = normalized(realm, issued + expiry);
    let mut vc = VerifiableCredential {
        issuance_date: Some(issued),
        expiration_date: Some(expires),
        fraction_ms: if realm
            .attribute("oid4vci.time.claims.strategy")
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("ROUND"))
        {
            0
        } else {
            (now_ms.rem_euclid(1000)) as u32
        },
        types: vec![scope.name.clone()],
        ..Default::default()
    };
    let role_ids = auth.user.role_ids.clone();
    let mut claims: Claims = Vec::new();
    for m in &mappers {
        claim_mapper(realm, &auth.user, &role_ids, m, &mut claims);
    }

    // `validateRequestedClaimsArePresent`: the claims of the configuration and of the stored authorization details,
    // mandatory when either says so.
    let with_prefix = prefixed(&claims, &mappers, format);
    let mut wanted: Vec<(Vec<Json>, bool)> = metadata_claims(scope, format)
        .into_iter()
        .map(|(path, mandatory)| (path.into_iter().map(Json::String).collect(), mandatory))
        .collect();
    for (path, mandatory) in stored_claims(&auth.session, config_id) {
        match wanted.iter_mut().find(|(p, _)| *p == path) {
            Some(existing) => existing.1 |= mandatory,
            None => wanted.push((path, mandatory)),
        }
    }
    for (path, mandatory) in wanted {
        if let (true, Err(why)) = (mandatory, select(&with_prefix, &path)) {
            return Err(bad_message(
                realm,
                &format!(
                    "Credential issuance failed: {why}. The requested claims are not available in the user profile."
                ),
            ));
        }
    }
    vc.subject = claims;
    for m in &mappers {
        credential_mapper(realm, now, &mut vc, m)?;
    }

    let config = build_config(scope, config_id, issuer);
    let mut body = match format {
        "jwt_vc" => super::build_jwt(realm, now, &mut vc, &config),
        "dc+sd-jwt" => sdjwt::build(&vc, &config),
        "ldp_vc" => super::build_ld(vc, &config),
        other => {
            return Err(bad(
                request,
                realm,
                "UNKNOWN_CREDENTIAL_CONFIGURATION",
                Some(&format!("No credential builder found for format {other}")),
            ));
        }
    };

    // `enforceKeyBindingIfProofProvided`.
    if let Some((kind, proof)) = proof {
        match kind {
            "jwt" => {
                let jwk = validate_jwt_proof(request, realm, issuer, proof).await?;
                add_key_binding(&mut body, jwk);
            }
            _ => {
                // `AttestationProofValidator.validateProof`: the first attested key binds the credential.
                let required = issuer_metadata::key_attestations_required(scope);
                let nonce = |n: &str| c_nonce_valid(request, realm, issuer, n);
                match super::attestation::validate_proof(
                    true,
                    required.as_ref(),
                    std::slice::from_ref(proof),
                    &nonce,
                    &super::attestation::trusted_keys(realm),
                ) {
                    Ok(keys) => add_key_binding(&mut body, jwk_json(&keys[0])),
                    Err(super::attestation::Failure::InvalidNonce(_)) => {
                        return Err(Stop::Answer(super::http::error(
                            Some(realm),
                            400,
                            r#"{"error":"invalid_nonce","error_description":"The proofs parameter in the Credential Request uses an invalid nonce"}"#,
                        )));
                    }
                    Err(_) => return Err(bad_message(realm, "Could not validate provided proof")),
                }
            }
        }
    }

    Ok(match &mut body {
        CredentialBody::Jwt { .. } => Json::String(signing::sign_jwt(realm, &body, &config).await?),
        CredentialBody::SdJwt(_) => {
            Json::String(signing::sign_sd_jwt(realm, &mut body, &config).await?)
        }
        CredentialBody::Ld(_) => {
            let signed = signing::sign_ld(realm, &body, &config, now).await?;
            signed.to_json()
        }
    })
}

/// `CredentialBody.addKeyBinding`: `cnf.jwk` of the SD-JWT's payload; the JWT and LD credentials ignore it.
fn add_key_binding(body: &mut CredentialBody, jwk: Json) {
    let cnf = Json::Object(vec![("jwk".to_owned(), jwk)]);
    match body {
        // `JwtCredentialBody.addKeyBinding` only logs that key binding is not implemented.
        CredentialBody::Jwt { .. } => {}
        CredentialBody::SdJwt(jwt) => match jwt.claims.iter_mut().find(|(k, _, _)| k == "cnf") {
            Some(slot) => slot.1 = cnf,
            None => jwt.claims.push(("cnf".to_owned(), cnf, None)),
        },
        CredentialBody::Ld(_) => {}
    }
}

/// `JwtProofValidator.validateSingleJwtProof` for the old suite's in-process lambdas: the proof's key, or `Err` when
/// the proof is refused.
pub(crate) async fn check_jwt_proof(
    request: &Request,
    realm: &Realm,
    issuer: &str,
    proof: &str,
) -> Result<Json, ()> {
    validate_jwt_proof(request, realm, issuer, proof)
        .await
        .map_err(|_| ())
}

/// `JwtProofValidator.validateProof` of one JWT proof: its key, header, audience, `iat` and `c_nonce`, then the
/// signature. Any refusal is `Could not validate provided proof`, an invalid nonce its own error.
async fn validate_jwt_proof(
    request: &Request,
    realm: &Realm,
    issuer: &str,
    proof: &str,
) -> Result<Json, Stop> {
    let refused = |why: &str| -> Stop {
        let _ = why;
        bad_message(realm, "Could not validate provided proof")
    };
    let jws = crate::oidc::client_jws::Jws::parse(proof).map_err(|e| refused(&e))?;
    let header: Value = proof
        .split('.')
        .next()
        .and_then(crate::crypto::b64url_decode)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| refused("header"))?;
    let alg = jws
        .alg
        .clone()
        .ok_or_else(|| refused("Missing jwsHeader claim alg"))?;
    // The configuration's `proof_signing_alg_values_supported`: the asymmetric algorithms.
    if !issuer_metadata::ASYMMETRIC_ALGORITHMS.contains(&alg.as_str()) {
        return Err(refused("Proof signature algorithm not supported"));
    }
    if header.get("typ").and_then(Value::as_str) != Some(PROOF_JWT_TYP) {
        return Err(refused("JWT type must be: openid4vci-proof+jwt"));
    }
    if header.get("kid").is_some_and(|k| !k.is_null()) {
        return Err(refused(
            "KeyId not expected in this JWT. Use the jwk claim instead.",
        ));
    }
    let Some(jwk) = header.get("jwk").filter(|j| j.is_object()) else {
        return Err(refused(
            "Missing binding key. JWT must contain either jwk or kid in header.",
        ));
    };
    // The payload.
    let claims: Value = serde_json::from_slice(&jws.content).map_err(|_| refused("payload"))?;
    let audience_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == issuer,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(issuer)),
        _ => false,
    };
    if !audience_ok {
        return Err(refused("Proof not produced for this audience"));
    }
    if claims.get("iat").is_none_or(Value::is_null) {
        return Err(refused(
            "Missing proof issuing time. iat claim must be provided.",
        ));
    }
    // `verifyCNonce`.
    let nonce_ok = claims
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| c_nonce_valid(request, realm, issuer, n));
    if !nonce_ok {
        // `validateJwtProof` wraps the `INVALID_NONCE` exception in one of the default type: the plain refusal.
        return Err(refused(
            "The proofs parameter in the Credential Request uses an invalid nonce",
        ));
    }
    let Some(key) = crate::oidc::client_jws::jwk_key(jwk) else {
        return Err(refused("No verifier configured"));
    };
    let mut key = key;
    key.algorithm = None;
    if !crate::oidc::client_jws::verify_asymmetric(&key, &alg, &jws) {
        return Err(refused("Could not verify signature of provided proof"));
    }
    Ok(jwk_json(jwk))
}

/// `JWK` as Jackson writes it: `kid`, `kty`, `alg`, `use`, `x5c`, `x5t`, `x5t#S256`, then the other claims (a
/// `HashMap`; sorted here).
fn jwk_json(jwk: &Value) -> Json {
    let Some(map) = jwk.as_object() else {
        return Json::Null;
    };
    let known = ["kid", "kty", "alg", "use", "x5c", "x5t", "x5t#S256"];
    let mut out: Vec<(String, Json)> = Vec::new();
    for name in known {
        if let Some(v) = map.get(name).filter(|v| !v.is_null()) {
            out.push((name.to_owned(), parse(&v.to_string()).unwrap_or(Json::Null)));
        }
    }
    let mut others: Vec<&String> = map
        .keys()
        .filter(|k| !known.contains(&k.as_str()))
        .collect();
    others.sort();
    for k in others {
        out.push((k.clone(), parse(&map[k].to_string()).unwrap_or(Json::Null)));
    }
    Json::Object(out)
}

/// `JwtCNonceHandler.verifyCNonce` for the credential endpoint's audience and the nonce endpoint as source.
pub(crate) fn c_nonce_valid(_request: &Request, realm: &Realm, issuer: &str, nonce: &str) -> bool {
    let Some(token) = verify::decode_by_kid(realm, nonce) else {
        return false;
    };
    let audiences: HashSet<String> = match token.claims.get("aud") {
        Some(Value::String(a)) => HashSet::from([a.clone()]),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => HashSet::new(),
    };
    let credential_endpoint = format!("{issuer}/protocol/oid4vc/credential");
    let nonce_endpoint = format!("{issuer}/protocol/oid4vc/nonce");
    token.text("iss") == Some(issuer)
        && audiences.len() == 1
        && audiences.contains(&credential_endpoint)
        && token.text("salt").is_some_and(|s| s.chars().count() >= 50)
        && token
            .num("exp")
            .is_some_and(|e| e >= crate::clock::current_time())
        && token.text("source_endpoint") == Some(nonce_endpoint.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapper(provider: &str, config: &[(&str, &str)]) -> ProtocolMapper {
        ProtocolMapper {
            id: "m".into(),
            name: "m".into(),
            protocol: "oid4vc".into(),
            mapper: provider.into(),
            config: config
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn truncation_follows_chrono_units() {
        assert_eq!(truncate(7_300, "HOURS"), Ok(7_200));
        assert_eq!(truncate(100_000, "DAYS"), Ok(86_400));
        assert_eq!(truncate(50_000, "HALF_DAYS"), Ok(43_200));
        assert!(truncate(1, "WEEKS").is_err());
        assert!(truncate(1, "HOUR").is_err());
    }

    #[test]
    fn claims_are_found_under_their_metadata_path() {
        let m = mapper(
            "oid4vc-user-attribute-mapper",
            &[("claim.name", "email"), ("userAttribute", "email")],
        );
        let claims: Claims = vec![("email".into(), Json::String("a@b".into()))];
        let nested = prefixed(&claims, &[&m], "jwt_vc");
        assert_eq!(nested.to_text(), r#"{"credentialSubject":{"email":"a@b"}}"#);
        let path =
            |p: &[&str]| -> Vec<Json> { p.iter().map(|c| Json::String((*c).into())).collect() };
        assert!(select(&nested, &path(&["credentialSubject", "email"])).is_ok());
        assert_eq!(
            select(&nested, &path(&["credentialSubject", "name"])),
            Err("No elements selected after processing claims path pointer")
        );
        assert_eq!(
            select(&nested, &path(&["credentialSubject", "name", "first"])),
            Err("No elements currently selected, cannot process further")
        );
        assert_eq!(
            prefixed(&claims, &[&m], "dc+sd-jwt").to_text(),
            r#"{"email":"a@b"}"#
        );
    }

    #[test]
    fn credential_fields_come_from_the_scope_attributes() {
        let scope = ClientScope {
            id: "s".into(),
            name: "vc".into(),
            description: None,
            protocol: Some("oid4vc".into()),
            attributes: [(
                "vc.credential_build_config.hash_algorithm".to_owned(),
                "SHA-384".to_owned(),
            )]
            .into_iter()
            .collect(),
            mappers: Vec::new(),
            scope_mappings: Vec::new(),
        };
        let c = build_config(&scope, "cfg", "http://h/realms/r");
        assert_eq!(c.credential_issuer.as_deref(), Some("http://h/realms/r"));
        assert_eq!(c.credential_type.as_deref(), Some("vc"));
        assert_eq!(c.token_jws_type.as_deref(), Some("JWS"));
        assert_eq!(c.hash_algorithm.as_deref(), Some("SHA-384"));
        assert_eq!(c.number_of_decoys, 10);
        assert_eq!(c.sd_jwt_visible_claims, ["id", "iat", "nbf", "exp", "jti"]);
        assert_eq!(c.signing_algorithm.as_deref(), Some("PS384"));
    }
}
