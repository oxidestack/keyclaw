//! The credential offer endpoints of `OID4VCIssuerEndpoint` (26.5.3): `GET .../protocol/oid4vc/credential-offer-uri`
//! (bearer-authenticated; creates and stores an offer, answers its URI or a QR code of it) and
//! `GET .../protocol/oid4vc/credential-offer/{nonce}` (the unauthenticated capability URL that reads it back), with
//! their CORS preflights.
//!
//! The offers live in memory (`InMemoryCredentialOfferStorage` keeps them in `singleUseObjects`, which here is a
//! process-wide map): looked up by nonce, and by the pre-authorized code a later grant presents.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::clock::current_time;
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::oidc::verify;
use crate::realm::Realm;
use crate::realm::http::{percent_decode, security_headers};
use crate::realm::model::Client;

/// `OID4VCIssuerEndpoint.CODE_LIFESPAN_REALM_ATTRIBUTE_KEY` and `DEFAULT_CODE_LIFESPAN_S`.
const CODE_LIFESPAN: &str = "preAuthorizedCodeLifespanS";
const DEFAULT_CODE_LIFESPAN: i64 = 30;
/// `OID4VCIssuerEndpoint.OID4VCI_ENABLED_ATTRIBUTE_KEY`.
pub(super) const OID4VCI_ENABLED: &str = "oid4vci.enabled";
/// `CredentialScopeModel.CONFIGURATION_ID`.
const CONFIGURATION_ID: &str = "vc.credential_configuration_id";
/// `OID4VCIConstants.CREDENTIAL_OFFER_CREATE.getName()`.
const CREDENTIAL_OFFER_CREATE: &str = "credential-offer-create";
/// `PreAuthorizedCodeGrantTypeFactory.GRANT_TYPE`.
const PRE_AUTHORIZED_GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

const UNKNOWN_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;

/// A stored `CredentialOfferState`.
#[derive(Debug, Clone)]
pub struct OfferState {
    pub realm_id: String,
    pub nonce: String,
    pub issuer: String,
    pub credential_configuration_ids: Vec<String>,
    /// The pre-authorized code of the offer's grant, when it has one.
    pub pre_authorized_code: Option<String>,
    pub client_id: Option<String>,
    pub user_id: Option<String>,
    /// Epoch seconds: the offer is expired when the time is past it.
    pub expiration: i64,
    /// `CredentialOfferState.authorizationDetails`: set when a grant redeemed the offer (`replaceOfferState`); its
    /// credential identifiers are keys of the stored state too.
    pub authorization_details: Option<super::authorization_details::Detail>,
}

impl OfferState {
    /// `CredentialOfferState.isExpired`.
    pub fn is_expired(&self) -> bool {
        current_time() > self.expiration
    }

    /// `CredentialsOffer` as the stored state's JSON round trip leaves it for Jackson to write (`NON_NULL`): the grants
    /// first when there are any, then the issuer and the configuration ids (the oracle's order).
    fn offer_json(&self) -> String {
        let ids: Vec<String> = self
            .credential_configuration_ids
            .iter()
            .map(|i| json_string(i))
            .collect();
        let mut members = Vec::new();
        if let Some(code) = &self.pre_authorized_code {
            members.push(format!(
                r#""grants":{{{}:{{"pre-authorized_code":{}}}}}"#,
                json_string(PRE_AUTHORIZED_GRANT),
                json_string(code)
            ));
        }
        members.push(format!(
            r#""credential_issuer":{}"#,
            json_string(&self.issuer)
        ));
        members.push(format!(
            r#""credential_configuration_ids":[{}]"#,
            ids.join(",")
        ));
        format!("{{{}}}", members.join(","))
    }
}

fn offers() -> MutexGuard<'static, HashMap<String, OfferState>> {
    static OFFERS: OnceLock<Mutex<HashMap<String, OfferState>>> = OnceLock::new();
    OFFERS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// How long an expired offer stays readable. Upstream stores the offer in `singleUseObjects` with the absolute
/// expiration time as the lifespan in seconds, so an expired offer is found (and refused as expired) for decades;
/// here it is dropped a day after it expired.
const EXPIRED_KEPT: i64 = 86_400;

/// `putOfferState`: stored under the nonce; offers expired for long are dropped on the way.
pub fn put(state: OfferState) {
    let now = current_time();
    let mut map = offers();
    map.retain(|_, s| s.expiration + EXPIRED_KEPT >= now);
    map.insert(state.nonce.clone(), state);
}

/// `findOfferStateByNonce`: the offer, expired or not.
fn find_by_nonce(nonce: &str) -> Option<OfferState> {
    offers().get(nonce).cloned()
}

/// `findOfferStateByCode`: the offer whose grant carries `code`, expired or not.
pub fn find_by_code(code: &str) -> Option<OfferState> {
    offers()
        .values()
        .find(|s| s.pre_authorized_code.as_deref() == Some(code))
        .cloned()
}

/// `findOfferStateByCredentialId`: the offer state whose authorization details carry the credential identifier.
pub fn find_by_credential_id(id: &str) -> Option<OfferState> {
    offers()
        .values()
        .find(|s| {
            s.authorization_details
                .as_ref()
                .is_some_and(|d| d.identifiers.iter().any(|i| i == id))
        })
        .cloned()
}

/// How the `Cors` builder of the endpoint is set when the answer is written.
#[derive(Clone, Copy)]
pub(super) enum Origins<'a> {
    /// No `Cors.add` on the answer.
    None,
    /// `allowAllOrigins()`.
    All,
    /// `allowedOrigins(session, client)`: the client's web origins.
    Client(&'a Client),
}

/// The `Cors` of `configureCors(authenticated)`: GET and OPTIONS, any origin until the client narrows it, `auth()` for
/// an authenticated request, `Access-Control-Allow-Methods` and `Content-Type` exposed.
#[derive(Clone, Copy)]
pub(super) struct Cors<'a> {
    pub(super) origins: Origins<'a>,
    pub(super) auth: bool,
}

impl Cors<'_> {
    /// `DefaultCors.add`: the headers, in the order it sets them (preflight: with the allowed methods and headers).
    fn add(&self, mut r: Response, request: &Request, preflight: bool) -> Response {
        let Some(origin) = request.header("Origin") else {
            return r;
        };
        let allowed = preflight
            || match self.origins {
                Origins::None => false,
                Origins::All => true,
                Origins::Client(c) => crate::oidc::origin_allowed(c, origin),
            };
        if !allowed {
            return r;
        }
        r = r.header("Access-Control-Allow-Origin", origin);
        if preflight {
            r = r.header("Access-Control-Allow-Methods", "GET, OPTIONS");
        } else {
            r = r.header(
                "Access-Control-Expose-Headers",
                "Access-Control-Allow-Methods, Content-Type",
            );
        }
        r = r.header("Access-Control-Allow-Credentials", self.auth.to_string());
        if preflight {
            let headers = crate::oidc::allowed_headers();
            r = r.header(
                "Access-Control-Allow-Headers",
                if self.auth {
                    format!("{headers}, Authorization")
                } else {
                    headers.to_owned()
                },
            );
            r = r.header("Access-Control-Max-Age", "3600");
        }
        r
    }
}

/// An entity answer: the CORS headers, `content-length`, then `Content-Type` and the REST security headers sorted.
pub(super) fn entity(
    request: &Request,
    realm: &Realm,
    cors: Cors<'_>,
    status: u16,
    content_type: &str,
    body: Vec<u8>,
) -> Response {
    let r = cors
        .add(Response::new(status), request, false)
        .header("content-length", body.len().to_string());
    let mut headers: Vec<(&'static str, String)> = vec![("Content-Type", content_type.to_owned())];
    // `image/png` and `application/jwt` are not types the REST security filter frames: no `X-Frame-Options`.
    let rest = !matches!(content_type, "image/png" | "application/jwt");
    headers.extend(security_headers(Response::new(status), Some(realm), rest).headers);
    crate::oidc::reply::sorted(r, headers).body(body)
}

/// `CorsErrorResponseException`: an `OAuth2ErrorRepresentation`; the error code is the enum constant's name.
pub(super) fn cors_error(
    request: &Request,
    realm: &Realm,
    cors: Cors<'_>,
    status: u16,
    error: &str,
    description: &str,
) -> Response {
    let body = format!(
        r#"{{"error":{},"error_description":{}}}"#,
        json_string(error),
        json_string(description)
    );
    entity(
        request,
        realm,
        cors,
        status,
        "application/json",
        body.into_bytes(),
    )
}

/// The first value of a query parameter, decoded.
fn query(request: &Request, name: &str) -> Option<String> {
    let query = request.target.split_once('?')?.1;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k) == name).then(|| percent_decode(&v.replace('+', " ")))
        })
}

/// A preflight: `cors.preflight()` over the endpoint's `Cors`, an empty 200.
fn preflight(request: &Request, realm: &Realm, auth: bool) -> Response {
    let cors = Cors {
        origins: Origins::All,
        auth,
    };
    let r = cors.add(Response::new(200), request, true);
    // The answer has no entity: the generic set (`DefaultSecurityHeadersProvider`, no `Content-Type`).
    let _ = request;
    security_headers(r, Some(realm), false).header("content-length", "0")
}

/// What `BearerTokenAuthenticator.authenticate()` yields: the token's client and the user of its valid session.
pub(super) struct Authenticated<'a> {
    pub(super) client: &'a Client,
    pub(super) user: crate::users::User,
    pub(super) token: verify::Token,
    pub(super) session: crate::oidc::session::StoredSession,
}

/// `AppAuthManager.BearerTokenAuthenticator.authenticate()` (`verifyIdentityToken`: signature, issuer, type, activity,
/// revocation, client, user session and user); `Ok(None)` is its `null`.
pub(super) async fn authenticate<'a>(
    request: &Request,
    realm: &'a Realm,
) -> Result<Option<Authenticated<'a>>, String> {
    let Some(header) = request.header("Authorization") else {
        return Ok(None);
    };
    let mut parts = header.split_whitespace();
    let (Some(scheme), Some(encoded), None) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let dpop = scheme == "DPoP";
    if !dpop && !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    let Some(token) = verify::decode_by_kid(realm, encoded) else {
        return Ok(None);
    };
    let typ_ok = token
        .typ()
        .is_some_and(|t| t.eq_ignore_ascii_case("Bearer") || t.eq_ignore_ascii_case("DPoP"));
    if token.text("iss") != Some(verify::realm_url(request, realm).as_str())
        || !typ_ok
        || !token.is_active(now)
        || verify::is_revoked(token.jti(), now)
    {
        return Ok(None);
    }
    match crate::oidc::dpop::check_scheme(request, realm, dpop, encoded, &token.claims) {
        Ok(()) => {}
        Err(crate::oidc::dpop::Refusal::Invalid(_)) => return Ok(None),
        Err(crate::oidc::dpop::Refusal::Uncaught(e)) => return Err(e),
    }
    let Some(client) = token
        .text("azp")
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        return Ok(None);
    };
    let Ok(stored) =
        verify::find_valid_session(realm, &token, client, verify::access_lookup(&token), now_ms)
            .await?
    else {
        return Ok(None);
    };
    if !client.enabled || token.iat() < verify::client_not_before(realm, client) {
        return Ok(None);
    }
    let Some(user) = crate::users::by_id(&stored.user_id).await? else {
        return Ok(None);
    };
    if !verify::user_enabled(realm, &user).await? || token.iat() < user.not_before {
        return Ok(None);
    }
    Ok(Some(Authenticated {
        client,
        user,
        token,
        session: stored,
    }))
}

/// `Boolean.valueOf`, as RESTEasy converts a `boolean` query parameter.
pub(super) fn java_boolean(value: &str) -> bool {
    value.eq_ignore_ascii_case("true")
}

/// `OPTIONS credential-offer-uri` and `GET credential-offer-uri` of the realm `name`.
pub async fn offer_uri(request: &Request, name: &str) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "OPTIONS") {
        return None;
    }
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(super::http::realm_not_found());
    };
    let realm = &*realm;
    if request.method == "OPTIONS" {
        return Some(preflight(request, realm, true));
    }
    Some(match create(request, realm).await {
        Ok(r) => r,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            super::http::error(Some(realm), 500, UNKNOWN_ERROR)
        }
    })
}

/// `getCredentialOfferURI(...)`: the query parameters, then the checks in the order the method runs them.
async fn create(request: &Request, realm: &Realm) -> Result<Response, String> {
    // Parameter conversion happens before the method runs: a value that does not convert is RESTEasy's 404.
    let pre_authorized = query(request, "pre_authorized").is_none_or(|v| java_boolean(&v));
    let qr = match query(request, "type").as_deref() {
        None | Some("uri") => false,
        Some("qr-code") => true,
        Some(_) => return Ok(super::http::not_found(request, realm)),
    };
    let dimension = |name: &str| -> Option<i32> {
        match query(request, name) {
            None => Some(200),
            Some(v) => v.parse().ok(),
        }
    };
    let (Some(width), Some(height)) = (dimension("width"), dimension("height")) else {
        return Ok(super::http::not_found(request, realm));
    };
    let credential_configuration_id = query(request, "credential_configuration_id");
    let app_client_id = query(request, "client_id");
    let app_username = query(request, "username");

    let all = Cors {
        origins: Origins::All,
        auth: true,
    };
    let Some(auth) = authenticate(request, realm).await? else {
        return Ok(cors_error(
            request,
            realm,
            all,
            400,
            "INVALID_TOKEN",
            "Invalid or missing token",
        ));
    };
    let cors = Cors {
        origins: Origins::Client(auth.client),
        auth: true,
    };
    let fail = |status: u16, error: &str, description: &str| {
        Ok(cors_error(request, realm, cors, status, error, description))
    };
    if !auth
        .client
        .attributes
        .get(OID4VCI_ENABLED)
        .is_some_and(|v| java_boolean(v))
    {
        return fail(403, "invalid_client", "Client not enabled for OID4VCI");
    }
    // `getRoleMappingsStream`: the user's direct role mappings.
    if !auth
        .user
        .role_ids
        .iter()
        .filter_map(|id| realm.roles.get(id))
        .any(|r| r.name == CREDENTIAL_OFFER_CREATE)
    {
        return fail(
            403,
            "INVALID_CREDENTIAL_OFFER_REQUEST",
            &format!("Credential offer creation requires role: {CREDENTIAL_OFFER_CREATE}"),
        );
    }
    let mut app_client_id = app_client_id;
    if let Some(id) = &app_client_id
        && realm.any_client_by_client_id(id).is_none()
    {
        return fail(
            400,
            "INVALID_CREDENTIAL_OFFER_REQUEST",
            &format!("No such client id: {id}"),
        );
    }
    let mut user_id = None;
    if let Some(username) = &app_username {
        let Some(user) = crate::users::by_username(&realm.id, username).await? else {
            return fail(
                400,
                "INVALID_CREDENTIAL_OFFER_REQUEST",
                &format!("Not found user with username: {username}"),
            );
        };
        if !user.enabled {
            return fail(
                400,
                "INVALID_CREDENTIAL_OFFER_REQUEST",
                &format!("User '{username}' disabled"),
            );
        }
        user_id = Some(user.id);
    }
    if pre_authorized {
        if app_client_id.is_none() {
            app_client_id = Some(auth.client.client_id.clone());
        }
        if app_username.is_none() {
            return fail(
                400,
                "INVALID_CREDENTIAL_OFFER_REQUEST",
                "Pre-Authorized credential offer requires a target user",
            );
        }
    }
    let known = realm
        .client_scopes
        .iter()
        .filter(|s| s.protocol.as_deref() == Some("oid4vc"))
        .map(|s| s.attributes.get(CONFIGURATION_ID).map(String::as_str))
        .any(|id| id == credential_configuration_id.as_deref());
    let Some(config_id) = credential_configuration_id.filter(|_| known) else {
        return fail(
            400,
            "INVALID_CREDENTIAL_OFFER_REQUEST",
            &format!(
                "Invalid credential configuration id: {}",
                query(request, "credential_configuration_id").unwrap_or_else(|| "null".to_owned())
            ),
        );
    };
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map_err(|e| e.exception())?
        .to_string();
    let lifespan = realm
        .attribute(CODE_LIFESPAN)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_CODE_LIFESPAN);
    let nonce = crate::crypto::b64url(&crate::crypto::random_bytes(64));
    let state = OfferState {
        realm_id: realm.id.clone(),
        nonce: nonce.clone(),
        issuer: issuer.clone(),
        credential_configuration_ids: vec![config_id],
        pre_authorized_code: pre_authorized.then(|| {
            format!(
                "urn:oid4vci:code:{}",
                crate::realm::import::clients::random_string(64)
            )
        }),
        client_id: app_client_id,
        user_id,
        expiration: current_time() + lifespan,
        authorization_details: None,
    };
    put(state);
    let offer_path = format!("{issuer}/protocol/oid4vc/credential-offer/");
    if qr {
        let uri = format!(
            "openid-credential-offer://?credential_offer_uri={}",
            form_urlencode(&format!("{offer_path}{nonce}"))
        );
        // `new QRCodeWriter().encode(..., width, height)`: a negative size is an `IllegalArgumentException`.
        let size = |v: i32| {
            usize::try_from(v).map_err(|_| {
                "java.lang.IllegalArgumentException: Requested dimensions are too small".to_owned()
            })
        };
        let png = crate::oidc::login_actions::otp_form::qr_png(&uri, size(width)?, size(height)?)?;
        return Ok(entity(request, realm, cors, 200, "image/png", png));
    }
    let body = format!(
        r#"{{"issuer":{},"nonce":{}}}"#,
        json_string(&offer_path),
        json_string(&nonce)
    );
    Ok(entity(
        request,
        realm,
        cors,
        200,
        "application/json",
        body.into_bytes(),
    ))
}

/// `URLEncoder.encode(.., UTF_8)`: unreserved characters and `.-*_` kept, a space as `+`, the rest percent-encoded.
fn form_urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `OPTIONS credential-offer/{nonce}` and `GET credential-offer/{nonce}` of the realm `name`.
pub async fn offer(request: &Request, name: &str, nonce: &str) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "OPTIONS") {
        return None;
    }
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(super::http::realm_not_found());
    };
    let realm = &*realm;
    if request.method == "OPTIONS" {
        return Some(preflight(request, realm, false));
    }
    let nonce = percent_decode(nonce);
    let cors = Cors {
        origins: Origins::All,
        auth: false,
    };
    let bad = |description: String| {
        // `BadRequestException(getErrorResponse(..))`: the `ErrorResponse` entity; the `Cors` is only applied to answers
        // the method builds itself.
        let body = format!(
            r#"{{"error":"INVALID_CREDENTIAL_OFFER_REQUEST","error_description":{}}}"#,
            json_string(&description)
        );
        let none = Cors {
            origins: Origins::None,
            auth: false,
        };
        entity(
            request,
            realm,
            none,
            400,
            "application/json",
            body.into_bytes(),
        )
    };
    let Some(state) = find_by_nonce(&nonce) else {
        return Some(bad(format!("No credential offer state for nonce: {nonce}")));
    };
    if state.is_expired() {
        return Some(bad("Credential offer already expired".to_owned()));
    }
    Some(entity(
        request,
        realm,
        cors,
        200,
        "application/json;charset=UTF-8",
        state.offer_json().into_bytes(),
    ))
}
