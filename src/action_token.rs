//! Action tokens (`services/.../authentication/actiontoken/`): the signed JWTs that e-mailed links carry. The issuing
//! side: `InviteOrgActionToken`, `ExecuteActionsActionToken` and `VerifyEmailActionToken`;
//! `ResetCredentialsActionToken`; the consuming side's token checks ([`parse`], [`verify`]: `LoginActionsService.handleActionToken`'s
//! `TokenVerifier`) and the re-serialization with an authentication session ([`Parsed::serialize`]). The handler at
//! `login-actions/action-token` is `crate::oidc::action_token`.
//!
//! `DefaultActionToken.serialize` stamps `iat`, `jti` (the given id, else a random UUID), `iss` and `aud` (both the
//! realm issuer) and encodes the token through `DefaultTokenManager.encode`: a `JsonWebToken` is of
//! token category `INTERNAL` (`TokenCategory`), so it is signed `HS512` with the realm's active HMAC key, header type `JWT`.
//!
//! Claims are in Jackson's order for the class chain `JsonWebToken` < `DefaultActionTokenKey` < `DefaultActionToken` <
//! `InviteOrgActionToken`: the properties without a renaming annotation first (`exp`, `nbf`, `iat`), then the renamed
//! ones in declaration order (`jti`, `iss`, `aud`, `sub`, `typ`, `azp`, `nonce`, `asid`, `eml`, `reduri`, `org_id`);
//! `null`s are left out and a single audience is written as a string (`StringOrArraySerializer`). The other two tokens
//! share the head up to `eml` and end with their own renamed fields: `rqac`, `reduri` (`ExecuteActionsActionToken`),
//! `oasid`, `reduri` (`VerifyEmailActionToken`).

use serde_json::Value;

use crate::json::json_string;
use crate::realm::Realm;

/// `InviteOrgActionToken.TOKEN_TYPE`.
pub const INVITE_ORG: &str = "ORGIVT";

/// `ExecuteActionsActionToken.TOKEN_TYPE`.
pub const EXECUTE_ACTIONS: &str = "execute-actions";

/// `VerifyEmailActionToken.TOKEN_TYPE`.
pub const VERIFY_EMAIL: &str = "verify-email";

/// `ResetCredentialsActionToken.TOKEN_TYPE`.
pub const RESET_CREDENTIALS: &str = "reset-credentials";

/// `UpdateEmailActionToken.TOKEN_TYPE`.
pub const UPDATE_EMAIL: &str = "update-email";

/// `IdpVerifyAccountLinkActionToken.TOKEN_TYPE`.
pub const IDP_VERIFY_ACCOUNT: &str = "idp-verify-account-via-email";

/// `Constants.INTERNAL_SIGNATURE_ALGORITHM`.
const INTERNAL_ALGORITHM: &str = "HS512";

/// An `InviteOrgActionToken` before serialization.
#[derive(Debug, Clone)]
pub struct InviteOrg<'a> {
    /// The invitation's id, the token's `jti`.
    pub id: &'a str,
    /// The invited user's id; `None` for a new user (registration link).
    pub user_id: Option<&'a str>,
    /// `absoluteExpirationInSecs`: the invitation's `EXPIRES_AT`.
    pub expiration: i64,
    pub email: Option<&'a str>,
    /// `issuedFor`: the client id (`account`).
    pub client_id: &'a str,
    pub redirect_uri: Option<&'a str>,
    pub org_id: &'a str,
}

impl InviteOrg<'_> {
    /// The claims as Jackson writes them, issued at `now` by `issuer`, with the verification `nonce`.
    fn payload(&self, issuer: &str, now: i64, nonce: &str) -> String {
        let mut claims = vec![
            format!("\"exp\":{}", self.expiration),
            format!("\"iat\":{now}"),
            format!("\"jti\":{}", json_string(self.id)),
            format!("\"iss\":{}", json_string(issuer)),
            format!("\"aud\":{}", json_string(issuer)),
        ];
        if let Some(sub) = self.user_id {
            claims.push(format!("\"sub\":{}", json_string(sub)));
        }
        claims.push(format!("\"typ\":{}", json_string(INVITE_ORG)));
        claims.push(format!("\"azp\":{}", json_string(self.client_id)));
        claims.push(format!("\"nonce\":{}", json_string(nonce)));
        if let Some(email) = self.email {
            claims.push(format!("\"eml\":{}", json_string(email)));
        }
        if let Some(r) = self.redirect_uri {
            claims.push(format!("\"reduri\":{}", json_string(r)));
        }
        claims.push(format!("\"org_id\":{}", json_string(self.org_id)));
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)` with `issuer` = `Urls.realmIssuer(baseUri, realm)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// `DefaultTokenManager.encode` of an internal token: `HS512` with the realm's active HMAC key, type `JWT`.
fn sign(realm: &Realm, payload: &str) -> Result<String, String> {
    let key = realm
        .active_key("SIG", INTERNAL_ALGORITHM)
        .ok_or_else(|| format!("no active {INTERNAL_ALGORITHM} key"))?;
    crate::oidc::jose::sign(key, INTERNAL_ALGORITHM, "JWT", payload)
        .ok_or_else(|| format!("cannot sign {INTERNAL_ALGORITHM}"))
}

/// The claims `DefaultActionToken` writes for a user's token with a random `jti` (`serialize` without an id), up to
/// and including `eml`.
#[allow(clippy::too_many_arguments)]
fn user_token_head(
    issuer: &str,
    now: i64,
    jti: &str,
    nonce: &str,
    user_id: &str,
    typ: &str,
    expiration: i64,
    client_id: &str,
    email: Option<&str>,
) -> Vec<String> {
    let mut claims = vec![
        format!("\"exp\":{expiration}"),
        format!("\"iat\":{now}"),
        format!("\"jti\":{}", json_string(jti)),
        format!("\"iss\":{}", json_string(issuer)),
        format!("\"aud\":{}", json_string(issuer)),
        format!("\"sub\":{}", json_string(user_id)),
        format!("\"typ\":{}", json_string(typ)),
        format!("\"azp\":{}", json_string(client_id)),
        format!("\"nonce\":{}", json_string(nonce)),
    ];
    if let Some(email) = email {
        claims.push(format!("\"eml\":{}", json_string(email)));
    }
    claims
}

/// An `ExecuteActionsActionToken` before serialization (`UserResource.executeActionsEmail`).
#[derive(Debug, Clone)]
pub struct ExecuteActions<'a> {
    pub user_id: &'a str,
    pub email: Option<&'a str>,
    /// `absoluteExpirationInSecs`.
    pub expiration: i64,
    /// `requiredActions`: never null (an empty `LinkedList` for none).
    pub required_actions: &'a [String],
    pub redirect_uri: Option<&'a str>,
    /// `issuedFor`.
    pub client_id: &'a str,
}

impl ExecuteActions<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            EXECUTE_ACTIONS,
            self.expiration,
            self.client_id,
            self.email,
        );
        let actions: Vec<String> = self
            .required_actions
            .iter()
            .map(|a| json_string(a))
            .collect();
        claims.push(format!("\"rqac\":[{}]", actions.join(",")));
        if let Some(r) = self.redirect_uri {
            claims.push(format!("\"reduri\":{}", json_string(r)));
        }
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// A `VerifyEmailActionToken` before serialization (`UserResource.sendVerifyEmail`: no authentication session).
#[derive(Debug, Clone)]
pub struct VerifyEmail<'a> {
    pub user_id: &'a str,
    pub email: Option<&'a str>,
    pub expiration: i64,
    pub redirect_uri: Option<&'a str>,
    pub client_id: &'a str,
}

impl VerifyEmail<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            VERIFY_EMAIL,
            self.expiration,
            self.client_id,
            self.email,
        );
        if let Some(r) = self.redirect_uri {
            claims.push(format!("\"reduri\":{}", json_string(r)));
        }
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// A `VerifyEmailActionToken` the `VERIFY_EMAIL` required action sends (`VerifyEmail.sendVerifyEmail`): the user's
/// token with the compound id of the authentication session that sent it, which its constructor hands to
/// `DefaultActionToken` as `asid` (`oasid` stays null), and no redirect URI.
#[derive(Debug, Clone)]
pub struct VerifyEmailInSession<'a> {
    pub user_id: &'a str,
    pub email: &'a str,
    /// `absoluteExpirationInSecs`.
    pub expiration: i64,
    /// `AuthenticationSessionCompoundId.getEncodedId()`: `<root>.<tab>.<client uuid>`.
    pub compound_session_id: &'a str,
    /// `issuedFor`: the authentication session's client id.
    pub client_id: &'a str,
}

impl VerifyEmailInSession<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            VERIFY_EMAIL,
            self.expiration,
            self.client_id,
            None,
        );
        claims.push(format!(
            "\"asid\":{}",
            json_string(self.compound_session_id)
        ));
        claims.push(format!("\"eml\":{}", json_string(self.email)));
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// An `IdpVerifyAccountLinkActionToken` `idp-email-verification` sends (`sendVerifyEmail`): the existing user's
/// token with the authentication session's compound id (`asid`), the brokered username (`idpu`) and the provider's
/// alias (`idpa`); `oasid` stays null.
#[derive(Debug, Clone)]
pub struct IdpVerifyAccountLink<'a> {
    pub user_id: &'a str,
    pub email: &'a str,
    /// `absoluteExpirationInSecs`.
    pub expiration: i64,
    /// `AuthenticationSessionCompoundId.getEncodedId()`.
    pub compound_session_id: &'a str,
    pub idp_username: &'a str,
    pub idp_alias: &'a str,
    /// `issuedFor`: the authentication session's client id.
    pub client_id: &'a str,
}

impl IdpVerifyAccountLink<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            IDP_VERIFY_ACCOUNT,
            self.expiration,
            self.client_id,
            None,
        );
        claims.push(format!(
            "\"asid\":{}",
            json_string(self.compound_session_id)
        ));
        claims.push(format!("\"eml\":{}", json_string(self.email)));
        claims.push(format!("\"idpu\":{}", json_string(self.idp_username)));
        claims.push(format!("\"idpa\":{}", json_string(self.idp_alias)));
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// An `UpdateEmailActionToken` the `UPDATE_EMAIL` required action sends (`UpdateEmail.sendEmailUpdateConfirmation`):
/// the user's token with the old and the new address, `logoutSessions` only when true, and the authentication
/// session's redirect URI; no `asid`.
#[derive(Debug, Clone)]
pub struct UpdateEmail<'a> {
    pub user_id: &'a str,
    /// `absoluteExpirationInSecs`.
    pub expiration: i64,
    pub old_email: Option<&'a str>,
    pub new_email: &'a str,
    /// `issuedFor`: the authentication session's client id.
    pub client_id: &'a str,
    pub logout_sessions: bool,
    pub redirect_uri: Option<&'a str>,
}

impl UpdateEmail<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            UPDATE_EMAIL,
            self.expiration,
            self.client_id,
            None,
        );
        if let Some(old) = self.old_email {
            claims.push(format!("\"oldEmail\":{}", json_string(old)));
        }
        claims.push(format!("\"newEmail\":{}", json_string(self.new_email)));
        if self.logout_sessions {
            claims.push("\"logoutSessions\":true".into());
        }
        if let Some(r) = self.redirect_uri {
            claims.push(format!("\"reduri\":{}", json_string(r)));
        }
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// A `ResetCredentialsActionToken` before serialization (`ResetCredentialEmail.authenticate`): the user's token with
/// the compound id of the authentication session that sent it (`asid`) and no claims of its own.
#[derive(Debug, Clone)]
pub struct ResetCredentials<'a> {
    pub user_id: &'a str,
    pub email: Option<&'a str>,
    /// `absoluteExpirationInSecs`.
    pub expiration: i64,
    /// `AuthenticationSessionCompoundId.getEncodedId()`: `<root>.<tab>.<client uuid>`.
    pub compound_session_id: &'a str,
    /// `issuedFor`: the authentication session's client id.
    pub client_id: &'a str,
}

impl ResetCredentials<'_> {
    fn payload(&self, issuer: &str, now: i64, jti: &str, nonce: &str) -> String {
        let mut claims = user_token_head(
            issuer,
            now,
            jti,
            nonce,
            self.user_id,
            RESET_CREDENTIALS,
            self.expiration,
            self.client_id,
            None,
        );
        claims.push(format!(
            "\"asid\":{}",
            json_string(self.compound_session_id)
        ));
        if let Some(email) = self.email {
            claims.push(format!("\"eml\":{}", json_string(email)));
        }
        format!("{{{}}}", claims.join(","))
    }

    /// `DefaultActionToken.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(
                issuer,
                crate::clock::current_time(),
                &crate::crypto::uuid_v4(),
                &crate::crypto::uuid_v4(),
            ),
        )
    }
}

/// A received action token (`DefaultActionToken` as Jackson reads it): the claims every action token shares and its
/// own trailing ones.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub header: Value,
    pub claims: Value,
}

impl Parsed {
    pub fn text(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    /// `getId()`.
    pub fn id(&self) -> Option<&str> {
        self.text("jti")
    }

    /// `getActionId()`.
    pub fn action(&self) -> Option<&str> {
        self.text("typ")
    }

    /// `getUserId()`.
    pub fn user_id(&self) -> Option<&str> {
        self.text("sub")
    }

    /// `getIssuedFor()`.
    pub fn issued_for(&self) -> Option<&str> {
        self.text("azp")
    }

    pub fn email(&self) -> Option<&str> {
        self.text("eml")
    }

    pub fn redirect_uri(&self) -> Option<&str> {
        self.text("reduri")
    }

    /// `getCompoundAuthenticationSessionId()`.
    pub fn compound_session_id(&self) -> Option<&str> {
        self.text("asid")
    }

    /// `UpdateEmailActionToken.getOldEmail()` / `getNewEmail()` / `getLogoutSessions()`.
    pub fn old_email(&self) -> Option<&str> {
        self.text("oldEmail")
    }

    pub fn new_email(&self) -> Option<&str> {
        self.text("newEmail")
    }

    pub fn logout_sessions(&self) -> bool {
        self.claims.get("logoutSessions").and_then(Value::as_bool) == Some(true)
    }

    /// `InviteOrgActionToken.getOrgId()`.
    pub fn org_id(&self) -> Option<&str> {
        self.text("org_id")
    }

    /// `JsonWebToken.isActive()`: not past `exp` (0 never expires), not before `nbf`.
    fn is_active(&self, now: i64) -> bool {
        let num = |n: &str| self.claims.get(n).and_then(Value::as_i64);
        let expired = num("exp").is_some_and(|e| e != 0 && now > e);
        let early = num("nbf").is_some_and(|n| n != 0 && now < n);
        !expired && !early
    }

    /// The subclass's own claims after `eml`, in Jackson's order.
    fn tail(&self) -> &'static [&'static str] {
        match self.action() {
            Some(INVITE_ORG) => &["reduri", "org_id"],
            Some(EXECUTE_ACTIONS) => &["rqac", "reduri"],
            Some(VERIFY_EMAIL) => &["oasid", "reduri"],
            Some(IDP_VERIFY_ACCOUNT) => &["idpu", "idpa", "oasid"],
            Some(UPDATE_EMAIL) => &["oldEmail", "newEmail", "logoutSessions", "reduri"],
            _ => &["reduri"],
        }
    }

    /// The claims as `DefaultActionToken.serialize` writes them again at `now` (same `jti` and nonce, new `iat`),
    /// with the compound authentication session id `asid` set.
    fn payload(&self, issuer: &str, now: i64, asid: Option<&str>) -> String {
        let mut claims = Vec::new();
        for name in ["exp", "nbf"] {
            if let Some(v) = self.claims.get(name).filter(|v| !v.is_null()) {
                claims.push(format!("\"{name}\":{v}"));
            }
        }
        claims.push(format!("\"iat\":{now}"));
        let mut text = |name: &str, value: Option<&str>| {
            if let Some(v) = value {
                claims.push(format!("\"{name}\":{}", json_string(v)));
            }
        };
        text("jti", self.id());
        text("iss", Some(issuer));
        text("aud", Some(issuer));
        text("sub", self.user_id());
        text("typ", self.action());
        text("azp", self.issued_for());
        text("nonce", self.text("nonce"));
        text("asid", asid.or(self.compound_session_id()));
        text("eml", self.email());
        for name in self.tail() {
            if let Some(v) = self.claims.get(*name).filter(|v| !v.is_null()) {
                claims.push(format!("\"{name}\":{v}"));
            }
        }
        format!("{{{}}}", claims.join(","))
    }

    /// `token.setCompoundAuthenticationSessionId(asid); token.serialize(session, realm, uri)`.
    pub fn serialize(&self, realm: &Realm, issuer: &str, asid: &str) -> Result<String, String> {
        sign(
            realm,
            &self.payload(issuer, crate::clock::current_time(), Some(asid)),
        )
    }
}

/// Why a token failed `handleActionToken`'s first checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    /// `TokenNotActiveException`.
    NotActive,
    /// A `VerificationException` and its message (the event's `reason`).
    Invalid(String),
}

/// `TokenVerifier.create(tokenString, DefaultActionTokenKey.class).getToken()`: the compact JWS's header and claims,
/// or `Failed to parse JWT`.
pub fn parse(token: &str) -> Result<Parsed, String> {
    const FAILED: &str = "Failed to parse JWT";
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, _] = parts.as_slice() else {
        return Err(FAILED.into());
    };
    let decode = |s: &str| -> Option<Value> {
        serde_json::from_slice(&crate::crypto::b64url_decode(s)?).ok()
    };
    let (Some(header), Some(claims)) = (decode(h), decode(p)) else {
        return Err(FAILED.into());
    };
    if !header.is_object() || !claims.is_object() {
        return Err(FAILED.into());
    }
    Ok(Parsed { header, claims })
}

/// The verifier's checks in `TokenVerifier.verify` order: the signature (`ServerMacSignatureVerifierContext` for the
/// header's `kid` and algorithm), then `IS_ACTIVE`, the issuer (`RealmUrlCheck`) and `ACTION_TOKEN_BASIC_CHECKS`.
pub fn verify(realm: &Realm, token: &str, parsed: &Parsed, issuer: &str) -> Result<(), Rejected> {
    let alg = parsed
        .header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let kid = parsed.header.get("kid").and_then(Value::as_str);
    let key = match kid {
        Some(kid) => realm.keys.iter().find(|k| {
            k.kid == kid && k.key_use == "SIG" && k.status().enabled() && k.algorithm == alg
        }),
        None => realm.active_key("SIG", alg),
    };
    let Some(key) = key else {
        return Err(Rejected::Invalid("Key not found".into()));
    };
    if crate::oidc::jose::verify(token, key).is_none() {
        return Err(Rejected::Invalid(
            "org.keycloak.exceptions.TokenSignatureInvalidException: Invalid token signature"
                .into(),
        ));
    }
    if !parsed.is_active(crate::clock::current_time()) {
        return Err(Rejected::NotActive);
    }
    if parsed.text("iss") != Some(issuer) {
        return Err(Rejected::Invalid(format!(
            "Invalid token issuer. Expected '{issuer}'"
        )));
    }
    if parsed.text("nonce").is_none() {
        return Err(Rejected::Invalid("Nonce not present.".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_follow_jacksons_order_and_leave_out_nulls() {
        let token = InviteOrg {
            id: "inv",
            user_id: None,
            expiration: 200,
            email: Some("a@b.c"),
            client_id: "account",
            redirect_uri: Some("http://h/realms/r/account/"),
            org_id: "org",
        };
        assert_eq!(
            token.payload("http://h/realms/r", 100, "n"),
            r#"{"exp":200,"iat":100,"jti":"inv","iss":"http://h/realms/r","aud":"http://h/realms/r","typ":"ORGIVT","azp":"account","nonce":"n","eml":"a@b.c","reduri":"http://h/realms/r/account/","org_id":"org"}"#
        );
        let existing = InviteOrg {
            user_id: Some("u"),
            ..token
        };
        assert!(
            existing
                .payload("i", 1, "n")
                .contains(r#""aud":"i","sub":"u","typ":"ORGIVT""#)
        );
    }

    #[test]
    fn execute_actions_and_verify_email_claims() {
        let actions = vec!["UPDATE_PASSWORD".to_owned(), "CONFIGURE_TOTP".to_owned()];
        let token = ExecuteActions {
            user_id: "u",
            email: Some("a@b.c"),
            expiration: 200,
            required_actions: &actions,
            redirect_uri: None,
            client_id: "account",
        };
        assert_eq!(
            token.payload("i", 100, "j", "n"),
            r#"{"exp":200,"iat":100,"jti":"j","iss":"i","aud":"i","sub":"u","typ":"execute-actions","azp":"account","nonce":"n","eml":"a@b.c","rqac":["UPDATE_PASSWORD","CONFIGURE_TOTP"]}"#
        );
        let none = ExecuteActions {
            required_actions: &[],
            redirect_uri: Some("http://r/"),
            ..token
        };
        assert!(
            none.payload("i", 1, "j", "n")
                .ends_with(r#""rqac":[],"reduri":"http://r/"}"#)
        );
        let verify = VerifyEmail {
            user_id: "u",
            email: Some("a@b.c"),
            expiration: 200,
            redirect_uri: Some("http://r/"),
            client_id: "c",
        };
        assert_eq!(
            verify.payload("i", 100, "j", "n"),
            r#"{"exp":200,"iat":100,"jti":"j","iss":"i","aud":"i","sub":"u","typ":"verify-email","azp":"c","nonce":"n","eml":"a@b.c","reduri":"http://r/"}"#
        );
    }

    #[test]
    fn reset_credentials_claims_carry_the_session() {
        let token = ResetCredentials {
            user_id: "u",
            email: Some("a@b.c"),
            expiration: 200,
            compound_session_id: "root.tab.client",
            client_id: "c",
        };
        assert_eq!(
            token.payload("i", 100, "j", "n"),
            r#"{"exp":200,"iat":100,"jti":"j","iss":"i","aud":"i","sub":"u","typ":"reset-credentials","azp":"c","nonce":"n","asid":"root.tab.client","eml":"a@b.c"}"#
        );
    }

    #[test]
    fn a_parsed_token_is_written_again_with_its_session() {
        let token = InviteOrg {
            id: "inv",
            user_id: Some("u"),
            expiration: 200,
            email: Some("a@b.c"),
            client_id: "account",
            redirect_uri: Some("http://r/"),
            org_id: "org",
        };
        let claims: Value = serde_json::from_str(&token.payload("i", 100, "n")).unwrap();
        let parsed = Parsed {
            header: Value::Null,
            claims,
        };
        assert_eq!(
            parsed.payload("i", 150, Some("root.tab.client")),
            r#"{"exp":200,"iat":150,"jti":"inv","iss":"i","aud":"i","sub":"u","typ":"ORGIVT","azp":"account","nonce":"n","asid":"root.tab.client","eml":"a@b.c","reduri":"http://r/","org_id":"org"}"#
        );
        assert!(parsed.is_active(200) && !parsed.is_active(201));
    }

    #[test]
    fn parse_failures() {
        assert_eq!(parse("abc").unwrap_err(), "Failed to parse JWT");
        assert_eq!(parse("a.b.c").unwrap_err(), "Failed to parse JWT");
        let ok = format!(
            "{}.{}.x",
            crate::crypto::b64url(br#"{"alg":"HS512"}"#),
            crate::crypto::b64url(br#"{"typ":"ORGIVT"}"#)
        );
        assert_eq!(parse(&ok).unwrap().action(), Some("ORGIVT"));
    }
}
