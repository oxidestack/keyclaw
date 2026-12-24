//! The `openid_credential` authorization details (`OID4VCAuthorizationDetailsProcessor`, 26.5.3) as the pre-authorized
//! code grant uses them: the ones the token request names (`process`), validated against the realm's credential
//! configurations, and the ones made from the credential offer when it names none (`handleMissingAuthorizationDetails`).
//!
//! The answer's member is `OID4VCAuthorizationDetailsResponse` as Jackson writes it. Every refusal of a request's
//! details is the same answer upstream (`OAuth2GrantTypeBase.processAuthorizationDetails`), so [`process`] only says
//! whether they were refused.
//!
//! Not ported: the user session note of a detail's claims, which only the credential endpoint reads.

use super::issuer_metadata;
use crate::json::{Json, json_string, parse};
use crate::realm::Realm;

/// `OAuth2Constants.OPENID_CREDENTIAL`.
const OPENID_CREDENTIAL: &str = "openid_credential";

/// One `OID4VCAuthorizationDetailsResponse`.
#[derive(Debug, Clone, PartialEq)]
pub struct Detail {
    pub configuration_id: String,
    pub identifiers: Vec<String>,
    /// The request's `claims`, echoed.
    pub claims: Option<Json>,
}

impl Detail {
    fn json(&self) -> Json {
        let mut m = vec![
            (
                "type".to_owned(),
                Json::String(OPENID_CREDENTIAL.to_owned()),
            ),
            (
                "credential_configuration_id".to_owned(),
                Json::String(self.configuration_id.clone()),
            ),
            (
                "credential_identifiers".to_owned(),
                Json::Array(
                    self.identifiers
                        .iter()
                        .map(|i| Json::String(i.clone()))
                        .collect(),
                ),
            ),
        ];
        if let Some(c) = &self.claims {
            m.push(("claims".to_owned(), c.clone()));
        }
        Json::Object(m)
    }
}

/// The details as the JSON array of the token and the response.
pub fn to_json(details: &[Detail]) -> String {
    Json::Array(details.iter().map(Detail::json).collect()).to_text()
}

fn new_identifier() -> String {
    crate::crypto::uuid_v4()
}

/// `generateAuthorizationDetailsFromCredentialOffer`: a detail with a fresh credential identifier for each of the
/// offer's configuration ids the realm supports.
pub fn from_offer(realm: &Realm, configuration_ids: &[String]) -> Vec<Detail> {
    let supported = issuer_metadata::configurations(realm);
    configuration_ids
        .iter()
        .filter(|id| supported.iter().any(|(k, _)| k == *id))
        .map(|id| Detail {
            configuration_id: id.clone(),
            identifiers: vec![new_identifier()],
            claims: None,
        })
        .collect()
}

/// A `Json` string member.
fn text<'j>(v: &'j Json, name: &str) -> Option<&'j str> {
    match member(v, name)? {
        Json::String(s) => Some(s),
        _ => None,
    }
}

fn member<'j>(v: &'j Json, name: &str) -> Option<&'j Json> {
    v.members()?.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// `List.toString` of a claims path: `[a, b]`, a `null` element as `null`.
fn path_text(path: &[Json]) -> String {
    let parts: Vec<String> = path
        .iter()
        .map(|e| match e {
            Json::String(s) => s.clone(),
            Json::Number(n) => n.clone(),
            Json::Null => "null".to_owned(),
            other => other.to_text(),
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

/// `ClaimsPathPointer.isValidPath`: a path of strings that are not blank, non-negative integers and nulls.
fn valid_path(path: &[Json]) -> bool {
    !path.is_empty()
        && path.iter().all(|c| match c {
            Json::Null => true,
            Json::String(s) => !s.trim().is_empty(),
            Json::Number(n) => n.parse::<u32>().is_ok(),
            _ => false,
        })
}

/// `ClaimsPathPointer.isConflicting`: identical paths, or paths that at one position (up to the shorter) name the same
/// component or address it as an array and an object.
fn conflicting(a: &[Json], b: &[Json]) -> bool {
    if a == b {
        return true;
    }
    a.iter().zip(b).any(|(x, y)| {
        let selects = |n: &Json, other: &Json| {
            matches!(n, Json::Null) && matches!(other, Json::String(_) | Json::Number(_))
        };
        selects(x, y) || selects(y, x) || x == y
    })
}

/// Why `process` did not make details.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// "Invalid authorization_details": the 400 `invalid_request`.
    Refused,
    /// Any other exception: the 500, with the exception's text for the log.
    Uncaught(String),
}

/// The members of a claims description or `AuthorizationDetail` that Jackson reads with a type.
fn typed(v: &Json, name: &str, ok: fn(&Json) -> bool) -> Result<(), Failure> {
    match member(v, name) {
        Some(m) if !ok(m) => Err(Failure::Refused),
        _ => Ok(()),
    }
}

/// `validateClaims` over the request's claims descriptions of a configuration.
fn claims_valid(configuration: &Json, claims: &[Json]) -> Result<(), Failure> {
    let exposed: Vec<String> = member(configuration, "credential_metadata")
        .and_then(|m| member(m, "claims"))
        .and_then(|c| match c {
            Json::Array(a) => Some(a),
            _ => None,
        })
        .into_iter()
        .flatten()
        .filter_map(|c| match member(c, "path") {
            Some(Json::Array(p)) if !p.is_empty() => Some(path_text(p)),
            _ => None,
        })
        .collect();
    if exposed.is_empty() {
        return Err(Failure::Refused);
    }
    let mut paths: Vec<&[Json]> = Vec::new();
    for claim in claims {
        let Json::Object(members) = claim else {
            return Err(Failure::Uncaught(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.protocol.oid4vc.model.ClaimsDescription.getPath()\" because \"requestedClaim\" is null"
                    .to_owned(),
            ));
        };
        // `ClaimsDescription` has `path` and `mandatory` only: Jackson refuses an unknown property.
        if members.iter().any(|(k, _)| k != "path" && k != "mandatory") {
            return Err(Failure::Refused);
        }
        typed(claim, "mandatory", |m| {
            matches!(m, Json::Bool(_) | Json::Null)
        })?;
        let path = match member(claim, "path") {
            Some(Json::Array(p)) => p.as_slice(),
            Some(Json::Null) | None => return Err(Failure::Refused),
            Some(_) => return Err(Failure::Refused),
        };
        if !valid_path(path) || !exposed.contains(&path_text(path)) {
            return Err(Failure::Refused);
        }
        paths.push(path);
    }
    for (i, a) in paths.iter().enumerate() {
        if paths[i + 1..].iter().any(|b| conflicting(a, b)) {
            return Err(Failure::Refused);
        }
    }
    Ok(())
}

/// `process`: the details of the request's `authorization_details` parameter, or why upstream refuses them
/// ("Invalid authorization_details": malformed, a type other than `openid_credential`, `locations` other than the
/// issuer, no or an unsupported `credential_configuration_id`, claims the configuration does not expose, no detail).
pub fn process(realm: &Realm, issuer: &str, parameter: &str) -> Result<Vec<Detail>, Failure> {
    let Some(Json::Array(items)) = parse(parameter) else {
        return Err(Failure::Refused);
    };
    let supported = issuer_metadata::configurations(realm);
    let mut out = Vec::new();
    for item in &items {
        // A `null` element is a null `AuthorizationDetail`.
        if matches!(item, Json::Null) {
            return Err(Failure::Uncaught(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.protocol.oid4vc.model.AuthorizationDetail.getType()\" because \"detail\" is null"
                    .to_owned(),
            ));
        }
        if !matches!(item, Json::Object(_)) {
            return Err(Failure::Refused);
        }
        let string_or_null = |m: &Json| matches!(m, Json::String(_) | Json::Null);
        typed(item, "type", string_or_null)?;
        typed(item, "credential_configuration_id", string_or_null)?;
        if text(item, "type") != Some(OPENID_CREDENTIAL) {
            return Err(Failure::Refused);
        }
        // `authorization_servers` is always the issuer's, so `locations` must be exactly the issuer.
        match member(item, "locations") {
            Some(Json::Array(l)) if matches!(l.as_slice(), [Json::String(s)] if s == issuer) => {}
            _ => return Err(Failure::Refused),
        }
        let claims = match member(item, "claims") {
            None | Some(Json::Null) => None,
            Some(Json::Array(c)) => Some(c),
            Some(_) => return Err(Failure::Refused),
        };
        let Some(id) = text(item, "credential_configuration_id") else {
            return Err(Failure::Refused);
        };
        let Some((_, configuration)) = supported.iter().find(|(k, _)| k == id) else {
            return Err(Failure::Refused);
        };
        if let Some(claims) = claims.filter(|c| !c.is_empty()) {
            claims_valid(configuration, claims)?;
        }
        out.push(Detail {
            configuration_id: id.to_owned(),
            identifiers: vec![new_identifier()],
            claims: claims.map(|c| Json::Array(c.clone())),
        });
    }
    if out.is_empty() {
        return Err(Failure::Refused);
    }
    Ok(out)
}

/// The configuration ids of an offer as the client session note `CREDENTIAL_CONFIGURATION_IDS` keeps them.
pub fn ids_note(ids: &[String]) -> String {
    let items: Vec<String> = ids.iter().map(|i| json_string(i)).collect();
    format!("[{}]", items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> Vec<Json> {
        match parse(text) {
            Some(Json::Array(a)) => a,
            _ => panic!("not an array: {text}"),
        }
    }

    #[test]
    fn claims_paths_read_as_a_java_list_prints_them() {
        assert_eq!(path_text(&path(r#"["a","b"]"#)), "[a, b]");
        assert_eq!(path_text(&path(r#"["a",null,1]"#)), "[a, null, 1]");
    }

    #[test]
    fn claims_paths_are_strings_indexes_and_nulls() {
        assert!(valid_path(&path(r#"["a",0,null]"#)));
        assert!(!valid_path(&[]));
        assert!(!valid_path(&path(r#"[" "]"#)));
        assert!(!valid_path(&path(r#"[-1]"#)));
        assert!(!valid_path(&path(r#"[1.5]"#)));
        assert!(!valid_path(&path(r#"[true]"#)));
    }

    #[test]
    fn claims_conflict_where_a_component_repeats_or_changes_kind() {
        let c = |a, b| conflicting(&path(a), &path(b));
        assert!(c(r#"["a","b"]"#, r#"["a","b"]"#));
        // The same first component is a conflict whatever follows.
        assert!(c(r#"["a","b"]"#, r#"["a","c"]"#));
        assert!(!c(r#"["a","b"]"#, r#"["c","d"]"#));
        assert!(c(r#"[null]"#, r#"["a"]"#));
        assert!(c(r#"[1]"#, r#"[null]"#));
        assert!(!c(r#"["a"]"#, r#"[1]"#));
    }

    #[test]
    fn identifiers_note_is_a_json_array() {
        assert_eq!(ids_note(&["a".into(), "b\"".into()]), r#"["a","b\""]"#);
    }
}
