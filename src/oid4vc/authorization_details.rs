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
    /// "Invalid authorization_details: <reason>": the 400 `invalid_request`. The reason is the exception's text after
    /// the prefix, which a stored detail's refusal repeats to the client.
    Refused(String),
    /// Any other exception: the 500, with the exception's text for the log.
    Uncaught(String),
}

fn refused<T>(reason: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Refused(reason.into()))
}

/// `getInvalidRequestException("format: " + parameter)`: Jackson could not read the parameter.
fn malformed<T>(parameter: &str) -> Result<T, Failure> {
    refused(format!("format: {parameter}"))
}

/// `List.toString` of a `List<String>`; a missing list is `null`.
fn list_text(v: Option<&Json>) -> String {
    match v {
        Some(Json::Array(items)) => {
            let parts: Vec<String> = items
                .iter()
                .map(|e| match e {
                    Json::String(s) => s.clone(),
                    Json::Null => "null".to_owned(),
                    other => other.to_text(),
                })
                .collect();
            format!("[{}]", parts.join(", "))
        }
        _ => "null".to_owned(),
    }
}

/// The members of a claims description or `AuthorizationDetail` that Jackson reads with a type.
fn typed(v: &Json, name: &str, ok: fn(&Json) -> bool) -> bool {
    member(v, name).is_none_or(ok)
}

/// Jackson's reading of the parameter into `List<AuthorizationDetail>`: whether every member has the type the class
/// gives it (and a claims description only `path` and `mandatory`).
fn readable(item: &Json) -> bool {
    // A `null` element is a null `AuthorizationDetail`.
    if matches!(item, Json::Null) {
        return true;
    }
    if !matches!(item, Json::Object(_)) {
        return false;
    }
    let string_or_null = |m: &Json| matches!(m, Json::String(_) | Json::Null);
    if !typed(item, "type", string_or_null)
        || !typed(item, "credential_configuration_id", string_or_null)
        || !typed(item, "locations", |m| {
            matches!(m, Json::Array(_) | Json::Null)
        })
    {
        return false;
    }
    match member(item, "claims") {
        None | Some(Json::Null) => true,
        Some(Json::Array(claims)) => claims.iter().all(|claim| match claim {
            Json::Null => true,
            Json::Object(members) => {
                // `ClaimsDescription` has `path` and `mandatory` only: Jackson refuses an unknown property.
                members.iter().all(|(k, _)| k == "path" || k == "mandatory")
                    && typed(claim, "mandatory", |m| {
                        matches!(m, Json::Bool(_) | Json::Null)
                    })
                    && typed(claim, "path", |m| matches!(m, Json::Array(_) | Json::Null))
            }
            _ => false,
        }),
        Some(_) => false,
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
        return refused("Credential configuration does not expose any claims metadata");
    }
    let mut paths: Vec<&[Json]> = Vec::new();
    for claim in claims {
        let Json::Object(_) = claim else {
            return Err(Failure::Uncaught(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.protocol.oid4vc.model.ClaimsDescription.getPath()\" because \"requestedClaim\" is null"
                    .to_owned(),
            ));
        };
        let path = match member(claim, "path") {
            Some(Json::Array(p)) if !p.is_empty() => p.as_slice(),
            _ => return refused("Invalid claims description: path is required"),
        };
        if !valid_path(path) {
            return refused(format!(
                "Invalid claims path pointer: {}. Path must contain only strings, non-negative integers, and null values.",
                path_text(path)
            ));
        }
        if !exposed.contains(&path_text(path)) {
            return refused(format!(
                "Unsupported claim: {}. This claim is not supported by the credential configuration.",
                path_text(path)
            ));
        }
        paths.push(path);
    }
    for (i, a) in paths.iter().enumerate() {
        if paths[i + 1..].iter().any(|b| conflicting(a, b)) {
            return refused(
                "Invalid claims descriptions: conflicting or contradictory claims found",
            );
        }
    }
    Ok(())
}

/// `process`: the details of the request's `authorization_details` parameter, or why upstream refuses them
/// ("Invalid authorization_details": malformed, a type other than `openid_credential`, `locations` other than the
/// issuer, no or an unsupported `credential_configuration_id`, claims the configuration does not expose, no detail).
pub fn process(realm: &Realm, issuer: &str, parameter: &str) -> Result<Vec<Detail>, Failure> {
    let Some(Json::Array(items)) = parse(parameter) else {
        return malformed(parameter);
    };
    // `parseAuthorizationDetails` reads the whole list before any detail is validated.
    if !items.iter().all(readable) {
        return malformed(parameter);
    }
    let supported = issuer_metadata::configurations(realm);
    let mut out = Vec::new();
    for item in &items {
        if matches!(item, Json::Null) {
            return Err(Failure::Uncaught(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.protocol.oid4vc.model.AuthorizationDetail.getType()\" because \"detail\" is null"
                    .to_owned(),
            ));
        }
        let kind = text(item, "type");
        if kind != Some(OPENID_CREDENTIAL) {
            return refused(format!(
                "type: {}, expected={OPENID_CREDENTIAL}",
                kind.unwrap_or("null")
            ));
        }
        // `authorization_servers` is always the issuer's, so `locations` must be exactly the issuer.
        match member(item, "locations") {
            Some(Json::Array(l)) if matches!(l.as_slice(), [Json::String(s)] if s == issuer) => {}
            other => {
                return refused(format!("locations={}, expected={issuer}", list_text(other)));
            }
        }
        let claims = match member(item, "claims") {
            Some(Json::Array(c)) => Some(c),
            _ => None,
        };
        let Some(id) = text(item, "credential_configuration_id") else {
            return refused("credential_configuration_id is required");
        };
        let Some((_, configuration)) = supported.iter().find(|(k, _)| k == id) else {
            return refused(format!(
                "Invalid credential configuration: unsupported credential_configuration_id={id}"
            ));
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
        return refused("no valid authorization details found");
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
    fn locations_print_as_a_java_list() {
        assert_eq!(list_text(parse(r#"["a","b"]"#).as_ref()), "[a, b]");
        assert_eq!(list_text(None), "null");
        assert_eq!(list_text(parse("null").as_ref()), "null");
    }

    #[test]
    fn jackson_reads_the_members_with_their_types() {
        let item = |t: &str| parse(t).expect("json");
        assert!(readable(&item(
            r#"{"type":"openid_credential","locations":["x"]}"#
        )));
        assert!(readable(&item("null")));
        assert!(!readable(&item("1")));
        assert!(!readable(&item(r#"{"type":1}"#)));
        assert!(!readable(&item(r#"{"locations":"x"}"#)));
        assert!(!readable(&item(r#"{"claims":[{"path":["a"],"other":1}]}"#)));
        assert!(!readable(&item(r#"{"claims":[{"path":"a"}]}"#)));
        assert!(readable(&item(
            r#"{"claims":[{"path":["a"],"mandatory":true}]}"#
        )));
    }

    #[test]
    fn identifiers_note_is_a_json_array() {
        assert_eq!(ids_note(&["a".into(), "b\"".into()]), r#"["a","b\""]"#);
    }
}
