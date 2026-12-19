//! Pairwise subject identifiers (`AbstractPairwiseSubMapper`, `SHA256PairwiseSubMapper`,
//! `PairwiseSubMapperHelper`, `PairwiseSubMapperUtils`): the `sub` an `oidc-sha256-pairwise-sub-mapper` writes into
//! ID, access, introspection and userinfo tokens.

use sha2::{Digest, Sha256};

use crate::realm::model::{Client, ProtocolMapper};
use crate::java::uri as java_uri;

/// The provider id of `SHA256PairwiseSubMapper` (`"oidc-" + "sha256" + "-pairwise-sub-mapper"`).
pub const MAPPER: &str = "oidc-sha256-pairwise-sub-mapper";
/// `PairwiseSubMapperHelper.SECTOR_IDENTIFIER_URI`.
const SECTOR_IDENTIFIER_URI: &str = "sectorIdentifierUri";
/// `PairwiseSubMapperHelper.PAIRWISE_SUB_ALGORITHM_SALT`.
const SALT: &str = "pairwiseSubAlgorithmSalt";

/// `AbstractPairwiseSubMapper.transform*`: `generateSub(mapper, getSectorIdentifier(client, mapper), user id)`, where
/// `client` is the client session's client. `None` where upstream throws (no salt: `IllegalStateException`; no
/// sector identifier: a `NullPointerException` in `String.getBytes`).
pub fn subject(mapper: &ProtocolMapper, client: &Client, user_id: &str) -> Option<String> {
    let sector = sector_identifier(client, mapper)?;
    let salt = mapper.config(SALT)?;
    Some(generate_sub(&sector, user_id, salt))
}

/// `SHA256PairwiseSubMapper.generateSub`: SHA-256 over the sector identifier, the local subject and the salt (UTF-8),
/// then `UUID.nameUUIDFromBytes` of the hash.
pub fn generate_sub(sector_identifier: &str, local_sub: &str, salt: &str) -> String {
    let mut sha = Sha256::new();
    sha.update(sector_identifier.as_bytes());
    sha.update(local_sub.as_bytes());
    sha.update(salt.as_bytes());
    name_uuid_from_bytes(&sha.finalize())
}

/// `java.util.UUID.nameUUIDFromBytes`: MD5 of the name with the version set to 3 and the IETF variant.
fn name_uuid_from_bytes(name: &[u8]) -> String {
    let mut b = md5(name);
    b[6] = (b[6] & 0x0f) | 0x30;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// `AbstractPairwiseSubMapper.getSectorIdentifier`: the host of the mapper's sector identifier URI when one is set,
/// else the single host of the client's redirect URIs.
fn sector_identifier(client: &Client, mapper: &ProtocolMapper) -> Option<String> {
    match mapper
        .config(SECTOR_IDENTIFIER_URI)
        .filter(|s| !s.is_empty())
    {
        Some(uri) => sector_from_uri(uri),
        None => {
            let root_url = client.columns.get("root_url").and_then(|v| v.as_str());
            sector_from_redirects(root_url, &client.redirect_uris)
        }
    }
}

/// `PairwiseSubMapperUtils.resolveValidSectorIdentifier(String)`: the host of a URI with a scheme and a host.
fn sector_from_uri(uri: &str) -> Option<String> {
    let parsed = java_uri::parse(uri).ok()?;
    parsed.scheme?;
    parsed.host
}

/// `PairwiseSubMapperUtils.resolveValidSectorIdentifier(String, Set)`: the redirect URIs resolved against the root
/// URL (`resolveValidRedirectUris`: relative ones dropped without a root URL, blanks dropped); their hosts (a URI
/// without one counts as `null`, an unparsable one is skipped) must be exactly one.
fn sector_from_redirects(root_url: Option<&str>, redirect_uris: &[String]) -> Option<String> {
    let mut hosts: Vec<Option<String>> = Vec::new();
    for uri in redirect_uris {
        let resolved = if uri.starts_with('/') {
            match root_url.filter(|r| !r.is_empty()) {
                Some(root) => format!("{root}{uri}"),
                None => continue,
            }
        } else {
            uri.clone()
        };
        if resolved.trim().is_empty() {
            continue;
        }
        let Ok(parsed) = java_uri::parse(&resolved) else {
            continue;
        };
        if !hosts.contains(&parsed.host) {
            hosts.push(parsed.host);
        }
    }
    match hosts.as_slice() {
        [only] => only.clone(),
        _ => None,
    }
}

/// MD5 (RFC 1321), for `UUID.nameUUIDFromBytes`.
fn md5(input: &[u8]) -> [u8; 16] {
    <md5::Md5 as md5::Digest>::digest(input).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc_1321_vectors() {
        let hex = |b: [u8; 16]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(md5(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn name_uuid_from_bytes_is_version_3() {
        // `UUID.nameUUIDFromBytes("abc".getBytes())` (= Python's `uuid.uuid3` construction without a namespace).
        assert_eq!(
            name_uuid_from_bytes(b"abc"),
            "90015098-3cd2-3fb0-9696-3f7d28e17f72"
        );
    }

    #[test]
    fn sector_identifier_follows_pairwise_sub_mapper_utils() {
        assert_eq!(
            sector_from_uri("https://sector.example.com/redirects.json").as_deref(),
            Some("sector.example.com")
        );
        assert_eq!(sector_from_uri("sector.example.com/x"), None);
        assert_eq!(sector_from_uri("https://under_score.example/x"), None);
        let uris = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            sector_from_redirects(
                None,
                &uris(&["https://a.example:8443/cb", "https://a.example/other"])
            )
            .as_deref(),
            Some("a.example")
        );
        assert_eq!(
            sector_from_redirects(
                None,
                &uris(&["https://a.example/cb", "https://b.example/cb"])
            ),
            None
        );
        assert_eq!(sector_from_redirects(None, &uris(&["/cb"])), None);
        assert_eq!(
            sector_from_redirects(Some("http://root.example"), &uris(&["/cb"])).as_deref(),
            Some("root.example")
        );
    }
}
