//! The parts of a stored-model upgrade that are the same Keycloak logic on every SQL vendor (
//! 1233): what the `MigrateTo*` migrators and the custom changes of the change sets compute from values, with the
//! vendor modules (`storage::postgres::{migrate,update}`, `storage::mysql::init`) supplying only the SQL.

use super::postgres::ModelVersion;

/// The order a `java.util.HashMap` (or `HashSet`) of `String` keys iterates in, for keys put in the order given: by
/// bucket of the final table (16 buckets, doubled while the load exceeds 0.75), within a bucket in insertion order.
/// The 26.2.6 change sets chunk their deletes in that order, so the script's statements depend on it.
pub(crate) fn java_hash_order<T>(items: Vec<T>, key: impl Fn(&T) -> &str) -> Vec<T> {
    let hash = |k: &str| {
        let h = k
            .encode_utf16()
            .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)));
        (h ^ ((h as u32) >> 16) as i32) as u32
    };
    let mut capacity = 16usize;
    while items.len() > capacity * 3 / 4 {
        capacity *= 2;
    }
    let mut keyed: Vec<(usize, usize, T)> = items
        .into_iter()
        .enumerate()
        .map(|(i, t)| (hash(key(&t)) as usize & (capacity - 1), i, t))
        .collect();
    keyed.sort_by_key(|(bucket, i, _)| (*bucket, *i));
    keyed.into_iter().map(|(_, _, t)| t).collect()
}

/// `JpaUpdate26_2_6_RemoveDuplicateMigrationModelTime`: of the rows `(ID, VERSION)` sharing an `UPDATE_TIME` with
/// another, all but the one of the highest version go; the first of the change set's `HashMap` order wins a tie. The
/// ids to delete, in that order.
pub(crate) fn duplicate_time_removals(rows: Vec<(String, String)>) -> Vec<String> {
    let rows = java_hash_order(rows, |r| r.0.as_str());
    let version = |v: &str| ModelVersion::parse(v).unwrap_or(ModelVersion(0, 0, 0));
    let keep = rows
        .iter()
        .reduce(|a, b| if version(&a.1) < version(&b.1) { b } else { a })
        .map(|r| r.0.clone());
    rows.into_iter()
        .map(|r| r.0)
        .filter(|id| Some(id) != keep.as_ref())
        .collect()
}

/// The user profile configuration `MigrateTo24_0_0` stores for a realm without one: the default configuration with
/// `unmanagedAttributePolicy` set to `ENABLED`, as the oracle writes it.
pub(crate) const UNMANAGED_USER_PROFILE: &str = r#"{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}],"unmanagedAttributePolicy":"ENABLED"}"#;

/// `JpaUpdate26_4_0_SamlEncryptionAttributes`: the legacy encryption attributes of the SAML clients, with table names
/// under `q`. Like every `CustomKeycloakTask`, it applies only to a database that holds a realm ([`realms_exist`]).
pub(crate) fn saml_statements(q: &str) -> Vec<String> {
    [
        ("saml.encryption.algorithm", "http://www.w3.org/2001/04/xmlenc#aes128-cbc"),
        ("saml.encryption.keyAlgorithm", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"),
        ("saml.encryption.digestMethod", "http://www.w3.org/2000/09/xmldsig#sha1"),
    ]
    .iter()
    .map(|(attribute, value)| {
        format!(
            "INSERT INTO {q}CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, '{attribute}', '{value}' FROM {q}CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM {q}CLIENT_ATTRIBUTES WHERE NAME = '{attribute}')"
        )
    })
    .collect()
}

/// The attributes `OIDCLoginProtocolFactory.addBasicClientScope` and `addServiceAccountClientScope` give their scope.
pub(crate) const SCOPE_ATTRIBUTES: [(&str, &str); 2] = [
    ("display.on.consent.screen", "false"),
    ("include.in.token.scope", "false"),
];

/// The built-in mappers of the `basic` client scope: `auth_time` (`UserSessionNoteMapper`, type long) and `sub`
/// (`SubMapper`), as `(name, mapper type, config)`.
pub(crate) const BASIC_SCOPE_MAPPERS: [(&str, &str, &[(&str, &str)]); 2] = [
    (
        "auth_time",
        "oidc-usersessionmodel-note-mapper",
        &[
            ("user.session.note", "AUTH_TIME"),
            ("claim.name", "auth_time"),
            ("jsonType.label", "long"),
            ("id.token.claim", "true"),
            ("access.token.claim", "true"),
            ("introspection.token.claim", "true"),
        ],
    ),
    (
        "sub",
        "oidc-sub-mapper",
        &[
            ("access.token.claim", "true"),
            ("introspection.token.claim", "true"),
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_order_is_javas() {
        // `new HashSet<>(List.of(...))` of these ids iterates in the order the oracle's script deleted them (1219).
        let ids: Vec<String> = (1..=45).map(|i| format!("D{i:04}")).collect();
        let order = java_hash_order(ids, |s| s.as_str());
        assert_eq!(
            order[..5],
            ["D0022", "D0044", "D0001", "D0023", "D0045"].map(String::from)
        );
        assert_eq!(
            order[40..],
            ["D0016", "D0038", "D0017", "D0039", "D0018"].map(String::from)
        );
    }
}
