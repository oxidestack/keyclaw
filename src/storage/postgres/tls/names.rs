//! Subject names as the JDK prints them, and the common name the two host name verifiers pick from one.

use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::der::{Tag, Tagged};
use x509_cert::name::Name;

/// The attribute type's name in the JDK's RFC 2253 form: a keyword, else the dotted OID.
fn type_name(attribute: &AttributeTypeAndValue) -> String {
    let oid = attribute.oid.to_string();
    let keyword = match oid.as_str() {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => return oid,
    };
    keyword.to_owned()
}

/// The value of one of the string types the JDK reads as text.
fn text(attribute: &AttributeTypeAndValue) -> Option<String> {
    let bytes = attribute.value.value();
    match attribute.value.tag() {
        Tag::BmpString => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        Tag::TeletexString => Some(bytes.iter().map(|b| char::from(*b)).collect()),
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        _ => None,
    }
}

/// `X500Principal.toString()`: the RDNs from the last to the first.
pub(super) fn principal(name: &Name) -> String {
    let rdns: Vec<String> = name
        .0
        .iter()
        .rev()
        .map(|rdn| {
            let attributes: Vec<String> = rdn
                .0
                .iter()
                .map(|a| format!("{}={}", type_name(a), text(a).unwrap_or_default()))
                .collect();
            attributes.join(" + ")
        })
        .collect();
    rdns.join(", ")
}

/// `javax.naming.ldap.Rdn`'s order of a multi-valued RDN's attributes: by type name, then value, both without case.
fn rdn_order(attribute: &AttributeTypeAndValue) -> (String, String) {
    (
        type_name(attribute).to_uppercase(),
        text(attribute).unwrap_or_default().to_uppercase(),
    )
}

/// The common name `PGjdbcHostnameVerifier` checks: of the RDNs whose first attribute (as `Rdn` sorts them) is a CN,
/// the most specific by `HOSTNAME_PATTERN_COMPARATOR` (more dots, then fewer stars, then longer), the later one among
/// equals. One that is no string fails the check, whatever the others say (pgjdbc's cast of it throws).
pub(super) fn pgjdbc_common_name(name: &Name) -> Option<String> {
    let mut common_names = Vec::new();
    for rdn in &name.0 {
        let Some(first) = rdn.0.iter().min_by_key(|a| rdn_order(a)) else {
            continue;
        };
        if type_name(first) == "CN" {
            common_names.push(text(first)?);
        }
    }
    common_names.into_iter().max_by_key(|value| {
        (
            value.matches('.').count(),
            std::cmp::Reverse(value.matches('*').count()),
            value.encode_utf16().count(),
        )
    })
}

/// The common name httpclient's `DefaultHostnameVerifier` checks: the first CN of the last RDN that has one.
pub(super) fn apache_common_name(name: &Name) -> Option<String> {
    let first_of = |rdn: &x509_cert::name::RelativeDistinguishedName| {
        rdn.0
            .iter()
            .filter(|a| type_name(a) == "CN")
            .min_by_key(|a| rdn_order(a))
            .cloned()
    };
    name.0
        .iter()
        .rev()
        .find_map(first_of)
        .and_then(|a| text(&a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    /// `Name::from_str` reads RFC 4514, whose last RDN is the first in DER.
    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    #[test]
    fn pgjdbc_picks_the_most_specific_common_name() {
        for (subject, picked) in [
            (
                "CN=db.example.com,CN=a.b.c.example.com",
                "a.b.c.example.com",
            ),
            (
                "CN=db.example.com,CN=longer-db.example.com",
                "longer-db.example.com",
            ),
            ("CN=*.example.com,CN=xx.example.com", "xx.example.com"),
            ("CN=xx.example.com,CN=*.example.com", "xx.example.com"),
            ("CN=bb,CN=aa", "bb"),
            ("CN=aa,CN=bb", "aa"),
        ] {
            assert_eq!(
                pgjdbc_common_name(&name(subject)).as_deref(),
                Some(picked),
                "{subject}"
            );
        }
    }

    #[test]
    fn a_multi_valued_rdn_counts_by_its_first_attribute() {
        for (subject, picked) in [
            ("C=US+CN=db", None),
            ("2.5.4.5=#130131+CN=db", None),
            ("CN=db+CN=aa.other", Some("aa.other")),
            ("L=x+CN=db", Some("db")),
        ] {
            assert_eq!(
                pgjdbc_common_name(&name(subject)).as_deref(),
                picked,
                "{subject}"
            );
        }
    }

    /// `#04..` and `#1a..` are an OCTET STRING and a VisibleString `db`, which the JDK reads as bytes. PostgreSQL's
    /// OpenSSL loads no certificate with one, so the oracle cannot be asked through it.
    #[test]
    fn a_common_name_that_is_no_string_is_refused() {
        for subject in ["CN=#04026462", "CN=#1a026462", "CN=db,CN=#04026462"] {
            assert_eq!(pgjdbc_common_name(&name(subject)), None, "{subject}");
        }
        // The text lists the last RDN in DER first, the one httpclient looks at first.
        let text_is_last = name("CN=db,CN=#04026462");
        assert_eq!(apache_common_name(&text_is_last).as_deref(), Some("db"));
        assert_eq!(apache_common_name(&name("CN=#04026462,CN=db")), None);
        assert_eq!(
            pgjdbc_common_name(&name("CN=#1e0400640062")).as_deref(),
            Some("db")
        );
    }

    #[test]
    fn principal_prints_the_last_rdn_first() {
        assert_eq!(principal(&name("CN=ca,O=org")), "CN=ca, O=org");
    }
}
