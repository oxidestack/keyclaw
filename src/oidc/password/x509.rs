//! `ValidateX509CertificateUsername` (`direct-grant-auth-x509-username`): the direct grant's user from the
//! request's TLS client certificate (`DefaultClientCertificateLookup`, [`crate::tls::client_certificates`]), as the
//! execution's `X509AuthenticatorConfigModel` says: `CertificateValidator`'s key usage, extended key usage, timestamp
//! and policy checks, the `UserIdentityExtractor` of the mapping source and the `UserIdentityToModelMapper`.
//!
//! The revocation and trust checks are [`validator`]'s; what it leaves out answers "unsupported direct
//! grant flow".

pub(crate) mod browser;
mod validator;

/// `clear-crl-cache`: the cached CRLs are dropped.
pub(crate) fn clear_crl_cache() {
    validator::clear_cache();
}

use std::collections::HashMap;

use serde_json::json;
use x509_cert::der::Decode;

use super::{Flow, Step, attack_detection, details, federated_disabled, find_user};
use crate::oidc::client_auth::x509 as dn;
use crate::oidc::event::EventBuilder;
use crate::realm::Realm;
use crate::realm::model::Execution;
use crate::store;
use crate::users::{self, User};

const CATEGORY: &str =
    "org.keycloak.authentication.authenticators.x509.ValidateX509CertificateUsername";
const VALIDATOR: &str = "org.keycloak.authentication.authenticators.x509.CertificateValidator";

// `AbstractX509ClientCertificateAuthenticator`'s configuration keys and values.
const REGULAR_EXPRESSION: &str = "x509-cert-auth.regular-expression";
const ENABLE_CRL: &str = "x509-cert-auth.crl-checking-enabled";
const ENABLE_OCSP: &str = "x509-cert-auth.ocsp-checking-enabled";
const ENABLE_CRLDP: &str = "x509-cert-auth.crldp-checking-enabled";
const CANONICAL_DN: &str = "x509-cert-auth.canonical-dn-enabled";
const TIMESTAMP_VALIDATION: &str = "x509-cert-auth.timestamp-validation-enabled";
const SERIALNUMBER_HEX: &str = "x509-cert-auth.serialnumber-hex-enabled";
const MAPPING_SOURCE_SELECTION: &str = "x509-cert-auth.mapping-source-selection";
const USER_MAPPER_SELECTION: &str = "x509-cert-auth.mapper-selection";
const CUSTOM_ATTRIBUTE_NAME: &str = "x509-cert-auth.mapper-selection.user-attribute-name";
const CERTIFICATE_KEY_USAGE: &str = "x509-cert-auth.keyusage";
const CERTIFICATE_EXTENDED_KEY_USAGE: &str = "x509-cert-auth.extendedkeyusage";
const CERTIFICATE_POLICY: &str = "x509-cert-auth.certificate-policy";
const CERTIFICATE_POLICY_MODE: &str = "x509-cert-auth.certificate-policy-mode";
const REVALIDATE_CERTIFICATE: &str = "x509-cert-auth.revalidate-certificate-enabled";
const CRL_RELATIVE_PATH: &str = "x509-cert-auth.crl-relative-path";
const CRL_ABORT_IF_NON_UPDATED: &str = "x509-cert-auth-crl-abort-if-non-updated";
const OCSP_FAIL_OPEN: &str = "x509-cert-auth.ocsp-fail-open";
const OCSPRESPONDER_URI: &str = "x509-cert-auth.ocsp-responder-uri";
const OCSPRESPONDER_CERTIFICATE: &str = "x509-cert-auth.ocsp-responder-certificate";
const UPN_OID: &str = "1.3.6.1.4.1.311.20.2.3";
const DEFAULT_MATCH_ALL_EXPRESSION: &str = "(.*?)(?:$)";
const DEFAULT_ATTRIBUTE_NAME: &str = "usercertificate";

/// `X509AuthenticatorConfigModel.MappingSourceType`.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    SerialNumber,
    IssuerDn,
    SubjectCn,
    SubjectEmail,
    SubjectAltNameEmail,
    SubjectAltNameOtherName,
    SubjectDn,
    Sha256Thumbprint,
    SerialNumberIssuerDn,
    CertificatePem,
}

const SOURCES: &[(&str, Source)] = &[
    ("Certificate Serial Number", Source::SerialNumber),
    ("Match IssuerDN using regular expression", Source::IssuerDn),
    ("Subject's Common Name", Source::SubjectCn),
    ("Subject's e-mail", Source::SubjectEmail),
    (
        "Subject's Alternative Name E-mail",
        Source::SubjectAltNameEmail,
    ),
    (
        "Subject's Alternative Name otherName (UPN)",
        Source::SubjectAltNameOtherName,
    ),
    (
        "Match SubjectDN using regular expression",
        Source::SubjectDn,
    ),
    ("SHA-256 Thumbprint", Source::Sha256Thumbprint),
    (
        "Certificate Serial Number and IssuerDN",
        Source::SerialNumberIssuerDn,
    ),
    ("Full Certificate in PEM format", Source::CertificatePem),
];

/// `KeyUsageBits` names by bit.
const KEY_USAGE_BITS: [&str; 9] = [
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
];

fn log(level: crate::logging::Level, category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `AbstractX509ClientCertificateDirectGrantAuthenticator.errorResponse` with `context.failure(INVALID_USER, …)`.
fn failure(status: u16, error: &'static str, description: impl Into<String>) -> Step {
    Step::End(Flow::Challenge(status, error, description.into().into()))
}

/// `Boolean.parseBoolean` of a configuration entry.
fn flag(config: &HashMap<String, String>, key: &str) -> bool {
    config
        .get(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `Constants.CFG_DELIMITER_PATTERN.split(s)`: `##` with the blanks around it; trailing empty parts dropped.
fn split_cfg(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s.split("##").map(str::to_owned).collect();
    let last = parts.len().saturating_sub(1);
    for (i, p) in parts.iter_mut().enumerate() {
        if i > 0 {
            *p = p.trim_start().to_owned();
        }
        if i < last {
            *p = p.trim_end().to_owned();
        }
    }
    while parts.len() > 1 && parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

/// The parts of the client's first certificate the authenticator reads.
struct Cert {
    der: Vec<u8>,
    subject: dn::Name,
    issuer: dn::Name,
    /// `getSerialNumber()` as a two's complement big-endian integer.
    serial: num_bigint_dig::BigInt,
    /// `(oid, critical, extnValue)`.
    extensions: Vec<(String, bool, Vec<u8>)>,
}

impl Cert {
    fn parse(der: &[u8]) -> Option<Cert> {
        let cert = x509_cert::Certificate::from_der(der).ok()?;
        let tbs = &cert.tbs_certificate;
        let extensions = tbs
            .extensions
            .iter()
            .flatten()
            .map(|e| {
                (
                    e.extn_id.to_string(),
                    e.critical,
                    e.extn_value.as_bytes().to_vec(),
                )
            })
            .collect();
        Some(Cert {
            der: der.to_vec(),
            subject: dn::subject(der)?,
            issuer: dn::issuer(der)?,
            serial: num_bigint_dig::BigInt::from_signed_bytes_be(tbs.serial_number.as_bytes()),
            extensions,
        })
    }

    fn extension(&self, oid: &str) -> Option<(bool, &[u8])> {
        self.extensions
            .iter()
            .find(|(o, _, _)| o == oid)
            .map(|(_, c, v)| (*c, v.as_slice()))
    }

    /// `getSerialNumber().toString()` or, with `x509-cert-auth.serialnumber-hex-enabled`,
    /// `Hex.encodeHexString(getSerialNumber().toByteArray())`.
    fn serial(&self, hex: bool) -> String {
        if hex {
            hex::encode(self.serial.to_signed_bytes_be())
        } else {
            self.serial.to_string()
        }
    }
}

/// The validity of `der` as epoch seconds (`notBefore`, `notAfter`).
fn validity(der: &[u8]) -> Option<(i64, i64)> {
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    let v = &cert.tbs_certificate.validity;
    let secs = |t: &x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).ok();
    Some((secs(&v.not_before)?, secs(&v.not_after)?))
}

/// `Date.toString()` as the oracle prints it (its JVM's zone names itself `GMT`): `Mon Sep 13 22:20:41 GMT 2126`.
fn java_date(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    // Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{} {} {day:02} {:02}:{:02}:{:02} GMT {year}",
        DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)],
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// `CertificateValidator`'s checks after the revocation and trust ones (which [`authenticate`] does not port):
/// `validateKeyUsage`, `validateExtendedKeyUsage`, `validateTimestamps`, `validatePolicy`. `Err` is the
/// `GeneralSecurityException`'s message.
fn validate(
    config: &HashMap<String, String>,
    chain: &[Vec<u8>],
    cert: &Cert,
) -> Result<(), String> {
    // `KeyUsageValidationBuilder.parse`: `,`-separated bit names, unknown ones skipped with a WARN.
    let mut expected: u32 = 0;
    if let Some(ku) = config
        .get(CERTIFICATE_KEY_USAGE)
        .filter(|k| !k.trim().is_empty())
    {
        for s in ku.split(',') {
            let s = s.trim();
            if s.is_empty() {
                log(
                    crate::logging::Level::Warn,
                    VALIDATOR,
                    &format!("Unable to parse key usage bit: \"{s}\""),
                );
                continue;
            }
            match KEY_USAGE_BITS
                .iter()
                .position(|b| b.eq_ignore_ascii_case(s))
            {
                Some(bit) => expected |= 1 << bit,
                None => log(
                    crate::logging::Level::Warn,
                    VALIDATOR,
                    &format!("Invalid key usage bit: \"{s}\""),
                ),
            }
        }
    }
    match cert.extension("2.5.29.15") {
        None if expected != 0 => {
            return Err("Key usage extension is expected, but unavailable.".into());
        }
        None => {}
        Some((critical, value)) => {
            let bits = x509_cert::ext::pkix::KeyUsage::from_der(value)
                .map_err(|e| e.to_string())?
                .0
                .bits();
            let mut messages = Vec::new();
            for (i, name) in KEY_USAGE_BITS.iter().enumerate() {
                if expected & (1 << i) != 0 && bits & (1 << i) == 0 {
                    let message = format!("Key Usage bit '{name}' is not set.");
                    log(crate::logging::Level::Warn, VALIDATOR, &message);
                    messages.push(message);
                }
            }
            if !messages.is_empty() && critical {
                return Err(messages.join("\n"));
            }
        }
    }
    // `ExtendedKeyUsageValidationBuilder.parse`: split on `,`, `;` or `:`.
    let split = |v: &str| {
        v.split([',', ';', ':'])
            .map(|s| s.trim().to_owned())
            .collect::<Vec<_>>()
    };
    let expected_eku = config
        .get(CERTIFICATE_EXTENDED_KEY_USAGE)
        .filter(|v| !v.trim().is_empty())
        .map(|v| split(v))
        .unwrap_or_default();
    if !expected_eku.is_empty() {
        let Some((critical, value)) = cert.extension("2.5.29.37") else {
            return Err("Extended key usage extension is expected, but unavailable".into());
        };
        let found: Vec<String> = x509_cert::ext::pkix::ExtendedKeyUsage::from_der(value)
            .map_err(|e| e.to_string())?
            .0
            .iter()
            .map(|o| o.to_string().to_lowercase())
            .collect();
        for eku in &expected_eku {
            if !found.contains(&eku.to_lowercase()) {
                let message = format!("Extended Key Usage '{eku}' is missing.");
                if critical {
                    return Err(message);
                }
                log(crate::logging::Level::Warn, VALIDATOR, &message);
            }
        }
    }
    if flag(config, TIMESTAMP_VALIDATION) {
        let now = crate::clock::current_time_millis();
        for der in chain {
            let Some((not_before, not_after)) = validity(der) else {
                continue;
            };
            let serial = Cert::parse(der)
                .map(|c| c.serial.to_str_radix(16))
                .unwrap_or_default();
            // `toString(16).replaceAll("..(?!$)", "$0 ")`.
            let chars: Vec<char> = serial.chars().collect();
            let spaced = chars
                .chunks(2)
                .map(|c| c.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(" ");
            if not_before * 1000 > now {
                return Err(format!(
                    "certificate with serialnumber '{spaced}' is not valid yet: {}",
                    java_date(not_before)
                ));
            }
            if not_after * 1000 < now {
                return Err(format!(
                    "certificate with serialnumber '{spaced}' has expired on: {}",
                    java_date(not_after)
                ));
            }
        }
    }
    let expected_policies = config
        .get(CERTIFICATE_POLICY)
        .filter(|v| !v.trim().is_empty())
        .map(|v| split(v))
        .unwrap_or_default();
    if !expected_policies.is_empty() {
        // `BCCertificateUtilsProvider.getCertificatePolicyList`.
        if cert.extensions.is_empty() {
            return Err("Certificate Policy validation was expected, but no certificate extensions were found".into());
        }
        let Some((_, value)) = cert.extension("2.5.29.32") else {
            return Err(
                "Certificate Policy validation was expected, but no certificate policy extensions were found".into(),
            );
        };
        let policies: Vec<String> = x509_cert::ext::pkix::CertificatePolicies::from_der(value)
            .map_err(|e| e.to_string())?
            .0
            .iter()
            .map(|p| p.policy_identifier.to_string().to_lowercase())
            .collect();
        let mode = config
            .get(CERTIFICATE_POLICY_MODE)
            .map_or("All", String::as_str);
        if mode == "Any" {
            if !expected_policies
                .iter()
                .any(|p| policies.contains(&p.to_lowercase()))
            {
                return Err(format!(
                    "Certificate Policy check failed: mode = ANY, found = '{}', expected = '{}'.",
                    policies.join(","),
                    expected_policies.join(",")
                ));
            }
        } else {
            for policy in &expected_policies {
                if !policies.contains(&policy.to_lowercase()) {
                    return Err(format!(
                        "Certificate Policy check failed: mode = ALL, certificate policy '{policy}' is missing."
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `PatternMatcher.extractUserIdentity`: the case-insensitive pattern's first match in `value`, its only group.
fn pattern_identity(pattern: &str, value: &str) -> Result<Option<String>, String> {
    let regex = fancy_regex::Regex::new(&format!("(?i){pattern}")).map_err(|e| e.to_string())?;
    let Some(captures) = regex.captures(value).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    if regex.captures_len() != 2 {
        return Ok(None);
    }
    Ok(captures.get(1).map(|m| m.as_str().to_owned()))
}

/// `UserIdentityExtractorBuilder.fromConfig(config).extractUserIdentity(certs)`; `Err(None)` for a source this port
/// leaves out, `Err(Some(message))` for a runtime failure.
fn identity(
    config: &HashMap<String, String>,
    source: Source,
    cert: &Cert,
) -> Result<Option<String>, Option<String>> {
    let pattern = config
        .get(REGULAR_EXPRESSION)
        .map_or(DEFAULT_MATCH_ALL_EXPRESSION, String::as_str);
    let hex = flag(config, SERIALNUMBER_HEX);
    // `getIssuerDNFunc` / the SubjectDN function: `getName(X500Principal.CANONICAL)` with
    // `x509-cert-auth.canonical-dn-enabled`, else `getIssuerDN().toString()`.
    let canonical = flag(config, CANONICAL_DN);
    let render = |name: &dn::Name| {
        if canonical {
            dn::canonical(name)
        } else {
            dn::display(name)
        }
    };
    let issuer = || render(&cert.issuer);
    let matched = |pattern: &str, value: String| pattern_identity(pattern, &value).map_err(Some);
    match source {
        Source::SubjectDn => matched(pattern, render(&cert.subject)),
        Source::IssuerDn => matched(pattern, issuer()),
        Source::SerialNumber => matched(DEFAULT_MATCH_ALL_EXPRESSION, cert.serial(hex)),
        Source::Sha256Thumbprint => {
            use sha2::Digest;
            matched(
                DEFAULT_MATCH_ALL_EXPRESSION,
                hex::encode(sha2::Sha256::digest(&cert.der)),
            )
        }
        Source::SerialNumberIssuerDn => matched(
            DEFAULT_MATCH_ALL_EXPRESSION,
            format!("{}##{}", cert.serial(hex), issuer()),
        ),
        Source::SubjectCn => Ok(dn::first_value(&cert.subject, "2.5.4.3")),
        // `either(EmailAddress).or(E)`: one OID.
        Source::SubjectEmail => Ok(dn::first_value(&cert.subject, "1.2.840.113549.1.9.1")),
        Source::SubjectAltNameEmail => {
            let Some((_, value)) = cert.extension("2.5.29.17") else {
                return Ok(None);
            };
            let names = x509_cert::ext::pkix::SubjectAltName::from_der(value)
                .map_err(|e| Some(e.to_string()))?;
            Ok(names.0.iter().find_map(|n| match n {
                x509_cert::ext::pkix::name::GeneralName::Rfc822Name(email) => {
                    Some(email.to_string())
                }
                _ => None,
            }))
        }
        Source::SubjectAltNameOtherName => Ok(other_name(cert)),
        // `PemUtils.encodeCertificate`: the PEM writer's output without its armour and line breaks.
        Source::CertificatePem => {
            use base64::Engine;
            Ok(Some(
                base64::engine::general_purpose::STANDARD.encode(&cert.der),
            ))
        }
    }
}

/// `SubjectAltNameExtractorBCProvider(0)`: the UPN `otherName` of the subject alternative names, else the last
/// `otherName` whose value is a UTF8String (one of another type is logged and skipped).
fn other_name(cert: &Cert) -> Option<String> {
    use x509_cert::der::Tagged;
    use x509_cert::ext::pkix::name::GeneralName;
    let (_, value) = cert.extension("2.5.29.17")?;
    let names = x509_cert::ext::pkix::SubjectAltName::from_der(value).ok()?;
    let mut found = None;
    for name in &names.0 {
        let GeneralName::OtherName(other) = name else {
            continue;
        };
        // The value is `[0] EXPLICIT`: `Any` holds the inner TLV.
        if other.value.tag() != x509_cert::der::Tag::Utf8String {
            log(
                crate::logging::Level::Error,
                "org.keycloak.crypto.def.BCUserIdentityExtractorProvider",
                "Failed to parse subjectAltName",
            );
            continue;
        }
        found = Some(String::from_utf8_lossy(other.value.value()).into_owned());
        if other.type_id.to_string() == UPN_OID {
            break;
        }
    }
    found
}

/// `searchForUserByUserAttributeStream(realm, name, value)`: the realm's users holding that attribute value.
async fn users_by_attribute(realm: &Realm, name: &str, value: &str) -> Result<Vec<User>, String> {
    let rows = store::backend()
        .select(
            "user_attribute",
            &[("name", json!(name)), ("value", json!(value))],
        )
        .await?;
    let mut out: Vec<User> = Vec::new();
    for row in rows.iter() {
        let id = row.str("user_id").to_owned();
        if out.iter().any(|u| u.id == id) {
            continue;
        }
        if let Some(user) = users::by_id_in(&realm.id, &id).await? {
            out.push(user);
        }
    }
    Ok(out)
}

/// `UserIdentityToModelMapper.find`: `Err` is the `ModelDuplicateException`'s message (`null` without one).
async fn find(
    realm: &Realm,
    config: &HashMap<String, String>,
    identity: &str,
) -> Result<Result<Option<User>, String>, String> {
    let mapper = config
        .get(USER_MAPPER_SELECTION)
        .map_or("Username or Email", String::as_str);
    if mapper.eq_ignore_ascii_case("Custom Attribute Mapper") {
        let names = split_cfg(
            config
                .get(CUSTOM_ATTRIBUTE_NAME)
                .map_or(DEFAULT_ATTRIBUTE_NAME, String::as_str),
        );
        let values = split_cfg(identity);
        if names.is_empty() || values.is_empty() || names.len() != values.len() {
            return Ok(Ok(None));
        }
        let mut found = users_by_attribute(realm, &names[0], &values[0]).await?;
        for (name, value) in names.iter().zip(&values).skip(1) {
            found.retain(|u| u.first_attribute(name).as_deref() == Some(value.as_str()));
        }
        if found.len() > 1 {
            return Ok(Err("null".into()));
        }
        return Ok(Ok(found.pop()));
    }
    // `UsernameOrEmailMapper`: `findUserByNameOrEmail(identity.trim())`.
    let identity = identity.trim();
    Ok(match find_user(realm, identity).await {
        Ok(Ok(user)) => Ok(user),
        Ok(Err(())) => Err(format!(" '{identity}' exist in Keycloak.")),
        // An `ldap` import's `ModelDuplicateException`: `authenticate` catches it, with the exception's message.
        Err(crate::users::UserError::Duplicate(d)) => Err(d.message),
        Err(crate::users::UserError::Failed(e)) => return Err(e),
    })
}

/// How `CertificateValidator`'s chain of checks ended.
enum Validation {
    Passed,
    /// The `GeneralSecurityException`'s message.
    Failed(String),
    /// A configuration the port leaves out ([`validator::Failure::Unsupported`]).
    Unsupported,
}

/// `new CertificateValidatorBuilder()...build(certs)` then `checkRevocationStatus`, `validateTrust`, `validateKeyUsage`,
/// `validateExtendedKeyUsage`, `validatePolicy` and `validateTimestamps`, for the direct grant and the browser flow.
fn run_validation(
    config: &HashMap<String, String>,
    chain: &[Vec<u8>],
    cert: &Cert,
) -> Result<Validation, String> {
    // `CertificatePolicyModeType.parse` while the validator is built: an unknown mode is `IndexOutOfBoundsException`.
    let mode_known = config
        .get(CERTIFICATE_POLICY_MODE)
        .is_none_or(|m| m.eq_ignore_ascii_case("All") || m.eq_ignore_ascii_case("Any"));
    if !mode_known {
        return Ok(Validation::Failed("mode".to_owned()));
    }
    let settings = validator::Settings {
        crl: flag(config, ENABLE_CRL),
        crldp: flag(config, ENABLE_CRLDP),
        crl_path: config.get(CRL_RELATIVE_PATH).map(String::as_str),
        abort_if_non_updated: flag(config, CRL_ABORT_IF_NON_UPDATED),
        ocsp: flag(config, ENABLE_OCSP),
        ocsp_fail_open: flag(config, OCSP_FAIL_OPEN),
        ocsp_responder: config.get(OCSPRESPONDER_URI).map(String::as_str),
        ocsp_responder_cert: config.get(OCSPRESPONDER_CERTIFICATE).map(String::as_str),
        trust: flag(config, REVALIDATE_CERTIFICATE),
    };
    let checked = if settings.crl || settings.ocsp || settings.trust {
        let Some(parsed) = chain
            .iter()
            .map(|der| validator::Cert::parse(der))
            .collect::<Option<Vec<_>>>()
        else {
            return Err("unparseable client certificate chain".into());
        };
        validator::check(&settings, &parsed)
    } else {
        Ok(())
    };
    Ok(match checked {
        Ok(()) => match validate(config, chain, cert) {
            Ok(()) => Validation::Passed,
            Err(m) => Validation::Failed(m),
        },
        Err(validator::Failure::Message(m)) => Validation::Failed(m),
        Err(validator::Failure::Unsupported) => Validation::Unsupported,
    })
}

/// `ValidateX509CertificateUsername.authenticate`.
pub(super) async fn authenticate(
    realm: &Realm,
    execution: &Execution,
    user: &mut Option<User>,
    event: &mut EventBuilder,
    attempted_username: &mut Option<String>,
) -> Result<Step, String> {
    let chain = crate::tls::client_certificates();
    let Some(first) = chain.first() else {
        event.error("user_not_found");
        return Ok(failure(
            401,
            "invalid_request",
            "X509 client certificate is missing.",
        ));
    };
    let Some(cert) = Cert::parse(first) else {
        // The handshake would have refused a certificate the JDK cannot read.
        return Err("unparseable client certificate".into());
    };
    // `saveX509CertificateAuditDataToAuthSession` / `recordX509CertificateAuditDataViaContextEvent`.
    event
        .detail("x509_cert_serial_number", Some(&cert.serial(false)))
        .detail(
            "x509_cert_subject_distinguished_name",
            Some(&dn::display(&cert.subject)),
        )
        .detail(
            "x509_cert_issuer_distinguished_name",
            Some(&dn::display(&cert.issuer)),
        );
    let configs = crate::oidc::browser::execution_configs(realm).await?;
    let Some(config) = configs.get(&execution.id) else {
        log(
            crate::logging::Level::Warn,
            CATEGORY,
            "[ValidateX509CertificateUsername:authenticate] x509 Client Certificate Authentication configuration is not available.",
        );
        event.error("user_not_found");
        return Ok(failure(401, "invalid_request", "Configuration is missing."));
    };
    let validated = match run_validation(config, &chain, &cert)? {
        Validation::Passed => Ok(()),
        Validation::Failed(message) => Err(message),
        Validation::Unsupported => return Ok(Step::End(Flow::Unsupported)),
    };
    if let Err(message) = validated {
        log(crate::logging::Level::Error, CATEGORY, &message);
        return Ok(failure(401, "invalid_request", message));
    }
    // `MappingSourceType.parse` (outside the try: an unknown source is the request's uncaught error).
    let selection = config
        .get(MAPPING_SOURCE_SELECTION)
        .map_or("Match SubjectDN using regular expression", String::as_str);
    let Some(source) = SOURCES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(selection))
        .map(|(_, s)| *s)
    else {
        return Err(format!(
            "java.lang.IndexOutOfBoundsException: name ({selection})"
        ));
    };
    let identity = match identity(config, source, &cert) {
        Ok(identity) => identity,
        Err(None) => return Ok(Step::End(Flow::Unsupported)),
        Err(Some(e)) => return Err(e),
    };
    let Some(identity) = identity else {
        event.error("invalid_user_credentials");
        log(
            crate::logging::Level::Error,
            CATEGORY,
            "[ValidateX509CertificateUsername:authenticate] Unable to extract user identity from certificate.",
        );
        return Ok(failure(
            401,
            "invalid_request",
            "Unable to extract user identity from specified certificate",
        ));
    };
    event.detail(details::USERNAME, Some(&identity));
    *attempted_username = Some(identity.clone());
    let found = match find(realm, config, &identity).await? {
        Ok(found) => found,
        Err(message) => {
            // `ServicesLogger.modelDuplicateException`.
            log(
                crate::logging::Level::Error,
                "org.keycloak.services",
                "KC-SERVICES0024: ",
            );
            return Ok(failure(
                401,
                "invalid_request",
                format!("X509 certificate authentication's failed. Reason: \"{message}\""),
            ));
        }
    };
    let Some(mut found) = found else {
        event.error("invalid_user_credentials");
        return Ok(failure(401, "invalid_grant", "Invalid user credentials"));
    };
    // `UserStorageManager.validateFederatedUser`: a user of a disabled user storage provider is never enabled.
    if federated_disabled(realm, &found).await? {
        found.enabled = false;
    }
    if let Some(error) = attack_detection::disabled_error(realm, &found) {
        event.user(Some(&found.id));
        event.error(error);
        return Ok(failure(400, "invalid_grant", "Invalid user credentials"));
    }
    if !found.enabled {
        event.user(Some(&found.id));
        event.error("user_disabled");
        return Ok(failure(400, "invalid_grant", "Account disabled"));
    }
    *user = Some(found);
    Ok(Step::Success)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_delimiter_split_drops_trailing_empties() {
        assert_eq!(split_cfg("a ## b"), vec!["a", "b"]);
        assert_eq!(split_cfg("a##"), vec!["a"]);
        assert_eq!(split_cfg("x"), vec!["x"]);
    }

    #[test]
    fn java_date_matches_date_to_string() {
        assert_eq!(java_date(0), "Thu Jan 01 00:00:00 GMT 1970");
    }
}
