//! `X509CertImpl.toString()` of JDK 21: the text Keycloak logs for a certificate (`"Ignoring invalid certificate: %s"`).
//! Exact for RSA certificates without extensions; extensions are listed with their raw value, not the JDK's decoded
//! form, and the time zone is printed as `GMT`, the oracle container's.

use std::fmt::Write as _;
use x509_cert::der::Decode;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `Date.toString()` in `GMT`: `Sat Jan 01 00:00:00 GMT 2000`.
fn date(seconds: u64) -> String {
    let days = (seconds / 86400) as i64;
    let rem = seconds % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{} {} {day:02} {:02}:{:02}:{:02} GMT {year}",
        WEEKDAYS[((days + 4).rem_euclid(7)) as usize],
        MONTHS[(month - 1) as usize],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// `HexDumpEncoder.encodeBuffer`: 16 bytes a line, each line ending in a newline.
fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (line, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(out, "{:04X}: ", line * 16);
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => {
                    let _ = write!(out, "{b:02X} ");
                }
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push_str("  ");
            }
        }
        out.push(' ');
        for b in chunk {
            out.push(if (b' '..=b'z').contains(b) {
                *b as char
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}

fn algorithm_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.5" => "SHA1withRSA",
        "1.2.840.113549.1.1.11" => "SHA256withRSA",
        "1.2.840.113549.1.1.12" => "SHA384withRSA",
        "1.2.840.113549.1.1.13" => "SHA512withRSA",
        "1.2.840.10045.4.1" => "SHA1withECDSA",
        "1.2.840.10045.4.3.2" => "SHA256withECDSA",
        "1.2.840.10045.4.3.3" => "SHA384withECDSA",
        "1.2.840.10045.4.3.4" => "SHA512withECDSA",
        _ => return None,
    })
}

/// A name as `X500Name.toString()`: the RDNs last first, joined by `, `.
fn name(n: &x509_cert::name::Name) -> String {
    n.to_string().replace(',', ", ")
}

/// The text of `X509CertImpl.toString()` for a DER certificate; empty when it cannot be read.
pub fn jdk_text(der: &[u8]) -> String {
    let Ok(cert) = x509_cert::Certificate::from_der(der) else {
        return String::new();
    };
    let tbs = &cert.tbs_certificate;
    let oid = tbs.signature.oid.to_string();
    let algorithm = algorithm_name(&oid).map_or_else(|| oid.clone(), str::to_owned);
    let spki = &tbs.subject_public_key_info;
    let mut out = String::from("[\n[\n");
    let _ = writeln!(
        out,
        "  Version: V{}\n  Subject: {}\n  Signature Algorithm: {algorithm}, OID = {oid}\n",
        tbs.version as u8 + 1,
        name(&tbs.subject)
    );
    let key = spki.subject_public_key.raw_bytes();
    if spki.algorithm.oid.to_string() == "1.2.840.113549.1.1.1" {
        use crate::crypto::der::Reader;
        let parts = Reader::new(key).sequence().and_then(|seq| {
            let mut r = Reader::new(seq);
            Some((r.read()?.2, r.read()?.2))
        });
        if let Some((n, e)) = parts {
            let n = num_bigint_dig::BigUint::from_bytes_be(n);
            let e = num_bigint_dig::BigUint::from_bytes_be(e);
            let _ = writeln!(
                out,
                "  Key:  Sun RSA public key, {} bits\n  params: null\n  modulus: {n}\n  public exponent: {e}",
                n.bits()
            );
        }
    } else {
        let _ = writeln!(out, "  Key:  {}", spki.algorithm.oid);
    }
    let _ = writeln!(
        out,
        "  Validity: [From: {},\n               To: {}]\n  Issuer: {}",
        date(tbs.validity.not_before.to_unix_duration().as_secs()),
        date(tbs.validity.not_after.to_unix_duration().as_secs()),
        name(&tbs.issuer)
    );
    let serial: Vec<String> = tbs
        .serial_number
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let _ = writeln!(out, "  SerialNumber: {}\n", serial.join(":"));
    if let Some(extensions) = tbs.extensions.as_ref().filter(|e| !e.is_empty()) {
        let _ = writeln!(out, "Certificate Extensions: {}", extensions.len());
        for (i, e) in extensions.iter().enumerate() {
            let _ = writeln!(
                out,
                "[{}]: ObjectId: {} Criticality={}",
                i + 1,
                e.extn_id,
                e.critical
            );
            out.push_str(&hex_dump(e.extn_value.as_bytes()));
            out.push('\n');
        }
    }
    out.push_str("]\n");
    let _ = write!(
        out,
        "  Algorithm: [{algorithm}]\n  Signature:\n{}\n]",
        hex_dump(cert.signature.raw_bytes())
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_print_as_java_util_date_in_gmt() {
        assert_eq!(date(946_684_800), "Sat Jan 01 00:00:00 GMT 2000");
        assert_eq!(date(978_307_200), "Mon Jan 01 00:00:00 GMT 2001");
    }

    #[test]
    fn hex_dump_pads_a_short_last_line_and_dots_unprintable_bytes() {
        assert_eq!(
            hex_dump(b"A\x00"),
            format!("0000: 41 00 {} A.\n", " ".repeat(3 * 14 + 2))
        );
    }
}
