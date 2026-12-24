use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag7,
    GeneralStringAsn1, GeneralizedTimeAsn1, IntegerAsn1, OctetStringAsn1, Optional,
};
use picky_asn1_der::application_tag::ApplicationTag;
use picky_krb::data_types::{
    AuthenticatorInner, Checksum, EncTicketPartInner, EncryptedData, EncryptionKey, PrincipalName,
    TicketInner, TransitedEncoding,
};
use picky_krb::messages::ApReqInner;

use super::*;

const NOW: i64 = 1_800_000_000;
const SERVER_KEY: [u8; 32] = [7; 32];
const SESSION_KEY: [u8; 32] = [9; 32];

fn int(v: i64) -> IntegerAsn1 {
    IntegerAsn1::from(
        v.to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect::<Vec<u8>>()
            .into_iter()
            .collect::<Vec<_>>()
            .pipe_or_zero(),
    )
}

trait OrZero {
    fn pipe_or_zero(self) -> Vec<u8>;
}
impl OrZero for Vec<u8> {
    fn pipe_or_zero(self) -> Vec<u8> {
        if self.is_empty() || self[0] & 0x80 != 0 {
            let mut v = vec![0];
            v.extend(self);
            v
        } else {
            self
        }
    }
}

fn gs(s: &str) -> GeneralStringAsn1 {
    GeneralStringAsn1::from(Ia5String::from_string(s.to_owned()).unwrap())
}

fn name(parts: &[&str]) -> PrincipalName {
    PrincipalName {
        name_type: ExplicitContextTag0(int(1)),
        name_string: ExplicitContextTag1(Asn1SequenceOf(parts.iter().map(|p| gs(p)).collect())),
    }
}

fn time(unix: i64) -> GeneralizedTimeAsn1 {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    GeneralizedTimeAsn1::from(
        picky_asn1::date::GeneralizedTime::new(
            y as u16,
            m as u8,
            d as u8,
            (secs / 3600) as u8,
            (secs / 60 % 60) as u8,
            (secs % 60) as u8,
        )
        .unwrap(),
    )
}

fn encrypt(etype: i32, key: &[u8], usage: u32, data: &[u8]) -> EncryptedData {
    use picky_krb::crypto::CipherSuite;
    let suite = if etype == 17 {
        CipherSuite::Aes128CtsHmacSha196
    } else {
        CipherSuite::Aes256CtsHmacSha196
    };
    let cipher = suite
        .encryptor(key, std::num::NonZeroU32::new(usage).unwrap())
        .unwrap()
        .encrypt(data)
        .unwrap();
    EncryptedData {
        etype: ExplicitContextTag0(int(i64::from(etype))),
        kvno: Optional(Some(ExplicitContextTag1(int(3)))),
        cipher: ExplicitContextTag2(OctetStringAsn1(cipher)),
    }
}

fn ap_req(server_key_etype: i32, ctime: i64, delegate: bool) -> Vec<u8> {
    let part = ApplicationTag::<_, 3>(EncTicketPartInner {
        flags: ExplicitContextTag0(BitStringAsn1::from(
            picky_asn1::bit_string::BitString::with_len(32),
        )),
        key: ExplicitContextTag1(EncryptionKey {
            key_type: ExplicitContextTag0(int(18)),
            key_value: ExplicitContextTag1(OctetStringAsn1(SESSION_KEY.to_vec())),
        }),
        crealm: ExplicitContextTag2(gs("KEYCLOAK.ORG")),
        cname: ExplicitContextTag3(name(&["hnelson"])),
        transited: ExplicitContextTag4(TransitedEncoding {
            tr_type: ExplicitContextTag0(int(0)),
            contents: ExplicitContextTag1(OctetStringAsn1(vec![])),
        }),
        auth_time: ExplicitContextTag5(time(NOW - 60)),
        starttime: Optional(None),
        endtime: ExplicitContextTag7(time(NOW + 3600)),
        renew_till: Optional(None),
        caddr: Optional(None),
        authorization_data: Optional(None),
    });
    let ticket = ApplicationTag::<_, 1>(TicketInner {
        tkt_vno: ExplicitContextTag0(int(5)),
        realm: ExplicitContextTag1(gs("KEYCLOAK.ORG")),
        sname: ExplicitContextTag2(name(&["HTTP", "localhost"])),
        enc_part: ExplicitContextTag3(encrypt(
            server_key_etype,
            &SERVER_KEY[..if server_key_etype == 17 { 16 } else { 32 }],
            2,
            &picky_asn1_der::to_vec(&part).unwrap(),
        )),
    });
    let mut cksum = vec![0u8; 24];
    cksum[0] = 16;
    cksum[20] = if delegate { 1 } else { 0 } | 0x02;
    let auth = ApplicationTag::<_, 2>(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0(int(5)),
        crealm: ExplicitContextTag1(gs("KEYCLOAK.ORG")),
        cname: ExplicitContextTag2(name(&["hnelson"])),
        cksum: Optional(Some(ExplicitContextTag3(Checksum {
            cksumtype: ExplicitContextTag0(int(0x8003)),
            checksum: ExplicitContextTag1(OctetStringAsn1(cksum)),
        }))),
        cusec: ExplicitContextTag4(int(0)),
        ctime: ExplicitContextTag5(time(ctime)),
        subkey: Optional(None),
        seq_number: Optional(None),
        authorization_data: Optional(None),
    });
    let req = ApplicationTag::<_, 14>(ApReqInner {
        pvno: ExplicitContextTag0(int(5)),
        msg_type: ExplicitContextTag1(int(14)),
        ap_options: ExplicitContextTag2(BitStringAsn1::from(
            picky_asn1::bit_string::BitString::with_len(32),
        )),
        ticket: ExplicitContextTag3(ticket),
        authenticator: ExplicitContextTag4(encrypt(
            18,
            &SESSION_KEY,
            11,
            &picky_asn1_der::to_vec(&auth).unwrap(),
        )),
    });
    picky_asn1_der::to_vec(&req).unwrap()
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 128 => out.push(n as u8),
        n => {
            out.push(0x82);
            out.extend((n as u16).to_be_bytes());
        }
    }
    out.extend(content);
    out
}

fn krb5_token(req: &[u8]) -> Vec<u8> {
    let mut body = der(0x06, super::token::KRB5_OID);
    body.extend([1, 0]);
    body.extend(req);
    der(0x60, &body)
}

fn spnego_token(req: &[u8]) -> Vec<u8> {
    let mech = der(0xa2, &der(0x04, &krb5_token(req)));
    let types = der(0xa0, &der(0x30, &der(0x06, super::token::KRB5_OID)));
    let init = der(0xa0, &der(0x30, &[types, mech].concat()));
    der(0x60, &[der(0x06, super::token::SPNEGO_OID), init].concat())
}

fn keys(etype: i32) -> Vec<KeytabEntry> {
    vec![KeytabEntry {
        name: "HTTP/localhost".into(),
        realm: "KEYCLOAK.ORG".into(),
        kvno: 3,
        etype,
        key: SERVER_KEY[..if etype == 17 { 16 } else { 32 }].to_vec(),
    }]
}

#[test]
fn spnego_and_raw_tokens_accept_the_client() {
    for etype in [17, 18] {
        let req = ap_req(etype, NOW, false);
        for token in [spnego_token(&req), krb5_token(&req)] {
            let got = accept(&token, &keys(etype), NOW).unwrap();
            assert_eq!(
                got,
                Accepted {
                    principal: "hnelson@KEYCLOAK.ORG".into(),
                    delegated: false
                }
            );
        }
    }
}

#[test]
fn delegation_flag_is_read_from_the_gss_checksum() {
    let got = accept(&spnego_token(&ap_req(18, NOW, true)), &keys(18), NOW).unwrap();
    assert!(got.delegated);
}

#[test]
fn refuses_skew_wrong_key_and_garbage() {
    let token = spnego_token(&ap_req(18, NOW - 301, false));
    assert!(accept(&token, &keys(18), NOW).is_err());
    let token = spnego_token(&ap_req(18, NOW, false));
    let mut wrong = keys(18);
    wrong[0].key = vec![1; 32];
    assert!(accept(&token, &wrong, NOW).is_err());
    assert!(accept(&token, &[], NOW).is_err());
    assert!(accept(b"NTLMSSP", &keys(18), NOW).is_err());
    assert!(accept(&[], &keys(18), NOW).is_err());
}

#[test]
fn keytab_of_the_upstream_test_suite_parses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/upstream/keycloak/testsuite/integration-arquillian/tests/base/src/test/resources/kerberos/http.keytab"
    );
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let entries = parse_keytab(&bytes).unwrap();
    let etypes: Vec<i32> = entries.iter().map(|e| e.etype).collect();
    assert_eq!(etypes, [17, 3, 23, 16, 18]);
    assert!(
        entries
            .iter()
            .all(|e| e.name == "HTTP/localhost" && e.realm == "KEYCLOAK.ORG")
    );
    assert_eq!(entries[4].key.len(), 32);
}
