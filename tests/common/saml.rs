//! `decode_saml`: SAML bindings read as documents. A `SAMLRequest` or `SAMLResponse` value in a string
//! (a query string such as a `Location` header's, or the hidden input of the `saml-post-form.ftl` auto-post page) is
//! percent-decoded and base64-decoded; the redirect binding's raw DEFLATE is inflated, the POST binding's bytes are
//! the XML itself. The XML is printed in a canonical form, so two answers compare element by element and attribute
//! by attribute:
//!
//! - one element per line, indented; an element with only text stays on one line; whitespace between elements is
//!   dropped, text is trimmed; comments and processing instructions are dropped;
//! - attributes in the order of their qualified names; namespace declarations first, where a prefix first comes in
//!   scope or changes;
//! - the `Attribute`s of an `AttributeStatement` are sorted (the mapper set's order is a Java hash order, not contract);
//! - random values are masked, and only these: every `ID` attribute becomes `<id-N>` by order of appearance, and any
//!   attribute that quotes one (`Reference/@URI` as `#ID`, `InResponseTo`) follows, so a reference that names no
//!   element still differs; `IssueInstant`, `NotBefore`, `NotOnOrAfter`, `AuthnInstant` and `SessionNotOnOrAfter` become
//!   `<instant>` when they are an `xs:dateTime` (anything else stays and differs); the text of `SignatureValue` and
//!   `DigestValue` becomes `<masked>`; the scenario names further elements or attributes by local name (`"decode_saml":
//!   {"mask": ["X509Certificate", "KeyName"]}`, for a key that is per-run).
//!
//! - `decrypt` (`"decode_saml": {"decrypt": "<PKCS#8 PEM RSA key under tests/fixtures/>"}`): every
//!   `saml:EncryptedAssertion` the key unwraps and decrypts (`rsa-1_5`, `rsa-oaep-mgf1p`, xenc11 `rsa-oaep` with its
//!   `DigestMethod` and `MGF`, SHA-1 defaults; `aes{128,192,256}-cbc`, xenc11 `aes{128,192,256}-gcm`) is printed with
//!   its `CipherValue`s as `<encrypted>` (random by design) and a last child `<decrypted>` holding the plaintext
//!   assertion in the same canonical form (its IDs numbered on, the plaintext parsed as a standalone document, so its
//!   own namespace declarations are compared too). One that fails to unwrap or decrypt prints `<decrypted
//!   error="..."/>` and keeps its random `CipherValue`s, so it differs from any golden. A raw SOAP envelope body that
//!   holds an EncryptedAssertion (the artifact binding's resolve answer) is printed the same way as `<saml>` + the
//!   envelope. Without the field nothing is decrypted and nothing changes.
//!
//! A value that cannot be decoded is left as it is, so the answers differ.

use base64::Engine;
use rsa::PrivateKey as RsaPrivateKey;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read;

const INSTANTS: &[&str] = &[
    "IssueInstant",
    "NotBefore",
    "NotOnOrAfter",
    "AuthnInstant",
    "SessionNotOnOrAfter",
];

/// A PKCS#8 PEM RSA private key (the scenario's `decode_saml.decrypt`).
#[allow(dead_code)]
pub fn load_key(pem: &[u8]) -> Result<RsaPrivateKey, String> {
    use rsa::pkcs8::DecodePrivateKey;
    let pem = std::str::from_utf8(pem).map_err(|e| format!("key is not utf-8: {e}"))?;
    RsaPrivateKey::from_pkcs8_pem(pem).map_err(|e| format!("not a PKCS#8 PEM RSA key: {e}"))
}

/// Every SAML message in `s` replaced by its canonical document (see the module header).
#[allow(dead_code)] // not every harness uses every helper
pub fn decode_all(s: &str, mask: &[String]) -> String {
    decode_all_with(s, mask, None)
}

/// [`decode_all`] that also decrypts the EncryptedAssertions it can with `key` (see the module header).
#[allow(dead_code)]
pub fn decode_all_with(s: &str, mask: &[String], key: Option<&RsaPrivateKey>) -> String {
    if let Some(k) = key
        && s.trim_start().starts_with('<')
        && s.contains("EncryptedAssertion")
        && let Ok(xml) = normalise_xml_with(s, mask, Some(k))
        && roxmltree::Document::parse(s)
            .is_ok_and(|d| d.root_element().tag_name().name() == "Envelope")
    {
        return format!("<saml>\n{xml}</saml>");
    }
    let found =
        regex::Regex::new(r#"(SAML(?:Request|Response)(?:=|"\s+value="))([^&"'\s#<>]+)"#).unwrap();
    found
        .replace_all(s, |c: &regex::Captures| {
            match decode_with(&c[2], mask, key) {
                Ok(xml) => format!("{}<saml>\n{xml}</saml>", &c[1]),
                Err(_) => c[0].to_owned(),
            }
        })
        .into_owned()
}

/// One binding value (percent-encoded or not) as its canonical document.
#[allow(dead_code)]
pub fn decode(value: &str, mask: &[String]) -> Result<String, String> {
    decode_with(value, mask, None)
}

fn decode_with(
    value: &str,
    mask: &[String],
    key: Option<&RsaPrivateKey>,
) -> Result<String, String> {
    let raw = percent_decode(value);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(raw.trim()))
        .map_err(|e| format!("base64: {e}"))?;
    let xml = if bytes.first() == Some(&b'<') {
        bytes
    } else {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(&bytes[..])
            .read_to_end(&mut out)
            .map_err(|e| format!("inflate: {e}"))?;
        out
    };
    let xml = String::from_utf8(xml).map_err(|e| format!("utf-8: {e}"))?;
    normalise_xml_with(&xml, mask, key)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_instant(v: &str) -> bool {
    regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
        .unwrap()
        .is_match(v)
}

fn escape(s: &str, attribute: bool) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' if attribute => o.push_str("&quot;"),
            c => o.push(c),
        }
    }
    o
}

/// The canonical form of a SAML document (see the module header).
pub fn normalise_xml(xml: &str, mask: &[String]) -> Result<String, String> {
    normalise_xml_with(xml, mask, None)
}

/// [`normalise_xml`] that decrypts the EncryptedAssertions `key` opens (see the module header).
pub fn normalise_xml_with(
    xml: &str,
    mask: &[String],
    key: Option<&RsaPrivateKey>,
) -> Result<String, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("xml: {e}"))?;
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut note_ids = |d: &roxmltree::Document| {
        for n in d.descendants().filter(roxmltree::Node::is_element) {
            for a in n.attributes().filter(|a| a.name() == "ID") {
                let next = format!("<id-{}>", ids.len() + 1);
                ids.entry(a.value().to_owned()).or_insert(next);
            }
        }
    };
    note_ids(&doc);
    // The plaintexts first (their IDs number on after the document's), each parsed as a document of its own.
    let plains: Vec<(roxmltree::NodeId, Result<String, String>)> = match key {
        Some(k) => doc
            .descendants()
            .filter(|n| is_encrypted_assertion(*n))
            .map(|n| (n.id(), decrypt_assertion(n, k)))
            .collect(),
        None => Vec::new(),
    };
    let mut decrypted = HashMap::new();
    for (id, plain) in &plains {
        let parsed = plain
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|p| roxmltree::Document::parse(p).map_err(|e| format!("plaintext xml: {e}")));
        if let Ok(d) = &parsed {
            note_ids(d);
        }
        decrypted.insert(*id, parsed);
    }
    let ctx = Ctx {
        ids,
        mask,
        decrypted,
        main: xml.as_ptr(),
    };
    let mut out = String::new();
    write_element(doc.root_element(), 0, &ctx, &mut out);
    // The placeholders read as they do elsewhere in goldens (`<masked>`), not escaped.
    let placeholders = regex::Regex::new(r"&lt;(masked|instant|encrypted|id-[0-9]+)&gt;").unwrap();
    Ok(placeholders.replace_all(&out, "<$1>").into_owned())
}

struct Ctx<'a, 'b> {
    ids: HashMap<String, String>,
    mask: &'a [String],
    /// The plaintext of each EncryptedAssertion (by node) that the key was tried on.
    decrypted: HashMap<roxmltree::NodeId, Result<roxmltree::Document<'b>, String>>,
    /// The input text of the document the keys are of (node ids are per document: a plaintext's must not match).
    main: *const u8,
}

impl<'b> Ctx<'_, 'b> {
    fn decrypted_of(&self, n: roxmltree::Node) -> Option<&Result<roxmltree::Document<'b>, String>> {
        if std::ptr::eq(n.document().input_text().as_ptr(), self.main) {
            self.decrypted.get(&n.id())
        } else {
            None
        }
    }
}

const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

fn is_encrypted_assertion(n: roxmltree::Node) -> bool {
    n.is_element()
        && n.tag_name().name() == "EncryptedAssertion"
        && n.tag_name().namespace() == Some(ASSERTION_NS)
}

fn child<'a, 'i>(
    n: roxmltree::Node<'a, 'i>,
    ns: &str,
    local: &str,
) -> Result<roxmltree::Node<'a, 'i>, String> {
    n.children()
        .find(|c| {
            c.is_element() && c.tag_name().name() == local && c.tag_name().namespace() == Some(ns)
        })
        .ok_or_else(|| format!("no {local} in {}", n.tag_name().name()))
}

fn algorithm(n: roxmltree::Node) -> Result<String, String> {
    Ok(child(n, XENC, "EncryptionMethod")?
        .attribute("Algorithm")
        .ok_or("EncryptionMethod without Algorithm")?
        .to_owned())
}

/// The base64 bytes of `<xenc:CipherData><xenc:CipherValue>` under `n`.
fn cipher_value(n: roxmltree::Node) -> Result<Vec<u8>, String> {
    let v = child(child(n, XENC, "CipherData")?, XENC, "CipherValue")?;
    let text: String = v
        .text()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|e| format!("CipherValue base64: {e}"))
}

fn oaep_decrypt(
    key: &RsaPrivateKey,
    digest: &str,
    mgf: &str,
    wrapped: &[u8],
) -> Result<Vec<u8>, String> {
    use rsa::Oaep;
    macro_rules! with_mgf {
        ($d:ty) => {
            match mgf {
                "http://www.w3.org/2009/xmlenc11#mgf1sha1" => {
                    key.decrypt(Oaep::<$d, sha1_0_11::Sha1>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha224" => {
                    key.decrypt(Oaep::<$d, rsa::sha2::Sha224>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha256" => {
                    key.decrypt(Oaep::<$d, rsa::sha2::Sha256>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha384" => {
                    key.decrypt(Oaep::<$d, rsa::sha2::Sha384>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha512" => {
                    key.decrypt(Oaep::<$d, rsa::sha2::Sha512>::new_with_mgf_hash(), wrapped)
                }
                other => return Err(format!("unknown MGF {other}")),
            }
        };
    }
    match digest {
        "http://www.w3.org/2000/09/xmldsig#sha1" => with_mgf!(sha1_0_11::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => with_mgf!(rsa::sha2::Sha224),
        "http://www.w3.org/2001/04/xmlenc#sha256" => with_mgf!(rsa::sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => with_mgf!(rsa::sha2::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => with_mgf!(rsa::sha2::Sha512),
        other => return Err(format!("unknown DigestMethod {other}")),
    }
    .map_err(|e| e.to_string())
}

/// The plaintext of `<saml:EncryptedAssertion>`: the content key unwrapped with `key`, the content decrypted.
fn decrypt_assertion(ea: roxmltree::Node, key: &RsaPrivateKey) -> Result<String, String> {
    let data = child(ea, XENC, "EncryptedData")?;
    let enc_key = child(child(data, DSIG, "KeyInfo")?, XENC, "EncryptedKey")?;
    let transport = algorithm(enc_key)?;
    let method = child(enc_key, XENC, "EncryptionMethod")?;
    let digest = child(method, DSIG, "DigestMethod")
        .ok()
        .and_then(|d| d.attribute("Algorithm"))
        .unwrap_or("http://www.w3.org/2000/09/xmldsig#sha1");
    let mgf = child(method, XENC11, "MGF")
        .ok()
        .and_then(|d| d.attribute("Algorithm"))
        .unwrap_or("http://www.w3.org/2009/xmlenc11#mgf1sha1");
    let wrapped = cipher_value(enc_key)?;
    let cek = match transport.as_str() {
        "http://www.w3.org/2001/04/xmlenc#rsa-1_5" => key
            .decrypt(rsa::Pkcs1v15Encrypt, &wrapped)
            .map_err(|e| e.to_string()),
        // xenc 1.0's rsa-oaep-mgf1p: MGF1 with SHA-1, whatever its (optional) DigestMethod.
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" => oaep_decrypt(
            key,
            digest,
            "http://www.w3.org/2009/xmlenc11#mgf1sha1",
            &wrapped,
        ),
        "http://www.w3.org/2009/xmlenc11#rsa-oaep" => oaep_decrypt(key, digest, mgf, &wrapped),
        other => return Err(format!("unknown key transport {other}")),
    }
    .map_err(|e| format!("key unwrap: {e}"))?;
    let content = algorithm(data)?;
    let ct = cipher_value(data)?;
    let want = match content.rsplit('#').next().unwrap_or("") {
        "aes128-cbc" | "aes128-gcm" => 16,
        "aes192-cbc" | "aes192-gcm" => 24,
        "aes256-cbc" | "aes256-gcm" => 32,
        other => return Err(format!("unknown content algorithm {other}")),
    };
    if cek.len() != want {
        return Err(format!(
            "content key is {} bytes, {content} wants {want}",
            cek.len()
        ));
    }
    let plain = if content.ends_with("-gcm") {
        use aes_gcm::aead::{Aead, KeyInit, generic_array::GenericArray};
        if ct.len() < 12 + 16 {
            return Err("GCM content shorter than IV and tag".into());
        }
        let (iv, sealed) = ct.split_at(12);
        let nonce = GenericArray::from_slice(iv);
        match want {
            16 => aes_gcm::Aes128Gcm::new_from_slice(&cek)
                .unwrap()
                .decrypt(nonce, sealed),
            24 => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(&cek)
                .unwrap()
                .decrypt(nonce, sealed),
            _ => aes_gcm::Aes256Gcm::new_from_slice(&cek)
                .unwrap()
                .decrypt(nonce, sealed),
        }
        .map_err(|e| format!("GCM: {e}"))?
    } else {
        use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
        if ct.len() < 32 || ct.len() % 16 != 0 {
            return Err("CBC content is not an IV and whole blocks".into());
        }
        let (iv, sealed) = ct.split_at(16);
        macro_rules! cbc_open {
            ($a:ty) => {
                cbc::Decryptor::<$a>::new_from_slices(&cek, iv)
                    .unwrap()
                    .decrypt_padded_vec_mut::<NoPadding>(sealed)
                    .map_err(|e| format!("CBC: {e}"))?
            };
        }
        let mut p = match want {
            16 => cbc_open!(aes::Aes128),
            24 => cbc_open!(aes::Aes192),
            _ => cbc_open!(aes::Aes256),
        };
        // XML Encryption padding: arbitrary bytes, the last one counts them (1..=16).
        let n = usize::from(*p.last().ok_or("empty CBC content")?);
        if n == 0 || n > 16 || n > p.len() {
            return Err(format!("CBC padding count {n}"));
        }
        p.truncate(p.len() - n);
        p
    };
    String::from_utf8(plain).map_err(|e| format!("plaintext utf-8: {e}"))
}

fn qname(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}:{local}"),
        _ => local.to_owned(),
    }
}

fn write_element(node: roxmltree::Node, depth: usize, ctx: &Ctx, out: &mut String) {
    let (ids, mask) = (&ctx.ids, ctx.mask);
    let pad = "  ".repeat(depth);
    let tag = node.tag_name();
    let name = qname(
        tag.namespace().and_then(|ns| node.lookup_prefix(ns)),
        tag.name(),
    );
    let _ = write!(out, "{pad}<{name}");
    let parent = node.parent_element();
    let mut decls: Vec<(String, &str)> = node
        .namespaces()
        .filter(|ns| ns.name() != Some("xml"))
        .filter(|ns| {
            !parent.is_some_and(|p| {
                p.namespaces()
                    .any(|q| q.name() == ns.name() && q.uri() == ns.uri())
            })
        })
        .map(|ns| {
            (
                ns.name()
                    .map_or("xmlns".to_owned(), |p| format!("xmlns:{p}")),
                ns.uri(),
            )
        })
        .collect();
    decls.sort();
    let mut attrs: Vec<(String, String)> = node
        .attributes()
        .map(|a| {
            let n = qname(
                a.namespace().and_then(|ns| node.lookup_prefix(ns)),
                a.name(),
            );
            let v = a.value();
            let v = if mask.iter().any(|m| m == a.name()) {
                "<masked>".to_owned()
            } else if let Some(id) = ids.get(v) {
                id.clone()
            } else if let Some(id) = v.strip_prefix('#').and_then(|r| ids.get(r)) {
                format!("#{id}")
            } else if INSTANTS.contains(&a.name()) && is_instant(v) {
                "<instant>".to_owned()
            } else {
                v.to_owned()
            };
            (n, v)
        })
        .collect();
    attrs.sort();
    for (n, v) in decls
        .iter()
        .map(|(n, v)| (n.as_str(), *v))
        .chain(attrs.iter().map(|(n, v)| (n.as_str(), v.as_str())))
    {
        let _ = write!(out, " {n}=\"{}\"", escape(v, true));
    }
    let children: Vec<_> = node
        .children()
        .filter(|c| c.is_element() || (c.is_text() && !c.text().unwrap_or("").trim().is_empty()))
        .collect();
    let decrypted = ctx.decrypted_of(node);
    if children.is_empty() && decrypted.is_none() {
        out.push_str("/>\n");
        return;
    }
    if children.iter().all(roxmltree::Node::is_text) {
        let text: String = children.iter().filter_map(|c| c.text()).collect();
        // A ciphertext that was decrypted is random by design; one that was not stays, and differs.
        let encrypted = tag.name() == "CipherValue"
            && node
                .ancestors()
                .any(|a| matches!(ctx.decrypted_of(a), Some(Ok(_))));
        let masked = matches!(tag.name(), "SignatureValue" | "DigestValue")
            || mask.iter().any(|m| m == tag.name());
        let text = if encrypted {
            "<encrypted>"
        } else if masked {
            "<masked>"
        } else {
            text.trim()
        };
        let _ = writeln!(out, ">{}</{name}>", escape(text, false));
        return;
    }
    out.push_str(">\n");
    let mut parts: Vec<String> = children
        .into_iter()
        .map(|c| {
            let mut part = String::new();
            if c.is_element() {
                write_element(c, depth + 1, ctx, &mut part);
            } else {
                let _ = writeln!(
                    part,
                    "{pad}  {}",
                    escape(c.text().unwrap_or("").trim(), false)
                );
            }
            part
        })
        .collect();
    // The attributes of a statement come from the client session's mapper set, a Java hash set keyed by random ids:
    // their order is not contract, so they compare as a set.
    if tag.name() == "AttributeStatement" {
        parts.sort();
    }
    match decrypted {
        Some(Ok(plain)) => {
            let mut part = format!("{pad}  <decrypted>\n");
            write_element(plain.root_element(), depth + 2, ctx, &mut part);
            let _ = writeln!(part, "{pad}  </decrypted>");
            parts.push(part);
        }
        Some(Err(e)) => parts.push(format!(
            "{pad}  <decrypted error=\"{}\"/>\n",
            escape(e, true)
        )),
        None => {}
    }
    for part in parts {
        out.push_str(&part);
    }
    let _ = writeln!(out, "{pad}</{name}>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    const DOC: &str = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_aaa" InResponseTo="req1" Version="2.0" IssueInstant="2026-11-09T10:00:00.123Z" Destination="http://sp/acs">
  <saml:Issuer>http://kc/realms/r</saml:Issuer>
  <dsig:Signature xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><dsig:SignedInfo><dsig:Reference URI="#ID_aaa"/></dsig:SignedInfo><dsig:SignatureValue>QUJD</dsig:SignatureValue></dsig:Signature>
  <saml:Assertion ID="ID_bbb" IssueInstant="2026-11-09T10:00:00Z"><saml:Conditions NotBefore="2026-11-09T10:00:00Z" NotOnOrAfter="2026-11-09T10:01:00Z"/></saml:Assertion>
</samlp:Response>"##;

    fn n(xml: &str) -> String {
        normalise_xml(xml, &[]).unwrap()
    }

    #[test]
    fn random_values_are_masked_and_the_rest_is_kept() {
        let a = n(DOC);
        let b = n(&DOC
            .replace("ID_aaa", "ID_zzz")
            .replace("ID_bbb", "ID_yyy")
            .replace("10:00:00.123Z", "11:11:11Z")
            .replace("QUJD", "REVG"));
        assert_eq!(a, b);
        assert!(a.contains(r##"URI="#<id-1>""##), "{a}");
        assert!(a.contains("<saml:Assertion ID=\"<id-2>\""), "{a}");
    }

    #[test]
    fn a_changed_value_differs() {
        let a = n(DOC);
        for (from, to) in [
            ("http://kc/realms/r", "http://kc/realms/x"),
            ("Version=\"2.0\"", "Version=\"2.1\""),
            ("InResponseTo=\"req1\"", "InResponseTo=\"req2\""),
            ("saml:Issuer", "saml:Issuer2"),
            ("<saml:Conditions ", "<saml:Conditions Foo=\"1\" "),
            ("URI=\"#ID_aaa\"", "URI=\"#ID_bbb\""),
            ("NotBefore=\"2026-11-09T10:00:00Z\"", "NotBefore=\"soon\""),
            (
                "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"",
                "xmlns:saml=\"urn:other\"",
            ),
        ] {
            let changed = DOC.replace(from, to);
            let b = normalise_xml(&changed, &[]).unwrap();
            assert_ne!(a, b, "{from} -> {to}");
        }
    }

    #[test]
    fn attribute_order_and_whitespace_do_not_matter() {
        let a = n(r#"<a x="1" y="2"><b>t</b></a>"#);
        let b = n("<a   y=\"2\"\n x=\"1\">\n   <b>\n t \n</b>\n</a>");
        assert_eq!(a, b);
        assert_ne!(a, n(r#"<a x="1" y="3"><b>t</b></a>"#));
        assert_ne!(a, n(r#"<a x="1" y="2"><b>u</b></a>"#));
    }

    #[test]
    fn attributes_of_a_statement_compare_as_a_set() {
        let x = |a: &str, b: &str| {
            format!(
                "<S><Attribute Name=\"{a}\"><V>1</V></Attribute><Attribute Name=\"{b}\"><V>1</V></Attribute></S>"
            )
        };
        let s = |a: &str, b: &str| {
            format!(
                "<AttributeStatement>{}</AttributeStatement>",
                &x(a, b)[3..x(a, b).len() - 4]
            )
        };
        assert_eq!(n(&s("a", "b")), n(&s("b", "a")));
        assert_ne!(n(&s("a", "b")), n(&s("a", "c")));
        assert_ne!(
            n(&x("a", "b")),
            n(&x("b", "a")),
            "other elements keep their order"
        );
    }

    #[test]
    fn declared_names_are_masked() {
        let x = |c: &str| format!("<a><k:KeyName xmlns:k=\"urn:k\">{c}</k:KeyName></a>");
        assert_ne!(n(&x("1")), n(&x("2")));
        let mask = ["KeyName".to_owned()];
        assert_eq!(
            normalise_xml(&x("1"), &mask).unwrap(),
            normalise_xml(&x("2"), &mask).unwrap()
        );
    }

    #[test]
    fn both_bindings_are_decoded_where_they_appear() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let post = b64.encode(DOC);
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(DOC.as_bytes()).unwrap();
        let redirect = b64
            .encode(e.finish().unwrap())
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let html = format!(
            "<input type=\"hidden\" name=\"SAMLResponse\" value=\"{post}\"/>\n<input name=\"RelayState\" value=\"x\"/>"
        );
        let loc = format!("http://sp/acs?SAMLResponse={redirect}&RelayState=x");
        let want = n(DOC);
        let h = decode_all(&html, &[]);
        let l = decode_all(&loc, &[]);
        assert!(h.contains(&want) && h.contains("RelayState"), "{h}");
        assert!(l.contains(&want) && l.ends_with("&RelayState=x"), "{l}");
        let req = format!("SAMLRequest={}", b64.encode("<a/>"));
        assert!(decode_all(&req, &[]).contains("<a/>"));
        assert_eq!(
            decode_all("SAMLResponse=!!!&x=1", &[]),
            "SAMLResponse=!!!&x=1"
        );
    }

    // Responses the oracle (26.5.3) sent, encrypted for the throwaway key tests/fixtures/saml/sp-enc.key, with the
    // plaintext each one holds (decrypted out of band): aes256-gcm + xenc11 rsa-oaep SHA-256,
    // aes128-cbc + rsa-oaep-mgf1p, aes256-cbc + rsa-oaep SHA-512/MGF1 SHA-1, aes192-gcm + MGF1 SHA-512, rsa-1_5.
    const RECORDED: [(&str, &str, &str); 5] = [
        (
            "enc-post",
            include_str!("../fixtures/saml/oracle-encrypted/enc-post.xml"),
            include_str!("../fixtures/saml/oracle-encrypted/enc-post.plain.xml"),
        ),
        (
            "enc-cbc",
            include_str!("../fixtures/saml/oracle-encrypted/enc-cbc.xml"),
            include_str!("../fixtures/saml/oracle-encrypted/enc-cbc.plain.xml"),
        ),
        (
            "enc-oaep11",
            include_str!("../fixtures/saml/oracle-encrypted/enc-oaep11.xml"),
            include_str!("../fixtures/saml/oracle-encrypted/enc-oaep11.plain.xml"),
        ),
        (
            "enc-mgf",
            include_str!("../fixtures/saml/oracle-encrypted/enc-mgf.xml"),
            include_str!("../fixtures/saml/oracle-encrypted/enc-mgf.plain.xml"),
        ),
        (
            "enc-v15",
            include_str!("../fixtures/saml/oracle-encrypted/enc-v15.xml"),
            include_str!("../fixtures/saml/oracle-encrypted/enc-v15.plain.xml"),
        ),
    ];

    fn long_base64() -> regex::Regex {
        regex::Regex::new(r"[A-Za-z0-9+/=]{100,}").unwrap()
    }

    fn key() -> RsaPrivateKey {
        load_key(include_bytes!("../fixtures/saml/sp-enc.key")).unwrap()
    }

    #[test]
    fn recorded_encrypted_assertions_decrypt_to_the_plaintext_the_oracle_sent() {
        let key = key();
        for (name, sent, plain) in RECORDED {
            let out = normalise_xml_with(sent, &[], Some(&key)).unwrap();
            assert!(!out.contains("error="), "{name}: {out}");
            assert!(
                out.contains("<xenc:CipherValue><encrypted></xenc:CipherValue>"),
                "{name}: {out}"
            );
            // The plaintext in its own canonical form (the Response's ID is <id-1>, so the assertion's is <id-2>),
            // inside <decrypted>, indented under the EncryptedAssertion.
            let pad = "      ";
            let want: String = normalise_xml(plain, &[])
                .unwrap()
                .replace("<id-1>", "<id-2>")
                .lines()
                .map(|l| format!("{pad}{l}\n"))
                .collect();
            let want = format!("    <decrypted>\n{want}    </decrypted>\n");
            assert!(out.contains(&want), "{name}: {out}\n--- want ---\n{want}");
            assert!(out.contains("<Audience>enc-"), "{name}: {out}");
            // Nothing random is left to differ between two runs of the same flow.
            assert!(!long_base64().is_match(&out), "{name}: {out}");
        }
    }

    #[test]
    fn a_wrong_key_is_an_error_in_the_output_never_a_silent_pass() {
        let other = RsaPrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).unwrap();
        for (name, sent, _) in RECORDED {
            let out = normalise_xml_with(sent, &[], Some(&other)).unwrap();
            // rsa 0.10 unwraps PKCS#1 v1.5 with implicit rejection (a wrong key yields a pseudo-random content key,
            // not an error), so the failure shows at the key unwrap (OAEP) or at the content key's size or tag.
            assert!(out.contains("<decrypted error=\""), "{name}: {out}");
            assert!(
                !out.contains("<encrypted>"),
                "{name}: the ciphertext stays and differs: {out}"
            );
            let right = normalise_xml_with(sent, &[], Some(&key())).unwrap();
            assert_ne!(out, right, "{name}");
        }
    }

    #[test]
    fn a_tampered_content_does_not_decrypt() {
        let (_, gcm, _) = RECORDED[0];
        let (_, cbc, _) = RECORDED[1];
        for (sent, what) in [(gcm, "GCM"), (cbc, "CBC")] {
            // The content's CipherValue is the last one; flip a character in the middle of it.
            let at = sent.rfind("<xenc:CipherValue>").unwrap() + 400;
            let c = sent.as_bytes()[at];
            let flipped = if c == b'A' { 'B' } else { 'A' };
            let tampered = format!("{}{flipped}{}", &sent[..at], &sent[at + 1..]);
            let out = normalise_xml_with(&tampered, &[], Some(&key())).unwrap();
            assert!(out.contains("<decrypted error="), "{what}: {out}");
            assert!(!out.contains("<encrypted>"), "{what}: {out}");
        }
    }

    #[test]
    fn without_a_key_nothing_is_decrypted() {
        let (_, sent, _) = RECORDED[0];
        let out = normalise_xml(sent, &[]).unwrap();
        assert!(
            !out.contains("decrypted") && !out.contains("<encrypted>"),
            "{out}"
        );
        assert!(long_base64().is_match(&out), "{out}");
    }

    #[test]
    fn a_soap_envelope_with_an_encrypted_assertion_is_decrypted_only_with_a_key() {
        let (_, sent, _) = RECORDED[1];
        let soap = format!(
            "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\"><SOAP-ENV:Body>{sent}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
        );
        assert_eq!(decode_all_with(&soap, &[], None), soap);
        let out = decode_all_with(&soap, &[], Some(&key()));
        assert!(out.starts_with("<saml>\n<SOAP-ENV:Envelope"), "{out}");
        assert!(
            out.contains("<decrypted>") && !out.contains("error="),
            "{out}"
        );
        // A message that is no envelope keeps going through the binding decoder, with or without a key.
        let post = format!(
            "SAMLResponse={}",
            base64::engine::general_purpose::STANDARD.encode(sent)
        );
        let out = decode_all_with(&post, &[], Some(&key()));
        assert!(
            out.starts_with("SAMLResponse=<saml>\n<samlp:Response") && out.contains("<decrypted>"),
            "{out}"
        );
    }

    #[test]
    fn several_encrypted_assertions_are_each_decrypted() {
        let (_, a, _) = RECORDED[0];
        let (_, b, _) = RECORDED[1];
        let inner = |s: &str| {
            s[s.find("<saml:EncryptedAssertion>").unwrap()..s.find("</samlp:Response>").unwrap()]
                .to_owned()
        };
        let two = format!(
            "<r xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{}{}</r>",
            inner(a),
            inner(b)
        );
        let out = normalise_xml_with(&two, &[], Some(&key())).unwrap();
        assert_eq!(out.matches("<decrypted>").count(), 2, "{out}");
        assert!(
            out.contains("<Audience>enc-post<") && out.contains("<Audience>enc-cbc<"),
            "{out}"
        );
        assert!(!out.contains("error="), "{out}");
    }

    #[test]
    fn a_file_that_is_no_key_is_refused() {
        assert!(
            load_key(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_err()
        );
    }
}
