//! `Ed255192018Suite.transform` (keycloak-services 26.5.3): the credential as JSON-LD, expanded, its first expanded
//! object turned into RDF, canonicalized with URDNA2015 and written as N-Quads.
//!
//! - Expansion and toRdf: the `json-ld` crate in place of Titanium 1.3.3 (`JsonLd.expand`, `JsonLd.toRdf`); both
//!   implement JSON-LD 1.1 and gave byte-identical N-Quads on the oracle fixtures (`tests/fixtures/oid4vc/`).
//! - The document loader: Titanium's `HttpLoader` fetches every remote context at sign time. The W3C credentials v1
//!   context is served from an embedded copy, the bytes `https://www.w3.org/2018/credentials/v1` answers (fetched
//!   2026-12-01, SHA-256 `ab4ddd9a…`), so the expansion is the oracle's; any other context is fetched with the
//!   outgoing HTTP client.
//! - URDNA2015: a port of `io.setl.rdf.normalization.RdfNormalize` (rdf-urdna 1.1): its hashing serializer escapes
//!   `\n`, `\r`, `"` and `\` only, the final N-Quads go through Titanium's `NQuadsWriter` (`\t`, `\b`, `\f` and
//!   `\u00xx` control characters too), quads ordered by the hashing serialization as Java compares strings.

use std::collections::{BTreeMap, HashMap};

use json_ld::json_syntax::{JsonParse, JsonValue};
use json_ld::rdf_syntax::{self, GroundTerm, LiteralType, Term, generator::BlankIdGenerator};
use json_ld::{Iri, JsonLdDocument, JsonLdLoadError, JsonLdLoader, JsonLdProcessor};
use sha2::{Digest, Sha256};

/// `https://www.w3.org/2018/credentials/v1` as w3.org serves it (`application/ld+json`).
const CREDENTIALS_V1: &str = include_str!("credentials-v1.jsonld");
const CREDENTIALS_V1_URL: &str = "https://www.w3.org/2018/credentials/v1";

/// `HttpLoader`'s `Accept` (Titanium 1.3.3 `HttpLoader.ACCEPT_HEADER`).
const ACCEPT: &str = "application/ld+json,application/json;q=0.9,application/javascript;q=0.5,text/javascript;q=0.5,text/plain;q=0.2,*/*;q=0.1";

const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// How the transform fails, as the suite's `CredentialSignerException` messages name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransformError {
    /// `JsonLdError`: "Was not able to create a JsonLD Document from the serialized string."
    JsonLd(String),
    /// No object in the expanded document: "Was not able to get the expanded json."
    NoObject,
}

struct Loader;

impl JsonLdLoader for Loader {
    fn load(&self, url: &Iri) -> Result<JsonLdDocument, JsonLdLoadError> {
        let fail = |m: String| JsonLdLoadError::new(url.to_owned(), std::io::Error::other(m));
        let text = if url.as_str() == CREDENTIALS_V1_URL {
            CREDENTIALS_V1.to_owned()
        } else {
            let answer = crate::outgoing::get(url.as_str(), &[("Accept", ACCEPT)]).map_err(fail)?;
            if !(200..300).contains(&answer.status) {
                return Err(fail(format!("status {}", answer.status)));
            }
            String::from_utf8(answer.body).map_err(|e| fail(e.to_string()))?
        };
        let (value, _) = JsonValue::parse_str(&text).map_err(|e| fail(e.to_string()))?;
        Ok(JsonLdDocument::new(Some(url.to_owned()), None, value))
    }
}

/// `transform`'s N-Quads of the credential's JSON text (as `JsonSerialization.mapper` writes it).
pub fn canonical_nquads(credential: &str) -> Result<String, TransformError> {
    let jsonld = |e: &dyn std::fmt::Display| TransformError::JsonLd(e.to_string());
    let (value, _) = JsonValue::parse_str(credential).map_err(|e| jsonld(&e))?;
    // Remote contexts may be fetched: keep the blocking client off the async workers.
    crate::outgoing::blocking(|| {
        let expanded = JsonLdDocument::new(None, None, value)
            .expand(&Loader)
            .map_err(|e| jsonld(&e))?;
        // `expandedDocument.asJsonArray().stream().filter(isObject).findFirst()`, then `JsonLd.toRdf` of it alone.
        let first = expanded.iter().next().ok_or(TransformError::NoObject)?;
        let one: json_ld::JsonLdExpandedDocument = std::iter::once(first.clone()).collect();
        let quads = JsonLdDocument::new(None, None, one.to_json())
            .to_rdf(&Loader, BlankIdGenerator::new_with_prefix("b".to_owned()))
            .map_err(|e| jsonld(&e))?;
        Ok(normalize(quads.iter().map(Quad::from_rdf).collect()))
    })
}

/// An RDF term of a quad.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Node {
    Iri(String),
    /// The label with its `_:` prefix.
    Blank(String),
    Literal {
        value: String,
        datatype: String,
        lang: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Quad {
    s: Node,
    p: Node,
    o: Node,
    g: Option<Node>,
}

impl Node {
    fn from_rdf(t: &Term) -> Node {
        match t {
            Term::BlankId(b) => Node::Blank(b.as_str().to_owned()),
            Term::Ground(GroundTerm::Iri(i)) => Node::Iri(i.as_str().to_owned()),
            Term::Ground(GroundTerm::Literal(l)) => match &l.r#type {
                LiteralType::Any(dt) => Node::Literal {
                    value: l.value.clone(),
                    datatype: dt.as_str().to_owned(),
                    lang: None,
                },
                LiteralType::LangString(tag) => Node::Literal {
                    value: l.value.clone(),
                    datatype: "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString".to_owned(),
                    lang: Some(tag.as_str().to_owned()),
                },
            },
        }
    }

    fn blank(&self) -> Option<&str> {
        match self {
            Node::Blank(b) => Some(b),
            _ => None,
        }
    }

    /// `writeValue` with the literal escaper `escape` (`NQuadSerializer`'s or `NQuadsWriter`'s).
    fn write(&self, out: &mut String, escape: fn(&mut String, &str)) {
        match self {
            Node::Iri(i) => {
                out.push('<');
                out.push_str(i);
                out.push('>');
            }
            Node::Blank(b) => out.push_str(b),
            Node::Literal {
                value,
                datatype,
                lang,
            } => {
                out.push('"');
                escape(out, value);
                out.push('"');
                if let Some(l) = lang {
                    out.push('@');
                    out.push_str(l);
                } else if datatype != XSD_STRING {
                    out.push_str("^^<");
                    out.push_str(datatype);
                    out.push('>');
                }
            }
        }
    }
}

impl Quad {
    fn from_rdf(q: &rdf_syntax::Quad<Term>) -> Quad {
        Quad {
            s: Node::from_rdf(&q.0),
            p: Node::from_rdf(&q.1),
            o: Node::from_rdf(&q.2),
            g: q.3.as_ref().map(Node::from_rdf),
        }
    }

    /// The quad's line: `s p o [g] .\n`.
    fn line(&self, escape: fn(&mut String, &str), label: &dyn Fn(&Node) -> Node) -> String {
        let mut out = String::new();
        for n in [&self.s, &self.p, &self.o] {
            label(n).write(&mut out, escape);
            out.push(' ');
        }
        if let Some(g) = &self.g {
            label(g).write(&mut out, escape);
            out.push(' ');
        }
        out.push_str(".\n");
        out
    }

    /// The blank nodes of the subject, object and graph positions.
    fn blanks(&self) -> impl Iterator<Item = (char, &str)> {
        [
            ('s', Some(&self.s)),
            ('o', Some(&self.o)),
            ('g', self.g.as_ref()),
        ]
        .into_iter()
        .filter_map(|(pos, n)| Some((pos, n?.blank()?)))
    }
}

/// `NQuadSerializer.escape`: the URDNA2015 hashing form.
fn escape_hash(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
}

/// `NQuadsWriter.escape` (Titanium 1.3.3).
fn escape_writer(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{c}' => out.push_str("\\f"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c <= '\u{1f}' || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

/// `String.compareTo`: UTF-16 code unit order.
fn java_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// `IdentifierIssuer`: identifiers by prefix and counter, in issue order.
#[derive(Clone)]
struct Issuer {
    prefix: &'static str,
    issued: Vec<(String, String)>,
}

impl Issuer {
    fn new(prefix: &'static str) -> Issuer {
        Issuer {
            prefix,
            issued: Vec::new(),
        }
    }

    fn get(&self, blank: &str) -> Option<&str> {
        self.issued
            .iter()
            .find(|(b, _)| b == blank)
            .map(|(_, id)| id.as_str())
    }

    fn issue(&mut self, blank: &str) -> String {
        if let Some(id) = self.get(blank) {
            return id.to_owned();
        }
        let id = format!("{}{}", self.prefix, self.issued.len());
        self.issued.push((blank.to_owned(), id.clone()));
        id
    }
}

struct Normalizer {
    quads: Vec<Quad>,
    /// Blank node label -> indexes of the quads it appears in.
    blank_quads: HashMap<String, Vec<usize>>,
    canon: Issuer,
}

impl Normalizer {
    /// Hash First Degree Quads.
    fn hash_first_degree(&self, blank: &str) -> String {
        let label = |n: &Node| match n {
            Node::Blank(b) if b == blank => Node::Blank("_:a".into()),
            Node::Blank(_) => Node::Blank("_:z".into()),
            other => other.clone(),
        };
        let mut lines: Vec<String> = self.blank_quads[blank]
            .iter()
            .map(|&i| self.quads[i].line(escape_hash, &label))
            .collect();
        lines.sort_by(|a, b| java_cmp(a, b));
        sha256_hex(&lines.concat())
    }

    /// Hash Related Blank Node.
    fn hash_related(&self, related: &str, quad: &Quad, issuer: &Issuer, position: char) -> String {
        let id = match self.canon.get(related).or_else(|| issuer.get(related)) {
            Some(id) => id.to_owned(),
            None => self.hash_first_degree(related),
        };
        let mut input = String::new();
        input.push(position);
        if position != 'g' {
            if let Node::Iri(p) = &quad.p {
                input.push('<');
                input.push_str(p);
                input.push('>');
            }
        }
        input.push_str(&id);
        sha256_hex(&input)
    }

    /// Hash N-Degree Quads.
    fn hash_n_degree(&self, blank: &str, mut issuer: Issuer) -> (String, Issuer) {
        let mut related: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for &i in &self.blank_quads[blank] {
            let quad = &self.quads[i];
            for (pos, b) in quad.blanks() {
                if b != blank {
                    let h = self.hash_related(b, quad, &issuer, pos);
                    let list = related.entry(h).or_default();
                    if !list.iter().any(|x| x == b) {
                        list.push(b.to_owned());
                    }
                }
            }
        }
        let mut data = String::new();
        for (hash, blanks) in &related {
            data.push_str(hash);
            let mut chosen_path = String::new();
            let mut chosen_issuer: Option<Issuer> = None;
            for perm in permutations(blanks) {
                let mut copy = issuer.clone();
                let mut path = String::new();
                let mut recursion = Vec::new();
                let longer = |p: &str, c: &str| {
                    !c.is_empty() && p.len() >= c.len() && java_cmp(p, c).is_gt()
                };
                let mut skip = false;
                for r in &perm {
                    if let Some(id) = self.canon.get(r) {
                        path.push_str(id);
                    } else {
                        if copy.get(r).is_none() {
                            recursion.push(r.clone());
                        }
                        path.push_str(&copy.issue(r));
                    }
                    if longer(&path, &chosen_path) {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                for r in &recursion {
                    let (h, next) = self.hash_n_degree(r, copy.clone());
                    copy = next;
                    path.push_str(&copy.issue(r));
                    path.push('<');
                    path.push_str(&h);
                    path.push('>');
                    if longer(&path, &chosen_path) {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                if chosen_path.is_empty() || java_cmp(&path, &chosen_path).is_lt() {
                    chosen_path = path;
                    chosen_issuer = Some(copy);
                }
            }
            data.push_str(&chosen_path);
            if let Some(c) = chosen_issuer {
                issuer = c;
            }
        }
        (sha256_hex(&data), issuer)
    }
}

/// Every ordering of `items` (Heap's algorithm; the chosen path is the least, so the order is free).
fn permutations(items: &[String]) -> Vec<Vec<String>> {
    fn heap(k: usize, a: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        if k <= 1 {
            out.push(a.clone());
            return;
        }
        for i in 0..k {
            heap(k - 1, a, out);
            let j = if k % 2 == 0 { i } else { 0 };
            a.swap(j, k - 1);
        }
    }
    let mut a = items.to_vec();
    let mut out = Vec::new();
    heap(a.len(), &mut a, &mut out);
    out
}

/// `RdfNormalize.normalize` then `NQuadsWriter.write`.
fn normalize(mut quads: Vec<Quad>) -> String {
    // An RDF dataset is a set.
    quads.sort();
    quads.dedup();
    let mut blank_quads: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, q) in quads.iter().enumerate() {
        for (_, b) in q.blanks() {
            let list = blank_quads.entry(b.to_owned()).or_default();
            if list.last() != Some(&i) {
                list.push(i);
            }
        }
    }
    let mut n = Normalizer {
        quads,
        blank_quads,
        canon: Issuer::new("_:c14n"),
    };
    // Issue simple ids: unique first-degree hashes in hash order; the rest wait for the n-degree step.
    let mut by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut blanks: Vec<&String> = n.blank_quads.keys().collect();
    blanks.sort();
    for b in blanks {
        by_hash
            .entry(n.hash_first_degree(b))
            .or_default()
            .push(b.clone());
    }
    let mut shared = Vec::new();
    for (_, list) in by_hash {
        if list.len() == 1 {
            n.canon.issue(&list[0]);
        } else {
            shared.push(list);
        }
    }
    for list in shared {
        let mut results = Vec::new();
        for b in &list {
            if n.canon.get(b).is_some() {
                continue;
            }
            let mut temp = Issuer::new("_:b");
            temp.issue(b);
            results.push(n.hash_n_degree(b, temp));
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, issuer) in results {
            for (b, _) in &issuer.issued {
                n.canon.issue(b);
            }
        }
    }
    let canon = &n.canon;
    let label = |node: &Node| match node {
        Node::Blank(b) => Node::Blank(canon.get(b).unwrap_or(b).to_owned()),
        other => other.clone(),
    };
    let mut lines: Vec<(String, String)> = n
        .quads
        .iter()
        .map(|q| (q.line(escape_hash, &label), q.line(escape_writer, &label)))
        .collect();
    lines.sort_by(|a, b| java_cmp(&a.0, &b.0));
    lines.into_iter().map(|(_, w)| w).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/oid4vc");

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{FIXTURES}/{name}")).expect(name)
    }

    /// The oracle's own `Ed255192018Suite.transform` output and digest for each recorded credential.
    #[test]
    fn nquads_are_the_oracles() {
        for case in ["no-claims", "claims", "dated", "blank-nodes"] {
            let nq = canonical_nquads(&fixture(&format!("{case}.json"))).expect(case);
            assert_eq!(nq, fixture(&format!("{case}.nq")), "{case}");
            assert_eq!(
                format!("{}\n", sha256_hex(&nq)),
                fixture(&format!("{case}.sha256")),
                "{case}"
            );
        }
    }

    /// keyclaw's own credential JSON (`VerifiableCredential::to_json`) is the oracle's text, canonicalizes to the
    /// oracle's N-Quads, and an Ed25519 signature over their digest verifies against the digest
    /// the oracle's suite handed its signer.
    #[test]
    fn keyclaw_credential_signs_the_oracles_digest() {
        use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
        let vc = crate::oid4vc::VerifiableCredential {
            context: vec![CREDENTIALS_V1_URL.into()],
            types: vec!["VerifiableCredential".into()],
            issuer: Some("did:web:test.org".into()),
            issuance_date: Some(10),
            id: Some("uri:uuid:6a7e3a5c-1b51-4f4e-9d3d-2f1f0b8a6c01".into()),
            expiration_date: Some(1795996800),
            fraction_ms: 0,
            subject: vec![
                (
                    "id".into(),
                    crate::json::Json::String(
                        "uri:uuid:0c1f2e3d-4b5a-4968-8778-695a4b3c2d1e".into(),
                    ),
                ),
                ("test".into(), crate::json::Json::String("test".into())),
                (
                    "arrayClaim".into(),
                    crate::json::Json::Array(
                        ["a", "b", "c"]
                            .iter()
                            .map(|c| crate::json::Json::String((*c).into()))
                            .collect(),
                    ),
                ),
                ("issuanceDate".into(), crate::oid4vc::instant(10)),
            ],
            additional: Vec::new(),
        };
        let mut subject = vc.subject.clone();
        // `CredentialSubject.claims` is a `HashMap`: its order is no contract, so the recorded text's is taken.
        subject.sort_by_key(|(k, _)| {
            ["test", "issuanceDate", "id", "arrayClaim"]
                .iter()
                .position(|n| n == k)
        });
        let text = crate::oid4vc::VerifiableCredential {
            subject,
            ..vc.clone()
        }
        .to_json()
        .to_text();
        assert_eq!(text, fixture("dated.json"));
        let nq = canonical_nquads(&vc.to_json().to_text()).expect("nquads");
        assert_eq!(nq, fixture("dated.nq"));
        let digest = Sha256::digest(nq.as_bytes());
        let oracle = hex::decode(fixture("dated.sha256").trim()).expect("hex");
        assert_eq!(digest.as_slice(), oracle.as_slice());
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("key");
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
        let signature = key.sign(&digest);
        UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
            .verify(&oracle, signature.as_ref())
            .expect("the proof verifies over the oracle's digest");
    }

    #[test]
    fn embedded_context_is_w3c_bytes() {
        assert_eq!(
            sha256_hex(CREDENTIALS_V1),
            "ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc"
        );
    }

    #[test]
    fn writer_escapes_as_titanium() {
        let mut out = String::new();
        escape_writer(&mut out, "a\tb\u{1}\u{7f}\"\\");
        assert_eq!(out, "a\\tb\\u0001\\u007f\\\"\\\\");
        let mut out = String::new();
        escape_hash(&mut out, "a\tb\n");
        assert_eq!(out, "a\tb\\n");
    }

    #[test]
    fn permutations_cover_all_orders() {
        let items: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let mut p = permutations(&items);
        p.sort();
        p.dedup();
        assert_eq!(p.len(), 6);
    }
}
