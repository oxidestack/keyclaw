//! The XML of the SAML documents the IdP sends: an element tree, its serialization as Keycloak's DOM transformer
//! writes it (`DocumentUtil.getDocumentAsString`), exclusive XML canonicalization and the enveloped XML signature
//! `SAML2Signature.signSAMLDocument` inserts (`XMLSignatureUtil.sign`: exclusive C14N, the enveloped-signature and
//! exclusive C14N transforms, the `KeyInfo` with `KeyName` and the certificate).
//!
//! `crate::realm::saml_metadata` signs the IdP descriptor the same way with its own private tree; this one also has
//! prefixed attributes (`xsi:type`) and signs an element inside the document (the assertion).

pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
pub const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// An attribute: its prefix (empty for none), namespace, local name and value.
#[derive(Clone, Debug)]
pub struct Attr {
    pub prefix: &'static str,
    pub ns: &'static str,
    pub name: &'static str,
    pub value: String,
}

impl Attr {
    fn qname(&self) -> String {
        if self.prefix.is_empty() {
            self.name.to_owned()
        } else {
            format!("{}:{}", self.prefix, self.name)
        }
    }
}

/// An element: the (prefix, namespace) pairs it declares, its qualified name, attributes, children and text.
#[derive(Clone, Debug)]
pub struct El {
    pub declares: Vec<(&'static str, &'static str)>,
    pub prefix: &'static str,
    pub ns: &'static str,
    pub name: &'static str,
    pub attrs: Vec<Attr>,
    pub children: Vec<El>,
    pub text: Option<String>,
}

fn ns_of(prefix: &str) -> &'static str {
    match prefix {
        "samlp" => PROTOCOL_NS,
        "saml" => ASSERTION_NS,
        "dsig" | "ds" => DSIG_NS,
        "xs" => XS_NS,
        "xsi" => XSI_NS,
        "xenc" => super::encrypt::XENC_NS,
        "xenc11" => super::encrypt::XENC11_NS,
        _ => "",
    }
}

pub fn el(prefix: &'static str, name: &'static str) -> El {
    El {
        declares: Vec::new(),
        prefix,
        ns: ns_of(prefix),
        name,
        attrs: Vec::new(),
        children: Vec::new(),
        text: None,
    }
}

impl El {
    pub fn attr(mut self, name: &'static str, value: impl Into<String>) -> El {
        self.attrs.push(Attr {
            prefix: "",
            ns: "",
            name,
            value: value.into(),
        });
        self
    }
    pub fn prefixed_attr(
        mut self,
        prefix: &'static str,
        name: &'static str,
        value: impl Into<String>,
    ) -> El {
        self.attrs.push(Attr {
            prefix,
            ns: ns_of(prefix),
            name,
            value: value.into(),
        });
        self
    }
    pub fn declare(mut self, prefix: &'static str, ns: &'static str) -> El {
        self.declares.push((prefix, ns));
        self
    }
    pub fn child(mut self, c: El) -> El {
        self.children.push(c);
        self
    }
    pub fn text(mut self, t: impl Into<String>) -> El {
        self.text = Some(t.into());
        self
    }
    fn qname(&self) -> String {
        if self.prefix.is_empty() {
            self.name.to_owned()
        } else {
            format!("{}:{}", self.prefix, self.name)
        }
    }
    fn id(&self) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.prefix.is_empty() && a.name == "ID")
            .map(|a| a.value.as_str())
    }
}

fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

fn declaration(prefix: &str, ns: &str) -> String {
    if prefix.is_empty() {
        format!(" xmlns=\"{}\"", escape_attr(ns))
    } else {
        format!(" xmlns:{prefix}=\"{}\"", escape_attr(ns))
    }
}

/// The DOM transformer: the element's own prefix declared first, the other declarations and then the attributes by
/// qualified name (Xerces keeps attributes sorted), empty elements self-closed.
pub fn write_dom(e: &El, out: &mut String) {
    write(e, out, true);
}

/// The SOAP message as SAAJ writes it (`Soap.SoapMessageBuilder`): as [`write_dom`], but every element's namespace
/// declarations in the order of their qualified names (`xmlns`, `xmlns:saml`, `xmlns:samlp`).
pub fn write_saaj(e: &El, out: &mut String) {
    write(e, out, false);
}

/// A message as Keycloak's StAX writers serialize the model (`SAMLDataMarshaller`), the form of the client session note
/// that keeps an `ArtifactResponse`: the namespaces each writer declares (`samlp`, `saml`, the default one), the `ID`,
/// `Version`, `IssueInstant` and `Destination` attributes first, no self-closed element.
pub fn write_stax(e: &El, out: &mut String) {
    out.push('<');
    out.push_str(&e.qname());
    let declares: &[(&str, &str)] = match e.name {
        "ArtifactResponse" | "LogoutRequest" | "LogoutResponse" => &[
            ("samlp", PROTOCOL_NS),
            ("saml", ASSERTION_NS),
            ("", ASSERTION_NS),
        ],
        "Response" => &[("samlp", PROTOCOL_NS), ("saml", ASSERTION_NS)],
        "Assertion" => &[("saml", ASSERTION_NS), ("", ASSERTION_NS)],
        _ => &e.declares,
    };
    for (prefix, ns) in declares {
        out.push_str(&declaration(prefix, ns));
    }
    let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
    attrs.sort_by_key(|a| {
        let rank = ["ID", "Version", "IssueInstant", "Destination"]
            .iter()
            .position(|n| *n == a.name)
            .unwrap_or(4);
        (rank, a.qname())
    });
    for a in attrs {
        out.push_str(&format!(
            " {}=\"{}\"",
            a.qname(),
            escape_attr(&a.value).replace('>', "&gt;")
        ));
    }
    out.push('>');
    if let Some(t) = &e.text {
        out.push_str(&escape_text(t));
    }
    for c in &e.children {
        write_stax(c, out);
    }
    out.push_str(&format!("</{}>", e.qname()));
}

fn write(e: &El, out: &mut String, own_prefix_first: bool) {
    out.push('<');
    out.push_str(&e.qname());
    let mut declares: Vec<&(&str, &str)> = e.declares.iter().collect();
    declares.sort_by_key(|(p, _)| {
        (
            own_prefix_first && *p != e.prefix,
            if p.is_empty() {
                String::new()
            } else {
                format!(":{p}")
            },
        )
    });
    for (prefix, ns) in declares {
        out.push_str(&declaration(prefix, ns));
    }
    let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
    attrs.sort_by_key(|a| a.qname());
    for a in attrs {
        out.push_str(&format!(
            " {}=\"{}\"",
            a.qname(),
            escape_attr(&a.value).replace('>', "&gt;")
        ));
    }
    let empty = e.children.is_empty() && e.text.as_deref().is_none_or(str::is_empty);
    if empty {
        out.push_str("/>");
        return;
    }
    out.push('>');
    if let Some(t) = &e.text {
        out.push_str(&escape_text(t));
    }
    for c in &e.children {
        write(c, out, own_prefix_first);
    }
    out.push_str(&format!("</{}>", e.qname()));
}

/// Exclusive XML canonicalization (without comments, no inclusive prefixes) of an element: `rendered` holds the
/// (prefix, namespace) pairs output ancestors already rendered. A namespace is rendered where it is visibly utilized
/// (the element's prefix, its attributes' prefixes) and not yet rendered with that value.
pub fn c14n(e: &El, rendered: &[(&'static str, &'static str)], out: &mut String) {
    let mut utilized: Vec<(&'static str, &'static str)> = vec![(e.prefix, e.ns)];
    for a in &e.attrs {
        if !a.prefix.is_empty() && !utilized.iter().any(|(p, _)| *p == a.prefix) {
            utilized.push((a.prefix, a.ns));
        }
    }
    let mut mine: Vec<(&'static str, &'static str)> = utilized
        .into_iter()
        .filter(|(p, n)| {
            // The innermost rendering of the prefix decides.
            let current = rendered.iter().rev().find(|(q, _)| q == p).map(|(_, m)| *m);
            match current {
                Some(m) => m != *n,
                None => !(p.is_empty() && n.is_empty()),
            }
        })
        .collect();
    mine.sort_by_key(|(p, _)| *p);
    out.push('<');
    out.push_str(&e.qname());
    for (prefix, ns) in &mine {
        out.push_str(&declaration(prefix, ns));
    }
    // Attributes: unqualified ones first by local name, then by namespace URI and local name.
    let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| (a.ns, a.name).cmp(&(b.ns, b.name)));
    for a in attrs {
        let v = a
            .value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('"', "&quot;")
            .replace('\t', "&#x9;")
            .replace('\n', "&#xA;")
            .replace('\r', "&#xD;");
        out.push_str(&format!(" {}=\"{v}\"", a.qname()));
    }
    out.push('>');
    if let Some(t) = &e.text {
        out.push_str(&escape_text(t).replace('\r', "&#xD;"));
    }
    let mut now: Vec<(&'static str, &'static str)> = rendered.to_vec();
    now.extend(mine);
    for c in &e.children {
        c14n(c, &now, out);
    }
    out.push_str(&format!("</{}>", e.qname()));
}

/// The key that signs, as `JaxrsSAML2BindingBuilder.signWith` holds it.
pub struct Signer<'a> {
    /// `SignatureAlgorithm.getXmlSignatureMethod()` / `getXmlSignatureDigestMethod()`.
    pub method: &'static str,
    pub digest_method: &'static str,
    pub digest: &'a dyn Fn(&[u8]) -> Vec<u8>,
    pub sign: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
    /// `KeyName` (`XmlKeyInfoKeyNameTransformer`), when the transformer gives one.
    pub key_name: Option<String>,
    pub certificate: Vec<u8>,
}

/// `SAML2Signature.signSAMLDocument` of `e` (carrying an `ID`): the enveloped signature inserted after its first child
/// (the `Issuer`). `None` when the key cannot sign.
pub fn sign(e: &mut El, signer: &Signer) -> Option<()> {
    let id = e.id()?.to_owned();
    let mut digest_input = String::new();
    c14n(e, &[], &mut digest_input);
    let digest = crate::crypto::b64(&(signer.digest)(digest_input.as_bytes()));
    let reference = el("dsig", "Reference")
        .attr("URI", format!("#{id}"))
        .child(
            el("dsig", "Transforms")
                .child(el("dsig", "Transform").attr("Algorithm", ENVELOPED))
                .child(el("dsig", "Transform").attr("Algorithm", EXC_C14N)),
        )
        .child(el("dsig", "DigestMethod").attr("Algorithm", signer.digest_method))
        .child(el("dsig", "DigestValue").text(digest));
    let signed_info = el("dsig", "SignedInfo")
        .child(el("dsig", "CanonicalizationMethod").attr("Algorithm", EXC_C14N))
        .child(el("dsig", "SignatureMethod").attr("Algorithm", signer.method))
        .child(reference);
    let mut info_c14n = String::new();
    c14n(&signed_info, &[], &mut info_c14n);
    let value = crate::crypto::b64(&(signer.sign)(info_c14n.as_bytes())?);
    let mut info = el("dsig", "KeyInfo");
    if let Some(name) = &signer.key_name {
        info = info.child(el("dsig", "KeyName").text(name.clone()));
    }
    info = info.child(
        el("dsig", "X509Data")
            .child(el("dsig", "X509Certificate").text(crate::crypto::b64(&signer.certificate))),
    );
    let signature = el("dsig", "Signature")
        .declare("dsig", DSIG_NS)
        .child(signed_info)
        .child(el("dsig", "SignatureValue").text(value))
        .child(info);
    let at = usize::from(!e.children.is_empty());
    e.children.insert(at, signature);
    Some(())
}

/// The document as a string.
pub fn to_string(e: &El) -> String {
    let mut out = String::new();
    write_dom(e, &mut out);
    out
}
