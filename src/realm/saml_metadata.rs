//! SAML 2.0 metadata as the SAML identity provider uses it: an IdP's `EntityDescriptor` read into a
//! `SAMLIdentityProviderConfig` (`SAMLIdentityProviderFactory.parseConfig`, the identity provider admin resource's
//! `import-config`), and the service provider descriptor the broker exports (`SAMLIdentityProvider.export`).
//! Also a service provider's `EntityDescriptor` as the client description converter reads it
//! (`EntityDescriptorDescriptionConverter`, [`parse_sp_description`]).

use roxmltree::{Document, Node, ParsingOptions};

mod sp_parser;

/// `JBossSAMLURIConstants`.
const METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const ATTRIBUTE_NS: &str = "urn:oasis:names:tc:SAML:metadata:attribute";
pub const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub const HTTP_ARTIFACT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
const SOAP_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";
const PAOS_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS";
/// `SAMLIdentityProviderFactory.MACEDIR_ENTITY_CATEGORY` and `REFEDS_HIDE_FROM_DISCOVERY`.
const MACEDIR_ENTITY_CATEGORY: &str = "http://macedir.org/entity-category";
const REFEDS_HIDE_FROM_DISCOVERY: &str = "http://refeds.org/category/hide-from-discovery";

/// The configuration keys `parseConfig` sets, in the order the oracle's `HashMap` answers them (not contract; kept so answers compare byte for byte).
const ORDER: [&str; 17] = [
    "validateSignature",
    "hideOnLoginPage",
    "signingCertificate",
    "postBindingLogout",
    "singleLogoutServiceUrl",
    "postBindingResponse",
    "nameIDPolicyFormat",
    "idpEntityId",
    "loginHint",
    "enabledFromMetadata",
    "postBindingAuthnRequest",
    "singleSignOnServiceUrl",
    "wantAuthnRequestsSigned",
    "artifactResolutionServiceUrl",
    "addExtensionsElementWithKeyInfo",
    "encryptionPublicKey",
    "artifactBindingResponse",
];

/// `String.trim()`: every character up to U+0020 at either end.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

fn is(node: &Node, ns: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace() == Some(ns)
}

fn children<'a, 'i>(
    node: Node<'a, 'i>,
    ns: &'a str,
    local: &'a str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |c| is(c, ns, local))
}

fn attribute<'a>(node: &Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute(name).map(java_trim)
}

/// `Node.getTextContent()`: the text of every descendant.
fn text_content(node: &Node) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect()
}

/// `SAMLIdentityProviderFactory.parseConfig`: the configuration an IdP's metadata gives (empty when it holds no
/// `IDPSSODescriptor`), entries with a null value left out as the admin resource writes the map. `now_millis` decides
/// `enabledFromMetadata` against `validUntil`. `Err` is a document the SAML parser refuses.
pub fn parse_idp_config(
    descriptor: &str,
    now_millis: i64,
) -> Result<Vec<(String, String)>, String> {
    // `SAMLMetadataUtil.removeUTF8BOM`.
    let descriptor = descriptor.strip_prefix('\u{feff}').unwrap_or(descriptor);
    let options = ParsingOptions {
        allow_dtd: false,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(descriptor, options).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let entity = if is(&root, METADATA_NS, "EntitiesDescriptor") {
        children(root, METADATA_NS, "EntityDescriptor")
            .next()
            .ok_or("an EntitiesDescriptor without an EntityDescriptor")?
    } else if is(&root, METADATA_NS, "EntityDescriptor") {
        root
    } else {
        return Err(format!(
            "unexpected root element {}",
            root.tag_name().name()
        ));
    };
    let Some(idp) = children(entity, METADATA_NS, "IDPSSODescriptor").next() else {
        return Ok(Vec::new());
    };
    let mut config: Vec<(&'static str, Option<String>)> = Vec::new();
    let mut set =
        |key: &'static str, value: Option<String>| match config.iter_mut().find(|(k, _)| *k == key)
        {
            Some((_, v)) => *v = value,
            None => config.push((key, value)),
        };
    // The first POST endpoint, else the last Redirect one.
    let endpoint = |local: &str| -> (Option<String>, bool) {
        let mut url = None;
        for e in children(idp, METADATA_NS, local) {
            match attribute(&e, "Binding") {
                Some(HTTP_POST_BINDING) => {
                    return (attribute(&e, "Location").map(str::to_owned), true);
                }
                Some(HTTP_REDIRECT_BINDING) => url = attribute(&e, "Location").map(str::to_owned),
                _ => {}
            }
        }
        (url, false)
    };
    let (sso, post_binding_response) = endpoint("SingleSignOnService");
    let (slo, post_binding_logout) = endpoint("SingleLogoutService");
    let artifact = children(idp, METADATA_NS, "ArtifactResolutionService")
        .find(|e| attribute(e, "Binding") == Some(SOAP_BINDING))
        .and_then(|e| attribute(&e, "Location").map(str::to_owned));
    let want_signed =
        attribute(&idp, "WantAuthnRequestsSigned").is_some_and(|v| v == "true" || v == "1");
    let bool_text = |b: bool| Some(b.to_string());
    set(
        "idpEntityId",
        attribute(&entity, "entityID").map(str::to_owned),
    );
    set("singleLogoutServiceUrl", slo);
    set("artifactResolutionServiceUrl", artifact);
    set("singleSignOnServiceUrl", sso);
    set("wantAuthnRequestsSigned", bool_text(want_signed));
    set("addExtensionsElementWithKeyInfo", bool_text(false));
    set("validateSignature", bool_text(want_signed));
    set("postBindingResponse", bool_text(post_binding_response));
    set("artifactBindingResponse", bool_text(false));
    set("postBindingAuthnRequest", bool_text(post_binding_response));
    set("postBindingLogout", bool_text(post_binding_logout));
    set("loginHint", bool_text(false));
    if let Some(format) = children(idp, METADATA_NS, "NameIDFormat").next() {
        set(
            "nameIDPolicyFormat",
            Some(java_trim(&text_content(&format)).to_owned()),
        );
    }
    let mut signing: Vec<String> = Vec::new();
    let mut encryption: Option<String> = None;
    let mut default_certificate: Option<String> = None;
    for key in children(idp, METADATA_NS, "KeyDescriptor") {
        // `DocumentUtil.getChildElement(keyInfo, "X509Certificate")`: the first descendant of that local name.
        let certificate = key
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
            .map(|n| java_trim(&text_content(&n)).to_owned())
            .ok_or("a KeyDescriptor without an X509Certificate")?;
        match attribute(&key, "use") {
            Some("signing") => {
                signing.push(certificate);
                set("validateSignature", bool_text(true));
            }
            Some("encryption") => encryption = Some(certificate),
            None => default_certificate = Some(certificate),
            Some(other) => return Err(format!("unknown key use {other}")),
        }
    }
    if let Some(default) = default_certificate {
        if signing.is_empty() {
            signing.push(default.clone());
            // Keycloak 26.8.0: the certificate of a descriptor without `use` is checked against as a signing one is.
            set("validateSignature", bool_text(true));
        }
        encryption.get_or_insert(default);
    }
    if !signing.is_empty() {
        // `addSigningCertificate`: comma separated.
        set("signingCertificate", Some(signing.join(",")));
    }
    if let Some(e) = encryption {
        set("encryptionPublicKey", Some(e));
    }
    let enabled = match attribute(&entity, "validUntil") {
        None => true,
        Some(v) => {
            parse_date_time(v).ok_or_else(|| format!("invalid validUntil {v}"))? > now_millis
        }
    };
    set("enabledFromMetadata", bool_text(enabled));
    let hidden = children(entity, METADATA_NS, "Extensions")
        .flat_map(|x| children(x, ATTRIBUTE_NS, "EntityAttributes").collect::<Vec<_>>())
        .flat_map(|a| children(a, ASSERTION_NS, "Attribute").collect::<Vec<_>>())
        .any(|a| {
            attribute(&a, "Name") == Some(MACEDIR_ENTITY_CATEGORY)
                && children(a, ASSERTION_NS, "AttributeValue")
                    .any(|v| java_trim(&text_content(&v)) == REFEDS_HIDE_FROM_DISCOVERY)
        });
    if hidden {
        set("hideOnLoginPage", bool_text(true));
    }
    let mut out = Vec::new();
    for key in ORDER {
        if let Some((_, Some(v))) = config.iter().find(|(k, _)| *k == key) {
            out.push((key.to_owned(), v.clone()));
        }
    }
    Ok(out)
}

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// A key the descriptor lists: its kid (the `KeyName`) and its certificate's DER.
pub struct DescriptorKey {
    pub kid: String,
    pub certificate: Vec<u8>,
    /// `EncryptionMethod` algorithms (encryption keys only).
    pub methods: &'static [&'static str],
}

/// What `SPMetadataDescriptor.buildSPDescriptor` builds for the broker (`SAMLIdentityProvider.export`).
pub struct SpDescriptor {
    pub entity_id: String,
    /// `IDGenerator.create("ID_")`.
    pub id: String,
    pub cache_seconds: Option<i64>,
    pub authn_requests_signed: bool,
    pub want_assertions_signed: bool,
    pub want_assertions_encrypted: bool,
    pub signing_keys: Vec<DescriptorKey>,
    pub encryption_keys: Vec<DescriptorKey>,
    pub single_logout: Vec<(&'static str, String)>,
    pub name_id_format: Option<String>,
    pub assertion_consumers: Vec<(&'static str, String)>,
    /// `AttributeConsumingService`, present when an attribute importer mapper updates the metadata.
    pub attribute_consuming: Option<AttributeConsumingService>,
}

/// The `AttributeConsumingServiceType` `SAMLIdentityProvider.export` adds (`isDefault="true"`, one `ServiceName`).
pub struct AttributeConsumingService {
    pub index: i32,
    pub name: String,
    pub lang: String,
    pub attributes: Vec<RequestedAttributeEntry>,
}

/// A `RequestedAttribute` (`isRequired` is null, so it is not written).
pub struct RequestedAttributeEntry {
    pub name: Option<String>,
    pub friendly_name: Option<String>,
    pub name_format: String,
}

/// How the metadata is signed (`SAMLMetadataUtil.signEntityDescriptorType`): the realm's active RS256 key.
pub struct Signer<'a> {
    /// `SignatureAlgorithm.getXmlSignatureMethod()` / `getXmlSignatureDigestMethod()`.
    pub method: &'static str,
    pub digest_method: &'static str,
    pub digest: &'a dyn Fn(&[u8]) -> Vec<u8>,
    pub sign: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
    pub key_name: Option<String>,
    pub certificate: Vec<u8>,
}

/// An element of the descriptor: (prefix, namespace) pairs it declares, its qualified name, attributes in the order
/// `SAMLMetadataWriter` writes them, children and text.
struct El {
    declares: Vec<(&'static str, &'static str)>,
    prefix: &'static str,
    ns: &'static str,
    name: &'static str,
    attrs: Vec<(&'static str, String)>,
    children: Vec<El>,
    text: Option<String>,
}

fn el(prefix: &'static str, name: &'static str) -> El {
    let ns = match prefix {
        "md" => METADATA_NS,
        "ds" | "dsig" => DSIG_NS,
        _ => "",
    };
    El {
        declares: Vec::new(),
        prefix,
        ns,
        name,
        attrs: Vec::new(),
        children: Vec::new(),
        text: None,
    }
}

impl El {
    fn attr(mut self, name: &'static str, value: impl Into<String>) -> El {
        self.attrs.push((name, value.into()));
        self
    }
    fn child(mut self, c: El) -> El {
        self.children.push(c);
        self
    }
    fn text(mut self, t: impl Into<String>) -> El {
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

fn key_info(prefix: &'static str, key_name: Option<&str>, certificate: &[u8]) -> El {
    let mut info = el(prefix, "KeyInfo");
    if let Some(name) = key_name {
        info = info.child(el(prefix, "KeyName").text(name));
    }
    info.child(
        el(prefix, "X509Data")
            .child(el(prefix, "X509Certificate").text(crate::crypto::b64(certificate))),
    )
}

/// `DatatypeFactory.newDuration(millis).toString()`: the fields of the epoch plus `millis` (Gregorian, GMT); a
/// negative duration is the sign before the fields of its magnitude.
fn duration(millis: i64) -> String {
    if millis < 0 {
        return format!("-{}", duration(millis.saturating_neg()));
    }
    let days = millis.div_euclid(86_400_000);
    let rest = millis.rem_euclid(86_400_000);
    // The civil date `days` after 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "P{}Y{}M{}DT{}H{}M{}.{:03}S",
        year - 1970,
        month - 1,
        day - 1,
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

impl SpDescriptor {
    fn tree(&self) -> El {
        let mut sp = el("md", "SPSSODescriptor")
            .attr("protocolSupportEnumeration", PROTOCOL_NS)
            .attr(
                "AuthnRequestsSigned",
                self.authn_requests_signed.to_string(),
            )
            .attr(
                "WantAssertionsSigned",
                self.want_assertions_signed.to_string(),
            );
        if self.authn_requests_signed {
            for k in &self.signing_keys {
                sp = sp.child(
                    el("md", "KeyDescriptor")
                        .attr("use", "signing")
                        .child(key_info("ds", Some(&k.kid), &k.certificate)),
                );
            }
        }
        if self.want_assertions_encrypted {
            for k in &self.encryption_keys {
                let mut d = el("md", "KeyDescriptor")
                    .attr("use", "encryption")
                    .child(key_info("ds", Some(&k.kid), &k.certificate));
                for m in k.methods {
                    d = d.child(el("md", "EncryptionMethod").attr("Algorithm", *m));
                }
                sp = sp.child(d);
            }
        }
        for (binding, location) in &self.single_logout {
            sp = sp.child(
                el("md", "SingleLogoutService")
                    .attr("Binding", *binding)
                    .attr("Location", location.clone()),
            );
        }
        sp = sp
            .child(el("md", "NameIDFormat").text(self.name_id_format.clone().unwrap_or_default()));
        for (i, (binding, location)) in self.assertion_consumers.iter().enumerate() {
            let mut acs = el("md", "AssertionConsumerService")
                .attr("Binding", *binding)
                .attr("Location", location.clone());
            if i == 0 {
                acs = acs.attr("isDefault", "true");
            }
            sp = sp.child(acs.attr("index", (i + 1).to_string()));
        }
        if let Some(service) = &self.attribute_consuming {
            let mut element = el("md", "AttributeConsumingService")
                .attr("isDefault", "true")
                .attr("index", service.index.to_string())
                .child(
                    el("md", "ServiceName")
                        .attr("xml:lang", service.lang.clone())
                        .text(service.name.clone()),
                );
            for a in &service.attributes {
                let mut requested = el("md", "RequestedAttribute");
                if let Some(name) = &a.name {
                    requested = requested.attr("Name", name.clone());
                }
                if let Some(friendly) = &a.friendly_name {
                    requested = requested.attr("FriendlyName", friendly.clone());
                }
                element = element.child(requested.attr("NameFormat", a.name_format.clone()));
            }
            sp = sp.child(element);
        }
        let mut root = el("md", "EntityDescriptor").attr("entityID", self.entity_id.clone());
        root.declares = vec![
            ("", METADATA_NS),
            ("md", METADATA_NS),
            ("saml", ASSERTION_NS),
            ("ds", DSIG_NS),
        ];
        if let Some(seconds) = self.cache_seconds.filter(|s| *s > 0) {
            root = root.attr("cacheDuration", duration(seconds * 1000));
        }
        root.attr("ID", self.id.clone()).child(sp)
    }

    /// `SAMLMetadataUtil.writeEntityDescriptorType`: the StAX writer's text.
    pub fn write(&self) -> String {
        let mut out = String::new();
        write_stax(&self.tree(), &mut out);
        out
    }

    /// `signEntityDescriptorType` ([`sign_root`]). `None` when the key cannot sign.
    pub fn write_signed(&self, signer: &Signer) -> Option<String> {
        sign_root(self.tree(), &self.id, signer)
    }
}

/// `SAMLMetadataUtil.signEntityDescriptorType` of a root carrying `ID="{id}"`: the document re-read as a DOM, an
/// enveloped exclusive-C14N signature of the root inserted as its first child, then serialized again by the DOM
/// transformer. `None` when the key cannot sign.
fn sign_root(root: El, id: &str, signer: &Signer) -> Option<String> {
    let mut digest_input = String::new();
    c14n(&root, &[], &mut digest_input);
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
    let mut signature = el("dsig", "Signature")
        .child(signed_info)
        .child(el("dsig", "SignatureValue").text(value))
        .child(key_info(
            "dsig",
            signer.key_name.as_deref(),
            &signer.certificate,
        ));
    signature.declares = vec![("dsig", DSIG_NS)];
    let mut root = root;
    root.children.insert(0, signature);
    let mut out = String::new();
    write_dom(&root, &mut out);
    Some(out)
}

fn declaration(prefix: &str, ns: &str) -> String {
    if prefix.is_empty() {
        format!(" xmlns=\"{}\"", escape_attr(ns))
    } else {
        format!(" xmlns:{prefix}=\"{}\"", escape_attr(ns))
    }
}

/// The StAX writer: declarations as written, attributes in order, empty elements with an end tag.
fn write_stax(e: &El, out: &mut String) {
    out.push('<');
    out.push_str(&e.qname());
    for (prefix, ns) in &e.declares {
        out.push_str(&declaration(prefix, ns));
    }
    for (name, value) in &e.attrs {
        out.push_str(&format!(" {name}=\"{}\"", escape_attr(value)));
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

/// The DOM transformer: the element's own prefix declared first, the other declarations and then the attributes by
/// name (Xerces keeps attributes sorted), empty elements self-closed.
fn write_dom(e: &El, out: &mut String) {
    out.push('<');
    out.push_str(&e.qname());
    let mut declares: Vec<&(&str, &str)> = e.declares.iter().collect();
    declares.sort_by_key(|(p, _)| {
        (
            *p != e.prefix,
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
    let mut attrs: Vec<&(&str, String)> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| a.0.cmp(b.0));
    for (name, value) in attrs {
        out.push_str(&format!(
            " {name}=\"{}\"",
            escape_attr(value).replace('>', "&gt;")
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
        write_dom(c, out);
    }
    out.push_str(&format!("</{}>", e.qname()));
}

/// Exclusive XML canonicalization (without comments, no inclusive prefixes) of an element of this tree:
/// `rendered` holds the (prefix, namespace) pairs output ancestors already declared.
fn c14n(e: &El, rendered: &[(&'static str, &'static str)], out: &mut String) {
    let mut mine: Vec<(&'static str, &'static str)> = Vec::new();
    // Visibly utilized: only the element's own prefix (no attribute here has a prefix).
    if !rendered.iter().any(|(p, n)| *p == e.prefix && *n == e.ns)
        && !(e.prefix.is_empty() && e.ns.is_empty())
    {
        mine.push((e.prefix, e.ns));
    }
    out.push('<');
    out.push_str(&e.qname());
    for (prefix, ns) in &mine {
        out.push_str(&declaration(prefix, ns));
    }
    let mut attrs: Vec<&(&str, String)> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| a.0.cmp(b.0));
    for (name, value) in attrs {
        let v = value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('"', "&quot;")
            .replace('\t', "&#x9;")
            .replace('\n', "&#xA;")
            .replace('\r', "&#xD;");
        out.push_str(&format!(" {name}=\"{v}\""));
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

/// `X509Certificate.getSubjectDN().getName()` of a certificate: its subject's RDNs, last first, joined by ", ".
pub fn subject_dn(certificate: &[u8]) -> Option<String> {
    use crate::crypto::der::Reader;
    let cert = Reader::new(certificate).sequence()?;
    let tbs = Reader::new(cert).sequence()?;
    let mut fields = Reader::new(tbs);
    // `[0] version` (absent in a v1 certificate), then the serial number.
    if fields.read()?.0 == 0xa0 {
        fields.read()?;
    }
    fields.read()?; // signature algorithm
    fields.read()?; // issuer
    fields.read()?; // validity
    let (_, _, subject) = fields.read()?;
    let mut rdns = Vec::new();
    let mut sets = Reader::new(subject);
    while let Some((_, _, set)) = sets.read() {
        let mut atvs = Reader::new(set);
        let mut parts = Vec::new();
        while let Some((_, _, atv)) = atvs.read() {
            let mut r = Reader::new(atv);
            let (_, _, oid) = r.read()?;
            let (_, _, value) = r.read()?;
            let name = match oid {
                [0x55, 0x04, 0x03] => "CN".to_owned(),
                [0x55, 0x04, 0x06] => "C".to_owned(),
                [0x55, 0x04, 0x07] => "L".to_owned(),
                [0x55, 0x04, 0x08] => "ST".to_owned(),
                [0x55, 0x04, 0x0a] => "O".to_owned(),
                [0x55, 0x04, 0x0b] => "OU".to_owned(),
                [0x55, 0x04, 0x09] => "STREET".to_owned(),
                _ => return None,
            };
            let value = String::from_utf8_lossy(value).into_owned();
            let quoted = value.contains([',', '+', '=', '"', '\\', '<', '>', '#', ';'])
                || value.trim() != value;
            parts.push(if quoted {
                format!("{name}=\"{}\"", value.replace('"', "\\\""))
            } else {
                format!("{name}={value}")
            });
        }
        rdns.push(parts.join(" + "));
    }
    rdns.reverse();
    Some(rdns.join(", "))
}

/// An `xs:dateTime` (`[-]YYYY-MM-DDThh:mm:ss[.fff][Z|(+|-)hh:mm]`; no zone is UTC) as epoch milliseconds, up to the last
/// one a `java.util.Date` has.
fn parse_date_time(v: &str) -> Option<i64> {
    let (date, time) = v.split_once('T')?;
    let mut d = date.splitn(3, '-');
    let (year, month, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let (clock, offset_minutes) = if let Some(c) = time.strip_suffix('Z') {
        (c, 0)
    } else if let Some(i) = time.rfind(['+', '-']).filter(|i| *i >= 8) {
        let (c, z) = time.split_at(i);
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let (h, m) = z[1..].split_once(':')?;
        (
            c,
            sign * (i64::from(h.parse::<u32>().ok()?) * 60 + i64::from(m.parse::<u32>().ok()?)),
        )
    } else {
        (time, 0)
    };
    let mut t = clock.splitn(3, ':');
    let (h, m): (i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?);
    let s = t.next()?;
    let (sec, frac) = s.split_once('.').unwrap_or((s, ""));
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sec: i64 = sec.parse().ok()?;
    let millis: i64 = format!("{frac:0<3}").get(..3)?.parse().ok()?;
    if !(0..=292_278_994).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=24).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    ((days * 24 + h) * 60 + m - offset_minutes)
        .checked_mul(60_000)?
        .checked_add(sec * 1000 + millis)
}

/// `buildKeyInfoElement(null, pem)` as the client installation builds it: no `KeyName`, the stored certificate text
/// as is (an absent certificate leaves the element empty).
fn client_key_descriptor(usage: &'static str, certificate: Option<&str>) -> El {
    let mut cert = el("ds", "X509Certificate");
    cert.text = certificate.map(str::to_owned);
    el("md", "KeyDescriptor")
        .attr("use", usage)
        .child(el("ds", "KeyInfo").child(el("ds", "X509Data").child(cert)))
}

/// What `SamlSPDescriptorClientInstallation.getSPDescriptorForClient` builds for a client: one assertion consumer and
/// one logout endpoint, the client's own certificates.
pub struct ClientSpDescriptor {
    pub entity_id: String,
    /// `IDGenerator.create("ID_")`.
    pub id: String,
    pub authn_requests_signed: bool,
    pub want_assertions_signed: bool,
    pub want_assertions_encrypted: bool,
    pub signing_certificate: Option<String>,
    pub encryption_certificate: Option<String>,
    /// (binding, location).
    pub logout: (&'static str, String),
    pub name_id_format: String,
    pub assertion_consumer: (&'static str, String),
}

impl ClientSpDescriptor {
    /// `SAMLMetadataWriter.writeEntityDescriptor`: the StAX writer's text.
    pub fn write(&self) -> String {
        let mut sp = el("md", "SPSSODescriptor")
            .attr("protocolSupportEnumeration", PROTOCOL_NS)
            .attr(
                "AuthnRequestsSigned",
                self.authn_requests_signed.to_string(),
            )
            .attr(
                "WantAssertionsSigned",
                self.want_assertions_signed.to_string(),
            );
        if self.authn_requests_signed {
            sp = sp.child(client_key_descriptor(
                "signing",
                self.signing_certificate.as_deref(),
            ));
        }
        if self.want_assertions_encrypted {
            sp = sp.child(client_key_descriptor(
                "encryption",
                self.encryption_certificate.as_deref(),
            ));
        }
        sp = sp
            .child(
                el("md", "SingleLogoutService")
                    .attr("Binding", self.logout.0)
                    .attr("Location", self.logout.1.clone()),
            )
            .child(el("md", "NameIDFormat").text(self.name_id_format.clone()))
            .child(
                el("md", "AssertionConsumerService")
                    .attr("Binding", self.assertion_consumer.0)
                    .attr("Location", self.assertion_consumer.1.clone())
                    .attr("isDefault", "true")
                    .attr("index", "1"),
            );
        let mut root = el("md", "EntityDescriptor")
            .attr("entityID", self.entity_id.clone())
            .attr("ID", self.id.clone());
        root.declares = vec![
            ("", METADATA_NS),
            ("md", METADATA_NS),
            ("saml", ASSERTION_NS),
            ("ds", DSIG_NS),
        ];
        let root = root.child(sp);
        let mut out = String::new();
        write_stax(&root, &mut out);
        out
    }
}

/// What `IDPMetadataDescriptor.getIDPDescriptor` builds for a realm (`SamlService.getIDPMetadataDescriptor`),
/// unsigned: every SAML endpoint at the realm's protocol URL, the realm's RS256 signing keys.
pub struct IdpDescriptor {
    /// The realm's URL.
    pub entity_id: String,
    /// The realm's `saml.descriptor.cache.seconds`.
    pub cache_seconds: Option<i64>,
    /// `{realm URL}/protocol/saml`.
    pub protocol_url: String,
    /// (kid, certificate DER), active before passive, by provider priority.
    pub signing_keys: Vec<(String, Vec<u8>)>,
}

impl IdpDescriptor {
    fn tree(&self) -> El {
        let url = &self.protocol_url;
        let mut idp = el("md", "IDPSSODescriptor")
            .attr("WantAuthnRequestsSigned", "true")
            .attr("protocolSupportEnumeration", PROTOCOL_NS);
        for (kid, certificate) in &self.signing_keys {
            idp = idp.child(
                el("md", "KeyDescriptor")
                    .attr("use", "signing")
                    .child(key_info("ds", Some(kid), certificate)),
            );
        }
        idp = idp.child(
            el("md", "ArtifactResolutionService")
                .attr("Binding", SOAP_BINDING)
                .attr("Location", format!("{url}/resolve"))
                .attr("index", "0"),
        );
        for binding in [
            HTTP_POST_BINDING,
            HTTP_REDIRECT_BINDING,
            HTTP_ARTIFACT_BINDING,
            SOAP_BINDING,
        ] {
            idp = idp.child(
                el("md", "SingleLogoutService")
                    .attr("Binding", binding)
                    .attr("Location", url.clone()),
            );
        }
        for format in [
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        ] {
            idp = idp.child(el("md", "NameIDFormat").text(format));
        }
        for binding in [
            HTTP_POST_BINDING,
            HTTP_REDIRECT_BINDING,
            SOAP_BINDING,
            HTTP_ARTIFACT_BINDING,
        ] {
            idp = idp.child(
                el("md", "SingleSignOnService")
                    .attr("Binding", binding)
                    .attr("Location", url.clone()),
            );
        }
        let mut root = el("md", "EntityDescriptor").attr("entityID", self.entity_id.clone());
        root.declares = vec![
            ("", METADATA_NS),
            ("md", METADATA_NS),
            ("saml", ASSERTION_NS),
            ("ds", DSIG_NS),
        ];
        if let Some(seconds) = self.cache_seconds {
            root = root.attr("cacheDuration", duration(seconds.saturating_mul(1000)));
        }
        root.child(idp)
    }

    /// `SAMLMetadataUtil.writeEntityDescriptorType`.
    pub fn write(&self) -> String {
        let mut out = String::new();
        write_stax(&self.tree(), &mut out);
        out
    }

    /// `SAMLMetadataUtil.signEntityDescriptorType`: the root gets `ID="{id}"` (`IDGenerator.create("ID_")`), then
    /// [`sign_root`]. `None` when the key cannot sign.
    pub fn write_signed(&self, id: &str, signer: &Signer) -> Option<String> {
        sign_root(self.tree().attr("ID", id), id, signer)
    }
}

/// `org.keycloak.saml.SignatureAlgorithm`, by its enum name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    RsaSha1,
    DsaSha1,
    RsaSha256,
    RsaSha256Mgf1,
    RsaSha512,
    RsaSha512Mgf1,
}

impl SignatureAlgorithm {
    /// `Enum.valueOf`: `None` for any other name.
    pub fn from_name(name: &str) -> Option<SignatureAlgorithm> {
        Some(match name {
            "RSA_SHA1" => SignatureAlgorithm::RsaSha1,
            "DSA_SHA1" => SignatureAlgorithm::DsaSha1,
            "RSA_SHA256" => SignatureAlgorithm::RsaSha256,
            "RSA_SHA256_MGF1" => SignatureAlgorithm::RsaSha256Mgf1,
            "RSA_SHA512" => SignatureAlgorithm::RsaSha512,
            "RSA_SHA512_MGF1" => SignatureAlgorithm::RsaSha512Mgf1,
            _ => return None,
        })
    }

    /// `getXmlSignatureMethod()`.
    pub fn xml_signature_method(self) -> &'static str {
        match self {
            SignatureAlgorithm::RsaSha1 => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            SignatureAlgorithm::DsaSha1 => "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
            SignatureAlgorithm::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            SignatureAlgorithm::RsaSha256Mgf1 => {
                "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
            }
            SignatureAlgorithm::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            SignatureAlgorithm::RsaSha512Mgf1 => {
                "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1"
            }
        }
    }

    /// `getXmlSignatureDigestMethod()`.
    pub fn xml_digest_method(self) -> &'static str {
        match self {
            SignatureAlgorithm::RsaSha1 | SignatureAlgorithm::DsaSha1 => {
                "http://www.w3.org/2000/09/xmldsig#sha1"
            }
            SignatureAlgorithm::RsaSha256 | SignatureAlgorithm::RsaSha256Mgf1 => {
                "http://www.w3.org/2001/04/xmlenc#sha256"
            }
            SignatureAlgorithm::RsaSha512 | SignatureAlgorithm::RsaSha512Mgf1 => {
                "http://www.w3.org/2001/04/xmlenc#sha512"
            }
        }
    }

    /// The digest of the signature's reference.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            SignatureAlgorithm::RsaSha1 | SignatureAlgorithm::DsaSha1 => crate::crypto::sha1(data),
            SignatureAlgorithm::RsaSha256 | SignatureAlgorithm::RsaSha256Mgf1 => {
                crate::crypto::sha256(data)
            }
            SignatureAlgorithm::RsaSha512 | SignatureAlgorithm::RsaSha512Mgf1 => {
                sha2::Sha512::digest(data).to_vec()
            }
        }
    }

    /// The signature value with an RSA key (`SHA*withRSA`, or `SHA*withRSAandMGF1`: RSASSA-PSS, MGF1 with the same
    /// hash, salt as long as the hash). `None` for `DSA_SHA1`, which an RSA key cannot sign.
    pub fn sign_rsa(self, key: &crate::crypto::RsaKey, data: &[u8]) -> Option<Vec<u8>> {
        match self {
            SignatureAlgorithm::RsaSha1 => key.sign_sha1(data),
            SignatureAlgorithm::DsaSha1 => None,
            SignatureAlgorithm::RsaSha256 => key.sign_jws("RS256", data),
            SignatureAlgorithm::RsaSha256Mgf1 => key.sign_jws("PS256", data),
            SignatureAlgorithm::RsaSha512 => key.sign_jws("RS512", data),
            SignatureAlgorithm::RsaSha512Mgf1 => key.sign_jws("PS512", data),
        }
    }
}

/// `SamlService.getIDPMetadataDescriptor` as its callers see it: [`realm_idp_descriptor`], or an empty descriptor
/// after logging `Cannot generate IdP metadata` when building it throws.
pub fn idp_metadata_descriptor(
    realm: &crate::realm::Realm,
    base: &crate::hostname::Base,
) -> String {
    realm_idp_descriptor(realm, base).unwrap_or_else(|e| {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: "org.keycloak.protocol.saml.SamlService",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: &format!("Cannot generate IdP metadata: {e}"),
        });
        String::new()
    })
}

/// `SamlService.getIDPMetadataDescriptor`: the realm's IdP descriptor at `base` (the request's frontend base URI),
/// signed when the realm's `saml.signature.algorithm` names a `SignatureAlgorithm`. `Err` is the exception the method
/// logs (`Cannot generate IdP metadata`) before answering an empty descriptor.
pub fn realm_idp_descriptor(
    realm: &crate::realm::Realm,
    base: &crate::hostname::Base,
) -> Result<String, String> {
    use crate::realm::{Key, KeyStatus, Material};
    // `SamlService.compareKeys`: active before passive, then by provider priority, highest first (a stable sort).
    let mut keys: Vec<&Key> = realm
        .keys
        .iter()
        .filter(|k| {
            k.status() != KeyStatus::Disabled && k.key_use == "SIG" && k.algorithm == "RS256"
        })
        .collect();
    keys.sort_by(|a, b| {
        let passive = |k: &Key| k.status() == KeyStatus::Passive;
        passive(a)
            .cmp(&passive(b))
            .then(b.priority.cmp(&a.priority))
    });
    let algorithm = realm
        .attribute("saml.signature.algorithm")
        .and_then(SignatureAlgorithm::from_name);
    // `getAttribute(name, (Long) null)`: empty is absent, anything else `Long.valueOf`.
    let cache_seconds = match realm.attribute("saml.descriptor.cache.seconds") {
        None | Some("") => None,
        Some(v) => Some(java_long(v).ok_or_else(|| {
            format!("java.lang.NumberFormatException: For input string: \"{v}\"")
        })?),
    };
    let realm_path = format!("/realms/{}", crate::realm::http::path_segment(&realm.name));
    let descriptor = IdpDescriptor {
        protocol_url: base.join(&format!("{realm_path}/protocol/saml")),
        entity_id: base.join(&realm_path),
        cache_seconds,
        signing_keys: keys
            .iter()
            .filter_map(|k| Some((k.kid.clone(), k.certificate()?.der.clone())))
            .collect(),
    };
    let first = keys.first();
    let signing = first.and_then(|k| match &k.material {
        Material::Rsa {
            key,
            certificate: Some(certificate),
        } => Some((k.kid.clone(), key, certificate)),
        _ => None,
    });
    let (Some(algorithm), Some((kid, key, certificate))) = (algorithm, signing) else {
        return Ok(descriptor.write());
    };
    let digest = |data: &[u8]| algorithm.digest(data);
    let sign = |data: &[u8]| algorithm.sign_rsa(key, data);
    let signer = Signer {
        method: algorithm.xml_signature_method(),
        digest_method: algorithm.xml_digest_method(),
        digest: &digest,
        sign: &sign,
        key_name: Some(kid.clone()),
        certificate: certificate.der.clone(),
    };
    descriptor
        .write_signed(&format!("ID_{}", crate::crypto::uuid_v4()), &signer)
        .ok_or_else(|| {
            format!("org.keycloak.saml.common.exceptions.ProcessingException: Cannot sign IDP metadata with key {kid}")
        })
}

/// `Long.valueOf`: an optional sign and decimal digits within the `long` range.
fn java_long(v: &str) -> Option<i64> {
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

// ---------------------------------------------------------------------------------------------------------------
// A service provider's metadata as the client description converter reads it
// ---------------------------------------------------------------------------------------------------------------

/// An `IndexedEndpointType` (`AssertionConsumerService`, `ArtifactResolutionService`).
pub struct IndexedEndpoint {
    pub binding: String,
    pub location: String,
    pub index: i32,
    pub is_default: Option<bool>,
}

/// A `RequestedAttribute` of an `AttributeConsumingService`.
pub struct RequestedAttribute {
    pub name: String,
    pub friendly_name: Option<String>,
    pub name_format: Option<String>,
}

/// A `KeyDescriptor`: its `use` and the DER of its certificate, if its `KeyInfo` holds one.
pub struct SpKey {
    pub usage: Option<&'static str>,
    pub certificate: Option<Vec<u8>>,
}

/// The parts of an entity's first `SPSSODescriptor` that `EntityDescriptorDescriptionConverter` reads, in document
/// order (`SingleLogoutService` holds the `ManageNameIDService` endpoints too, as `SAMLSSODescriptorTypeParser` adds
/// them there).
pub struct SpDescription {
    pub entity_id: String,
    pub want_assertions_signed: bool,
    pub single_logout: Vec<(String, String)>,
    pub assertion_consumers: Vec<IndexedEndpoint>,
    pub artifact_resolution: Vec<IndexedEndpoint>,
    pub name_id_formats: Vec<String>,
    /// `Extensions/UIInfo`: `None` without one.
    pub ui_info: Option<UiInfo>,
    pub requested_attributes: Vec<RequestedAttribute>,
    pub keys: Vec<SpKey>,
}

/// `mdui:UIInfo`: the `Logo` values and the `PrivacyStatementURL`s with their `xml:lang`.
pub struct UiInfo {
    pub logos: Vec<String>,
    pub privacy_statements: Vec<(Option<String>, String)>,
}

/// Why `loadEntityDescriptors` refuses a document.
#[derive(Debug, PartialEq, Eq)]
pub enum SpDescriptionError {
    /// A `ParsingException` (or a certificate the key descriptor cannot give): `BadRequestException(e)`.
    Parse(String),
    /// A `BadRequestException` with a message.
    Refused(&'static str),
    /// A runtime exception after parsing (a `ClassCastException` on a document that is not metadata, a certificate
    /// node without a value): 500. The text is the exception as `KeycloakErrorHandler` logs it after
    /// `Uncaught server error: `.
    Server(String),
    /// A SAML 1.1 message whose hand-written upstream parser has a loop that never advances on this input (text
    /// directly in a `SubjectConfirmation` or a query, an unknown child of a `KeyInfo`, an `AuthorityBinding`). On the
    /// oracle the request never returns: the worker spins, the JVM heap grows without bound, and after a few minutes
    /// the whole process dies of `OutOfMemoryError` (probed: ~130 s for four concurrent hangs, ~230 s for
    /// one). The only wire-visible behaviour before that crash is the connection held open with no byte ever sent; the
    /// CPU burn, the memory leak and the eventual server-wide crash are the resource pathology keyclaw is allowed
    /// to improve on (user decision 2026-10-06), so keyclaw parks the request instead.
    Stalled,
}

/// `EntityDescriptorDescriptionConverter.loadEntityDescriptors` up to the client representation: the document parsed
/// by `SAMLParser` (every metadata element validated as upstream's parsers do, `sp_parser`), exactly one entity
/// descriptor, its first `SPSSODescriptor`, that descriptor's certificates.
pub fn parse_sp_description(descriptor: &str) -> Result<SpDescription, SpDescriptionError> {
    sp_parser::parse(descriptor)
}

/// `SamlClient.samlNameIDFormatToClientAttribute`.
fn sp_name_id_format_attribute(format: &str) -> Option<&'static str> {
    match format {
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" => Some("email"),
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" => Some("persistent"),
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" => Some("transient"),
        "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" => Some("username"),
        _ => None,
    }
}

/// `getSAMLNameFormat`: the `AttributeStatementHelper` name of an attribute name format.
fn sp_attribute_name_format(format: &str) -> Option<&'static str> {
    match format {
        "urn:oasis:names:tc:SAML:2.0:attrname-format:uri" => Some("URI Reference"),
        "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" => Some("Basic"),
        "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified" => Some("Unspecified"),
        _ => None,
    }
}

/// The default artifact resolution service, else the one with the lowest index (the first of equals).
fn sp_artifact_resolution_service(endpoints: &[IndexedEndpoint]) -> Option<&IndexedEndpoint> {
    let mut first: Option<&IndexedEndpoint> = None;
    for e in endpoints {
        if e.is_default == Some(true) {
            return Some(e);
        }
        if first.is_none_or(|f| e.index < f.index) {
            first = Some(e);
        }
    }
    first
}

/// `EntityDescriptorDescriptionConverter.loadEntityDescriptors` after the parse: the `ClientRepresentation` an SP
/// descriptor describes, as the `saml2-entity-descriptor` client registration provider binds it (`clientId`,
/// `redirectUris`, `protocol`, `attributes`, `fullScopeAllowed`, `protocolMappers`). Its attributes are a `HashMap`
/// upstream (order not contract); a `null` value (a key descriptor without a certificate) stays `null`.
///
/// The admin `client-description-converter` writes the same representation.
pub fn sp_client_representation(sp: &SpDescription) -> serde_json::Value {
    use serde_json::{Map, Value, json};
    let mut attributes = Map::new();
    let mut put = |k: &str, v: Option<String>| {
        attributes.insert(k.to_owned(), v.map_or(Value::Null, Value::String));
    };
    put("saml.server.signature", Some("true".into()));
    put("saml.server.signature.keyinfo.ext", Some("false".into()));
    put("saml.signature.algorithm", Some("RSA_SHA256".into()));
    put("saml.authnstatement", Some("true".into()));
    if sp.want_assertions_signed {
        put("saml.assertion.signature", Some("true".into()));
    }
    // `getLogoutLocation`: the first endpoint of the binding.
    for (binding, attribute) in [
        (HTTP_POST_BINDING, "saml_single_logout_service_url_post"),
        (
            HTTP_REDIRECT_BINDING,
            "saml_single_logout_service_url_redirect",
        ),
        (SOAP_BINDING, "saml_single_logout_service_url_soap"),
    ] {
        if let Some((_, location)) = sp.single_logout.iter().find(|(b, _)| b == binding) {
            put(attribute, Some(location.clone()));
        }
    }
    // `getServiceURL`: the first assertion consumer of the binding.
    let mut redirect_uris = Vec::new();
    for (binding, attribute) in [
        (HTTP_POST_BINDING, Some("saml_assertion_consumer_url_post")),
        (
            HTTP_REDIRECT_BINDING,
            Some("saml_assertion_consumer_url_redirect"),
        ),
        (SOAP_BINDING, None),
        (PAOS_BINDING, None),
        (HTTP_ARTIFACT_BINDING, Some("saml_artifact_binding_url")),
    ] {
        if let Some(e) = sp.assertion_consumers.iter().find(|e| e.binding == binding) {
            if let Some(attribute) = attribute {
                put(attribute, Some(e.location.clone()));
            }
            redirect_uris.push(Value::String(e.location.clone()));
        }
    }
    if let Some(e) = sp_artifact_resolution_service(&sp.artifact_resolution) {
        put(
            "saml_artifact_resolution_service_url",
            Some(e.location.clone()),
        );
    }
    if let Some(attribute) = sp
        .name_id_formats
        .iter()
        .find_map(|f| sp_name_id_format_attribute(f))
    {
        put("saml_name_id_format", Some(attribute.into()));
    }
    if let Some(ui) = &sp.ui_info {
        if let Some(logo) = ui.logos.first() {
            put("logoUri", Some(logo.clone()));
        }
        if let Some(first) = ui.privacy_statements.first() {
            let chosen = ui
                .privacy_statements
                .iter()
                .find(|(lang, _)| lang.as_deref() == Some("en"))
                .unwrap_or(first);
            put("policyUri", Some(chosen.1.clone()));
        }
    }
    for key in &sp.keys {
        // `KeycloakModelUtils.getPemFromCertificate`: the DER in base64, no line breaks.
        let pem = key.certificate.as_deref().map(crate::crypto::b64);
        match key.usage {
            Some("signing") => {
                put("saml.client.signature", Some("true".into()));
                put("saml.signing.certificate", pem);
            }
            Some("encryption") => {
                put("saml.encrypt", Some("true".into()));
                put("saml.encryption.certificate", pem);
            }
            _ => {}
        }
    }
    let mappers: Vec<Value> = sp
        .requested_attributes
        .iter()
        .map(|a| {
            let mut config = Map::new();
            config.insert("attribute.name".into(), json!(a.name));
            if let Some(f) = &a.friendly_name {
                config.insert("friendly.name".into(), json!(f));
            }
            if let Some(f) = &a.name_format {
                // A format `getSAMLNameFormat` does not know is put as null.
                config.insert(
                    "attribute.nameformat".into(),
                    json!(sp_attribute_name_format(f)),
                );
            }
            json!({
                "name": a.name,
                "protocol": "saml",
                "protocolMapper": "saml-user-attribute-mapper",
                "config": config,
            })
        })
        .collect();
    json!({
        "clientId": sp.entity_id,
        "redirectUris": redirect_uris,
        "protocol": "saml",
        "attributes": attributes,
        "fullScopeAllowed": true,
        "protocolMappers": mappers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPSTREAM: &str =
        "upstream/keycloak/tests/base/src/test/resources/org/keycloak/tests/admin/identityprovider";

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/{UPSTREAM}/{name}", env!("CARGO_MANIFEST_DIR")))
            .unwrap()
    }

    fn keys(config: &[(String, String)]) -> Vec<&str> {
        config.iter().map(|(k, _)| k.as_str()).collect()
    }

    fn get<'a>(config: &'a [(String, String)], key: &str) -> Option<&'a str> {
        config
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The oracle's answers for upstream's metadata files (2026-10-05).
    #[test]
    fn upstream_metadata_reads_as_the_oracle_answers() {
        let now = 1_790_000_000_000;
        for (file, post, enabled, certificates) in [
            ("saml-idp-metadata.xml", true, true, 1),
            ("saml-idp-metadata_utf8_bom.xml", true, true, 1),
            ("saml-idp-metadata-different-bindings.xml", false, true, 1),
            ("saml-idp-metadata-disabled.xml", true, false, 1),
            ("saml-idp-metadata-encryption-methods.xml", true, true, 1),
            ("saml-idp-metadata-two-signing-certs.xml", true, true, 2),
        ] {
            let c = parse_idp_config(&fixture(file), now).unwrap();
            assert_eq!(
                keys(&c),
                [
                    "validateSignature",
                    "hideOnLoginPage",
                    "signingCertificate",
                    "postBindingLogout",
                    "singleLogoutServiceUrl",
                    "postBindingResponse",
                    "nameIDPolicyFormat",
                    "idpEntityId",
                    "loginHint",
                    "enabledFromMetadata",
                    "postBindingAuthnRequest",
                    "singleSignOnServiceUrl",
                    "wantAuthnRequestsSigned",
                    "artifactResolutionServiceUrl",
                    "addExtensionsElementWithKeyInfo",
                    "artifactBindingResponse"
                ],
                "{file}"
            );
            assert_eq!(
                get(&c, "postBindingResponse"),
                Some(post.to_string().as_str()),
                "{file}"
            );
            assert_eq!(
                get(&c, "enabledFromMetadata"),
                Some(enabled.to_string().as_str()),
                "{file}"
            );
            let certs = get(&c, "signingCertificate").unwrap();
            assert_eq!(certs.split(',').count(), certificates, "{file}");
            assert!(certs.starts_with("MIICmzCCAYMCBgFUYnC0"), "{file}");
            assert_eq!(certs.split(',').next().unwrap().len(), 896, "{file}");
            assert_eq!(
                get(&c, "idpEntityId"),
                Some("http://localhost:8080/auth/realms/master")
            );
            assert_eq!(
                get(&c, "artifactResolutionServiceUrl"),
                Some("http://localhost:8080/auth/realms/master/protocol/saml/resolve")
            );
            assert_eq!(
                get(&c, "nameIDPolicyFormat"),
                Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
            );
        }
    }

    #[test]
    fn default_and_encryption_keys_and_bindings() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="e"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>ENC</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>DEF</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/slo-r"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/r"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp/p"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/r2"/></md:IDPSSODescriptor></md:EntityDescriptor>"#;
        let c = parse_idp_config(xml, 0).unwrap();
        let text: Vec<String> = c.iter().map(|(k, v)| format!("{k}={v}")).collect();
        // The oracle's answer, in its order, but for `validateSignature` (Keycloak 26.8.0).
        assert_eq!(
            text,
            [
                "validateSignature=true",
                "signingCertificate=DEF",
                "postBindingLogout=false",
                "singleLogoutServiceUrl=https://idp/slo-r",
                "postBindingResponse=true",
                "idpEntityId=e",
                "loginHint=false",
                "enabledFromMetadata=true",
                "postBindingAuthnRequest=true",
                "singleSignOnServiceUrl=https://idp/p",
                "wantAuthnRequestsSigned=false",
                "addExtensionsElementWithKeyInfo=false",
                "encryptionPublicKey=ENC",
                "artifactBindingResponse=false"
            ]
        );
        let sp = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="e"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"#;
        assert_eq!(parse_idp_config(sp, 0), Ok(Vec::new()));
        assert!(parse_idp_config("not xml", 0).is_err());
    }

    /// The oracle's signed export of a SAML broker `sig` in realm `t` (`signSpMetadata`, `wantAuthnRequestsSigned`;
    /// 2026-10-05): the same document, the same digest, and its signature verifies over this SignedInfo.
    const ORACLE_SIGNED: &str = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_50e49b40-3db8-407e-b210-be9e79a1b446" entityID="http://127.0.0.1:34229/realms/t"><dsig:Signature xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><dsig:SignedInfo><dsig:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><dsig:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><dsig:Reference URI="#ID_50e49b40-3db8-407e-b210-be9e79a1b446"><dsig:Transforms><dsig:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><dsig:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></dsig:Transforms><dsig:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><dsig:DigestValue>lmAxOGMDiGzRbX8ir/rS4KjjxI6qtu0cTZsTu2ulVPg=</dsig:DigestValue></dsig:Reference></dsig:SignedInfo><dsig:SignatureValue>KumFNPi+Ss2FNBZbcMhMaoGoPf9a1RvSaQHUd/ITFDih4ni4HubKR/iPyM8Jr0iH2AWUp8EVq+noAKvliVWrnerj2rZH1jbFoXRQ4f+rfluuOSp7ES2fqVA1MhSlCWCCatIKOJGYEAquKBGA+kDQR6HHU1hf5nrKjh2bMexsSSFhDRE8wuKPKU5VBg0th7l0GLsOdlT8nfnh+Vkab5A3YyZ2KJNLjBTRxC09hNqhITO8drLeSbg3HBt+hYCwwk29Y9OySzQm27XKa0imq+wrHrPNSrmPOE6gtsIhi1W5nMDl/MpjZXtTiyN++ZXvfMQBjRYKT+zJV2CAelUAU/a4Jw==</dsig:SignatureValue><dsig:KeyInfo><dsig:X509Data><dsig:X509Certificate>MIICkTCCAXkCBgGhCkoXpjANBgkqhkiG9w0BAQsFADAMMQowCAYDVQQDDAF0MB4XDTI2MTAwNTA0MTgxMFoXDTM2MTAwNTA0MTk1MFowDDEKMAgGA1UEAwwBdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIK0dvLi8IQMDTxUYlTu5xBURiIn9FXStv5CTwEQMZAW/slj47FMw9l2Dbf5h58ASVneeYrR39513eya3b6z1ajpWmnvHLzNYcCpxytXkv6zxVQ0lIlHZZfOiSXR4mpXh86iUOoxvUXAg8H/4Clmn0x5oxd5pXXGN1T889MW1UkLKo+zqb7kBYYE18dKlHAwo2aYhrPXYcEzcFAVkA7oCvI+lm+h08htP10YlqvCh1Gr/L9/l6DQg1iFVmGUta3lf6Kp+VrV5M3nUQbEeO4eJ30dpBDN61ELi1Mr84gH69J1jPyyXg8JGYuqBSv/cen4yx5iSAIfMzrLfgL5ElulklUCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAXTByNnGEi2dcbZo7DRnMBiCgTOtOo9+wHGFboTZDGdPBdvASDpSeHQI0KVWlFd9AmAv6Mf7pfzKPw0vsxAIKREO7iMRJvWC3FYfbjncrFJIPfvtF59X58DjOyYgm4xwYGoZ2q0eBrRyyERHP/oHWR4dYmEWQX8Jizb2cRTqvjyPzR/AHiev3aGTEb/eqTBH6+3FCCJMEwNAF0t1z4ApBKKHX/roVEIuvkHVrIdwTiOH/DtxWZPzDPH73Siw8dddkxZtO1In/dLkL7wRBQjQ3BvCBaoTuRSepf+Cpo34jX0/xXefVvpN1YmMVfJKsach22Hw4OBixUuOz14gc15850g==</dsig:X509Certificate></dsig:X509Data></dsig:KeyInfo></dsig:Signature><md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:KeyName>ZzJmxuVbBXOLziCoAccD_VmoP1HRZMCN4VdvyFs3dsk</ds:KeyName><ds:X509Data><ds:X509Certificate>MIICkTCCAXkCBgGhCkoXpjANBgkqhkiG9w0BAQsFADAMMQowCAYDVQQDDAF0MB4XDTI2MTAwNTA0MTgxMFoXDTM2MTAwNTA0MTk1MFowDDEKMAgGA1UEAwwBdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIK0dvLi8IQMDTxUYlTu5xBURiIn9FXStv5CTwEQMZAW/slj47FMw9l2Dbf5h58ASVneeYrR39513eya3b6z1ajpWmnvHLzNYcCpxytXkv6zxVQ0lIlHZZfOiSXR4mpXh86iUOoxvUXAg8H/4Clmn0x5oxd5pXXGN1T889MW1UkLKo+zqb7kBYYE18dKlHAwo2aYhrPXYcEzcFAVkA7oCvI+lm+h08htP10YlqvCh1Gr/L9/l6DQg1iFVmGUta3lf6Kp+VrV5M3nUQbEeO4eJ30dpBDN61ELi1Mr84gH69J1jPyyXg8JGYuqBSv/cen4yx5iSAIfMzrLfgL5ElulklUCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAXTByNnGEi2dcbZo7DRnMBiCgTOtOo9+wHGFboTZDGdPBdvASDpSeHQI0KVWlFd9AmAv6Mf7pfzKPw0vsxAIKREO7iMRJvWC3FYfbjncrFJIPfvtF59X58DjOyYgm4xwYGoZ2q0eBrRyyERHP/oHWR4dYmEWQX8Jizb2cRTqvjyPzR/AHiev3aGTEb/eqTBH6+3FCCJMEwNAF0t1z4ApBKKHX/roVEIuvkHVrIdwTiOH/DtxWZPzDPH73Siw8dddkxZtO1In/dLkL7wRBQjQ3BvCBaoTuRSepf+Cpo34jX0/xXefVvpN1YmMVfJKsach22Hw4OBixUuOz14gc15850g==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint"/><md:NameIDFormat/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint" index="1" isDefault="true"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint" index="2"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint" index="3"/></md:SPSSODescriptor></md:EntityDescriptor>"##;

    #[test]
    fn signed_export_matches_the_oracle() {
        let field = |re: &str| {
            regex::Regex::new(re)
                .unwrap()
                .captures(ORACLE_SIGNED)
                .unwrap()[1]
                .to_owned()
        };
        let certificate =
            crate::crypto::b64_decode(&field(r"<ds:X509Certificate>([^<]+)<")).unwrap();
        let signature =
            crate::crypto::b64_decode(&field(r"<dsig:SignatureValue>([^<]+)<")).unwrap();
        let endpoint = "http://127.0.0.1:34229/realms/t/broker/sig/endpoint".to_owned();
        let d = SpDescriptor {
            entity_id: "http://127.0.0.1:34229/realms/t".into(),
            id: field(r#" ID="([^"]+)""#),
            cache_seconds: None,
            authn_requests_signed: true,
            want_assertions_signed: false,
            want_assertions_encrypted: false,
            signing_keys: vec![DescriptorKey {
                kid: field(r"<ds:KeyName>([^<]+)<"),
                certificate: certificate.clone(),
                methods: &[],
            }],
            encryption_keys: Vec::new(),
            single_logout: vec![
                (HTTP_REDIRECT_BINDING, endpoint.clone()),
                (HTTP_POST_BINDING, endpoint.clone()),
            ],
            name_id_format: None,
            assertion_consumers: vec![
                (HTTP_REDIRECT_BINDING, endpoint.clone()),
                (HTTP_POST_BINDING, endpoint.clone()),
                (HTTP_ARTIFACT_BINDING, endpoint),
            ],
            attribute_consuming: None,
        };
        let signed_info = std::cell::RefCell::new(Vec::new());
        let sign = |data: &[u8]| {
            *signed_info.borrow_mut() = data.to_vec();
            Some(signature.clone())
        };
        let digest = |data: &[u8]| crate::crypto::sha256(data);
        let signer = Signer {
            method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
            digest: &digest,
            sign: &sign,
            key_name: None,
            certificate: certificate.clone(),
        };
        assert_eq!(d.write_signed(&signer).unwrap(), ORACLE_SIGNED);
        assert_eq!(subject_dn(&certificate).as_deref(), Some("CN=t"));
        use rsa::pkcs8::DecodePublicKey;
        let spki = crate::crypto::der::certificate_spki(&certificate).unwrap();
        let public = rsa::PublicKey::from_public_key_der(&spki).unwrap();
        let hashed = crate::crypto::sha256(&signed_info.borrow());
        assert!(
            public
                .verify(
                    rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &hashed,
                    &signature
                )
                .is_ok()
        );
        // Unsigned, the StAX writer's form.
        let plain = d.write();
        assert!(plain.starts_with(r#"<md:EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="http://127.0.0.1:34229/realms/t" ID="ID_"#));
        assert!(plain.contains(r#"<md:NameIDFormat></md:NameIDFormat><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:34229/realms/t/broker/sig/endpoint" isDefault="true" index="1"></md:AssertionConsumerService>"#));
    }

    /// The oracle's realm descriptors (`SamlService.getDescriptor`) for a realm whose only key is `oracle/key.pem`,
    /// under each RSA `saml.signature.algorithm` (`RSA_SHA256` with `saml.descriptor.cache.seconds` 3600).
    #[test]
    fn signed_idp_descriptors_match_the_oracle_s() {
        const ORACLE: [(&str, &str); 5] = [
            (
                "RSA_SHA1",
                include_str!("saml_metadata/oracle/idp-descriptor-RSA_SHA1.xml"),
            ),
            (
                "RSA_SHA256",
                include_str!("saml_metadata/oracle/idp-descriptor-RSA_SHA256.xml"),
            ),
            (
                "RSA_SHA512",
                include_str!("saml_metadata/oracle/idp-descriptor-RSA_SHA512.xml"),
            ),
            (
                "RSA_SHA256_MGF1",
                include_str!("saml_metadata/oracle/idp-descriptor-RSA_SHA256_MGF1.xml"),
            ),
            (
                "RSA_SHA512_MGF1",
                include_str!("saml_metadata/oracle/idp-descriptor-RSA_SHA512_MGF1.xml"),
            ),
        ];
        let key = crate::crypto::RsaKey::from_stored(include_str!("saml_metadata/oracle/key.pem"))
            .unwrap();
        let certificate =
            crate::crypto::Certificate::from_stored(include_str!("saml_metadata/oracle/cert.pem"))
                .unwrap();
        let kid = "nPnQIsLBiNMyp9z9Q53pprpTlM6DXBxks8La-G9k_nU";
        for (name, oracle) in ORACLE {
            let field =
                |re: &str| regex::Regex::new(re).unwrap().captures(oracle).unwrap()[1].to_owned();
            let algorithm = SignatureAlgorithm::from_name(name).unwrap();
            let d = IdpDescriptor {
                entity_id: "http://127.0.0.1:33006/realms/sd".into(),
                cache_seconds: (name == "RSA_SHA256").then_some(3600),
                protocol_url: "http://127.0.0.1:33006/realms/sd/protocol/saml".into(),
                signing_keys: vec![(kid.into(), certificate.der.clone())],
            };
            let id = field(r#" ID="([^"]+)""#);
            let oracle_value =
                crate::crypto::b64_decode(&field(r"<dsig:SignatureValue>([^<]+)<")).unwrap();
            let signed_info = std::cell::RefCell::new(Vec::new());
            let digest = |data: &[u8]| algorithm.digest(data);
            let ours = |data: &[u8]| {
                *signed_info.borrow_mut() = data.to_vec();
                algorithm.sign_rsa(&key, data)
            };
            let theirs = |data: &[u8]| {
                *signed_info.borrow_mut() = data.to_vec();
                Some(oracle_value.clone())
            };
            let signer = |sign: &dyn Fn(&[u8]) -> Option<Vec<u8>>| -> Option<String> {
                d.write_signed(
                    &id,
                    &Signer {
                        method: algorithm.xml_signature_method(),
                        digest_method: algorithm.xml_digest_method(),
                        digest: &digest,
                        sign,
                        key_name: Some(kid.into()),
                        certificate: certificate.der.clone(),
                    },
                )
            };
            // The document around the signature value, and the value verifies over our SignedInfo.
            assert_eq!(signer(&theirs).unwrap(), oracle, "{name}");
            let jws = match algorithm {
                SignatureAlgorithm::RsaSha256 => "RS256",
                SignatureAlgorithm::RsaSha512 => "RS512",
                SignatureAlgorithm::RsaSha256Mgf1 => "PS256",
                SignatureAlgorithm::RsaSha512Mgf1 => "PS512",
                _ => "",
            };
            let ours_signed = signer(&ours).unwrap();
            if algorithm == SignatureAlgorithm::RsaSha1 {
                // PKCS#1 v1.5 is deterministic: our value is the oracle's.
                assert_eq!(ours_signed, oracle, "{name}");
            } else {
                assert!(
                    key.verify_jws(jws, &signed_info.borrow(), &oracle_value),
                    "{name}"
                );
                if !jws.starts_with("PS") {
                    assert_eq!(ours_signed, oracle, "{name}");
                }
            }
        }
        assert_eq!(SignatureAlgorithm::from_name("bogus"), None);
        assert_eq!(SignatureAlgorithm::DsaSha1.sign_rsa(&key, b"x"), None);
    }

    #[test]
    fn durations_follow_the_calendar_from_the_epoch() {
        assert_eq!(duration(-5000), "-P0Y0M0DT0H0M5.000S");
        assert_eq!(duration(3_600_000), "P0Y0M0DT1H0M0.000S");
        assert_eq!(duration(40 * 86_400_000 + 1), "P0Y1M9DT0H0M0.001S");
    }

    #[test]
    fn date_times_are_epoch_millis() {
        assert_eq!(parse_date_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_date_time("2019-12-10T04:48:55Z"),
            Some(1_575_953_335_000)
        );
        assert_eq!(
            parse_date_time("2019-12-10T05:48:55.5+01:00"),
            Some(1_575_953_335_500)
        );
        assert_eq!(parse_date_time("nope"), None);
        // `new Date(Long.MAX_VALUE)`, and what is past it
        assert_eq!(
            parse_date_time("292278994-08-17T07:12:55.807Z"),
            Some(i64::MAX)
        );
        assert_eq!(
            parse_date_time("1000000-01-01T00:00:00Z"),
            Some(31_494_784_780_800_000)
        );
        assert_eq!(parse_date_time("292278994-08-17T07:12:55.808Z"), None);
        assert_eq!(parse_date_time("999999999999-01-01T00:00:00Z"), None);
        for valid in ["2019-12-10T05:48:55.5+01:00", "2019-12-10T04:48:55Z"] {
            for text in crate::crypto::damaged::variants(valid) {
                let read = parse_date_time(&text);
                assert!(text.is_ascii() || read.is_none(), "{text:?}");
            }
        }
    }
}
