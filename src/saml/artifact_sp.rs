//! The artifact a SAML SP sends to the IdP: `SamlService.handleArtifact` and its
//! `ArtifactResolutionRunnable`. The artifact (`SAMLart` of the SAML endpoint) names its source: the client whose
//! `saml.artifact.binding.identifier` is the artifact's 20-byte source id (`DefaultSamlArtifactResolver.selectSourceClient`).
//! The IdP posts a SOAP `ArtifactResolve` (signed when the realm signs for the client) to the client's
//! `saml_artifact_resolution_service_url`, reads the `ArtifactResponse` and handles the message in it as if the SP had
//! sent it over the endpoint's binding: a `Response` as `handleSamlResponse`, a request as `handleSamlRequest`.
//!
//! The POST (`post_soap`) goes through the shared outgoing client (`crate::outgoing`) whatever the scheme, so its trust
//! store, proxies, `max-retries` and redirects apply.

use super::xml::{self, ASSERTION_NS, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::event::{EventBuilder, details};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::saml_metadata::SignatureAlgorithm;
use base64::Engine;

const IDENTIFIER: &str = "saml.artifact.binding.identifier";
const RESOLUTION_URL: &str = "saml_artifact_resolution_service_url";
const SOAP_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";

/// What the artifact led to.
pub enum Resolved {
    /// The answer to the browser (an error page); `true` when the resolution service had answered.
    Page(Response, bool),
    /// The message in the `ArtifactResponse`, standing for what the SP sent: a `Response`, or a request.
    Message { response: bool, xml: String },
}

/// `Base64.getDecoder().decode`: the standard alphabet, padding optional. `Err` is the `IllegalArgumentException`'s
/// message.
fn decode(artifact: &str) -> Result<Vec<u8>, String> {
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    engine.decode(artifact).map_err(|e| match e {
        base64::DecodeError::InvalidByte(_, b) => format!("Illegal base64 character {b:x}"),
        base64::DecodeError::InvalidLastSymbol(_, _) | base64::DecodeError::InvalidPadding => {
            "Input byte array has wrong 4-byte ending unit".to_owned()
        }
        base64::DecodeError::InvalidLength(_) => {
            "Last unit does not have enough valid bits".to_owned()
        }
    })
}

/// The redirect binding's encoding of a document: raw deflate, base64.
pub fn deflate_base64(document: &str) -> Result<String, String> {
    let deflated = crate::crypto::zlib::saml_deflate(document.as_bytes())
        .ok_or("zlib failed to deflate the document")?;
    Ok(crate::crypto::b64(&deflated))
}

fn page(request: &Request, realm: &Realm, status: u16, message: &str, post: bool) -> Resolved {
    Resolved::Page(
        super::error_page_status(request, realm, status, message, post),
        false,
    )
}

/// What the oracle sends after the resolution service has answered: the page of the thread that ran the POST, without
/// the realm's security headers (recorded: a refused connection, which fails before any answer, keeps them).
pub fn without_security_headers(mut response: Response) -> Response {
    const SECURITY: [&str; 6] = [
        "Content-Security-Policy",
        "Referrer-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-Robots-Tag",
    ];
    response
        .headers
        .retain(|(k, _)| !SECURITY.iter().any(|s| k.eq_ignore_ascii_case(s)));
    response
}

/// `handleArtifact`, up to the message the resolution service returns. `Err` is what upstream throws uncaught.
pub async fn resolve(
    request: &Request,
    realm: &Realm,
    artifact: &str,
    post: bool,
    event: &mut EventBuilder,
) -> Result<Resolved, String> {
    // `getArtifactResolver(artifact).selectSourceClient`.
    let bytes = decode(artifact).map_err(|m| format!("java.lang.IllegalArgumentException: {m}"))?;
    let refused = |event: &mut EventBuilder, reason: &str| {
        event.event("LOGIN");
        event.detail(details::REASON, Some(reason));
        event.error("invalid_artifact");
        page(request, realm, 400, "invalidRequestMessage", post)
    };
    if bytes.len() != 44 {
        return Ok(refused(
            event,
            &format!(
                "Artifact {artifact} has a length of {}. It should be 44",
                bytes.len()
            ),
        ));
    }
    if bytes[0] != 0 || bytes[1] != 4 {
        return Ok(refused(
            event,
            &format!("Artifact {artifact} does not start with 0x0004"),
        ));
    }
    let identifier = crate::crypto::b64(&bytes[4..24]);
    let Some(client) = realm
        .clients
        .iter()
        .find(|c| c.attribute(IDENTIFIER) == Some(identifier.as_str()))
    else {
        return Ok(refused(
            event,
            "No client matching the artifact source found",
        ));
    };
    // `checkClientValidity`.
    if let Err(r) = super::check_client_state(request, realm, client, post, event) {
        return Ok(Resolved::Page(r, false));
    }
    let failed = |event: &mut EventBuilder, reason: &str, status: u16, message: &str| {
        event.event("LOGIN");
        event.detail(details::REASON, Some(reason));
        event.error("identity_provider_error");
        page(request, realm, status, message, post)
    };
    // `createArtifactResolve`, signed when the realm signs for the client.
    let document = match resolve_message(realm, client, artifact) {
        Ok(d) => d,
        Err(e) => {
            return Ok(failed(
                event,
                &e,
                500,
                "unexpectedErrorHandlingRequestMessage",
            ));
        }
    };
    let url = client.attribute(RESOLUTION_URL).unwrap_or_default();
    if url.is_empty() {
        return Ok(failed(
            event,
            &format!(
                "There is no configured artifact resolution service for the client {}",
                client.client_id
            ),
            500,
            "unexpectedErrorHandlingRequestMessage",
        ));
    }
    let envelope = format!(
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"{SOAP_NS}\"><SOAP-ENV:Header/><SOAP-ENV:Body>{document}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    );
    let invalid = |event: &mut EventBuilder, reason: &str| {
        failed(
            event,
            reason,
            500,
            "saml.artifactResolutionServiceInvalidResponse",
        )
    };
    let (status, body) = match post_soap(url, &envelope).await {
        Ok(a) => a,
        Err(e) => return Ok(invalid(event, &e)),
    };
    // The page of the thread that ran the POST lacks the security headers only when the service is this server
    // itself (recorded: an `https` service on another host answering 404 keeps them).
    let own = own_service(url);
    let answered = |r: Resolved| match r {
        Resolved::Page(p, _) => Resolved::Page(p, own),
        other => other,
    };
    if status != 200 {
        return Ok(answered(invalid(
            event,
            &format!("Artifact resolution failed with status: {status}"),
        )));
    }
    match message_of(&String::from_utf8_lossy(&body)) {
        Ok(Some((response, xml))) => Ok(Resolved::Message { response, xml }),
        // `art.getAny() == null`.
        Ok(None) => Ok(answered(page(
            request,
            realm,
            400,
            "saml.artifactResolutionServiceInvalidResponse",
            post,
        ))),
        Err(e) => Ok(answered(invalid(event, &e))),
    }
}

/// Whether the resolution service's URL names this server's own listener.
fn own_service(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => {
            (h, p.parse().ok())
        }
        _ => (
            authority,
            url.starts_with("https://").then_some(443).or(Some(80)),
        ),
    };
    port.is_some_and(|p| crate::http1::is_own_address(host, p))
}

/// `createArtifactResolve` and the realm's signature (`signDocument` when `requiresRealmSignature`), as text.
fn resolve_message(realm: &Realm, client: &Client, artifact: &str) -> Result<String, String> {
    let mut root = el("samlp", "ArtifactResolve")
        .declare("samlp", PROTOCOL_NS)
        .declare("saml", ASSERTION_NS)
        .attr("ID", format!("ID_{}", crate::crypto::uuid_v4()))
        .attr(
            "IssueInstant",
            super::instant(crate::clock::current_time_millis()),
        )
        .attr("Version", "2.0")
        .child(el("saml", "Issuer").text(client.client_id.clone()))
        .child(el("samlp", "Artifact").text(artifact));
    if client.attribute("saml.server.signature") == Some("true") {
        let algorithm = client
            .attribute("saml.signature.algorithm")
            .and_then(SignatureAlgorithm::from_name)
            .unwrap_or(SignatureAlgorithm::RsaSha256);
        let key = realm
            .active_key("SIG", "RS256")
            .ok_or("the realm has no active RS256 key")?;
        let (rsa, certificate) = match &key.material {
            crate::realm::Material::Rsa {
                key,
                certificate: Some(certificate),
            } => (key, certificate),
            _ => return Err("the realm's RS256 key has no certificate".into()),
        };
        let key_name = super::idp_logout::KeyName::Transformer(
            client
                .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                .unwrap_or("KEY_ID")
                .to_owned(),
        )
        .of(key);
        let digest = |data: &[u8]| algorithm.digest(data);
        let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
        let signer = xml::Signer {
            method: algorithm.xml_signature_method(),
            digest_method: algorithm.xml_digest_method(),
            digest: &digest,
            sign: &sign,
            key_name,
            certificate: certificate.der.clone(),
        };
        xml::sign(&mut root, &signer).ok_or("the realm's key cannot sign")?;
    }
    let mut text = String::new();
    xml::write_saaj(&root, &mut text);
    Ok(text)
}

/// The message of an `ArtifactResponse` in a SOAP envelope: `Some((is a Response, its document))`, `None` when the
/// `ArtifactResponse` carries none. `Err` is the `ProcessingException` / `ParsingException` message.
fn message_of(body: &str) -> Result<Option<(bool, String)>, String> {
    Ok(parts_of(body)?.and_then(|(_, any)| any))
}

/// The `ArtifactResponse` of a SOAP envelope as a document of its own, and the message in it as [`message_of`] has it
/// (`None` when it carries none).
pub(super) type Parts = (String, Option<(bool, String)>);

/// [`message_of`] with the `ArtifactResponse` document too (its signature is checked by the broker's endpoint).
pub(super) fn parts_of(body: &str) -> Result<Option<Parts>, String> {
    let doc = roxmltree::Document::parse(body)
        .map_err(|e| format!("org.keycloak.saml.common.exceptions.ParsingException: {e}"))?;
    let root = doc.root_element();
    let soap = root.tag_name().namespace();
    let inner = if root.tag_name().name() == "Envelope" && matches!(soap, Some(SOAP_NS | SOAP12_NS))
    {
        root.children()
            .find(|n| n.is_element() && n.tag_name().name() == "Body")
            .and_then(|b| b.children().find(|n| n.is_element()))
    } else {
        None
    };
    let Some(message) = inner else {
        return Err(
            "Message received from ArtifactResolveService is not an ArtifactResponseMessage".into(),
        );
    };
    if message.tag_name().name() != "ArtifactResponse"
        || message.tag_name().namespace() != Some(PROTOCOL_NS)
    {
        return Err(
            "Message received from ArtifactResolveService is not an ArtifactResponseMessage".into(),
        );
    }
    let standalone = |element: &roxmltree::Node| {
        xml::standalone(body, *element).ok_or_else(|| {
            "org.keycloak.saml.common.exceptions.ParsingException: the message cannot be read on its own"
                .to_owned()
        })
    };
    // `ArtifactResponseType.getAny()`: the element after `Issuer`, `Signature` and `Status`.
    let Some(any) = message.children().find(|n| {
        n.is_element()
            && !matches!(
                (n.tag_name().namespace(), n.tag_name().name()),
                (Some(ASSERTION_NS), "Issuer")
                    | (Some(xml::DSIG_NS), "Signature")
                    | (Some(PROTOCOL_NS), "Status" | "Extensions")
            )
    }) else {
        return Ok(Some((standalone(&message)?, None)));
    };
    let name = any.tag_name().name();
    let is_protocol = any.tag_name().namespace() == Some(PROTOCOL_NS);
    let response = is_protocol && name == "Response";
    let request = is_protocol && (name.ends_with("Request") || name == "ArtifactResolve");
    if !response && !request {
        return Err("Cannot recognise message contained in ArtifactResponse".into());
    }
    Ok(Some((
        standalone(&message)?,
        Some((response, standalone(&any)?)),
    )))
}

/// `HttpClient.execute(Soap.createMessage().addToBody(doc).buildHttpPost(uri))` on the shared client
/// (`crate::outgoing`: trust store, proxies, `max-retries`, redirects): the status and body. `Err` is the exception's
/// message (`IOException.getMessage()`).
pub(super) async fn post_soap(url: &str, body: &str) -> Result<(u16, Vec<u8>), String> {
    crate::outgoing::blocking(|| {
        crate::outgoing::post_bytes_raw(
            url,
            "text/xml; charset=ISO-8859-1",
            body.as_bytes().to_vec(),
        )
    })
    .map(|r| (r.status, r.body))
    .map_err(|e| e.message().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The message of an `ArtifactResponse` is written with its inherited declarations so it parses alone.
    #[test]
    fn the_message_of_an_artifact_response_parses_alone() {
        let body = format!(
            r#"<SOAP-ENV:Envelope xmlns:SOAP-ENV="{SOAP_NS}"><SOAP-ENV:Body><samlp:ArtifactResponse xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="a" Version="2.0"><saml:Issuer>i</saml:Issuer><samlp:Status><samlp:StatusCode Value="x"/></samlp:Status><samlp:LogoutRequest ID="l"><saml:Issuer>i</saml:Issuer></samlp:LogoutRequest></samlp:ArtifactResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"#
        );
        let (response, text) = message_of(&body).unwrap().unwrap();
        assert!(!response);
        assert!(roxmltree::Document::parse(&text).is_ok(), "{text}");
        assert!(text.starts_with("<samlp:LogoutRequest"));
    }

    /// The message keeps its namespaces, whatever they are named and however the document writes them.
    #[test]
    fn the_message_keeps_the_namespaces_it_was_sent_with() {
        let uri = "urn:x&amp;y&quot;z&lt;/w&gt; 'v'&#xA;&#x9;u";
        let own = [
            "",
            r#" xmlns:samlp="{P}""#,
            "\n\t\txmlns:samlp=\"{P}\"\n\t\txmlns:q = '{U}'",
            "\txmlns:samlp='{P}'",
            "\r\nxmlns='urn:own'",
            r#" xmlns="""#,
            r#" Consent=" xmlns:q=" xmlns:r='urn:r'"#,
        ];
        for own in own {
            let own = own
                .replace("{P}", PROTOCOL_NS)
                .replace("{U}", &uri.replace('\'', "&apos;"));
            let body = format!(
                r#"<s:Envelope xmlns:s="{SOAP_NS}"><s:Body><samlp:ArtifactResponse xmlns:samlp="{PROTOCOL_NS}" xmlns="{ASSERTION_NS}" xmlns:q="{uri}" ID="a"><Issuer>i</Issuer><samlp:Response{own} ID="r"><q:b q:c="d">e<!--f--><![CDATA[<g>]]></q:b><h/></samlp:Response></samlp:ArtifactResponse></s:Body></s:Envelope>"#
            );
            let sent = roxmltree::Document::parse(&body).unwrap();
            let sent = sent
                .descendants()
                .find(|n| n.tag_name().name() == "Response")
                .unwrap();
            let (outer, Some((true, text))) = parts_of(&body).unwrap().unwrap() else {
                panic!("no response: {own:?}")
            };
            assert!(roxmltree::Document::parse(&outer).is_ok(), "{outer}");
            let read = roxmltree::Document::parse(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
            let names = |n: roxmltree::Node| {
                let mut all: Vec<(Option<String>, String)> = n
                    .namespaces()
                    .map(|ns| (ns.name().map(str::to_owned), ns.uri().to_owned()))
                    .collect();
                all.sort();
                all
            };
            let root = read.root_element();
            assert_eq!(names(root), names(sent), "{own:?}");
            let content = |n: roxmltree::Node| -> Vec<String> {
                n.descendants()
                    .map(|d| {
                        format!(
                            "{:?} {:?} {:?}",
                            d.tag_name(),
                            d.text(),
                            d.attributes().collect::<Vec<_>>().len()
                        )
                    })
                    .collect()
            };
            assert_eq!(content(root), content(sent), "{own:?}");
        }
    }

    #[test]
    fn an_artifact_response_without_a_message_has_none() {
        let body = format!(
            r#"<SOAP-ENV:Envelope xmlns:SOAP-ENV="{SOAP_NS}"><SOAP-ENV:Body><samlp:ArtifactResponse xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="a" Version="2.0"><saml:Issuer>i</saml:Issuer><samlp:Status><samlp:StatusCode Value="x"/></samlp:Status></samlp:ArtifactResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"#
        );
        assert_eq!(message_of(&body).unwrap(), None);
    }

    #[test]
    fn base64_is_decoded_as_javas_basic_decoder_does() {
        assert_eq!(decode("c2hvcnQ=").unwrap(), b"short");
        assert_eq!(decode("c2hvcnQ").unwrap(), b"short");
        assert!(
            decode("not base64!!")
                .unwrap_err()
                .starts_with("Illegal base64 character 20")
        );
        for text in crate::crypto::damaged::variants("AAQAAFNTU1NTU1NTU1NTU1M=") {
            let _ = decode(&text);
        }
        for text in crate::crypto::damaged::variants("http://u@localhost:8080/ars?q=1#f") {
            own_service(&text);
        }
    }

    /// `localhost` names `::1` and `127.0.0.1`; a service bound to the IPv4 one is reached whichever the resolver
    /// lists first (the old suite's artifact receiver binds `InetAddress.getByName("localhost")`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_address_of_a_name_is_tried() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let _ = c.read(&mut buf).await;
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let (status, body) = post_soap(&format!("http://localhost:{port}/ars"), "<a/>")
            .await
            .unwrap();
        assert_eq!((status, body.as_slice()), (200, b"ok".as_slice()));
    }
}
