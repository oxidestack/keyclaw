//! The artifact a SAML SP sends to the IdP: `SamlService.handleArtifact` and its
//! `ArtifactResolutionRunnable`. The artifact (`SAMLart` of the SAML endpoint) names its source: the client whose
//! `saml.artifact.binding.identifier` is the artifact's 20-byte source id (`DefaultSamlArtifactResolver.selectSourceClient`).
//! The IdP posts a SOAP `ArtifactResolve` (signed when the realm signs for the client) to the client's
//! `saml_artifact_resolution_service_url`, reads the `ArtifactResponse` and handles the message in it as if the SP had
//! sent it over the endpoint's binding: a `Response` as `handleSamlResponse`, a request as `handleSamlRequest`.
//!
//! The POST of an `http` URL is a plain HTTP/1.1 request here (`post_soap`); an `https` one goes through the shared
//! client (`crate::outgoing`), so proxies, `max-retries` and redirects are not applied to `http` ones.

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
    use std::io::Write;
    let mut deflater =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    deflater
        .write_all(document.as_bytes())
        .map_err(|e| e.to_string())?;
    let deflated = deflater.finish().map_err(|e| e.to_string())?;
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
    let answered = |r: Resolved| match r {
        Resolved::Page(p, _) => Resolved::Page(p, true),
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
        return Ok(Some((standalone(&message, &body[message.range()]), None)));
    };
    let name = any.tag_name().name();
    let is_protocol = any.tag_name().namespace() == Some(PROTOCOL_NS);
    let response = is_protocol && name == "Response";
    let request = is_protocol && (name.ends_with("Request") || name == "ArtifactResolve");
    if !response && !request {
        return Err("Cannot recognise message contained in ArtifactResponse".into());
    }
    Ok(Some((
        standalone(&message, &body[message.range()]),
        Some((response, standalone(&any, &body[any.range()]))),
    )))
}

/// An element's text with the namespace declarations it inherits from its ancestors written on it, so it parses on its
/// own.
fn standalone(node: &roxmltree::Node, text: &str) -> String {
    let name_end = text
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(text.len());
    let tag_end = text.find('>').unwrap_or(text.len());
    let start_tag = &text[..tag_end];
    let mut declarations = String::new();
    if let Some(parent) = node.parent_element() {
        for ns in parent.namespaces() {
            let declared = match ns.name() {
                Some(p) => format!(" xmlns:{p}="),
                None => " xmlns=".to_owned(),
            };
            if !start_tag.contains(&declared) {
                declarations.push_str(&format!("{declared}\"{}\"", ns.uri()));
            }
        }
    }
    format!("{}{declarations}{}", &text[..name_end], &text[name_end..])
}

/// `HttpClient.execute(Soap.createMessage().addToBody(doc).buildHttpPost(uri))`: the status and body. `Err` is the
/// exception's message (`IOException`).
pub(super) async fn post_soap(url: &str, body: &str) -> Result<(u16, Vec<u8>), String> {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    // `https` goes through the shared client (`crate::outgoing`: trust store, proxies, retries).
    if url.starts_with("https://") {
        return crate::outgoing::blocking(|| {
            crate::outgoing::post_bytes(
                url,
                "text/xml; charset=ISO-8859-1",
                body.as_bytes().to_vec(),
            )
        })
        .map(|r| (r.status, r.body));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("Target host is not specified: {url}"))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h, p.parse::<u16>().map_err(|e| e.to_string())?)
        }
        _ => (authority, 80),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| format!("{host}: Name or service not known"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host}: Name or service not known"));
    }
    let literal = host.parse::<std::net::IpAddr>().is_ok();
    // Apache's `DefaultHttpClientConnectionOperator` tries each address of the host in turn (`localhost` is `::1`
    // and `127.0.0.1`, in the resolver's order) and fails with the last refusal, naming all of them.
    let shown = addrs
        .iter()
        .map(|a| {
            let ip = match a.ip() {
                std::net::IpAddr::V6(v6) => v6
                    .segments()
                    .iter()
                    .map(|g| format!("{g:x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
                v4 => v4.to_string(),
            };
            if literal {
                format!("/{ip}")
            } else {
                format!("{host}/{ip}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let shown = format!("[{shown}]");
    let mut connected = Err(std::io::Error::other("no address"));
    for addr in &addrs {
        connected = tokio::net::TcpStream::connect(addr).await;
        if connected.is_ok() {
            break;
        }
    }
    let stream = connected.map_err(|e| {
        let why = match e.kind() {
            std::io::ErrorKind::ConnectionRefused => "Connection refused".to_owned(),
            std::io::ErrorKind::TimedOut => "Connection timed out".to_owned(),
            _ => e.to_string(),
        };
        format!("Connect to {host}:{port} {shown} failed: {why}")
    })?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(connection);
    let req = hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", authority)
        .header("Content-Type", "text/xml; charset=ISO-8859-1")
        .header("User-Agent", crate::outgoing::USER_AGENT)
        .body(Full::new(bytes::Bytes::from(body.to_owned())))
        .map_err(|e| e.to_string())?;
    let answer = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = answer.status().as_u16();
    let body = answer
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, body.to_vec()))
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
    }

    /// `localhost` names `::1` and `127.0.0.1`; a service bound to the IPv4 one is reached whichever the resolver
    /// lists first (the old suite's artifact receiver binds `InetAddress.getByName("localhost")`).
    #[tokio::test]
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
