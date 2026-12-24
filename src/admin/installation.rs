//! `GET clients/{id}/installation/providers/{providerId}` (`ClientResource.getInstallationProvider`): the adapter
//! configuration files of every registered `ClientInstallationProvider`. OIDC: `keycloak.json`, the
//! JBoss subsystem XML and CLI. SAML: the adapter XML, the subsystem XML and CLI, the SP descriptor and the
//! mod_auth_mellon zip. Docker: the variable overrides, the registry configuration and the docker-compose zip (the
//! Docker providers are registered whether or not the `docker` feature is on). The resource does not look at the
//! client's protocol: any provider answers for any client.

use std::io::Write as _;

use super::auth::AdminAuth;
use super::{SERVER_ERROR, error};
use crate::hostname::Base;
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::model::Client;
use crate::realm::saml_metadata::{
    ClientSpDescriptor, HTTP_ARTIFACT_BINDING, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING,
};
use crate::realm::{Material, Realm};

/// `DockerComposeYamlInstallationProvider`'s `/DockerComposeYamlReadme.md` (upstream, verbatim).
const DOCKER_COMPOSE_README: &str = include_str!("installation/DockerComposeYamlReadme.md");

/// A provider's answer: its body and the media type `generateInstallation` gives the `Response`.
struct Answer {
    body: Vec<u8>,
    media_type: &'static str,
}

impl Answer {
    fn text(body: String) -> Answer {
        Answer {
            body: body.into_bytes(),
            media_type: "text/plain",
        }
    }
    fn zip(body: Vec<u8>) -> Answer {
        Answer {
            body,
            media_type: "application/zip",
        }
    }
}

/// Where a provider failed: an exception the resource does not map (`500`).
type Failed = String;

/// `GET installation/providers/{providerId}`.
pub async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    provider: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_clients()) {
        return r;
    }
    // `KeycloakContext.getUri().getBaseUri()` (`toString()` for the string uses, `UriBuilder.fromUri` for the SAML
    // URLs), which throws for a realm `frontendUrl` that does not build.
    let frontend = crate::hostname::UrlType::Frontend;
    let uris = crate::hostname::try_base_uri(request, Some(target), frontend).and_then(|uri| {
        Ok((
            uri,
            crate::hostname::try_base(request, Some(target), frontend)?,
        ))
    });
    let (base, uri_base) = match uris {
        Ok(uris) => uris,
        Err(e) => {
            super::log_uncaught(&e.exception());
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let answer = match provider {
        "keycloak-oidc-keycloak-json" => keycloak_json(target, client, &base).await,
        "keycloak-oidc-jboss-subsystem" => oidc_subsystem(target, client, &base),
        "keycloak-oidc-jboss-subsystem-cli" => oidc_cli(target, client, &base),
        "keycloak-saml" => saml_adapter(
            target,
            client,
            &uri_base,
            "<keycloak-saml-adapter>\n",
            "</keycloak-saml-adapter>\n",
        ),
        "keycloak-saml-subsystem" => saml_adapter(
            target,
            client,
            &uri_base,
            "<secure-deployment name=\"YOUR-WAR.war\">\n",
            "</secure-deployment>\n",
        ),
        "keycloak-saml-subsystem-cli" => saml_cli(target, client, &uri_base),
        "saml-sp-descriptor" => Ok(Answer::text(sp_descriptor(client))),
        "mod-auth-mellon" => mod_auth_mellon(target, client, &uri_base),
        "docker-v2-variable-override" => Ok(Answer::text(format!(
            "-e REGISTRY_AUTH_TOKEN_REALM={base}/realms/{realm}/protocol/docker-v2/auth \\\n\
             -e REGISTRY_AUTH_TOKEN_SERVICE={client} \\\n\
             -e REGISTRY_AUTH_TOKEN_ISSUER={base}/realms/{realm} \\\n",
            realm = target.name,
            client = client.client_id,
        ))),
        "docker-v2-registry-config-file" => Ok(Answer::text(format!(
            "auth:\n  token:\n    realm: {base}/realms/{realm}/protocol/docker-v2/auth\n    service: {client}\n    \
             issuer: {base}/realms/{realm}\n",
            realm = target.name,
            client = client.client_id,
        ))),
        "docker-v2-compose-yaml" => docker_compose(target, client, &base),
        // `NotFoundException("Unknown Provider")`.
        _ => {
            return error(Some(target), 404, r#"{"error":"Unknown Provider"}"#);
        }
    };
    match answer {
        Ok(a) => {
            // `@NoCache`; not a JSON answer, so the generic security headers (no `X-Frame-Options`).
            let r = Response::new(200)
                .header("content-length", a.body.len().to_string())
                .header("Cache-Control", "no-cache")
                .header("Content-Type", a.media_type)
                .length_by_vertx();
            crate::realm::http::security_headers(r, Some(target), false).body(a.body)
        }
        Err(e) => {
            super::log_uncaught(&e.to_string());
            error(Some(target), 500, SERVER_ERROR)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// OIDC
// ---------------------------------------------------------------------------------------------------------------

/// A value of an adapter configuration map (`Map<String, Object>`).
enum Value {
    Str(String),
    Int(i64),
    /// A nested map, its entries in the oracle's `HashMap` order.
    Map(Vec<(&'static str, Option<Value>)>),
}

impl Value {
    /// `Object.toString()`: `AbstractMap.toString` for maps.
    fn java_string(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Int(n) => n.to_string(),
            Value::Map(entries) => format!(
                "{{{}}}",
                entries
                    .iter()
                    .map(|(k, v)| format!(
                        "{k}={}",
                        v.as_ref().map_or("null".into(), Value::java_string)
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    /// Jackson's pretty printer at `indent` levels (null map values left out, as `JsonSerialization` writes them).
    fn pretty(&self, indent: usize) -> String {
        match self {
            Value::Str(s) => json_string(s),
            Value::Int(n) => n.to_string(),
            Value::Map(entries) => pretty_object(
                &entries
                    .iter()
                    .filter_map(|(k, v)| v.as_ref().map(|v| (*k, v.pretty(indent + 1))))
                    .collect::<Vec<_>>(),
                indent,
            ),
        }
    }
}

/// `{ }` for an empty object, otherwise one member per line, two spaces per level, `" : "` between name and value.
fn pretty_object(members: &[(&str, String)], indent: usize) -> String {
    if members.is_empty() {
        return "{ }".into();
    }
    let pad = "  ".repeat(indent + 1);
    let inner = members
        .iter()
        .map(|(k, v)| format!("{pad}{} : {v}", json_string(k)))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{{\n{inner}\n{}}}", "  ".repeat(indent))
}

/// `realm.getSslRequired().name()`.
fn ssl_required(realm: &Realm) -> String {
    realm
        .column_str("ssl_required")
        .unwrap_or("external")
        .to_uppercase()
}

fn has_roles(realm: &Realm, client: &Client) -> bool {
    realm
        .roles
        .values()
        .any(|r| r.client.as_deref() == Some(client.id.as_str()))
}

/// `KeycloakOIDCClientInstallation.showClientCredentialsAdapterConfig`.
fn show_credentials(client: &Client) -> bool {
    if client.public_client {
        return false;
    }
    let node_re_registration_timeout = client
        .columns
        .get("node_rereg_timeout")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(-1);
    !(client.bearer_only && !client.service_accounts_enabled && node_re_registration_timeout <= 0)
}

/// `KeycloakOIDCClientInstallation.showVerifyTokenAudience`: client roles, or a realm client scope with an audience
/// mapper for this client.
fn verify_token_audience(realm: &Realm, client: &Client) -> bool {
    has_roles(realm, client)
        || realm.client_scopes.iter().any(|s| {
            s.mappers.iter().any(|m| {
                m.mapper == "oidc-audience-mapper"
                    && m.config("included.client.audience") == Some(client.client_id.as_str())
            })
        })
}

/// `ClientAuthenticatorFactory.getAdapterConfiguration(client)` of the client's authenticator, entries in the
/// oracle's `HashMap` order (its iteration order over these constant keys). An unknown authenticator is the factory
/// lookup's `NullPointerException`.
fn adapter_configuration(client: &Client) -> Result<Vec<(&'static str, Option<Value>)>, Failed> {
    let secret = || client.secret.clone().map(Value::Str);
    let algorithm = client
        .attribute("token.endpoint.auth.signing.alg")
        .map(|a| Value::Str(a.to_owned()));
    Ok(match client.client_authenticator_type.as_deref() {
        Some("client-secret") => vec![("secret", secret())],
        Some("client-jwt") => {
            let mut props = vec![
                (
                    "client-key-password",
                    Some(Value::Str(
                        "REPLACE WITH THE KEY PASSWORD IN KEYSTORE".into(),
                    )),
                ),
                (
                    "client-keystore-file",
                    Some(Value::Str(
                        "REPLACE WITH THE LOCATION OF YOUR KEYSTORE FILE".into(),
                    )),
                ),
                (
                    "client-keystore-password",
                    Some(Value::Str("REPLACE WITH THE KEYSTORE PASSWORD".into())),
                ),
                (
                    "client-key-alias",
                    Some(Value::Str(client.client_id.clone())),
                ),
                ("token-timeout", Some(Value::Int(10))),
                ("client-keystore-type", Some(Value::Str("jks".into()))),
            ];
            if algorithm.is_some() {
                props.push(("algorithm", algorithm));
            }
            vec![("jwt", Some(Value::Map(props)))]
        }
        Some("client-secret-jwt") => {
            let mut props = vec![("secret", secret())];
            if algorithm.is_some() {
                props.push(("algorithm", algorithm));
            }
            vec![("secret-jwt", Some(Value::Map(props)))]
        }
        Some("client-x509") => Vec::new(),
        other => {
            return Err(format!(
                "java.lang.NullPointerException: no client authenticator {}",
                other.unwrap_or("null")
            ));
        }
    })
}

/// `keycloak-oidc-keycloak-json`: `ClientManager.InstallationAdapterConfig` in its `@JsonPropertyOrder`, pretty
/// printed, nulls left out, `policy-enforcer` last.
async fn keycloak_json(realm: &Realm, client: &Client, base: &str) -> Result<Answer, Failed> {
    let roles: Vec<&crate::realm::model::Role> = realm
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .collect();
    let mut use_resource_role_mappings = !roles.is_empty();
    // `configureAuthorizationSettings`: a client with a resource server gets an empty policy enforcer; a client whose
    // only role is `uma_protection` loses `use-resource-role-mappings`.
    let authorization = crate::authz::enabled()
        && crate::authz::stored::has_resource_server(&client.id)
            .await
            .map_err(|e| e.to_string())?;
    if authorization && roles.len() == 1 && roles[0].name == "uma_protection" {
        use_resource_role_mappings = false;
    }
    let mut members: Vec<(&str, String)> = vec![("realm", json_string(&realm.name))];
    if client.bearer_only {
        members.push(("bearer-only", "true".into()));
    }
    members.push(("auth-server-url", json_string(base)));
    members.push((
        "ssl-required",
        json_string(&ssl_required(realm).to_lowercase()),
    ));
    members.push(("resource", json_string(&client.client_id)));
    if client.public_client && !client.bearer_only {
        members.push(("public-client", "true".into()));
    }
    if verify_token_audience(realm, client) {
        members.push(("verify-token-audience", "true".into()));
    }
    if show_credentials(client) {
        members.push((
            "credentials",
            Value::Map(adapter_configuration(client)?).pretty(1),
        ));
    }
    if use_resource_role_mappings {
        members.push(("use-resource-role-mappings", "true".into()));
    }
    members.push(("confidential-port", "0".into()));
    if authorization {
        members.push((
            "policy-enforcer",
            pretty_object(&[("credentials", "{ }".into())], 1),
        ));
    }
    Ok(Answer::text(pretty_object(&members, 0)))
}

/// `keycloak-oidc-jboss-subsystem`. A null credential value is `toString()` on null: a `NullPointerException`.
fn oidc_subsystem(realm: &Realm, client: &Client, base: &str) -> Result<Answer, Failed> {
    let mut b = String::from("<secure-deployment name=\"WAR MODULE NAME.war\">\n");
    b.push_str(&format!("    <realm>{}</realm>\n", realm.name));
    b.push_str(&format!("    <auth-server-url>{base}</auth-server-url>\n"));
    if client.bearer_only {
        b.push_str("    <bearer-only>true</bearer-only>\n");
    } else if client.public_client {
        b.push_str("    <public-client>true</public-client>\n");
    }
    b.push_str(&format!(
        "    <ssl-required>{}</ssl-required>\n",
        ssl_required(realm)
    ));
    b.push_str(&format!("    <resource>{}</resource>\n", client.client_id));
    if verify_token_audience(realm, client) {
        b.push_str("    <verify-token-audience>true</verify-token-audience>\n");
    }
    let npe = || "java.lang.NullPointerException: a null credential value".to_owned();
    if show_credentials(client) {
        for (key, value) in adapter_configuration(client)? {
            b.push_str(&format!("    <credential name=\"{key}\">"));
            match value.ok_or_else(npe)? {
                Value::Map(entries) => {
                    b.push('\n');
                    for (k, v) in entries {
                        b.push_str(&format!(
                            "        <{k}>{}</{k}>\n",
                            v.ok_or_else(npe)?.java_string()
                        ));
                    }
                    b.push_str("    </credential>\n");
                }
                v => b.push_str(&format!("{}</credential>\n", v.java_string())),
            }
        }
    }
    if has_roles(realm, client) {
        b.push_str("    <use-resource-role-mappings>true</use-resource-role-mappings>\n");
    }
    b.push_str("</secure-deployment>\n");
    Ok(Answer::text(b))
}

/// `ClientCliInstallationUtil.quote`: backslashes and double quotes escaped, the whole in double quotes.
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `keycloak-oidc-jboss-subsystem-cli`.
fn oidc_cli(realm: &Realm, client: &Client, base: &str) -> Result<Answer, Failed> {
    let deployment = quote("WAR MODULE NAME.war");
    let mut b = format!(
        "/subsystem=keycloak/secure-deployment={deployment}/:add( \\\n    realm={}, \\\n    resource={}, \\\n    \
         auth-server-url={base}, \\\n",
        quote(&realm.name),
        quote(&client.client_id),
    );
    if client.bearer_only {
        b.push_str("    bearer-only=true, \\\n");
    } else if client.public_client {
        b.push_str("    public-client=true, \\\n");
    }
    if verify_token_audience(realm, client) {
        b.push_str("    verify-token-audience=true, \\\n");
    }
    if has_roles(realm, client) {
        b.push_str("    use-resource-role-mappings=true, \\\n");
    }
    b.push_str(&format!("    ssl-required={})\n\n", ssl_required(realm)));
    if show_credentials(client) {
        for (key, value) in adapter_configuration(client)? {
            b.push_str(&format!(
                "/subsystem=keycloak/secure-deployment={deployment}/credential={key}:add(value={})\n",
                value.as_ref().map_or("null".into(), Value::java_string)
            ));
        }
    }
    Ok(Answer::text(b))
}

// ---------------------------------------------------------------------------------------------------------------
// SAML
// ---------------------------------------------------------------------------------------------------------------

/// `SamlClient`'s view of the client's attributes.
struct Saml<'a>(&'a Client);

impl Saml<'_> {
    fn flag(&self, name: &str) -> bool {
        self.0.attribute(name) == Some("true")
    }
    fn client_signature(&self) -> bool {
        self.flag("saml.client.signature")
    }
    fn realm_signature(&self) -> bool {
        self.flag("saml.server.signature")
    }
    fn assertion_signature(&self) -> bool {
        self.flag("saml.assertion.signature")
    }
    fn encryption(&self) -> bool {
        self.flag("saml.encrypt")
    }
    fn signing_key(&self) -> Option<&str> {
        self.0.attribute("saml.signing.private.key")
    }
    fn signing_certificate(&self) -> Option<&str> {
        self.0.attribute("saml.signing.certificate")
    }
    fn encryption_key(&self) -> Option<&str> {
        self.0.attribute("saml.encryption.private.key")
    }
    fn canonicalization(&self) -> Option<&str> {
        self.0.attribute("saml_signature_canonicalization_method")
    }
    /// `getSignatureAlgorithm()`: `SignatureAlgorithm.valueOf`, RSA_SHA256 when unset; an unknown name throws.
    fn signature_algorithm(&self) -> Result<&str, Failed> {
        match self.0.attribute("saml.signature.algorithm") {
            None => Ok("RSA_SHA256"),
            Some(
                a @ ("RSA_SHA1" | "RSA_SHA256" | "RSA_SHA256_MGF1" | "RSA_SHA512"
                | "RSA_SHA512_MGF1" | "DSA_SHA1" | "ECDSA_SHA1" | "ECDSA_SHA256"
                | "ECDSA_SHA384" | "ECDSA_SHA512"),
            ) => Ok(a),
            Some(other) => Err(format!(
                "java.lang.IllegalArgumentException: No enum constant org.keycloak.saml.SignatureAlgorithm.{other}"
            )),
        }
    }
    /// `client.getBaseUrl()` or the placeholder.
    fn entity_id(&self) -> String {
        self.0
            .columns
            .get("base_url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("SPECIFY YOUR entityID!")
            .to_owned()
    }
}

/// `RealmsResource.protocolUrl(base).build(realm, "saml")`.
fn saml_protocol_url(realm: &Realm, base: &Base) -> String {
    base.join(&format!(
        "/realms/{}/protocol/saml",
        crate::realm::http::path_segment(&realm.name)
    ))
}

/// `keycloak-saml` and `keycloak-saml-subsystem`: `KeycloakSamlClientInstallation.baseXml` between `open` and `close`.
fn saml_adapter(
    realm: &Realm,
    client: &Client,
    base: &Base,
    open: &str,
    close: &str,
) -> Result<Answer, Failed> {
    let saml = Saml(client);
    let sign = saml.client_signature();
    let mut b = String::from(open);
    b.push_str(&format!("    <SP entityID=\"{}\"\n", saml.entity_id()));
    b.push_str(&format!("        sslPolicy=\"{}\"\n", ssl_required(realm)));
    b.push_str("        logoutPage=\"SPECIFY YOUR LOGOUT PAGE!\">\n");
    if sign || saml.encryption() {
        b.push_str("        <Keys>\n");
        if sign {
            b.push_str("            <Key signing=\"true\">\n");
            b.push_str("                <PrivateKeyPem>\n");
            b.push_str(&format!(
                "                    {}\n",
                saml.signing_key()
                    .unwrap_or("PRIVATE KEY NOT SET UP OR KNOWN")
            ));
            b.push_str("                </PrivateKeyPem>\n");
            b.push_str("                <CertificatePem>\n");
            b.push_str(&format!(
                "                    {}\n",
                saml.signing_certificate()
                    .unwrap_or("YOU MUST CONFIGURE YOUR CLIENT's SIGNING CERTIFICATE")
            ));
            b.push_str("                </CertificatePem>\n");
            b.push_str("            </Key>\n");
        }
        if saml.encryption() {
            b.push_str("            <Key encryption=\"true\">\n");
            b.push_str("                <PrivateKeyPem>\n");
            b.push_str(&format!(
                "                    {}\n",
                saml.encryption_key()
                    .unwrap_or("PRIVATE KEY NOT SET UP OR KNOWN")
            ));
            b.push_str("                </PrivateKeyPem>\n");
            b.push_str("            </Key>\n");
        }
        b.push_str("        </Keys>\n");
    }
    b.push_str("        <IDP entityID=\"idp\"");
    if sign {
        b.push_str(&format!(
            "\n             signatureAlgorithm=\"{}\"",
            saml.signature_algorithm()?
        ));
        if let Some(c) = saml.canonicalization() {
            b.push_str(&format!(
                "\n             signatureCanonicalizationMethod=\"{c}\""
            ));
        }
    }
    b.push_str(">\n");
    let url = saml_protocol_url(realm, base);
    let (realm_sig, assertion_sig) = (saml.realm_signature(), saml.assertion_signature());
    let pad = "                                 ";
    b.push_str(&format!(
        "            <SingleSignOnService signRequest=\"{sign}\"\n"
    ));
    b.push_str(&format!("{pad}validateResponseSignature=\"{realm_sig}\"\n"));
    b.push_str(&format!(
        "{pad}validateAssertionSignature=\"{assertion_sig}\"\n"
    ));
    b.push_str(&format!("{pad}requestBinding=\"POST\"\n"));
    b.push_str(&format!("{pad}bindingUrl=\"{url}\"/>\n"));
    b.push_str(&format!(
        "            <SingleLogoutService signRequest=\"{sign}\"\n"
    ));
    b.push_str(&format!("{pad}signResponse=\"{sign}\"\n"));
    b.push_str(&format!("{pad}validateRequestSignature=\"{realm_sig}\"\n"));
    b.push_str(&format!("{pad}validateResponseSignature=\"{realm_sig}\"\n"));
    b.push_str(&format!("{pad}requestBinding=\"POST\"\n"));
    b.push_str(&format!("{pad}responseBinding=\"POST\"\n"));
    b.push_str(&format!("{pad}postBindingUrl=\"{url}\"\n"));
    b.push_str(&format!("{pad}redirectBindingUrl=\"{url}\"/>\n"));
    b.push_str("        </IDP>\n");
    b.push_str("    </SP>\n");
    b.push_str(close);
    Ok(Answer::text(b))
}

/// `keycloak-saml-subsystem-cli`.
fn saml_cli(realm: &Realm, client: &Client, base: &Base) -> Result<Answer, Failed> {
    let saml = Saml(client);
    let sign = saml.client_signature();
    let sp = format!(
        "/subsystem=keycloak-saml/secure-deployment=YOUR-WAR.war/SP={}",
        quote(&saml.entity_id())
    );
    let url = saml_protocol_url(realm, base);
    let mut b = String::from("/subsystem=keycloak-saml/secure-deployment=YOUR-WAR.war/:add\n\n");
    b.push_str(&format!(
        "{sp}/:add(sslPolicy={},logoutPage={}\n\n",
        ssl_required(realm),
        quote("SPECIFY YOUR LOGOUT PAGE!")
    ));
    if sign {
        b.push_str(&format!(
            "{sp}/Key=KEY1:add(signing=true, \\\nPrivateKeyPem={}, \\\nCertificatePem={})\n\n",
            quote(
                saml.signing_key()
                    .unwrap_or("PRIVATE KEY NOT SET UP OR KNOWN")
            ),
            quote(
                saml.signing_certificate()
                    .unwrap_or("YOU MUST CONFIGURE YOUR_CLIENT's SIGNING CERTIFICATE")
            ),
        ));
    }
    if saml.encryption() {
        b.push_str(&format!(
            "{sp}/Key=KEY2:add(encryption=true,PrivateKeyPem={})\n\n",
            quote(
                saml.encryption_key()
                    .unwrap_or("PRIVATE KEY NOT SET UP OR KNOWN")
            )
        ));
    }
    let (realm_sig, assertion_sig) = (saml.realm_signature(), saml.assertion_signature());
    b.push_str(&format!(
        "{sp}/IDP=idp/:add( \\\n    SingleSignOnService={{ \\\n        signRequest={sign}, \\\n        \
         validateResponseSignature={realm_sig}, \\\n        validateAssertionSignature={assertion_sig}, \\\n        \
         requestBinding=POST, \\\n        bindingUrl={url}}}, \\\n    SingleLogoutService={{ \\\n        \
         signRequest={sign}, \\\n        signResponse={sign}, \\\n        validateRequestSignature={realm_sig}, \\\n        \
         validateResponseSignature={realm_sig}, \\\n        requestBinding=POST, \\\n        responseBinding=POST, \\\n        \
         postBindingUrl={url}, \\\n        redirectBindingUrl={url}}} \\\n)\n\n"
    ));
    if sign {
        b.push_str(&format!(
            "{sp}/IDP=idp/:write-attribute(name=signatureAlgorithm,value={})\n\n",
            saml.signature_algorithm()?
        ));
        if let Some(c) = saml.canonicalization() {
            b.push_str(&format!(
                "{sp}/IDP=idp/:write-attribute(name=signatureCanonicalizationMethod,value={c})\n"
            ));
        }
    }
    Ok(Answer::text(b))
}

/// `String.trim().isEmpty()`.
fn blank(s: &str) -> bool {
    s.trim_matches(|c: char| c <= ' ').is_empty()
}

/// Characters `java.net.URI`'s parser rejects anywhere (the descriptor's `new URI(...)` then fails).
fn valid_uri(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}'
            )
    })
}

/// `SamlSPDescriptorClientInstallation.getSPDescriptorForClient`; any failure is logged and answers `""`.
fn sp_descriptor(client: &Client) -> String {
    let saml = Saml(client);
    let attr = |name: &str| client.attribute(name).map(str::to_owned);
    let (mut assertion_url, mut logout_url, mut login_binding) =
        if saml.flag("saml.force.post.binding") {
            (
                attr("saml_assertion_consumer_url_post"),
                attr("saml_single_logout_service_url_post"),
                HTTP_POST_BINDING,
            )
        } else {
            (
                attr("saml_assertion_consumer_url_redirect"),
                attr("saml_single_logout_service_url_redirect"),
                HTTP_REDIRECT_BINDING,
            )
        };
    let mut logout_binding = None;
    if saml.flag("saml.artifact.binding") {
        if let Some(url) = attr("saml_single_logout_service_url_artifact") {
            logout_binding = Some(HTTP_ARTIFACT_BINDING);
            logout_url = Some(url);
        } else {
            logout_binding = Some(login_binding);
        }
        assertion_url = attr("saml_artifact_binding_url");
        login_binding = HTTP_ARTIFACT_BINDING;
    }
    let management = client
        .columns
        .get("management_url")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let fallback = |url: Option<String>| -> String {
        url.filter(|u| !blank(u))
            .or_else(|| management.clone().filter(|u| !blank(u)))
            .unwrap_or_else(|| "ERROR:ENDPOINT_NOT_SET".into())
    };
    let assertion_url = fallback(assertion_url);
    let logout_url = fallback(logout_url);
    if !valid_uri(&assertion_url) || !valid_uri(&logout_url) {
        super::warn("Cannot generate SP metadata: java.net.URISyntaxException");
        return String::new();
    }
    // `getNameIDFormat()`: the four known names, anything else unspecified; unset is the default (unspecified too).
    let name_id_format = match client.attribute("saml_name_id_format") {
        Some("email") => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Some("persistent") => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        Some("transient") => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        _ => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    };
    ClientSpDescriptor {
        entity_id: client.client_id.clone(),
        id: format!("ID_{}", crate::crypto::uuid_v4()),
        authn_requests_signed: saml.client_signature(),
        want_assertions_signed: saml.assertion_signature(),
        want_assertions_encrypted: saml.encryption(),
        signing_certificate: saml.signing_certificate().map(str::to_owned),
        encryption_certificate: client
            .attribute("saml.encryption.certificate")
            .map(str::to_owned),
        logout: (logout_binding.unwrap_or(login_binding), logout_url),
        name_id_format: name_id_format.into(),
        assertion_consumer: (login_binding, assertion_url),
    }
    .write()
}

/// `SamlService.getIDPMetadataDescriptor`: signed when the realm's `saml.signature.algorithm` names a
/// `SignatureAlgorithm`; empty when building it throws.
fn idp_descriptor(realm: &Realm, base: &Base) -> Result<String, Failed> {
    Ok(crate::realm::saml_metadata::idp_metadata_descriptor(
        realm, base,
    ))
}

/// `wrapAt64Chars`: lines of at most 64 characters (`.` stops at line terminators).
fn wrap_at_64(text: &str) -> String {
    text.split(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        .flat_map(|line| {
            let chars: Vec<char> = line.chars().collect();
            chars
                .chunks(64)
                .map(|c| c.iter().collect::<String>())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A zip in `ZipOutputStream`'s shape: deflated entries in the order written.
fn zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, Failed> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in entries {
        if name.ends_with('/') {
            w.add_directory(name.as_str(), options)
                .map_err(|e| e.to_string())?;
        } else {
            w.start_file(name.as_str(), options)
                .map_err(|e| e.to_string())?;
            w.write_all(content).map_err(|e| e.to_string())?;
        }
    }
    Ok(w.finish().map_err(|e| e.to_string())?.into_inner())
}

/// The entries of `mod-auth-mellon` (`ModAuthMellonClientInstallation`), in order.
fn mellon_entries(client: &Client, idp_descriptor: &str) -> Vec<(String, Vec<u8>)> {
    let saml = Saml(client);
    let dir = client.client_id.replace(['/', ' '], "_");
    let mut entries = vec![
        (
            format!("{dir}/idp-metadata.xml"),
            idp_descriptor.as_bytes().to_vec(),
        ),
        (
            format!("{dir}/sp-metadata.xml"),
            sp_descriptor(client).into_bytes(),
        ),
    ];
    if saml.client_signature() {
        if let Some(key) = saml.signing_key() {
            entries.push((
                format!("{dir}/client-private-key.pem"),
                format!(
                    "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
                    wrap_at_64(key)
                )
                .into_bytes(),
            ));
        }
        if let Some(cert) = saml.signing_certificate() {
            entries.push((
                format!("{dir}/client-cert.pem"),
                format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                    wrap_at_64(cert)
                )
                .into_bytes(),
            ));
        }
    }
    entries
}

/// `mod-auth-mellon`.
fn mod_auth_mellon(realm: &Realm, client: &Client, base: &Base) -> Result<Answer, Failed> {
    let idp = idp_descriptor(realm, base)?;
    Ok(Answer::zip(zip(&mellon_entries(client, &idp))?))
}

// ---------------------------------------------------------------------------------------------------------------
// Docker
// ---------------------------------------------------------------------------------------------------------------

/// `DockerCertFileUtils.encodeAndPrettify`: the MIME encoder's 64-character lines between header and footer.
fn prettify(header: &str, der: &[u8], footer: &str) -> String {
    format!(
        "{header}\n{}\n{footer}",
        wrap_at_64(&crate::crypto::b64(der))
    )
}

/// The entries of `docker-v2-compose-yaml` (`DockerComposeYamlInstallationProvider`), in order: a fresh 2048-bit
/// registry key with a V1 self-signed certificate for the realm's name, and the realm's active RS256 certificate as
/// the trust chain.
fn compose_entries(
    realm_name: &str,
    client: &Client,
    base: &str,
    realm_certificate: &[u8],
    registry: &crate::crypto::RsaKey,
    now_millis: i64,
) -> Result<Vec<(String, Vec<u8>)>, Failed> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    use rsa::pkcs8::EncodePrivateKey as _;
    const ROOT: &str = "keycloak-docker-compose-yaml/";
    let yaml = format!(
        "registry:\n  image: registry:2\n  ports:\n    - 127.0.0.1:5000:5000\n  environment:\n    \
         REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY: /data\n    REGISTRY_HTTP_TLS_CERTIFICATE: /opt/certs/localhost.crt\n    \
         REGISTRY_HTTP_TLS_KEY: /opt/certs/localhost.key\n    \
         REGISTRY_AUTH_TOKEN_REALM: {base}realms/{realm}/protocol/docker-v2/auth\n    \
         REGISTRY_AUTH_TOKEN_SERVICE: {client}\n    REGISTRY_AUTH_TOKEN_ISSUER: {base}realms/{realm}\n    \
         REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE: /opt/certs/localhost_trust_chain.pem\n  volumes:\n    \
         - ./data:/data:z\n    - ./certs:/opt/certs:z",
        realm = realm_name,
        client = client.client_id,
    );
    let certificate = registry.self_signed_v1(realm_name, now_millis);
    // `PrivateKey.getEncoded()`: PKCS#8.
    let pkcs1 =
        crate::crypto::b64_decode(&registry.stored_private_key()).ok_or("the registry key")?;
    let private_key = rsa::PrivateKey::from_pkcs1_der(&pkcs1)
        .map_err(|e| e.to_string())?
        .to_pkcs8_der()
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec();
    let readme = DOCKER_COMPOSE_README.lines().collect::<Vec<_>>().join("\n");
    Ok(vec![
        (ROOT.into(), Vec::new()),
        (format!("{ROOT}docker-compose.yaml"), yaml.into_bytes()),
        (format!("{ROOT}data/"), Vec::new()),
        (format!("{ROOT}data/.gitignore"), b"*".to_vec()),
        (format!("{ROOT}certs/"), Vec::new()),
        (
            format!("{ROOT}certs/localhost.crt"),
            prettify(
                "-----BEGIN CERTIFICATE-----",
                &certificate,
                "-----END CERTIFICATE-----",
            )
            .into_bytes(),
        ),
        (
            format!("{ROOT}certs/localhost.key"),
            prettify(
                "-----BEGIN PRIVATE KEY-----",
                &private_key,
                "-----END PRIVATE KEY-----",
            )
            .into_bytes(),
        ),
        (
            format!("{ROOT}certs/localhost_trust_chain.pem"),
            prettify(
                "-----BEGIN CERTIFICATE-----",
                realm_certificate,
                "-----END CERTIFICATE-----",
            )
            .into_bytes(),
        ),
        (format!("{ROOT}README.md"), readme.into_bytes()),
    ])
}

/// `docker-v2-compose-yaml`.
fn docker_compose(realm: &Realm, client: &Client, base: &str) -> Result<Answer, Failed> {
    let key = realm
        .active_key("SIG", "RS256")
        .ok_or("no active RSA key")?;
    let Material::Rsa {
        certificate: Some(certificate),
        ..
    } = &key.material
    else {
        return Err("the active RSA key has no certificate".into());
    };
    let registry = crate::crypto::RsaKey::generate(2048)?;
    let entries = compose_entries(
        &realm.name,
        client,
        base,
        &certificate.der,
        &registry,
        crate::realm::seed::now_millis(),
    )?;
    Ok(Answer::zip(zip(&entries)?))
}

#[cfg(test)]
mod tests {
    //! The zip answers against the entries of zips the oracle answered (`installation/oracle/`, unpacked): the
    //! scenario harness carries text bodies only.
    use super::*;
    use std::collections::HashMap;
    use std::io::Read as _;

    const SIGN_KEY: &str = "MIIEpAIBAAKCAQEAsigningkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const SIGN_CERT: &str = "MIICsigningcertBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==";

    fn client(client_id: &str, attributes: &[(&str, &str)]) -> Client {
        Client {
            id: "id".into(),
            client_id: client_id.into(),
            enabled: true,
            public_client: false,
            bearer_only: false,
            secret: None,
            protocol: Some("saml".into()),
            full_scope_allowed: true,
            consent_required: false,
            direct_access_grants_enabled: false,
            service_accounts_enabled: false,
            client_authenticator_type: Some("client-secret".into()),
            surrogate_auth_required: false,
            not_before: 0,
            attributes: attributes
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<HashMap<_, _>>(),
            web_origins: Vec::new(),
            redirect_uris: Vec::new(),
            scopes: Vec::new(),
            mappers: Vec::new(),
            scope_mappings: Vec::new(),
            columns: HashMap::new(),
            flow_bindings: Vec::new(),
        }
    }

    fn unzip(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("a zip");
        (0..archive.len())
            .map(|i| {
                let mut f = archive.by_index(i).unwrap();
                let mut content = Vec::new();
                f.read_to_end(&mut content).unwrap();
                (f.name().unwrap().into_owned(), content)
            })
            .collect()
    }

    /// The oracle's ID is random.
    fn without_id(xml: &str) -> String {
        let start = xml.find(" ID=\"ID_").expect("an ID");
        let end = start + xml[start + 5..].find('"').unwrap() + 6;
        format!("{}{}", &xml[..start], &xml[end..])
    }

    fn between<'a>(s: &'a str, open: &str, close: &str) -> &'a str {
        let start = s.find(open).unwrap() + open.len();
        &s[start..start + s[start..].find(close).unwrap()]
    }

    #[test]
    fn the_idp_descriptor_matches_the_oracle_s() {
        let oracle = include_str!("installation/oracle/idp-metadata.xml");
        let kid = between(oracle, "<ds:KeyName>", "</ds:KeyName>");
        let certificate = crate::crypto::b64_decode(between(
            oracle,
            "<ds:X509Certificate>",
            "</ds:X509Certificate>",
        ));
        let ours = crate::realm::saml_metadata::IdpDescriptor {
            entity_id: "http://127.0.0.1:34260/realms/inst".into(),
            cache_seconds: None,
            protocol_url: "http://127.0.0.1:34260/realms/inst/protocol/saml".into(),
            signing_keys: vec![(kid.into(), certificate.unwrap())],
        }
        .write();
        assert_eq!(ours, oracle);
    }

    #[test]
    fn mod_auth_mellon_holds_the_descriptors_and_rfc_7468_pems() {
        let c = client(
            "m/a b",
            &[
                ("saml.client.signature", "true"),
                ("saml.force.post.binding", "true"),
                ("saml.signing.certificate", SIGN_CERT),
                ("saml.signing.private.key", SIGN_KEY),
            ],
        );
        let entries = unzip(&zip(&mellon_entries(&c, "<idp/>")).unwrap());
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "m_a_b/idp-metadata.xml",
                "m_a_b/sp-metadata.xml",
                "m_a_b/client-private-key.pem",
                "m_a_b/client-cert.pem"
            ]
        );
        assert_eq!(entries[0].1, b"<idp/>");
        assert_eq!(
            entries[2].1,
            include_bytes!("installation/oracle/client-private-key.pem")
        );
        assert_eq!(
            entries[3].1,
            include_bytes!("installation/oracle/client-cert.pem")
        );
    }

    #[test]
    fn an_oidc_client_s_mellon_zip_has_its_descriptors_only() {
        let mut c = client("conf", &[]);
        c.protocol = Some("openid-connect".into());
        let entries = unzip(&zip(&mellon_entries(&c, "")).unwrap());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0, "conf/sp-metadata.xml");
        assert_eq!(
            without_id(std::str::from_utf8(&entries[1].1).unwrap()),
            without_id(include_str!("installation/oracle/conf-sp-metadata.xml"))
        );
    }

    #[test]
    fn docker_compose_matches_the_oracle_s_layout_and_files() {
        let oracle_chain = include_str!("installation/oracle/localhost_trust_chain.pem");
        let realm_certificate = crate::crypto::b64_decode(
            &oracle_chain
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
        let c = client("saml-app", &[]);
        let registry = crate::crypto::RsaKey::generate(2048).unwrap();
        let entries = compose_entries(
            "inst",
            &c,
            "http://127.0.0.1:34260/",
            &realm_certificate,
            &registry,
            1_791_176_755_871,
        )
        .unwrap();
        let entries = unzip(&zip(&entries).unwrap());
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "keycloak-docker-compose-yaml/",
                "keycloak-docker-compose-yaml/docker-compose.yaml",
                "keycloak-docker-compose-yaml/data/",
                "keycloak-docker-compose-yaml/data/.gitignore",
                "keycloak-docker-compose-yaml/certs/",
                "keycloak-docker-compose-yaml/certs/localhost.crt",
                "keycloak-docker-compose-yaml/certs/localhost.key",
                "keycloak-docker-compose-yaml/certs/localhost_trust_chain.pem",
                "keycloak-docker-compose-yaml/README.md",
            ]
        );
        let file = |name: &str| -> String {
            let (_, content) = entries.iter().find(|(n, _)| n.ends_with(name)).unwrap();
            String::from_utf8(content.clone()).unwrap()
        };
        assert_eq!(
            file("docker-compose.yaml"),
            include_str!("installation/oracle/docker-compose.yaml")
        );
        assert_eq!(file(".gitignore"), "*");
        assert_eq!(
            file("README.md"),
            include_str!("installation/oracle/README.md")
        );
        assert_eq!(file("localhost_trust_chain.pem"), oracle_chain);
        // The registry key pair is fresh on every call: the same shape as the oracle's, a PKCS#8 key and a V1
        // certificate for CN=<realm> valid for ten years.
        let shape = |pem: &str| -> Vec<usize> { pem.lines().map(str::len).collect() };
        let key = file("localhost.key");
        assert_eq!(
            shape(&key).len(),
            shape(include_str!("installation/oracle/localhost.key")).len()
        );
        assert!(
            key.starts_with("-----BEGIN PRIVATE KEY-----\nMIIE")
                && key.ends_with("\n-----END PRIVATE KEY-----")
        );
        let body = |pem: &str| {
            crate::crypto::b64_decode(
                &pem.lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap()
        };
        assert!(
            crate::crypto::RsaKey::from_pkcs8_der(&body(&key)).is_some_and(|k| k.bits() == 2048)
        );
        let crt = file("localhost.crt");
        let oracle_crt = include_str!("installation/oracle/localhost.crt");
        assert_eq!(shape(&crt), shape(oracle_crt));
        let (ours, theirs) = (body(&crt), body(oracle_crt));
        assert_eq!(
            crate::realm::saml_metadata::subject_dn(&ours),
            crate::realm::saml_metadata::subject_dn(&theirs)
        );
        let validity = |der: &[u8]| {
            let (from, to) = crate::crypto::Certificate::from_stored(&crate::crypto::b64(der))
                .unwrap()
                .validity()
                .unwrap();
            to - from
        };
        assert_eq!(validity(&ours), validity(&theirs));
    }

    #[test]
    fn cli_quoting_escapes_backslashes_and_quotes() {
        assert_eq!(quote(r#"a\b"c"#), r#""a\\b\"c""#);
    }

    #[test]
    fn wrapping_keeps_lines_at_64_characters() {
        assert_eq!(
            wrap_at_64(&"a".repeat(130)),
            format!("{}\n{}\n{}", "a".repeat(64), "a".repeat(64), "aa")
        );
        assert_eq!(wrap_at_64(""), "");
    }
}
