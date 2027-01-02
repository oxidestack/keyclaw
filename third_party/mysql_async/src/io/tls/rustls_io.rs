use std::sync::Arc;

use rustls::{
    client::{
        danger::{ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{pem, CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};

pub(crate) use tokio_rustls::TlsConnector;

use crate::{io::Endpoint, Result, SslOpts, TlsError};

impl SslOpts {
    async fn load_root_certs(&self) -> crate::Result<Vec<CertificateDer<'static>>> {
        let mut output = Vec::new();

        for root_cert in self.root_certs() {
            let root_cert_data = root_cert.read().await?;
            let mut seen = false;
            for cert in pem::SliceIter::<CertificateDer<'_>>::new(&root_cert_data) {
                seen = true;
                output.push(cert?);
            }

            if !seen && !root_cert_data.is_empty() {
                output.push(CertificateDer::from(root_cert_data.into_owned()));
            }
        }

        Ok(output)
    }

    pub(crate) async fn build_tls_connector(&self) -> Result<TlsConnector> {
        let mut root_store = RootCertStore::empty();
        // keyclaw: no built-in web roots (webpki-roots is CDLA-Permissive-2.0, off the CNCF licence allowlist); the
        // caller supplies the roots it trusts through `SslOpts::with_root_certs`.

        for cert in self.load_root_certs().await? {
            root_store.add(cert)?;
        }

        // keyclaw: the versions and the suites the caller allows.
        let mut provider = ClientConfig::builder().crypto_provider().as_ref().clone();
        if let Some(suites) = self.cipher_suites() {
            provider
                .cipher_suites
                .retain(|suite| suites.contains(&u16::from(suite.suite())));
        }
        let versions: Vec<_> = rustls::ALL_VERSIONS
            .iter()
            .copied()
            .filter(|version| {
                self.protocol_versions()
                    .map_or(true, |allowed| allowed.contains(&u16::from(version.version)))
            })
            .collect();
        let config_builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)?
            .with_root_certificates(root_store.clone());

        let mut config = if let Some(identity) = self.client_identity() {
            let (cert_chain, priv_key) = identity.load().await?;
            config_builder.with_client_auth_cert(cert_chain, priv_key)?
        } else {
            config_builder.with_no_client_auth()
        };

        let mut dangerous = config.dangerous();
        // keyclaw: with no root store (no built-in roots any more) a verifier cannot be built, and one that accepts every
        // certificate has no use for it: the signatures are checked with ring's algorithms either way.
        let web_pki_verifier = if self.accept_invalid_certs() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder(Arc::new(root_store))
                    .build()
                    .map_err(TlsError::from)?,
            )
        };
        let dangerous_verifier = DangerousVerifier::new(
            self.accept_invalid_certs(),
            self.skip_domain_validation(),
            web_pki_verifier,
            self.untrusted_leaf().cloned(),
            self.leaf_sink().cloned(),
            self.cert_policy().cloned(),
        );
        dangerous.set_certificate_verifier(Arc::new(dangerous_verifier));
        let client_config = Arc::new(config);
        Ok(TlsConnector::from(client_config))
    }
}

impl Endpoint {
    pub async fn make_secure(
        &mut self,
        domain: String,
        tls_connector: &TlsConnector,
    ) -> Result<()> {
        #[cfg(unix)]
        if self.is_socket() {
            // won't secure socket connection
            return Ok(());
        }

        *self = match self {
            Endpoint::Plain(ref mut stream) => {
                let stream = stream.take().unwrap();

                let server_name = ServerName::try_from(domain.as_str())
                    .map_err(TlsError::InvalidDnsName)?
                    .to_owned();
                let connection = tls_connector.connect(server_name, stream).await?;

                Endpoint::Secure(connection)
            }
            Endpoint::Secure(_) => unreachable!(),
            #[cfg(unix)]
            Endpoint::Socket(_) => unreachable!(),
        };

        Ok(())
    }
}

#[derive(Debug)]
struct DangerousVerifier {
    accept_invalid_certs: bool,
    skip_domain_validation: bool,
    verifier: Option<Arc<WebPkiServerVerifier>>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
    untrusted_leaf: Option<crate::opts::UntrustedLeaf>,
    leaf_sink: Option<crate::opts::UntrustedLeaf>,
    cert_policy: Option<crate::opts::CertPolicy>,
}

impl DangerousVerifier {
    fn new(
        accept_invalid_certs: bool,
        skip_domain_validation: bool,
        verifier: Option<Arc<WebPkiServerVerifier>>,
        untrusted_leaf: Option<crate::opts::UntrustedLeaf>,
        leaf_sink: Option<crate::opts::UntrustedLeaf>,
        cert_policy: Option<crate::opts::CertPolicy>,
    ) -> Self {
        Self {
            untrusted_leaf,
            leaf_sink,
            cert_policy,
            accept_invalid_certs,
            skip_domain_validation,
            verifier,
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl DangerousVerifier {
    /// keyclaw: `CertPolicy::trusted_itself` for this server.
    fn trusted_itself(
        &self,
        end_entity: &CertificateDer<'_>,
        server_name: &ServerName<'_>,
    ) -> Option<bool> {
        let check = self.cert_policy.as_ref()?.trusted_itself.as_ref()?;
        check(end_entity.as_ref(), &server_name.to_str())
    }
}

impl ServerCertVerifier for DangerousVerifier {
    // fn verify_server_cert(
    //     &self,
    //     end_entity: &Certificate,
    //     intermediates: &[Certificate],
    //     server_name: &rustls::ServerName,
    //     scts: &mut dyn Iterator<Item = &[u8]>,
    //     ocsp_response: &[u8],
    //     now: std::time::SystemTime,
    // ) -> std::result::Result<rustls::client::ServerCertVerified, rustls::Error> {
    //     if self.accept_invalid_certs {
    //         Ok(rustls::client::ServerCertVerified::assertion())
    //     } else {
    //         match self.verifier.verify_server_cert(
    //             end_entity,
    //             intermediates,
    //             server_name,
    //             scts,
    //             ocsp_response,
    //             now,
    //         ) {
    //             Ok(assertion) => Ok(assertion),
    //             Err(ref e)
    //                 if e.to_string().contains("NotValidForName") && self.skip_domain_validation =>
    //             {
    //                 Ok(rustls::client::ServerCertVerified::assertion())
    //             }
    //             Err(e) => Err(e),
    //         }
    //     }
    // }
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::prelude::v1::Result<ServerCertVerified, rustls::Error> {
        // keyclaw: every verified server's end-entity certificate goes to the leaf sink, whatever the outcome.
        if let Some(sink) = &self.leaf_sink {
            if let Ok(mut slot) = sink.0.lock() {
                *slot = Some(end_entity.as_ref().to_vec());
            }
        }
        if self.accept_invalid_certs {
            // keyclaw: the dates are still checked when the caller's policy asks.
            if let Some(check) = self.cert_policy.as_ref().and_then(|p| p.validity.as_ref()) {
                let mut chain: Vec<&[u8]> = vec![end_entity.as_ref()];
                chain.extend(intermediates.iter().map(|c| c.as_ref()));
                match check(&chain) {
                    Some(crate::opts::Validity::Expired) => {
                        return Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::Expired,
                        ))
                    }
                    Some(crate::opts::Validity::NotYetValid) => {
                        return Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::NotValidYet,
                        ))
                    }
                    None => {}
                }
            }
            Ok(ServerCertVerified::assertion())
        } else {
            let Some(verifier) = &self.verifier else {
                return Err(rustls::Error::General(
                    "no certificate verifier".to_owned(),
                ));
            };
            // keyclaw: the caller's check of the chain comes first.
            let checked = match self.cert_policy.as_ref().and_then(|p| p.chain.as_ref()) {
                Some(check) => check(end_entity, intermediates, now),
                None => Ok(()),
            };
            match checked.and_then(|()| {
                verifier.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            }) {
                Ok(assertion) => Ok(assertion),
                // keyclaw: matched on the error, not its text (rustls 0.23 prints "certificate not valid for name"),
                // so that skipping the host name check works.
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. },
                )) if self.skip_domain_validation => Ok(ServerCertVerified::assertion()),
                // keyclaw: a certificate without alternative names is matched by its common name.
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. },
                )) if self.cert_policy.as_ref().is_some_and(|p| {
                    p.name_fallback
                        .as_ref()
                        .is_some_and(|f| f(end_entity.as_ref(), &server_name.to_str()))
                }) =>
                {
                    Ok(ServerCertVerified::assertion())
                }
                // keyclaw: a certificate that is itself trusted needs no chain, only the host name.
                Err(rustls::Error::InvalidCertificate(_))
                    if self.trusted_itself(end_entity, server_name).is_some() =>
                {
                    if self.skip_domain_validation
                        || self.trusted_itself(end_entity, server_name) == Some(true)
                    {
                        Ok(ServerCertVerified::assertion())
                    } else {
                        Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::NotValidForNameContext {
                                expected: server_name.to_owned(),
                                presented: Vec::new(),
                            },
                        ))
                    }
                }
                Err(
                    e @ rustls::Error::InvalidCertificate(
                        rustls::CertificateError::NotValidForName
                        | rustls::CertificateError::NotValidForNameContext { .. },
                    ),
                ) => Err(e),
                // keyclaw: with a sink a chain that does not validate (an expired certificate included, MariaDB
                // Connector/J only rethrows its own `CertificateExpiredException`, which PKIX wraps) is let through,
                // and the login has to prove the certificate.
                Err(rustls::Error::InvalidCertificate(reason)) => match &self.untrusted_leaf {
                    Some(sink) => {
                        let mut slot = sink.0.lock().map_err(|_| {
                            rustls::Error::General("the certificate sink is poisoned".to_owned())
                        })?;
                        *slot = Some(end_entity.as_ref().to_vec());
                        Ok(ServerCertVerified::assertion())
                    }
                    None => Err(rustls::Error::InvalidCertificate(reason)),
                },
                Err(e) => Err(e),
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::prelude::v1::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::prelude::v1::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}
