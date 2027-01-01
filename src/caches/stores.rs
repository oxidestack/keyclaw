//! The cluster's TLS from the operator's PKCS #12 key store and trust store (`FileJGroupsCertificateProvider`): TLS 1.3,
//! a certificate from both ends, and no names checked, as a JDK `SSLSocket` checks none. The stores are read again when
//! their files change. A peer is accepted when its certificate is one of the trust store's, or chains to one.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use jgroups::transport::BoxFuture;
use jgroups::transport::tcp::socket::{
    Accepting, Connection, Listener, PlainSockets, SocketFactory, SocketOptions,
};
use jgroups::transport::tcp::tls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use jgroups::transport::tcp::tls::rustls::client::{
    Resumption, verify_server_cert_signed_by_trust_anchor,
};
use jgroups::transport::tcp::tls::rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, ring, verify_tls13_signature_with_raw_key,
};
use jgroups::transport::tcp::tls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use jgroups::transport::tcp::tls::rustls::server::danger::{
    ClientCertVerified, ClientCertVerifier,
};
use jgroups::transport::tcp::tls::rustls::server::{
    NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier,
};
use jgroups::transport::tcp::tls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use jgroups::transport::tcp::tls::rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    PeerIncompatible, RootCertStore, ServerConfig, SignatureScheme, version,
};
use tokio::io::{AsyncRead, AsyncWrite, BufWriter};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

/// How long a handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the two files are looked at (`org.infinispan.commons.util.FileWatcher`'s period).
pub(super) const WATCH: Duration = Duration::from_secs(2);

/// `SslContextFactory`'s failure, as the oracle prints it.
const NO_CONTEXT: [&str; 2] = [
    "Could not initialize SSL",
    "Error while initializing SSL context",
];

const BAD_PADDING: &str = "failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.";

/// A store's file and password. Deliberately not `Debug`.
pub(super) struct Store {
    pub path: PathBuf,
    pub password: String,
}

impl Store {
    fn read(&self) -> Result<p12_keystore::KeyStore, Vec<String>> {
        let failed = |more: &[&str]| {
            NO_CONTEXT
                .iter()
                .chain(more)
                .map(|line| (*line).to_owned())
                .collect::<Vec<_>>()
        };
        let data = std::fs::read(&self.path).map_err(|_| failed(&[]))?;
        p12_keystore::KeyStore::from_pkcs12(
            &data,
            &self.password,
            p12_keystore::Pkcs12ImportPolicy::Strict,
        )
        .map_err(|e| match e {
            p12_keystore::error::Error::MacError(_)
            | p12_keystore::error::Error::UnpadError
            | p12_keystore::error::Error::Pkcs5Error(_) => {
                failed(&["keystore password was incorrect", BAD_PADDING])
            }
            _ => failed(&[]),
        })
    }

    /// When the file was last written, and its size.
    fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.modified().ok()?, metadata.len()))
    }
}

#[derive(Debug)]
struct Pin {
    der: CertificateDer<'static>,
    not_before: Duration,
    not_after: Duration,
}

/// What the trust store holds.
#[derive(Debug)]
struct Trust {
    pins: Box<[Pin]>,
    /// The same certificates as authorities; one that webpki cannot read as an authority is only a pin.
    roots: Arc<RootCertStore>,
    chains: Option<Arc<dyn ClientCertVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Trust {
    fn new(provider: &Arc<CryptoProvider>, trusted: Vec<CertificateDer<'static>>) -> Trust {
        let mut roots = RootCertStore::empty();
        let mut pins = Vec::with_capacity(trusted.len());
        for der in trusted {
            let _ = roots.add(der.clone());
            if let Ok(certificate) = Certificate::from_der(&der) {
                let validity = certificate.tbs_certificate.validity;
                pins.push(Pin {
                    not_before: validity.not_before.to_unix_duration(),
                    not_after: validity.not_after.to_unix_duration(),
                    der,
                });
            }
        }
        let roots = Arc::new(roots);
        let chains = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .ok();
        Trust {
            pins: pins.into(),
            roots,
            chains,
            algorithms: provider.signature_verification_algorithms,
        }
    }

    /// Whether `certificate` is one of the trust store's, and then whether it holds now.
    fn pinned(&self, certificate: &CertificateDer<'_>, now: UnixTime) -> Option<Result<(), Error>> {
        let pin = self.pins.iter().find(|pin| pin.der == *certificate)?;
        let now = Duration::from_secs(now.as_secs());
        Some(if now < pin.not_before {
            Err(CertificateError::NotValidYet.into())
        } else if now > pin.not_after {
            Err(CertificateError::Expired.into())
        } else {
            Ok(())
        })
    }

    fn signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let bad = |_| Error::InvalidCertificate(CertificateError::BadEncoding);
        let spki = Certificate::from_der(certificate)
            .map_err(bad)?
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(bad)?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            signature,
            &self.algorithms,
        )
    }
}

impl ServerCertVerifier for Trust {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.pinned(certificate, now) {
            Some(held) => held?,
            None => verify_server_cert_signed_by_trust_anchor(
                &ParsedCertificate::try_from(certificate)?,
                &self.roots,
                intermediates,
                now,
                self.algorithms.all,
            )?,
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for Trust {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if let Some(held) = self.pinned(certificate, now) {
            held?;
            return Ok(ClientCertVerified::assertion());
        }
        match &self.chains {
            Some(chains) => chains.verify_client_cert(certificate, intermediates, now),
            None => Err(CertificateError::UnknownIssuer.into()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Both ends of a connection, configured from one reading of the stores.
struct Ends {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

/// Reads the two stores. No line of a failure holds anything of theirs.
fn load(key_store: &Store, trust_store: &Store) -> Result<Ends, Vec<String>> {
    let unusable = || NO_CONTEXT.map(str::to_owned).to_vec();
    let keys = key_store.read()?;
    let (_, entry) = keys.private_key_chain().ok_or_else(unusable)?;
    let chain: Vec<CertificateDer<'static>> = entry
        .certs()
        .iter()
        .map(|c| CertificateDer::from(c.as_der().to_vec()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(entry.key().as_der().to_vec()));

    let trusted: Vec<CertificateDer<'static>> = trust_store
        .read()?
        .entries()
        .filter_map(|(_, entry)| match entry {
            p12_keystore::KeyStoreEntry::Certificate(certificate) => Some(certificate),
            p12_keystore::KeyStoreEntry::PrivateKeyChain(entry) => entry.certs().first(),
            _ => None,
        })
        .map(|c| CertificateDer::from(c.as_der().to_vec()))
        .collect();

    // `ring`, as jgroups takes it for the shared certificate.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    if chain.is_empty() {
        return Err(unusable());
    }
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| unusable())?;
    let own = Arc::new(SingleCertAndKey::from(CertifiedKey::new(chain, signing)));
    let trust = Arc::new(Trust::new(&provider, trusted));

    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| unusable())?
        .with_client_cert_verifier(trust.clone())
        .with_cert_resolver(own.clone());
    // A resumed session would be accepted without its certificate being looked at again.
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(NoServerSessionStorage {});
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| unusable())?
        .dangerous()
        .with_custom_certificate_verifier(trust)
        .with_client_cert_resolver(own);
    client.resumption = Resumption::disabled();
    Ok(Ends {
        client: Arc::new(client),
        server: Arc::new(server),
    })
}

/// The sockets of a channel whose certificates come from the two stores.
pub(super) struct StoreSockets {
    key_store: Store,
    trust_store: Store,
    ends: Arc<RwLock<Arc<Ends>>>,
    /// What the files were just before they were first read.
    opened: Stamps,
}

fn current(ends: &RwLock<Arc<Ends>>) -> Arc<Ends> {
    ends.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What the two files were when they were read.
pub(super) type Stamps = [Option<(SystemTime, u64)>; 2];

impl StoreSockets {
    pub(super) fn open(key_store: Store, trust_store: Store) -> Result<StoreSockets, Vec<String>> {
        let opened = [&key_store, &trust_store].map(|store| Store::stamp(&store.path));
        let ends = load(&key_store, &trust_store)?;
        Ok(StoreSockets {
            key_store,
            trust_store,
            ends: Arc::new(RwLock::new(Arc::new(ends))),
            opened,
        })
    }

    pub(super) fn stamps(&self) -> Stamps {
        [&self.key_store, &self.trust_store].map(|store| Store::stamp(&store.path))
    }

    pub(super) fn opened(&self) -> Stamps {
        self.opened
    }

    /// Reads the stores again; one that cannot be read leaves what was read before in use.
    pub(super) fn reload(&self) -> Result<(), Vec<String>> {
        let ends = load(&self.key_store, &self.trust_store)?;
        *self.ends.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(ends);
        Ok(())
    }
}

async fn within<T>(handshake: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
}

fn split(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Connection {
    let (read, write) = tokio::io::split(stream);
    // A frame is written as its length, then its bytes: buffered, a small one leaves as one record.
    Connection {
        read: Box::new(read),
        write: Box::new(BufWriter::new(write)),
    }
}

impl SocketFactory for StoreSockets {
    fn bind(
        &self,
        addr: SocketAddr,
        options: SocketOptions,
    ) -> BoxFuture<'_, io::Result<Box<dyn Listener>>> {
        Box::pin(async move {
            let listener = PlainSockets.bind(addr, options).await?;
            Ok(Box::new(StoreListener {
                listener,
                ends: self.ends.clone(),
            }) as Box<dyn Listener>)
        })
    }

    fn connect(
        &self,
        addr: SocketAddr,
        options: SocketOptions,
    ) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(async move {
            let plain = PlainSockets.connect(addr, options).await?;
            let stream = tokio::io::join(plain.read, plain.write);
            let connector = TlsConnector::from(current(&self.ends).client.clone());
            let name = ServerName::IpAddress(addr.ip().into());
            Ok(split(within(connector.connect(name, stream)).await?))
        })
    }
}

struct StoreListener {
    listener: Box<dyn Listener>,
    ends: Arc<RwLock<Arc<Ends>>>,
}

impl Listener for StoreListener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    fn accept(&self) -> BoxFuture<'_, io::Result<Accepting>> {
        Box::pin(async move { Ok(self.accept_from().await?.0) })
    }

    fn accept_from(&self) -> BoxFuture<'_, io::Result<(Accepting, Option<SocketAddr>)>> {
        Box::pin(async move {
            let (accepting, peer) = self.listener.accept_from().await?;
            let acceptor = TlsAcceptor::from(current(&self.ends).server.clone());
            let accepting = Box::pin(async move {
                let plain = accepting.await?;
                let stream = tokio::io::join(plain.read, plain.write);
                Ok(split(within(acceptor.accept(stream)).await?))
            }) as Accepting;
            Ok((accepting, peer))
        })
    }
}

#[cfg(test)]
mod tests {
    use jgroups::transport::tcp::socket::PlainSockets;
    use jgroups::transport::tcp::tls::rustls::HandshakeKind;
    use p12_keystore::{Certificate as Bag, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::mtls::Mtls;
    use super::*;

    const PASSWORD: &str = "store-password";

    /// One party's certificate (self-signed, or signed by `ca`) and the key.
    struct Identity {
        certificate: Vec<u8>,
        key: Vec<u8>,
    }

    fn identity(ca: Option<&Issuer<'_, KeyPair>>) -> Identity {
        let key = KeyPair::generate().unwrap();
        // No subject alternative name: a JDK's `SSLSocket` checks no name.
        let params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let certificate = match ca {
            Some(ca) => params.signed_by(&key, ca).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        Identity {
            certificate: certificate.der().to_vec(),
            key: key.serialize_der(),
        }
    }

    fn write(path: &Path, entry: KeyStoreEntry) {
        let mut store = KeyStore::new();
        store.add_entry("jgroups", entry);
        std::fs::write(path, store.writer(PASSWORD).write().unwrap()).unwrap();
    }

    fn trust_entry(trusted: &[u8]) -> KeyStoreEntry {
        KeyStoreEntry::Certificate(Bag::from_der(trusted).unwrap())
    }

    fn directory(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("keyclaw-stores-{}-{tag}", std::process::id()))
    }

    /// A key store holding `own` and a trust store holding `trusted`, in `directory(tag)`.
    fn files(tag: &str, own: &Identity, trusted: &[u8]) -> (Store, Store) {
        let dir = directory(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let store = |name: &str, entry: KeyStoreEntry| {
            let path = dir.join(name);
            write(&path, entry);
            Store {
                path,
                password: PASSWORD.to_owned(),
            }
        };
        let chain = PrivateKeyChain::new(
            &[1u8][..],
            PrivateKey::from_der(&own.key).unwrap(),
            [Bag::from_der(&own.certificate).unwrap()],
        );
        let keys = store("keys.p12", KeyStoreEntry::PrivateKeyChain(chain));
        (keys, store("trust.p12", trust_entry(trusted)))
    }

    /// Sockets over such stores, whose files are gone once read.
    fn sockets(tag: &str, own: &Identity, trusted: &[u8]) -> StoreSockets {
        let (keys, trust) = files(tag, own, trusted);
        let sockets = StoreSockets::open(keys, trust).unwrap();
        std::fs::remove_dir_all(directory(tag)).unwrap();
        sockets
    }

    /// Whether `client` and `server` get a byte from one to the other and back.
    async fn talk(client: &dyn SocketFactory, server: &dyn SocketFactory) -> (bool, bool) {
        let listener = server
            .bind("127.0.0.1:0".parse().unwrap(), SocketOptions::new(true))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let serve = async {
            let (accepting, peer) = listener.accept_from().await.unwrap();
            assert!(peer.is_some());
            let mut connection = accepting.await.ok()?;
            let byte = connection.read.read_u8().await.ok()?;
            connection.write.write_u8(byte).await.ok()?;
            connection.write.flush().await.ok()?;
            Some(byte)
        };
        let call = async {
            let mut connection = client
                .connect(address, SocketOptions::new(true))
                .await
                .ok()?;
            connection.write.write_u8(7).await.ok()?;
            connection.write.flush().await.ok()?;
            connection.read.read_u8().await.ok()
        };
        let (served, called) = tokio::join!(serve, call);
        (served == Some(7), called == Some(7))
    }

    #[tokio::test]
    async fn only_a_holder_of_a_trusted_certificate_is_let_in() {
        let shared = identity(None);
        let other = identity(None);
        let node = sockets("node", &shared, &shared.certificate);
        let peer = sockets("peer", &shared, &shared.certificate);
        assert_eq!(talk(&peer, &node).await, (true, true));

        // A stranger's certificate, which it trusts alone: refused whichever end it is.
        let stranger = sockets("stranger", &other, &other.certificate);
        assert_eq!(talk(&stranger, &node).await, (false, false));
        assert_eq!(talk(&node, &stranger).await, (false, false));
        // One that trusts the cluster's certificate but does not hold it: the other end refuses it.
        let impostor = sockets("impostor", &other, &shared.certificate);
        assert_eq!(talk(&impostor, &node).await, (false, false));
        assert_eq!(talk(&node, &impostor).await, (false, false));
        // No TLS at all.
        assert!(!talk(&PlainSockets, &node).await.0);
        assert!(!talk(&node, &PlainSockets).await.1);
    }

    #[tokio::test]
    async fn a_certificate_signed_by_a_trusted_authority_is_let_in_without_its_name() {
        let authority = |tag: &str| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![tag.to_owned()]).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let certificate = params.self_signed(&key).unwrap().der().to_vec();
            (certificate, Issuer::new(params, key))
        };
        let (trusted, ca) = authority("ca");
        let (_, foreign) = authority("foreign");
        let node = sockets("ca-node", &identity(Some(&ca)), &trusted);
        let peer = sockets("ca-peer", &identity(Some(&ca)), &trusted);
        assert_eq!(talk(&peer, &node).await, (true, true));
        let stranger = sockets("ca-stranger", &identity(Some(&foreign)), &trusted);
        assert_eq!(talk(&stranger, &node).await, (false, false));
        assert_eq!(talk(&node, &stranger).await, (false, false));
    }

    #[tokio::test]
    async fn a_copied_certificate_without_its_key_is_refused_at_both_ends() {
        let shared = identity(None);
        let node = sockets("key-node", &shared, &shared.certificate);
        let copy = Identity {
            certificate: shared.certificate.clone(),
            key: identity(None).key,
        };
        let thief = sockets("key-thief", &copy, &shared.certificate);
        // The node checks the signature of the one that calls, then of the one it calls.
        assert_eq!(talk(&thief, &node).await, (false, false));
        assert_eq!(talk(&node, &thief).await, (false, false));
    }

    #[tokio::test]
    async fn a_client_without_a_certificate_is_refused() {
        let shared = identity(None);
        let node = sockets("anonymous", &shared, &shared.certificate);
        let (_, trust) = verifier(&shared);
        let client = builder_client(trust).with_no_client_auth();
        let (client_kind, server_kind) =
            handshake(Arc::new(client), current(&node.ends).server.clone()).await;
        assert!(server_kind.is_none(), "{client_kind:?}");
    }

    /// A certificate of `key`, valid from the first day of `from` to the first day of `to`.
    fn dated(from: i32, to: i32) -> Identity {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.not_before = rcgen::date_time_ymd(from, 1, 1);
        params.not_after = rcgen::date_time_ymd(to, 1, 1);
        Identity {
            certificate: params.self_signed(&key).unwrap().der().to_vec(),
            key: key.serialize_der(),
        }
    }

    #[tokio::test]
    async fn a_trusted_certificate_outside_its_validity_is_refused_at_both_ends() {
        let good = identity(None);
        for (tag, from, to, holds) in [
            ("expired", 2000, 2001, false),
            ("early", 2200, 2201, false),
            ("current", 2000, 2201, true),
        ] {
            // Each trusts the other's certificate, so the dated one is looked at by the node alone.
            let other = dated(from, to);
            let node = sockets(&format!("{tag}-node"), &good, &other.certificate);
            let peer = sockets(&format!("{tag}-peer"), &other, &good.certificate);
            assert_eq!(talk(&peer, &node).await, (holds, holds), "{tag}: calls in");
            assert_eq!(talk(&node, &peer).await, (holds, holds), "{tag}: is called");
        }
    }

    fn provider() -> Arc<CryptoProvider> {
        #[allow(deprecated)]
        Arc::new(ring::default_provider())
    }

    /// `own`'s certificate chain and key, and a verifier that trusts it.
    fn verifier(
        own: &Identity,
    ) -> (
        (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
        Arc<Trust>,
    ) {
        let certificate = CertificateDer::from(own.certificate.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own.key.clone()));
        let trust = Arc::new(Trust::new(&provider(), vec![certificate.clone()]));
        ((vec![certificate], key), trust)
    }

    fn builder_client(
        trust: Arc<Trust>,
    ) -> jgroups::transport::tcp::tls::rustls::ConfigBuilder<
        ClientConfig,
        jgroups::transport::tcp::tls::rustls::client::WantsClientCert,
    > {
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(trust)
    }

    /// One connection in memory, a byte each way (a client takes its session ticket as it reads): what kind of
    /// handshake each end saw, `None` for an end that refused.
    async fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> (Option<HandshakeKind>, Option<HandshakeKind>) {
        let (near, far) = tokio::io::duplex(1 << 16);
        let call = async {
            let name = ServerName::try_from("node").unwrap();
            let mut stream = TlsConnector::from(client).connect(name, near).await.ok()?;
            stream.write_u8(7).await.ok()?;
            stream.flush().await.ok()?;
            stream.read_u8().await.ok()?;
            stream.get_ref().1.handshake_kind()
        };
        let serve = async {
            let mut stream = TlsAcceptor::from(server).accept(far).await.ok()?;
            let byte = stream.read_u8().await.ok()?;
            stream.write_u8(byte).await.ok()?;
            stream.flush().await.ok()?;
            stream.get_ref().1.handshake_kind()
        };
        tokio::join!(call, serve)
    }

    #[tokio::test]
    async fn no_session_is_resumed_at_either_end() {
        let shared = identity(None);
        let node = current(&sockets("resume", &shared, &shared.certificate).ends);
        // Ends as rustls makes them, which resume.
        let ((chain, key), trust) = verifier(&shared);
        let client = builder_client(trust.clone())
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .unwrap();
        let server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_client_cert_verifier(trust)
            .with_single_cert(chain, key)
            .unwrap();
        let (client, server) = (Arc::new(client), Arc::new(server));
        let full = Some(HandshakeKind::Full);
        let resumed = Some(HandshakeKind::Resumed);
        for (client, server, second) in [
            // The test sees a resumption where there is one.
            (client.clone(), server.clone(), resumed),
            (client, node.server.clone(), full),
            (node.client.clone(), server, full),
        ] {
            assert_eq!(
                handshake(client.clone(), server.clone()).await,
                (full, full)
            );
            assert_eq!(handshake(client, server).await, (second, second));
        }
    }

    /// Needs the paused clock only to spare the wait: the pause comes once both ends are connected.
    #[tokio::test]
    async fn a_silent_peer_is_given_up() {
        let shared = identity(None);
        let node = sockets("silent", &shared, &shared.certificate);
        let any = "127.0.0.1:0".parse().unwrap();
        let listener = node.bind(any, SocketOptions::new(true)).await.unwrap();
        let _caller = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepting, _) = listener.accept_from().await.unwrap();
        let mute = tokio::net::TcpListener::bind(any).await.unwrap();
        let call = node.connect(mute.local_addr().unwrap(), SocketOptions::new(true));
        let held = async {
            let held = mute.accept().await.unwrap();
            tokio::time::pause();
            held
        };
        let (accepted, called, _held) = tokio::time::timeout(HANDSHAKE_TIMEOUT * 3, async {
            tokio::join!(accepting, call, held)
        })
        .await
        .expect("both ends give up");
        assert_eq!(accepted.err().unwrap().kind(), io::ErrorKind::TimedOut);
        assert_eq!(called.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn store_files_that_change_are_read_again_those_changed_before_the_watch_too() {
        let (first, second) = (identity(None), identity(None));
        let peer = sockets("watch-peer", &first, &first.certificate);
        for (tag, before_the_watch) in [("watch-early", true), ("watch-late", false)] {
            let (keys, trust) = files(tag, &first, &first.certificate);
            let path = trust.path.clone();
            let node = Arc::new(StoreSockets::open(keys, trust).unwrap());
            assert_eq!(talk(&peer, &*node).await, (true, true));
            // The trust store now holds another certificate: the peer's is to be refused.
            let change = || write(&path, trust_entry(&second.certificate));
            if before_the_watch {
                change();
            }
            let (_views, seen) = tokio::sync::watch::channel(None);
            let manager = Mtls::Stores(node.clone()).start(seen);
            if !before_the_watch {
                tokio::time::sleep(WATCH / 4).await;
                change();
            }
            let deadline = tokio::time::Instant::now() + WATCH * 3;
            while talk(&peer, &*node).await != (false, false) {
                assert!(tokio::time::Instant::now() < deadline, "{tag}: not read");
                tokio::time::sleep(WATCH / 10).await;
            }
            manager.stop();
            std::fs::remove_dir_all(directory(tag)).unwrap();
        }
    }
}
