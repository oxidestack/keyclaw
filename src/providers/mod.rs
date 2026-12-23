//! Provider JARs in `providers/`. Keycloak picks up every JAR there and registers the factories its
//! `META-INF/services` files declare; keyclaw recognises the JARs it knows and enables a native implementation of
//! each, behaving as that JAR does inside Keycloak.
//!
//! A JAR is identified without unpacking it, from its zip central directory: the names, sizes and CRC-32s of its
//! `META-INF/services` files (which factories it declares) and of its Maven `pom.properties` (its coordinates and
//! version). A JAR with the same factories but another version is not recognised.
//!
//! Recognised today:
//! - `org.keycloak.testframework:keycloak-test-framework-remote-providers:26.5.3`, which upstream's new test framework
//!   deploys into every server it starts (`RemoteProvidersSupplier`): the realm resources `testing-timeoffset`
//!   ([`timeoffset`]) and `testing-run-on-server` ([`run_on_server`]).
//! - `org.keycloak.tests:keycloak-tests-custom-providers:26.5.3`, which upstream's suites name with
//!   `config.dependency(...)`: of its factories, the test component SPI's `test-component` (`crate::admin::components`)
//!   and the storage factories `user-password-map-arq` and `hardcoded-client` ([`custom_storage`]).
//! - `org.keycloak.testsuite:integration-arquillian-testsuite-providers:26.5.3`, which upstream's old Arquillian suite
//!   deploys into every server: of its factories, the realm resource `testing`'s lifecycle endpoints, the
//!   `event-queue` and `event-queue-context-details` event listeners ([`testsuite`]), the built-in overrides'
//!   `KC-SERVICES0047` lines ([`spi_may_change`]) and the custom OIDC well-known factory ([`well_known`]).
//! - `org.keycloak.tests:keycloak-tests-custom-scripts:26.5.3`, which upstream's partial import tests name with
//!   `config.dependency(...)`: its deployed script policy `script-scripts/default-policy.js` ([`scripts`]).
//! - `org.keycloak.testsuite:integration-arquillian-testsuite-providers-deployment:26.5.3`, which the old suite deploys
//!   next to the testsuite providers: its 41 deployed scripts ([`scripts`]).
//! - `org.keycloak:keycloak-client-testsuite-providers:26.0.12`, which keycloak-client's own test suite deploys into
//!   every server it starts: its `event-queue` event listener ([`testsuite`]) and its deployed scripts ([`scripts`]).
//!
//! The deployed script providers of every recognised JAR are registered ([`scripts`]). Any other JAR that declares
//! factories (`META-INF/services/org.keycloak.*`) or script providers (`META-INF/keycloak-scripts.json`) stops the start (the provider-JAR rule
//! step 3): [`install`] names it and what it declares. JARs declaring neither (libraries, themes) are not refused.

mod app_callbacks;
mod app_oidc;
mod app_page;
mod broker_jwks;
pub mod click_through;
pub mod custom_storage;
mod dummy_federation;
pub mod example_entity;
mod example_realm;
mod java_setup;
mod lambdas;
pub mod run_on_server;
pub mod scripts;
pub mod server_options;
mod test_on_server;
pub mod testsuite;
pub mod timeoffset;
pub mod well_known;

use std::path::Path;
use std::sync::OnceLock;

use crate::http1::{Request, Response};

/// A JAR keyclaw knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// `keycloak-test-framework-remote-providers` 26.5.3.
    RemoteProviders,
    /// `keycloak-tests-custom-providers` 26.5.3.
    CustomProviders,
    /// `integration-arquillian-testsuite-providers` 26.5.3.
    TestsuiteProviders,
    /// `keycloak-tests-custom-scripts` 26.5.3.
    CustomScripts,
    /// `integration-arquillian-testsuite-providers-deployment` 26.5.3.
    TestsuiteScripts,
    /// `keycloak-client-testsuite-providers` 26.0.12.
    KeycloakClientProviders,
}

/// One entry of a zip central directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub crc32: u32,
    pub size: u64,
}

/// The evidence for each known JAR: entries that must be present with exactly this size and CRC-32.
const REMOTE_PROVIDERS: &[(&str, u64, u32)] = &[
    // org.keycloak.testframework.remote.providers.timeoffset.TimeOffSetRealmResourceProviderFactory
    // org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProviderFactory
    (
        "META-INF/services/org.keycloak.services.resource.RealmResourceProviderFactory",
        190,
        0xd27f_7074,
    ),
    (
        "META-INF/maven/org.keycloak.testframework/keycloak-test-framework-remote-providers/pom.properties",
        102,
        0xb352_802d,
    ),
];

// org.keycloak.testsuite.components.TestComponentImplProviderFactory, the one factory of the JAR keyclaw serves
// natively so far (its other services files declare required actions, an authenticator, an identity provider, user and
// client storage providers).
const CUSTOM_PROVIDERS: &[(&str, u64, u32)] = &[
    (
        "META-INF/services/org.keycloak.testsuite.components.TestComponentProviderFactory",
        726,
        0xc6dc_4a0c,
    ),
    (
        "META-INF/services/org.keycloak.provider.Spi",
        710,
        0xd13d_8afd,
    ),
    (
        "META-INF/maven/org.keycloak.tests/keycloak-tests-custom-providers/pom.properties",
        85,
        0x8241_610a,
    ),
];

/// Identifies a JAR from its central directory.
pub fn identify(entries: &[Entry]) -> Option<Known> {
    let has = |(name, size, crc): &(&str, u64, u32)| {
        entries
            .iter()
            .any(|e| e.name == *name && e.size == *size && e.crc32 == *crc)
    };
    [
        (REMOTE_PROVIDERS, Known::RemoteProviders),
        (CUSTOM_PROVIDERS, Known::CustomProviders),
        (testsuite::EVIDENCE, Known::TestsuiteProviders),
        (scripts::EVIDENCE, Known::CustomScripts),
        (scripts::TESTSUITE_EVIDENCE, Known::TestsuiteScripts),
        (scripts::SYNTAX_ERRORS_EVIDENCE, Known::TestsuiteScripts),
        (
            testsuite::KEYCLOAK_CLIENT_EVIDENCE,
            Known::KeycloakClientProviders,
        ),
    ]
    .into_iter()
    .find(|(evidence, _)| evidence.iter().all(has))
    .map(|(_, known)| known)
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// The central directory of a zip archive (no ZIP64; a JAR of that size is not one keyclaw knows).
pub fn central_directory(zip: &[u8]) -> Option<Vec<Entry>> {
    // End of central directory record: signature, then the directory's entry count, size and offset; it is followed
    // by a comment of at most 65535 bytes.
    let lowest = zip.len().saturating_sub(22 + 65_535);
    let eocd = (lowest..=zip.len().checked_sub(22)?)
        .rev()
        .find(|&i| u32_at(zip, i) == Some(0x0605_4b50))?;
    let count = usize::from(u16_at(zip, eocd + 10)?);
    let mut at = usize::try_from(u32_at(zip, eocd + 16)?).ok()?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if u32_at(zip, at)? != 0x0201_4b50 {
            return None;
        }
        let crc32 = u32_at(zip, at + 16)?;
        let size = u64::from(u32_at(zip, at + 24)?);
        let name_len = usize::from(u16_at(zip, at + 28)?);
        let extra_len = usize::from(u16_at(zip, at + 30)?);
        let comment_len = usize::from(u16_at(zip, at + 32)?);
        let name = zip.get(at + 46..at + 46 + name_len)?;
        entries.push(Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            crc32,
            size,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    Some(entries)
}

/// The bytes of the member `name` of a zip archive (stored or deflated).
pub fn member(zip: &[u8], name: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).ok()?;
    let mut file = archive.by_name(name).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// What a JAR declares to Keycloak's provider discovery: each `META-INF/services/org.keycloak.*` file's classes as
/// `ServiceLoader` reads them (one per line, `#` starts a comment, blanks ignored), as `<class> (<interface>)`, then
/// each deployed script provider as `<id> (keycloak-scripts.json)`.
pub fn declarations(zip: &[u8], entries: &[Entry]) -> Vec<String> {
    let mut declared = Vec::new();
    for entry in entries {
        let Some(interface) = entry.name.strip_prefix("META-INF/services/") else {
            continue;
        };
        // Keycloak's discovery loads `org.keycloak.*` interfaces only (`ProviderFactory`, `Spi`, ...); a library's own
        // services (`java.sql.Driver`, `java.security.Provider`) are not provider declarations.
        if !interface.starts_with("org.keycloak.") || interface.contains('/') {
            continue;
        }
        let text = member(zip, &entry.name).unwrap_or_default();
        for line in String::from_utf8_lossy(&text).lines() {
            let class = line.split('#').next().unwrap_or_default().trim();
            if !class.is_empty() {
                declared.push(format!("{class} ({interface})"));
            }
        }
    }
    if entries.iter().any(|e| e.name == scripts::DESCRIPTOR) {
        match scripts::load(zip) {
            Ok(found) => declared.extend(
                found
                    .into_iter()
                    .map(|s| format!("{} ({})", s.id, scripts::DESCRIPTOR)),
            ),
            Err(_) => declared.push(scripts::DESCRIPTOR.to_owned()),
        }
    }
    declared
}

/// Whether a JAR declares script providers that load and no `META-INF/services/org.keycloak.*` factory: the
/// descriptor's scripts are all there is to register.
fn scripts_only(zip: &[u8], entries: &[Entry]) -> bool {
    entries.iter().any(|e| e.name == scripts::DESCRIPTOR)
        && scripts::load(zip).is_ok()
        && declarations(zip, entries)
            .iter()
            .all(|d| d.ends_with(&format!("({})", scripts::DESCRIPTOR)))
}

/// A JAR keyclaw refuses: its file name and what it declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    pub file: String,
    pub declares: Vec<String>,
}

/// The outcome of scanning `providers/`.
#[derive(Debug, Default)]
pub struct Scan {
    pub known: Vec<Known>,
    pub scripts: Vec<scripts::Script>,
    pub unknown: Vec<Unknown>,
    /// The old suite JAR's `wellknown/oidc-well-known-config-override.json` ([`well_known`]).
    pub well_known_override: Option<Vec<u8>>,
}

/// Scans `dir/*.jar` in file name order.
pub fn scan(dir: &Path) -> Scan {
    let mut found = Scan::default();
    let Ok(read) = std::fs::read_dir(dir) else {
        return found;
    };
    let mut jars: Vec<_> = read
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jar") && p.is_file())
        .collect();
    jars.sort();
    for jar in jars {
        let file = jar
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let bytes = std::fs::read(&jar).unwrap_or_default();
        let Some(entries) = central_directory(&bytes) else {
            found.unknown.push(Unknown {
                file,
                declares: vec!["(not a readable JAR)".into()],
            });
            continue;
        };
        match identify(&entries) {
            Some(k) => {
                if !found.known.contains(&k) {
                    found.known.push(k);
                    found
                        .scripts
                        .extend(scripts::load(&bytes).unwrap_or_default());
                    if k == Known::TestsuiteProviders {
                        found.well_known_override = member(&bytes, well_known::OVERRIDE_FILE);
                    }
                }
            }
            None => {
                // A JAR whose only declarations are script providers (`META-INF/keycloak-scripts.json`, no
                // `META-INF/services/org.keycloak.*` factories) is what Keycloak deploys at run time (the old suite's
                // `@Deployment` archives): its scripts are registered, nothing else runs.
                if scripts_only(&bytes, &entries) {
                    found
                        .scripts
                        .extend(scripts::load(&bytes).unwrap_or_default());
                    continue;
                }
                let declares = declarations(&bytes, &entries);
                if !declares.is_empty() {
                    found.unknown.push(Unknown { file, declares });
                }
            }
        }
    }
    found
}

/// The start error for unknown JARs, one line per JAR.
pub fn refusal(unknown: &[Unknown]) -> Option<String> {
    if unknown.is_empty() {
        return None;
    }
    let lines: Vec<String> = unknown
        .iter()
        .map(|u| {
            format!(
                "Provider JAR providers/{} is not supported by keyclaw; it declares: {}",
                u.file,
                u.declares.join(", ")
            )
        })
        .collect();
    Some(lines.join("\n"))
}

/// `KeycloakProcessor.loadFactories`' `ServicesLogger.spiMayChange` (`KC-SERVICES0047`, WARN, category
/// `org.keycloak.services`): one per enabled factory of an internal SPI whose class is outside `org.keycloak` or in
/// `org.keycloak.examples`, after the provider manager kept the highest-ordered factory of each id. Of the JARs
/// keyclaw recognises only the old suite's declares such factories: its built-in overrides
/// (`org.keycloak.examples.providersoverride`; `CustomValidatePassword1`/`3`, `CustomValidateOTP` and
/// `CustomDefaultEmailSenderProviderFactory1` lose their ids). In the oracle's order.
const TESTSUITE_SPI_MAY_CHANGE: &[(&str, &str, &str)] = &[
    (
        "freemarker",
        "org.keycloak.examples.providersoverride.CustomLoginFormsProviderFactory",
        "login",
    ),
    (
        "direct-grant-validate-password",
        "org.keycloak.examples.providersoverride.CustomValidatePassword2",
        "authenticator",
    ),
    (
        "direct-grant-validate-username",
        "org.keycloak.examples.providersoverride.CustomValidateUsername",
        "authenticator",
    ),
    (
        "default",
        "org.keycloak.examples.providersoverride.CustomDefaultEmailSenderProviderFactory2",
        "emailSender",
    ),
];

/// The `KC-SERVICES0047` messages the augmentation (`build`, or the build step of `start`/`start-dev`) logs at WARN
/// for the recognised JARs in `<home>/providers`, in order.
pub fn spi_may_change(home: &str) -> Vec<String> {
    spi_may_change_of(&scan(&Path::new(home).join("providers")).known)
}

fn spi_may_change_of(known: &[Known]) -> Vec<String> {
    if !known.contains(&Known::TestsuiteProviders) {
        return Vec::new();
    }
    TESTSUITE_SPI_MAY_CHANGE
        .iter()
        .map(|(id, class, spi)| {
            format!(
                "KC-SERVICES0047: {id} ({class}) is implementing the internal SPI {spi}. This SPI is internal and may \
                 change without notice"
            )
        })
        .collect()
}

static INSTALLED: OnceLock<Vec<Known>> = OnceLock::new();

/// Scans `<home>/providers` once, when the server starts (Keycloak discovers providers while it builds), and registers
/// the recognised JARs and their deployed script providers. `Err` names every JAR keyclaw does not know that
/// declares factories or script providers: the start fails.
pub fn install(home: &str) -> Result<(), String> {
    let found = scan(&Path::new(home).join("providers"));
    if let Some(message) = refusal(&found.unknown) {
        return Err(message);
    }
    scripts::install(found.scripts);
    if let Some(file) = &found.well_known_override {
        well_known::install(file);
    }
    let installed = INSTALLED.get_or_init(|| found.known);
    // SQL Server's schema step runs the example changelog of this JAR; it is told here (a registration from above, not
    // a dependency of storage on providers).
    crate::storage::mssql::init::register_example_jar(
        installed.contains(&Known::TestsuiteProviders),
    );
    Ok(())
}

/// `kc.sh build`'s check of `<home>/providers`: the same refusal as [`install`], without registering anything.
pub fn check(home: &str) -> Result<(), String> {
    refusal(&scan(&Path::new(home).join("providers")).unknown).map_or(Ok(()), Err)
}

/// Whether a known JAR is deployed.
pub fn enabled(jar: Known) -> bool {
    INSTALLED.get().is_some_and(|k| k.contains(&jar))
}

/// Whether the JAR that ships the identity provider factory `id` is deployed (`overwritten-mappers-idp` is
/// `keycloak-tests-custom-providers`', `test-keycloak-oidc` the testsuite providers'); `realm::idps` asks this one
/// function, so the model layer reaches the providers crate through a single item.
pub fn idp_factory_enabled(id: &str) -> bool {
    match id {
        "overwritten-mappers-test-id-idp" => enabled(Known::CustomProviders),
        "test-keycloak-oidc" | "legacy-id-idp" => enabled(Known::TestsuiteProviders),
        _ => false,
    }
}

/// A future built in a frame of its own and moved to the heap. A debug build gives every awaited future its own stack
/// slot per call site, so a dispatcher awaiting its arms in place has a poll frame that grows with every arm and
/// every store future behind it (hundreds of KB, and a 2 MiB Tokio worker overflowed on `testing/run-on-server`).
/// Built through this, the dispatcher's frame keeps a pointer per arm; the closure's frame is gone before the poll.
pub(crate) fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

/// The answer of a recognised JAR's realm resource (`/realms/{realm}/{provider id}`), or `None`.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (realm, tail) = rest.split_once('/')?;
    let (id, sub) = tail.split_once('/').unwrap_or((tail, ""));
    let mut response = match id {
        timeoffset::ID if enabled(Known::RemoteProviders) => {
            timeoffset::handle(request, realm, sub)
        }
        run_on_server::ID if enabled(Known::RemoteProviders) => {
            boxed(|| run_on_server::handle(request, realm, sub)).await
        }
        testsuite::ID if enabled(Known::TestsuiteProviders) => {
            boxed(|| testsuite::handle(request, realm, sub)).await
        }
        example_realm::ID if enabled(Known::TestsuiteProviders) => {
            boxed(|| example_realm::handle(request, realm, sub)).await
        }
        broker_jwks::MISSING_USE | broker_jwks::UNSUPPORTED_KEY
            if enabled(Known::TestsuiteProviders) =>
        {
            broker_jwks::handle(request, id, realm, sub)
        }
        app_page::ID if enabled(Known::TestsuiteProviders) => {
            boxed(|| app_page::handle(request, realm, sub)).await?
        }
        _ => return None,
    };
    if request.method == "HEAD" {
        // An answer to HEAD carries no length.
        response
            .headers
            .retain(|(name, _)| *name != "content-length");
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_suite_overrides_log_spi_may_change() {
        assert!(spi_may_change_of(&[Known::RemoteProviders, Known::CustomProviders]).is_empty());
        let lines = spi_may_change_of(&[Known::TestsuiteProviders]);
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0],
            "KC-SERVICES0047: freemarker (org.keycloak.examples.providersoverride.CustomLoginFormsProviderFactory) is \
             implementing the internal SPI login. This SPI is internal and may change without notice"
        );
        assert_eq!(
            lines[3],
            "KC-SERVICES0047: default (org.keycloak.examples.providersoverride.CustomDefaultEmailSenderProviderFactory2) \
             is implementing the internal SPI emailSender. This SPI is internal and may change without notice"
        );
    }

    /// A zip holding only a central directory of `entries` (name, size, CRC-32), and a comment.
    fn zip(entries: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut cd = Vec::new();
        for (name, size, crc) in entries {
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 16]);
            cd.extend_from_slice(name.as_bytes());
        }
        let mut z = b"PK\x03\x04 local data".to_vec();
        let offset = z.len() as u32;
        z.extend_from_slice(&cd);
        z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        z.extend_from_slice(&[0; 4]);
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&offset.to_le_bytes());
        z.extend_from_slice(&3u16.to_le_bytes());
        z.extend_from_slice(b"abc");
        z
    }

    const SERVICES: &str =
        "META-INF/services/org.keycloak.services.resource.RealmResourceProviderFactory";
    const POM: &str = "META-INF/maven/org.keycloak.testframework/keycloak-test-framework-remote-providers/pom.properties";

    #[test]
    fn recognises_the_remote_providers_jar_by_services_and_version() {
        let jar = zip(&[
            ("META-INF/", 0, 0),
            (SERVICES, 190, 0xd27f_7074),
            (POM, 102, 0xb352_802d),
        ]);
        let entries = central_directory(&jar).expect("central directory");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].name, SERVICES);
        assert_eq!(identify(&entries), Some(Known::RemoteProviders));
    }

    #[test]
    fn another_version_or_other_factories_are_not_recognised() {
        let other_version = zip(&[(SERVICES, 190, 0xd27f_7074), (POM, 102, 0x1234_5678)]);
        assert_eq!(identify(&central_directory(&other_version).unwrap()), None);
        let other_factories = zip(&[(SERVICES, 191, 0xd27f_7074), (POM, 102, 0xb352_802d)]);
        assert_eq!(
            identify(&central_directory(&other_factories).unwrap()),
            None
        );
        assert_eq!(central_directory(b"not a zip"), None);
    }

    #[test]
    fn recognises_the_custom_providers_jar() {
        const COMPONENTS: &str =
            "META-INF/services/org.keycloak.testsuite.components.TestComponentProviderFactory";
        const SPI: &str = "META-INF/services/org.keycloak.provider.Spi";
        const CUSTOM_POM: &str =
            "META-INF/maven/org.keycloak.tests/keycloak-tests-custom-providers/pom.properties";
        let jar = zip(&[
            (COMPONENTS, 726, 0xc6dc_4a0c),
            (SPI, 710, 0xd13d_8afd),
            (CUSTOM_POM, 85, 0x8241_610a),
        ]);
        assert_eq!(
            identify(&central_directory(&jar).unwrap()),
            Some(Known::CustomProviders)
        );
        let other_version = zip(&[
            (COMPONENTS, 726, 0xc6dc_4a0c),
            (SPI, 710, 0xd13d_8afd),
            (CUSTOM_POM, 85, 1),
        ]);
        assert_eq!(identify(&central_directory(&other_version).unwrap()), None);
    }

    #[test]
    fn recognises_the_central_custom_providers_jar() {
        // Maven Central's bytes (tests/fixtures/providers, SHA-1 in the `.sha1` next to it).
        let jar = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/providers/keycloak-tests-custom-providers-26.5.3.jar"
        ))
        .unwrap();
        assert_eq!(
            identify(&central_directory(&jar).unwrap()),
            Some(Known::CustomProviders)
        );
    }

    #[test]
    fn recognises_the_old_suite_testsuite_providers_jar() {
        let entries: Vec<(&str, u32, u32)> = testsuite::EVIDENCE
            .iter()
            .map(|(n, s, c)| (*n, *s as u32, *c))
            .collect();
        assert_eq!(
            identify(&central_directory(&zip(&entries)).unwrap()),
            Some(Known::TestsuiteProviders)
        );
        let mut other_version = entries.clone();
        other_version[2].2 ^= 1;
        assert_eq!(
            identify(&central_directory(&zip(&other_version)).unwrap()),
            None
        );
    }

    #[test]
    fn recognises_the_keycloak_client_testsuite_providers_jar() {
        let entries: Vec<(&str, u32, u32)> = testsuite::KEYCLOAK_CLIENT_EVIDENCE
            .iter()
            .map(|(n, s, c)| (*n, *s as u32, *c))
            .collect();
        assert_eq!(
            identify(&central_directory(&zip(&entries)).unwrap()),
            Some(Known::KeycloakClientProviders)
        );
        // Its listener factories are the old suite JAR's, byte for byte; the coordinates tell the two apart.
        assert_eq!(
            testsuite::KEYCLOAK_CLIENT_EVIDENCE[0],
            testsuite::EVIDENCE[1]
        );
        for at in 0..entries.len() {
            let mut other = entries.clone();
            other[at].2 ^= 1;
            assert_eq!(identify(&central_directory(&zip(&other)).unwrap()), None);
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/providers/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn declarations_are_the_services_classes_and_the_script_providers() {
        let jar = fixture("keycloak-test-framework-remote-providers-26.5.3.jar");
        let declared = declarations(&jar, &central_directory(&jar).unwrap());
        assert_eq!(
            declared,
            vec![
                "org.keycloak.testframework.remote.providers.timeoffset.TimeOffSetRealmResourceProviderFactory \
                 (org.keycloak.services.resource.RealmResourceProviderFactory)",
                "org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProviderFactory \
                 (org.keycloak.services.resource.RealmResourceProviderFactory)",
            ]
        );
        let scripts = fixture("keycloak-tests-custom-scripts-26.5.3.jar");
        assert_eq!(
            declarations(&scripts, &central_directory(&scripts).unwrap()),
            vec!["script-scripts/default-policy.js (META-INF/keycloak-scripts.json)"]
        );
    }

    #[test]
    fn only_keycloak_interfaces_are_provider_declarations() {
        use std::io::Write;
        let mut jar = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        jar.start_file("META-INF/services/java.sql.Driver", options)
            .unwrap();
        jar.write_all(b"oracle.jdbc.OracleDriver\n").unwrap();
        jar.start_file("META-INF/services/org.keycloak.provider.Spi", options)
            .unwrap();
        jar.write_all(b"# a custom SPI\n\ncom.acme.FooSpi # trailing comment\n")
            .unwrap();
        let jar = jar.finish().unwrap().into_inner();
        assert_eq!(
            declarations(&jar, &central_directory(&jar).unwrap()),
            vec!["com.acme.FooSpi (org.keycloak.provider.Spi)"]
        );
    }

    #[test]
    fn the_custom_scripts_jar_is_recognised() {
        let jar = fixture("keycloak-tests-custom-scripts-26.5.3.jar");
        assert_eq!(
            identify(&central_directory(&jar).unwrap()),
            Some(Known::CustomScripts)
        );
    }

    #[test]
    fn the_old_suite_deployment_jar_is_recognised_and_its_scripts_registered() {
        let jar = scripts::tests::testsuite_deployment_jar();
        assert_eq!(
            identify(&central_directory(&jar).unwrap()),
            Some(Known::TestsuiteScripts)
        );
        // The builds' entries (`bin/build-testsuite-providers`, the old suite's): same descriptor, same coordinates.
        let entries: Vec<(&str, u32, u32)> = scripts::TESTSUITE_EVIDENCE
            .iter()
            .map(|(n, s, c)| (*n, *s as u32, *c))
            .collect();
        assert_eq!(
            identify(&central_directory(&zip(&entries)).unwrap()),
            Some(Known::TestsuiteScripts)
        );
        let mut other_version = entries.clone();
        other_version[1].2 ^= 1;
        assert_eq!(
            identify(&central_directory(&zip(&other_version)).unwrap()),
            None
        );

        let dir =
            std::env::temp_dir().join(format!("kc-rs-providers-deployment-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("integration-arquillian-testsuite-providers-deployment-26.5.3.jar"),
            &jar,
        )
        .unwrap();
        std::fs::write(
            dir.join("keycloak-tests-custom-scripts-26.5.3.jar"),
            fixture("keycloak-tests-custom-scripts-26.5.3.jar"),
        )
        .unwrap();
        let found = scan(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            found.known,
            vec![Known::TestsuiteScripts, Known::CustomScripts]
        );
        assert!(found.unknown.is_empty());
        assert_eq!(found.scripts.len(), 42);
    }

    #[test]
    fn unknown_jars_declaring_factories_are_refused_by_name_and_others_are_not() {
        let dir = std::env::temp_dir().join(format!("kc-rs-providers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut renamed = fixture("keycloak-test-framework-remote-providers-26.5.3.jar");
        // Another version: the pom.properties CRC no longer matches (its bytes are not touched; the central directory
        // record's CRC is flipped), so the JAR is unknown.
        let entries = central_directory(&renamed).unwrap();
        assert!(!entries.is_empty());
        let pom = b"pom.properties";
        let at = renamed.windows(pom.len()).rposition(|w| w == pom).unwrap();
        let name_start = at + pom.len()
            - entries
                .iter()
                .find(|e| e.name.ends_with("pom.properties"))
                .unwrap()
                .name
                .len();
        renamed[name_start - 46 + 16] ^= 1;
        std::fs::write(dir.join("a-extension.jar"), &renamed).unwrap();
        std::fs::write(
            dir.join("b-scripts.jar"),
            fixture("keycloak-tests-custom-scripts-26.5.3.jar"),
        )
        .unwrap();
        std::fs::write(
            dir.join("c-library.jar"),
            zip(&[("META-INF/MANIFEST.MF", 10, 1)]),
        )
        .unwrap();
        std::fs::write(dir.join("README.md"), "not a jar").unwrap();
        let found = scan(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found.known, vec![Known::CustomScripts]);
        assert_eq!(found.scripts.len(), 1);
        assert_eq!(found.unknown.len(), 1);
        assert_eq!(found.unknown[0].file, "a-extension.jar");
        assert_eq!(
            refusal(&found.unknown).unwrap(),
            "Provider JAR providers/a-extension.jar is not supported by keyclaw; it declares: \
             org.keycloak.testframework.remote.providers.timeoffset.TimeOffSetRealmResourceProviderFactory \
             (org.keycloak.services.resource.RealmResourceProviderFactory), \
             org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProviderFactory \
             (org.keycloak.services.resource.RealmResourceProviderFactory)"
        );
    }

    #[test]
    fn a_run_time_scripts_only_jar_registers_its_scripts() {
        use std::io::Write;
        let mut jar = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        jar.start_file(scripts::DESCRIPTOR, options).unwrap();
        jar.write_all(br#"{"saml-mappers":[{"name":"My Mapper","fileName":"mapper-a.js"}]}"#)
            .unwrap();
        jar.start_file("mapper-a.js", options).unwrap();
        jar.write_all(b"'hello_' + user.username").unwrap();
        let jar = jar.finish().unwrap().into_inner();
        let dir = std::env::temp_dir().join(format!("kc-rs-scripts-only-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("scripts.jar"), &jar).unwrap();
        let found = scan(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(found.unknown.is_empty());
        assert_eq!(found.scripts.len(), 1);
        assert_eq!(found.scripts[0].id, "script-mapper-a.js");
        assert_eq!(found.scripts[0].kind, scripts::Kind::SamlMapper);
    }

    #[test]
    fn a_descriptor_nested_under_providers_registers_too() {
        use std::io::Write;
        let mut jar = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        jar.start_file(scripts::DESCRIPTOR, options).unwrap();
        // What `JsonSerialization.writeValueAsPrettyString(ScriptProviderDescriptor)` writes (Jackson 2.2x).
        jar.write_all(
            br#"{"providers":{"policies":[{"name":"Grant Policy","fileName":"policy-grant.js"}]}}"#,
        )
        .unwrap();
        jar.start_file("policy-grant.js", options).unwrap();
        jar.write_all(b"$evaluation.grant();").unwrap();
        let jar = jar.finish().unwrap().into_inner();
        let scripts = scripts::load(&jar).unwrap();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].id, "script-policy-grant.js");
        assert_eq!(scripts[0].name, "Grant Policy");
    }
}
