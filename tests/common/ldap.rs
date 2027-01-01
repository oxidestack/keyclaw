//! The LDAP directory seam: a directory sidecar a scenario starts, seeded from an LDIF, that the oracle
//! and keyclaw both connect to, as the SMTP sink (`common::smtp`) serves mail scenarios.
//!
//! The directory is upstream's own: `org.keycloak.util.ldap.LDAPEmbeddedServer` (embedded ApacheDS,
//! `util/embedded-ldap` at 26.5.3), the server upstream's LDAP tests start, so its tree (`dc=keycloak,dc=org`), its
//! operational attributes (`entryUUID`, timestamps) and its bind DN (`uid=admin,ou=system` / `secret`) are what
//! upstream fixtures expect. The image is built from `tests/fixtures/ldap/` on first use (`docker build`, Maven
//! Central for the classpath) and kept as [`IMAGE`]. Each sidecar publishes its ports on all host interfaces with
//! ephemeral host ports (as the SMTP, files and OTLP sinks listen on `0.0.0.0`): the oracle's container reaches them
//! through Docker's host gateway (`--add-host=host.docker.internal:host-gateway`, which the oracle harness sets for an
//! `ldap` scenario), keyclaw on the loopback. A native Linux engine's host gateway is the bridge address, where a
//! `127.0.0.1` publish does not answer; Docker Desktop and other macOS Docker VMs forward either way. It is removed when
//! dropped.
#![allow(dead_code)] // the process and image harnesses include `common` without using the directory

use std::path::Path;
use std::time::{Duration, Instant};

/// The sidecar image, tagged with the oracle's version (the upstream artifact it runs).
pub const IMAGE: &str = "keycloak-rs-ldap:26.5.3";

/// The image the sidecars run: [`IMAGE`], or `KEYCLOAK_RS_LDAP_IMAGE` when set. A runner whose Docker daemon is shared by
/// several runs gives each run a tag of its own, so none builds or removes another's image.
fn image() -> String {
    std::env::var("KEYCLOAK_RS_LDAP_IMAGE").unwrap_or_else(|_| IMAGE.to_owned())
}
/// The directory's port inside the sidecar (upstream's `ldap.port` default, `10389`).
const INNER_PORT: u16 = 10389;
/// The directory's `ldaps` port inside the sidecar (upstream's `ldaps.port` default, `10636`).
const INNER_TLS_PORT: u16 = 10636;
/// The sidecar's key store (`tests/fixtures/ldap-tls/`, how it was made: its README) as it sits inside the container.
const KEYSTORE: &str = "/ldif/ldap-server.jks";
/// The key store's (and the key's) password.
const KEYSTORE_PASSWORD: &str = "changeit";

/// The label key every sidecar carries, valued with the run id; CI's cleanup sweeps by it.
pub const RUN_LABEL: &str = "keycloak-rs.run";

/// This run's id: `KEYCLOAK_RS_RUN_ID` (CI's script sets one per job), else a random one per test process.
pub fn run_id() -> String {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| match std::env::var("KEYCLOAK_RS_RUN_ID") {
        Ok(id) if !id.is_empty() => id,
        _ => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            format!("{:x}-{:x}", std::process::id(), nanos)
        }
    })
    .clone()
}

/// A running directory; `docker rm -f` on drop.
pub struct Directory {
    pub container: String,
    /// The host port the directory is published on (all interfaces; keyclaw dials `127.0.0.1`).
    pub port: u16,
    /// The host port of the `ldaps` listener (all interfaces); the plain port answers StartTLS too.
    pub tls_port: u16,
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", "-v", &self.container])
            .output();
    }
}

/// How long the sidecar image's `docker build` may run. It takes under a minute on a healthy runner (the Maven
/// download is the part that varies); the CI `test-process-docker` job once spent 23 min in it, twice over, and met its
/// whole-run bound. `ci/scenario-docker.sh` builds the image before the tests start, with its own retries.
const BUILD_TIMEOUT: Duration = Duration::from_secs(600);

/// Builds [`IMAGE`] from `tests/fixtures/ldap/` unless it exists. The outcome is kept for the rest of the process:
/// a build that failed fails every later scenario at once, instead of each scenario trying the whole build again.
async fn ensure_image() -> Result<(), String> {
    static BUILT: tokio::sync::OnceCell<Result<(), String>> = tokio::sync::OnceCell::const_new();
    BUILT.get_or_init(build_image).await.clone()
}

async fn build_image() -> Result<(), String> {
    let image = image();
    let image = image.as_str();
    let present = tokio::process::Command::new("docker")
        .args(["image", "inspect", image])
        .output()
        .await
        .map_err(|e| format!("docker: {e}"))?;
    if present.status.success() {
        return Ok(());
    }
    let context = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ldap");
    let build = tokio::process::Command::new("docker")
        .args(["build", "--progress=plain", "-t", image])
        .arg(&context)
        .kill_on_drop(true)
        .output();
    let build = tokio::time::timeout(BUILD_TIMEOUT, build)
        .await
        .map_err(|_| format!("docker build {image}: did not finish within {BUILD_TIMEOUT:?}"))?
        .map_err(|e| format!("docker build {image}: {e}"))?;
    if !build.status.success() {
        // The failing step's own output (Maven's reason) is the end of the plain progress log, not the build's summary.
        let log = String::from_utf8_lossy(&build.stderr);
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(40)..].join("\n");
        return Err(format!("docker build {image}: {tail}"));
    }
    Ok(())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// A failed `docker` command as an error naming `what`.
fn check(what: &str, out: std::io::Result<std::process::Output>) -> Result<(), String> {
    let out = out.map_err(|e| format!("docker {what}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "docker {what}: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

impl Directory {
    /// Starts a directory named `name` holding `ldif` (upstream's LDIF syntax, `${hostname}` substituted by the
    /// server as upstream does), waiting up to `timeout` for the server's `LDAP server started.` line. An error (no
    /// Docker, as in CI's `test` job; a failed build or start) is returned for the caller to report as the scenario's
    /// failure, so the scenarios after it still run.
    pub async fn start(name: &str, ldif: &[u8], timeout: Duration) -> Result<Directory, String> {
        let keystore =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ldap-tls/ldap-server.jks");
        Directory::start_with_key_store(name, ldif, &keystore, timeout).await
    }

    /// [`Directory::start`] with the TLS listeners' key store `keystore` (password `changeit`, alias `ldap`).
    pub async fn start_with_key_store(
        name: &str,
        ldif: &[u8],
        keystore: &Path,
        timeout: Duration,
    ) -> Result<Directory, String> {
        ensure_image().await?;
        let docker = |args: &[&str]| {
            let mut c = tokio::process::Command::new("docker");
            c.args(args);
            c
        };
        let _ = docker(&["rm", "-f", "-v", name]).output().await;
        // An LDIF whose first line is `# keycloak-rs: enableAnonymousAccess` starts the directory with upstream's
        // `enableAnonymousAccess` (`LDAPEmbeddedServer`), for a client that reads without a bind (the x509
        // authenticator's CRL from an LDAP URL).
        let anonymous = ldif.starts_with(b"# keycloak-rs: enableAnonymousAccess");
        let anonymous = if anonymous {
            "-DenableAnonymousAccess=true"
        } else {
            ""
        };
        check(
            "create (ldap)",
            docker(&[
                "create",
                "--name",
                name,
                "--label",
                &format!("{RUN_LABEL}={}", run_id()),
                "-p",
                &format!("0.0.0.0::{INNER_PORT}"),
                "-p",
                &format!("0.0.0.0::{INNER_TLS_PORT}"),
                // The image's entrypoint plus upstream's TLS properties (`LDAPEmbeddedServer`: `enableSSL`,
                // `enableStartTLS`, `keystoreFile`, `certificatePassword`, `ldaps.port`).
                "--entrypoint",
                "sh",
                &image(),
                "-c",
                &format!(
                    "exec java -Dldap.host=0.0.0.0 -Dldap.port={INNER_PORT} -Dldaps.port={INNER_TLS_PORT} \
                     -DenableSSL=true -DenableStartTLS=true -DkeystoreFile={KEYSTORE} \
                     -DcertificatePassword={KEYSTORE_PASSWORD} {anonymous} -Dldap.ldif=\"$LDAP_LDIF\" \
                     -cp '/ldap/lib/*' org.keycloak.util.ldap.LDAPEmbeddedServer"
                ),
            ])
            .output()
            .await,
        )?;
        // From here on the container exists; dropping `directory` removes it, panics included.
        let mut directory = Directory {
            container: name.to_owned(),
            port: 0,
            tls_port: 0,
        };
        let file = std::env::temp_dir().join(format!("{name}.ldif"));
        std::fs::write(&file, ldif).unwrap();
        let cp = docker(&[
            "cp",
            &file.to_string_lossy(),
            &format!("{name}:/ldif/scenario.ldif"),
        ])
        .output()
        .await;
        let _ = std::fs::remove_file(&file);
        check("cp (ldap)", cp)?;
        check(
            "cp (ldap key store)",
            docker(&[
                "cp",
                &keystore.to_string_lossy(),
                &format!("{name}:{KEYSTORE}"),
            ])
            .output()
            .await,
        )?;
        check("start (ldap)", docker(&["start", name]).output().await)?;
        let deadline = Instant::now() + timeout;
        loop {
            let logs = docker(&["logs", name])
                .output()
                .await
                .map_err(|e| format!("docker logs: {e}"))?;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
            if text.contains("LDAP server started.") {
                break;
            }
            let running = docker(&["inspect", "-f", "{{.State.Running}}", name])
                .output()
                .await
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
            if !running || Instant::now() > deadline {
                return Err(format!("LDAP directory {name} did not start:\n{text}"));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // `ldap_user_storage_sync` compares the entries' `modifyTimestamp` (the sidecar's clock) with
        // keyclaw's last-sync time (the host's); a skew between the two shows here when a CI run fails.
        let host_before = unix_now();
        let sidecar = docker(&["exec", name, "date", "+%s"]).output().await;
        let host_after = unix_now();
        let skew = match sidecar.ok().and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<i64>()
                .ok()
        }) {
            Some(theirs) => {
                let skew = theirs - (host_before + host_after) / 2;
                eprintln!(
                    "ldap sidecar {name}: clock skew (sidecar - host) {skew} s (host {host_before}..{host_after}, sidecar {theirs})"
                );
                skew
            }
            None => {
                eprintln!("ldap sidecar {name}: clock skew unknown (no date in the sidecar)");
                0
            }
        };
        // a changed-users sync selects `createTimestamp>=T` / `modifyTimestamp>=T` with `T` the last sync
        // in whole seconds (upstream `LDAPStorageProviderFactory.java:552-553`), so entries loaded in the same second
        // as a sync are selected again. The oracle's JVM boots for seconds after the load; keyclaw can sync within the
        // same second. Wait until the clock has moved past the second the LDIF was loaded in (plus a sidecar clock
        // running ahead), so no sync of the server under test shares that second.
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_millis() as u64);
        let ahead = skew.max(0) as u64 * 1000;
        tokio::time::sleep(Duration::from_millis(1000 - millis + 100 + ahead)).await;
        let published = |inner: u16| {
            let mut c = docker(&["port", name, &format!("{inner}/tcp")]);
            async move {
                let out = c.output().await.map_err(|e| format!("docker port: {e}"))?;
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .and_then(|l| l.rsplit(':').next())
                    .and_then(|p| p.trim().parse().ok())
                    .ok_or_else(|| format!("{name} publishes no port {inner}"))
            }
        };
        directory.port = published(INNER_PORT).await?;
        directory.tls_port = published(INNER_TLS_PORT).await?;
        Ok(directory)
    }
}

/// One directory entry's operational timestamps, as the directory spells them (`yyyyMMddHHmmss.0Z`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryTimes {
    pub dn: String,
    pub create: String,
    pub modify: String,
}

/// `yyyyMMddHHmmss.0Z` (UTC) for `secs` since the epoch, the form a changed-users sync's filter carries.
pub fn ldap_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}.0Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// `lastSync_FULL` and `lastSync_CHANGED` of a user storage component as the admin API returns it (`config` holds
/// each as a one-element array of seconds); `None` when absent.
pub fn last_sync_values(component: &serde_json::Value) -> (Option<String>, Option<String>) {
    let config = component.get("config").unwrap_or(component);
    let get = |key: &str| {
        config
            .get(key)
            .and_then(|v| v.get(0).or(Some(v)))
            .and_then(|v| v.as_str().map(str::to_owned))
    };
    (get("lastSync_FULL"), get("lastSync_CHANGED"))
}

/// The report text: every entry's timestamps, the component's lastSync values (each with the time a changed sync
/// would filter on) and the host's clock, so a red `ldap_user_storage_sync` shows whether T was stale or the entries
/// newer. Pure, so its form is testable without a directory.
pub fn format_sync_state(
    entries: &Result<Vec<EntryTimes>, String>,
    component: Option<&serde_json::Value>,
    host_now: i64,
) -> String {
    let mut out = String::from("LDAP sync state:\n");
    match entries {
        Ok(entries) if entries.is_empty() => {
            out.push_str("  (the directory returned no entries)\n")
        }
        Ok(entries) => {
            for e in entries {
                out.push_str(&format!(
                    "  entry {}: createTimestamp={} modifyTimestamp={}\n",
                    e.dn, e.create, e.modify
                ));
            }
        }
        Err(e) => out.push_str(&format!("  entries unavailable: {e}\n")),
    }
    match component {
        Some(component) => {
            let (full, changed) = last_sync_values(component);
            let show = |name: &str, v: &Option<String>| match v {
                Some(s) => match s.parse::<i64>() {
                    Ok(secs) => format!("  {name}={s} ({})\n", ldap_time(secs)),
                    Err(_) => format!("  {name}={s} (not a number)\n"),
                },
                None => format!("  {name} absent\n"),
            };
            out.push_str(&show("lastSync_FULL", &full));
            out.push_str(&show("lastSync_CHANGED", &changed));
        }
        None => out.push_str("  component unavailable: lastSync values not read\n"),
    }
    out.push_str(&format!(
        "  host clock now={host_now} ({})\n",
        ldap_time(host_now)
    ));
    out
}

impl Directory {
    /// Every entry under `dc=keycloak,dc=org` with its `createTimestamp` and `modifyTimestamp`, read from the
    /// sidecar as its admin; diagnostics only, bounded, and an error is a message, not a failure.
    pub async fn entry_timestamps(&self) -> Result<Vec<EntryTimes>, String> {
        use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
        let work = async {
            let settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(5));
            let (conn, mut ldap) =
                LdapConnAsync::with_settings(settings, &format!("ldap://127.0.0.1:{}", self.port))
                    .await
                    .map_err(|e| format!("connect: {e}"))?;
            ldap3::drive!(conn);
            ldap.simple_bind("uid=admin,ou=system", "secret")
                .await
                .and_then(|r| r.success())
                .map_err(|e| format!("bind: {e}"))?;
            let (found, _) = ldap
                .search(
                    "dc=keycloak,dc=org",
                    Scope::Subtree,
                    "(objectClass=*)",
                    vec!["createTimestamp", "modifyTimestamp"],
                )
                .await
                .and_then(|r| r.success())
                .map_err(|e| format!("search: {e}"))?;
            let _ = ldap.unbind().await;
            let mut entries: Vec<EntryTimes> = found
                .into_iter()
                .map(|e| {
                    let e = SearchEntry::construct(e);
                    let attr = |n: &str| {
                        e.attrs
                            .get(n)
                            .and_then(|v| v.first().cloned())
                            .unwrap_or_else(|| "(none)".to_owned())
                    };
                    EntryTimes {
                        create: attr("createTimestamp"),
                        modify: attr("modifyTimestamp"),
                        dn: e.dn,
                    }
                })
                .collect();
            entries.sort_by(|a, b| a.dn.cmp(&b.dn));
            Ok(entries)
        };
        tokio::time::timeout(Duration::from_secs(15), work)
            .await
            .unwrap_or_else(|_| Err("timed out".to_owned()))
    }

    /// [`format_sync_state`] for this directory; `component` is the user storage component as the admin API returns
    /// it (`GET /admin/realms/<realm>/components/<id>`), `None` when it could not be read.
    pub async fn sync_state_report(&self, component: Option<&serde_json::Value>) -> String {
        format_sync_state(&self.entry_timestamps().await, component, unix_now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ldap_time_spells_the_filter_form() {
        assert_eq!(ldap_time(0), "19700101000000.0Z");
        assert_eq!(ldap_time(1_700_000_000), "20231114221320.0Z");
        assert_eq!(ldap_time(1_709_164_799), "20240228235959.0Z");
        assert_eq!(ldap_time(1_709_164_800 + 86_400), "20240301000000.0Z");
    }

    #[test]
    fn the_report_carries_timestamps_and_last_sync() {
        let entries = Ok(vec![EntryTimes {
            dn: "uid=jbrown,ou=People,dc=keycloak,dc=org".into(),
            create: "20231114221320.0Z".into(),
            modify: "20231114221325.0Z".into(),
        }]);
        let component = json!({"config": {"lastSync_FULL": ["1700000000"], "x": ["y"]}});
        let text = format_sync_state(&entries, Some(&component), 1_700_000_010);
        assert!(
            text.contains("createTimestamp=20231114221320.0Z modifyTimestamp=20231114221325.0Z"),
            "{text}"
        );
        assert!(
            text.contains("lastSync_FULL=1700000000 (20231114221320.0Z)"),
            "{text}"
        );
        assert!(text.contains("lastSync_CHANGED absent"), "{text}");
        assert!(text.contains("host clock now=1700000010"), "{text}");
    }

    /// Forced mismatch: a real sidecar's entries and a component whose lastSync is stale; the report must show
    /// both. Needs Docker, and runs in the oracle test binary only (this module is compiled into every harness).
    #[tokio::test]
    async fn a_forced_mismatch_prints_timestamps_and_last_sync() {
        let exe = std::env::current_exe().unwrap();
        if !exe
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("oracle-"))
        {
            return;
        }
        let name = format!("keycloak-rs-ldap-1379-{}", std::process::id());
        let ldif = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ldap/default-users.ldif"),
        )
        .unwrap();
        let directory = match Directory::start(&name, &ldif, Duration::from_secs(120)).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("no directory sidecar, test skipped: {e}");
                return;
            }
        };
        let stale = json!({"config": {"lastSync_FULL": ["1"], "lastSync_CHANGED": ["2"]}});
        let text = directory.sync_state_report(Some(&stale)).await;
        assert!(
            text.contains("uid=jbrown,ou=People,dc=keycloak,dc=org"),
            "{text}"
        );
        assert!(text.contains("createTimestamp=2"), "{text}");
        // An entry nothing has modified has no `modifyTimestamp` (ApacheDS); the report says so.
        assert!(text.contains("modifyTimestamp=(none)"), "{text}");
        assert!(
            text.contains("lastSync_FULL=1 (19700101000001.0Z)"),
            "{text}"
        );
        assert!(
            text.contains("lastSync_CHANGED=2 (19700101000002.0Z)"),
            "{text}"
        );
    }
}
