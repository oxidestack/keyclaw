//! The remote Infinispan seam: an Infinispan Server a scenario starts, as the oracle's `multi-site` feature requires
//! one (`--features=multi-site` without `--cache-remote-host` is refused at start), that the oracle and keyclaw both
//! connect to, as the SMTP sink (`common::smtp`) and the directory (`common::ldap`) serve their scenarios.
//!
//! The server is upstream's own test image: `infinispan.container` of the root `pom.xml` at 26.5.3
//! (`quay.io/infinispan/server:15.0.19.Final`), started as `quarkus/tests/junit5` `InfinispanContainer` starts it: one
//! user (`keycloak` / `Password1!`), and the clustered caches of `InfinispanConnectionProvider.CLUSTERED_CACHE_NAMES`
//! created as `<distributed-cache mode="SYNC" owners="2"/>` (`InfinispanContainer.createCache`). Keycloak does not
//! create them: a server without them is a start that fails. The caches are created through the image's own `cli.sh`
//! (the image has no `curl`), in one batch. TLS is off (`--cache-remote-tls-enabled=false`, upstream's test does the
//! same).
//!
//! The sidecar publishes its Hot Rod port on all host interfaces with an ephemeral host port (as the other sidecars
//! do): the oracle's container reaches it through Docker's host gateway (`--add-host=host.docker.internal:
//! host-gateway`, which the oracle harness sets for an `infinispan` scenario) and keyclaw on the loopback. The Hot Rod
//! client then follows the topology the server advertises, its container address, which the oracle's container reaches
//! on Docker's default bridge. The sidecar is removed when dropped.
#![allow(dead_code)] // the process and image harnesses include `common` without using the server

use std::time::{Duration, Instant};

/// The server image, upstream's `infinispan.container` at 26.5.3 (`pom.xml:94,179`).
pub const IMAGE: &str = "quay.io/infinispan/server:15.0.19.Final";
/// Hot Rod's and REST's single port inside the sidecar.
const INNER_PORT: u16 = 11222;
/// The server's user and password (`InfinispanContainer`: `keycloak.externalInfinispan.username` / `.password`).
pub const USERNAME: &str = "keycloak";
pub const PASSWORD: &str = "Password1!";
/// The caches Keycloak expects on the remote server (`InfinispanConnectionProvider.CLUSTERED_CACHE_NAMES`).
pub const CACHES: [&str; 8] = [
    "sessions",
    "clientSessions",
    "offlineSessions",
    "offlineClientSessions",
    "loginFailures",
    "authenticationSessions",
    "actionTokens",
    "work",
];

/// A running Infinispan Server; `docker rm -f -v` on drop.
pub struct Server {
    pub container: String,
    /// The host port Hot Rod is published on (all interfaces; keyclaw dials `127.0.0.1`).
    pub port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", "-v", &self.container])
            .output();
    }
}

fn docker(args: &[&str]) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("docker");
    c.args(args);
    c
}

/// A failed `docker` command as an error naming `what`.
fn check(what: &str, out: std::io::Result<std::process::Output>) -> Result<(), String> {
    let out = out.map_err(|e| format!("docker {what}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "docker {what}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// The batch file `cli.sh` runs to create the caches: one `create cache` per name from the same XML.
pub fn create_batch() -> String {
    CACHES
        .iter()
        .map(|name| format!("create cache --file=/tmp/cache.xml {name}\n"))
        .collect()
}

impl Server {
    /// Starts a server named `name`, waiting up to `timeout` for it to serve and create the caches. An error (no
    /// Docker; a failed pull or start) is returned for the caller to report as the scenario's failure.
    pub async fn start(name: &str, timeout: Duration) -> Result<Server, String> {
        let _ = docker(&["rm", "-f", "-v", name]).output().await;
        check(
            "run (infinispan)",
            docker(&[
                "run",
                "-d",
                "--name",
                name,
                "--label",
                &format!("{}={}", super::ldap::RUN_LABEL, super::ldap::run_id()),
                "-e",
                &format!("USER={USERNAME}"),
                "-e",
                &format!("PASS={PASSWORD}"),
                "-p",
                &format!("0.0.0.0::{INNER_PORT}"),
                IMAGE,
            ])
            .output()
            .await,
        )?;
        // From here on the container exists; dropping `server` removes it, panics included.
        let mut server = Server {
            container: name.to_owned(),
            port: 0,
        };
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
            if text.contains("ISPN080001") {
                break;
            }
            let running = docker(&["inspect", "-f", "{{.State.Running}}", name])
                .output()
                .await
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
            if !running || Instant::now() > deadline {
                return Err(format!("Infinispan server {name} did not start:\n{text}"));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let script = format!(
            "echo '<distributed-cache mode=\"SYNC\" owners=\"2\"/>' > /tmp/cache.xml; \
             printf '{}' > /tmp/caches.batch",
            create_batch().replace('\n', "\\n")
        );
        check(
            "exec (infinispan caches)",
            docker(&["exec", name, "sh", "-c", &script]).output().await,
        )?;
        server.cli("/tmp/caches.batch").await?;
        let out = docker(&["port", name, &format!("{INNER_PORT}/tcp")])
            .output()
            .await
            .map_err(|e| format!("docker port: {e}"))?;
        server.port = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .ok_or_else(|| format!("{name} publishes no port {INNER_PORT}"))?;
        Ok(server)
    }

    async fn cli(&self, batch: &str) -> Result<(), String> {
        let target = format!(
            "http://{USERNAME}:{}@127.0.0.1:{INNER_PORT}",
            PASSWORD.replace('!', "\\!")
        );
        let command = format!("/opt/infinispan/bin/cli.sh -c {target} -f {batch}");
        check(
            "exec (infinispan cli)",
            docker(&["exec", &self.container, "sh", "-c", &command])
                .output()
                .await,
        )
    }
}
