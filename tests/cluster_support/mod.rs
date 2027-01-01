//! The cluster harness: N nodes on one PostgreSQL container and one docker network, each node the oracle
//! (`quay.io/keycloak/keycloak:26.5.3`, `start --optimized`, default `--cache=ispn`, whose default stack with a
//! database is `jdbc-ping`) or keycloak-rs (a child process on the host that reaches the database on its published
//! port), and a step runner that sends each request to a named node.
//!
//! Opt-in, like the other suites that start containers: `KEYCLOAK_RS_CLUSTER=1 cargo test --test cluster`. Without the
//! variable every test returns at once ([`enabled`]), so the generic `test` job builds the suite and runs nothing.
//!
//! One cluster at a time per test process ([`Cluster`] holds a process-wide lock for its life): two oracle JVMs and a
//! PostgreSQL are what a shared Docker VM and a CI socket runner can carry.
//!
//! Every container and network is removed when the [`Cluster`] drops (a failed assertion and a startup timeout
//! included) and is named `keycloak-rs-cluster-1656-<tag>-<pid>-<n>`. The one thing kept between runs is the prebuilt
//! oracle image `keycloak-rs-cluster-1656-oracle:26.5.3` (`build --db=postgres --health-enabled=true`, both build-time
//! options), so a node starts with `--optimized` instead of re-augmenting for 40 s; `ci/cluster.sh` removes it.
//!
//! A [`Kind::Member`] is keyclaw with its cluster channel on (`spi-cache-embedded--default--experimental-channel`).
//! The members connect to each other at the addresses in `JGROUPS_PING`, so it runs in a container on the cluster's
//! network ([`MEMBER_IMAGE`]) with the keyclaw binary mounted: the test's own on a Linux host, elsewhere a Linux build
//! of it named by `KEYCLOAK_RS_CLUSTER_BIN`.
//!
//! The issuer: Keycloak takes the issuer from the request's host unless `--hostname` is set, and a refresh token is
//! refused on a node whose host differs from the one that issued it. The nodes are reached on different published
//! ports, so every node is started with the same fixed `--hostname=` ([`HOSTNAME`]), which is also what a load balancer
//! in front of a real cluster presents.

#![allow(dead_code)]

pub mod broker_logout;
pub mod saml_logout;

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[path = "../common/keyclaw_home.rs"]
mod keyclaw_home;
use keyclaw_home::{install_keyclaw, spawn_retrying};

pub const PG_IMAGE: &str = "postgres:18.1-alpine";
pub const ORACLE_BASE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
pub const ORACLE_IMAGE: &str = "keycloak-rs-cluster-1656-oracle:26.5.3";
/// A plain glibc userland no older than the one the test binary is linked against (the CI runner's own release).
pub const MEMBER_IMAGE: &str = "ubuntu:24.04";
pub const PREFIX: &str = "keycloak-rs-cluster-1656";
pub const HOSTNAME: &str = "http://cluster.test:8080";
const DB_USER: &str = "keycloak";
const DB_PASSWORD: &str = "password";
const DB_NAME: &str = "keycloak";

static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
static ONE_CLUSTER: Mutex<()> = Mutex::new(());

/// Whether the suite is switched on (`KEYCLOAK_RS_CLUSTER=1`); a test returns at once when it is not.
pub fn enabled(what: &str) -> bool {
    if std::env::var_os("KEYCLOAK_RS_CLUSTER").is_none() {
        eprintln!("skipped: {what} needs KEYCLOAK_RS_CLUSTER=1 (it starts containers)");
        return false;
    }
    true
}

fn startup_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(600),
    )
}

fn unique(tag: &str) -> String {
    format!(
        "{PREFIX}-{tag}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn docker(args: &[&str]) -> Output {
    Command::new("docker").args(args).output().expect("docker")
}

fn docker_ok(args: &[&str]) -> String {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A mapped host port of `name`'s `container_port`.
fn published(name: &str, container_port: &str) -> u16 {
    docker_ok(&["port", name, container_port])
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("mapped port")
}

/// A container removed with its volumes when the handle drops, whatever ended the test. Removing a name that was never
/// created is harmless.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.0])
            .output();
    }
}

struct Network(String);

impl Drop for Network {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["network", "rm", &self.0])
            .output();
    }
}

/// The oracle image with `build --db=postgres --health-enabled=true` applied, built once and kept as a local tag.
fn oracle_image() -> &'static str {
    static BUILT: Mutex<bool> = Mutex::new(false);
    let mut built = BUILT.lock().unwrap_or_else(|e| e.into_inner());
    if !*built {
        if !docker(&["image", "inspect", ORACLE_IMAGE]).status.success() {
            let base = std::env::var("KEYCLOAK_RS_ORACLE_IMAGE")
                .unwrap_or_else(|_| ORACLE_BASE_IMAGE.to_owned());
            let builder = Container(unique("build"));
            let out = docker(&[
                "run",
                "--name",
                &builder.0,
                &base,
                "build",
                "--db=postgres",
                "--health-enabled=true",
            ]);
            assert!(
                out.status.success(),
                "oracle build: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            docker_ok(&[
                "commit",
                "-c",
                r#"CMD ["start","--optimized"]"#,
                &builder.0,
                ORACLE_IMAGE,
            ]);
        }
        *built = true;
    }
    ORACLE_IMAGE
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Oracle,
    Rs,
    /// keyclaw as a member of the JGroups cluster.
    Member,
}

enum Process {
    /// An oracle or a member node.
    Container(Container),
    Rs(RsProcess),
}

struct RsProcess {
    child: std::process::Child,
    home: PathBuf,
    ports_file: PathBuf,
}

impl RsProcess {
    /// `SIGTERM`, then `SIGKILL` after 30 s; the home stays.
    fn stop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline && self.child.try_wait().ok().flatten().is_none() {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.ports_file);
    }
}

impl Drop for RsProcess {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// A key store and a trust store for one self-signed certificate, made with the oracle image's `keytool`; the
/// directory goes when they drop.
pub struct Stores(PathBuf);

impl Stores {
    pub fn make() -> Stores {
        // Under the build directory: a Docker VM (as on macOS) does not share the system's temporary directory.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique("stores"));
        std::fs::create_dir_all(&dir).expect("a directory for the stores");
        // The image's user is not the test's.
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .expect("permissions");
        let stores = Stores(dir.canonicalize().expect("the stores' directory"));
        let mount = format!("{}:/stores", stores.0.display());
        let script = "set -e; cd /stores; \
            keytool -genkeypair -alias jgroups -keyalg RSA -keysize 2048 -validity 30 -dname CN=jgroups \
              -storetype pkcs12 -keystore keys.p12 -storepass password; \
            keytool -exportcert -alias jgroups -keystore keys.p12 -storepass password -file crt.der; \
            keytool -importcert -noprompt -alias jgroups -file crt.der -storetype pkcs12 -keystore trust.p12 \
              -storepass password; \
            chmod 644 keys.p12 trust.p12";
        let name = unique("keytool");
        docker_ok(&[
            "run",
            "--rm",
            "--name",
            &name,
            "-v",
            &mount,
            "--entrypoint",
            "sh",
            oracle_image(),
            "-c",
            script,
        ]);
        stores
    }

    /// `docker run` arguments that put the stores at `/stores`.
    pub fn mounts(&self) -> [String; 2] {
        ["-v".to_owned(), format!("{}:/stores:ro", self.0.display())]
    }
}

impl Drop for Stores {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One server of the cluster, reached from the host on `http_port` and `management_port` (0 when it has none).
pub struct Node {
    pub kind: Kind,
    pub name: String,
    pub http_port: u16,
    pub management_port: u16,
    stdout: Arc<Mutex<String>>,
    process: Process,
}

impl Node {
    /// What the node has printed (an rs node's stdout; for an oracle node `docker logs`).
    pub fn log(&self) -> String {
        match &self.process {
            Process::Container(c) => {
                let out = docker(&["logs", &c.0]);
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            }
            Process::Rs(_) => self.stdout.lock().unwrap().clone(),
        }
    }

    /// The host's port for a container port that the node was started with `-p` for.
    pub fn published_port(&self, container_port: &str) -> u16 {
        published(&self.name, container_port)
    }

    pub fn request(&self, method: &str, path: &str, form: &[(&str, &str)]) -> Reply {
        http(self.http_port, method, path, form)
    }

    pub fn management(&self, path: &str) -> Reply {
        http(self.management_port, "GET", path, &[])
    }
}

/// N nodes on one PostgreSQL, all removed when it drops. Fields drop in order: nodes, then the database, then the
/// network (a network with a container attached cannot go).
pub struct Cluster {
    pub nodes: Vec<Node>,
    pg: Container,
    pg_port: u16,
    net: Network,
    _only: MutexGuard<'static, ()>,
}

impl Cluster {
    /// Starts the database, then each node in turn, waiting for a node's started line before the next one begins, so
    /// the second node finds the first one's `JGROUPS_PING` row. Panics, with everything removed, on a failure.
    pub fn start(tag: &str, kinds: &[Kind]) -> Cluster {
        Cluster::start_with(tag, kinds, None, &[])
    }

    /// [`Cluster::start`] after `prepare` has run on the empty database, its oracle and member nodes with `options`.
    pub fn start_with(
        tag: &str,
        kinds: &[Kind],
        prepare: Option<&str>,
        options: &[&str],
    ) -> Cluster {
        let only = ONE_CLUSTER.lock().unwrap_or_else(|e| e.into_inner());
        let net_name = unique(tag);
        docker_ok(&["network", "create", &net_name]);
        let pg_name = format!("{net_name}-pg");
        let mut cluster = Cluster {
            nodes: Vec::new(),
            pg: Container(pg_name.clone()),
            pg_port: 0,
            net: Network(net_name),
            _only: only,
        };
        let image = std::env::var("KEYCLOAK_RS_CLUSTER_POSTGRES_IMAGE")
            .unwrap_or_else(|_| PG_IMAGE.to_owned());
        let user = format!("POSTGRES_USER={DB_USER}");
        let password = format!("POSTGRES_PASSWORD={DB_PASSWORD}");
        let db = format!("POSTGRES_DB={DB_NAME}");
        docker_ok(&[
            "run",
            "-d",
            "--name",
            &pg_name,
            "--network",
            &cluster.net.0,
            "-p",
            "127.0.0.1::5432",
            "-e",
            &user,
            "-e",
            &password,
            "-e",
            &db,
            &image,
        ]);
        cluster.wait_database();
        cluster.pg_port = published(&pg_name, "5432/tcp");
        if let Some(statement) = prepare {
            cluster.sql(statement);
        }
        for (i, kind) in kinds.iter().enumerate() {
            let node = match kind {
                Kind::Oracle => cluster.start_oracle(i, options, &[]),
                Kind::Rs => cluster.start_rs(i),
                Kind::Member => cluster.start_member(i, options, &[]),
            };
            cluster.nodes.push(node);
        }
        cluster
    }

    /// Waits until a client on the docker network opens a session over the network name with the password, which is
    /// what a node does first (`pg_isready` only proves the listener, and the entrypoint's temporary server answers it).
    fn wait_database(&self) {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            let out = docker(&[
                "exec",
                "-e",
                &format!("PGPASSWORD={DB_PASSWORD}"),
                &self.pg.0,
                "psql",
                "-h",
                &self.pg.0,
                "-U",
                DB_USER,
                "-d",
                DB_NAME,
                "-X",
                "-q",
                "-At",
                "-c",
                "SELECT 1",
            ]);
            if out.status.success() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "postgres did not accept a session in 300 s"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// One more node, with options of its own: the cluster's nodes need not agree.
    pub fn add(&mut self, kind: Kind, options: &[&str]) {
        self.add_with(kind, options, &[]);
    }

    /// [`Cluster::add`] with `mounts` (`docker run` arguments) on the node's container.
    pub fn add_with(&mut self, kind: Kind, options: &[&str], mounts: &[&str]) {
        let index = self.nodes.len();
        let node = match kind {
            Kind::Oracle => self.start_oracle(index, options, mounts),
            Kind::Rs => self.start_rs(index),
            Kind::Member => self.start_member(index, options, mounts),
        };
        self.nodes.push(node);
    }

    /// `count` members started at the same moment.
    pub fn add_members_together(&mut self, count: usize, options: &[&str]) {
        let first = self.nodes.len();
        let cluster = &*self;
        let nodes = std::thread::scope(|scope| {
            let started: Vec<_> = (first..first + count)
                .map(|index| scope.spawn(move || cluster.start_member(index, options, &[])))
                .collect();
            started
                .into_iter()
                .map(|node| node.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect::<Vec<_>>()
        });
        self.nodes.extend(nodes);
    }

    fn start_oracle(&self, index: usize, options: &[&str], run: &[&str]) -> Node {
        let mut arguments = vec![oracle_image(), "start", "--optimized"];
        arguments.extend(options);
        self.start_container(index, Kind::Oracle, run, &arguments)
    }

    fn start_member(&self, index: usize, options: &[&str], run: &[&str]) -> Node {
        let binary = match std::env::var("KEYCLOAK_RS_CLUSTER_BIN") {
            Ok(path) => path,
            Err(_) if cfg!(target_os = "linux") => env!("CARGO_BIN_EXE_keyclaw").to_owned(),
            Err(_) => panic!(
                "a member node runs in a Linux container: set KEYCLOAK_RS_CLUSTER_BIN to a Linux build of keyclaw"
            ),
        };
        let conf = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
        let mounts = [
            "-v".to_owned(),
            format!("{binary}:/opt/keycloak/bin/kc.sh:ro"),
            "-v".to_owned(),
            format!("{}:/opt/keycloak/conf/keycloak.conf:ro", conf.display()),
            "-e".to_owned(),
            "KC_RUN_IN_CONTAINER=true".to_owned(),
        ];
        let mut mounts: Vec<&str> = mounts.iter().map(String::as_str).collect();
        mounts.extend(run);
        // `exec`: the server is process 1 and gets `docker stop`'s SIGTERM.
        let script = "cd /opt/keycloak && mkdir -p data lib/quarkus providers themes && exec bin/kc.sh \"$@\"";
        let mut arguments = vec![MEMBER_IMAGE, "sh", "-c", script, "kc.sh", "start"];
        arguments.extend([
            "--db=postgres",
            "--health-enabled=true",
            "--spi-cache-embedded--default--experimental-channel=true",
        ]);
        arguments.extend(options);
        self.start_container(index, Kind::Member, &mounts, &arguments)
    }

    /// Runs `command` (an image and its arguments, without the cluster's common options) as a node and waits for its
    /// started line.
    fn start_container(&self, index: usize, kind: Kind, run: &[&str], command: &[&str]) -> Node {
        let name = unique(&format!("node{index}"));
        let container = Container(name.clone());
        let db_host = format!("--db-url-host={}", self.pg.0);
        let db_user = format!("--db-username={DB_USER}");
        let db_pass = format!("--db-password={DB_PASSWORD}");
        let hostname = format!("--hostname={HOSTNAME}");
        let mut args = vec![
            "run",
            "-d",
            "--name",
            &name,
            "--hostname",
            &name,
            "--network",
            &self.net.0,
            "-p",
            "127.0.0.1::8080",
            "-p",
            "127.0.0.1::9000",
            "-e",
            "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
            "-e",
            "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
        ];
        args.extend(run);
        args.extend(command);
        args.extend([
            "--http-enabled=true",
            &hostname,
            &db_host,
            "--db-url-database=keycloak",
            &db_user,
            &db_pass,
        ]);
        docker_ok(&args);
        let deadline = Instant::now() + startup_timeout();
        loop {
            let logs = docker(&["logs", &name]);
            if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
                break;
            }
            let running = docker(&["inspect", "-f", "{{.State.Running}}", &name]);
            assert!(
                String::from_utf8_lossy(&running.stdout).trim() == "true",
                "{kind:?} node {index} stopped before it started:\n{}\n{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
            assert!(
                Instant::now() < deadline,
                "{kind:?} node {index} did not start in time"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        Node {
            kind,
            http_port: published(&name, "8080/tcp"),
            management_port: published(&name, "9000/tcp"),
            name,
            stdout: Arc::default(),
            process: Process::Container(container),
        }
    }

    fn start_rs(&self, index: usize) -> Node {
        let name = unique(&format!("node{index}"));
        let home = std::env::temp_dir().join(format!("{name}-home"));
        let _ = std::fs::remove_dir_all(&home);
        for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        install_keyclaw(&home.join("bin/kc.sh"));
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
        std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
        let home = std::fs::canonicalize(home).unwrap();
        let mut ports_file = home.as_os_str().to_owned();
        ports_file.push(".ports");
        let ports_file = PathBuf::from(ports_file);
        let _ = std::fs::remove_file(&ports_file);
        let child = self.spawn_rs(&home, &ports_file);
        // From here the handle owns the child, the home and the ports file.
        let mut process = RsProcess {
            child,
            home,
            ports_file,
        };
        let (stdout, http_port, management_port) = wait_rs(&mut process, index);
        Node {
            kind: Kind::Rs,
            http_port,
            management_port,
            name,
            stdout,
            process: Process::Rs(process),
        }
    }

    fn spawn_rs(&self, home: &Path, ports_file: &Path) -> std::process::Child {
        spawn_retrying(
            Command::new(home.join("bin/kc.sh"))
                .args(["start", "--http-enabled=true"])
                .arg(format!("--hostname={HOSTNAME}"))
                .args(["--db=postgres", "--db-url-host=127.0.0.1"])
                .arg(format!("--db-url-port={}", self.pg_port))
                .args([
                    "--db-url-database=keycloak",
                    "--db-username=keycloak",
                    "--db-password=password",
                ])
                .env_clear()
                .env("KC_RUN_IN_CONTAINER", "true")
                .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
                .env("KEYCLOAK_RS_BIND_PORTS", "8080:0,9000:0,8443:0")
                .env("KEYCLOAK_RS_PORTS_FILE", ports_file)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .expect("spawn keyclaw")
    }

    /// Stops node `index` (`SIGTERM`, `docker stop`) and starts it again on the same home or container: what it kept
    /// in memory is gone, the database stays. Its ports may change.
    pub fn restart(&mut self, index: usize) {
        let node = &mut self.nodes[index];
        match &mut node.process {
            Process::Container(c) => {
                let name = c.0.clone();
                let started = node.log().matches(" started in ").count();
                docker_ok(&["restart", &name]);
                let deadline = Instant::now() + startup_timeout();
                while self.nodes[index].log().matches(" started in ").count() <= started {
                    assert!(Instant::now() < deadline, "node {index} did not restart");
                    std::thread::sleep(Duration::from_millis(500));
                }
                let node = &mut self.nodes[index];
                node.http_port = published(&name, "8080/tcp");
                node.management_port = published(&name, "9000/tcp");
            }
            Process::Rs(_) => {
                let Process::Rs(mut process) = std::mem::replace(
                    &mut node.process,
                    Process::Container(Container(String::new())),
                ) else {
                    unreachable!()
                };
                process.stop();
                process.child = self.spawn_rs(&process.home, &process.ports_file);
                let (stdout, http_port, management_port) = wait_rs(&mut process, index);
                let node = &mut self.nodes[index];
                node.stdout = stdout;
                node.http_port = http_port;
                node.management_port = management_port;
                node.process = Process::Rs(process);
            }
        }
    }

    /// Stops a container node (`docker stop`, its `SIGTERM`), or kills it, and leaves it stopped.
    pub fn stop(&self, index: usize, kill: bool) {
        let Process::Container(container) = &self.nodes[index].process else {
            panic!("only a container node stops by itself");
        };
        if kill {
            docker_ok(&["kill", &container.0]);
        } else {
            docker_ok(&["stop", "-t", "30", &container.0]);
        }
    }

    /// The `JGROUPS_PING` rows, read through the database container.
    pub fn jgroups_rows_of_first(&self) -> Vec<(String, bool)> {
        self.jgroups_rows()
    }

    /// `psql -At -F'|'` over `docker exec`; rows as lines.
    pub fn sql(&self, query: &str) -> Vec<String> {
        let out = docker_ok(&[
            "exec",
            "-e",
            &format!("PGPASSWORD={DB_PASSWORD}"),
            &self.pg.0,
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            DB_USER,
            "-d",
            DB_NAME,
            "-X",
            "-q",
            "-At",
            "-F",
            "|",
            "-c",
            query,
        ]);
        out.lines().map(str::to_owned).collect()
    }

    /// The `JGROUPS_PING` rows as `(name, coord)`, ordered by name. The oracle's own table (`jdbc-ping` stack); empty
    /// when the table does not exist yet.
    pub fn jgroups_rows(&self) -> Vec<(String, bool)> {
        let exists = self.sql("SELECT to_regclass('jgroups_ping') IS NOT NULL");
        if exists.first().map(String::as_str) != Some("t") {
            return Vec::new();
        }
        self.sql("SELECT name, coord FROM jgroups_ping ORDER BY name")
            .iter()
            .map(|l| {
                let (name, coord) = l.split_once('|').expect("row");
                (name.to_owned(), coord == "t")
            })
            .collect()
    }

    /// Waits until the cluster is one view of `size` members, as far as the target can show it: for oracle nodes the
    /// `ISPN000094` record with `(size)` in the node's log, `size` `JGROUPS_PING` rows with exactly one `coord`, and
    /// `/health/ready` listing `Keycloak cluster health check` UP; a [`Kind::Rs`] node is in no view, so a cluster with
    /// one (or more) of them waits for nothing here.
    pub fn wait_view(&self, size: usize) {
        if self.nodes.iter().any(|n| n.kind == Kind::Rs) {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(300);
        let marker = "ISPN000094: Received new cluster view for channel ISPN: [";
        let view = format!("] ({size}) [");
        loop {
            let rows = self.jgroups_rows();
            let rows_ok = rows.len() == size && rows.iter().filter(|r| r.1).count() == 1;
            let logs_ok = self.nodes.iter().all(|n| {
                n.log()
                    .lines()
                    .any(|l| l.contains(marker) && l.contains(&view))
            });
            let health_ok = self.nodes.iter().all(|n| {
                let r = n.management("/health/ready");
                r.status == 200 && r.json().is_some_and(|j| cluster_check_up(&j))
            });
            if rows_ok && logs_ok && health_ok {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "no {size}-node view in 300 s: jgroups_ping {rows:?}, logs {logs_ok}, health {health_ok}"
            );
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn cluster_check_up(health: &Value) -> bool {
    health["status"] == "UP"
        && health["checks"].as_array().is_some_and(|checks| {
            checks
                .iter()
                .any(|c| c["name"] == "Keycloak cluster health check" && c["status"] == "UP")
        })
}

/// Waits for a spawned keyclaw's started line: what it prints from then on, its HTTP port and its management port.
fn wait_rs(process: &mut RsProcess, index: usize) -> (Arc<Mutex<String>>, u16, u16) {
    let stdout = Arc::new(Mutex::new(String::new()));
    let drain = |stream: Box<dyn Read + Send>, sink: Arc<Mutex<String>>| {
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let mut s = sink.lock().unwrap();
                s.push_str(&line);
                s.push('\n');
            }
        })
    };
    drain(
        Box::new(process.child.stdout.take().unwrap()),
        stdout.clone(),
    );
    drain(
        Box::new(process.child.stderr.take().unwrap()),
        stdout.clone(),
    );
    let deadline = Instant::now() + startup_timeout();
    loop {
        if stdout.lock().unwrap().contains(" started in ") {
            break;
        }
        assert!(
            process.child.try_wait().unwrap().is_none(),
            "keycloak-rs node {index} exited before it started:\n{}",
            stdout.lock().unwrap()
        );
        assert!(
            Instant::now() < deadline,
            "keycloak-rs node {index} did not start in time"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let ports =
        std::fs::read_to_string(&process.ports_file).expect("keyclaw reports its bound ports");
    // The management listener is bound only when something is served on it (health, metrics): 0 when absent.
    let port = |key: &str| -> u16 {
        ports
            .split(',')
            .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or(0)
    };
    assert!(port("http") != 0, "no http port in {ports:?}");
    (stdout, port("http"), port("management"))
}

/// An HTTP answer.
pub struct Reply {
    pub status: u16,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Reply {
    pub fn json(&self) -> Option<Value> {
        serde_json::from_str(&self.body).ok()
    }
}

/// One HTTP/1.1 request with `Connection: close` and an optional urlencoded form, answered whole. The `Host` is the
/// listener's own address: the issuer comes from `--hostname`, not from it.
pub fn http(port: u16, method: &str, path: &str, form: &[(&str, &str)]) -> Reply {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    }
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&");
    let headers: &[(&str, &str)] = if method == "POST" {
        &[("Content-Type", "application/x-www-form-urlencoded")]
    } else {
        &[]
    };
    send(port, method, path, headers, &body)
}

/// [`http`] with the caller's headers and body; `Content-Length` goes with every `POST`.
pub fn send(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: */*\r\n"
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if method == "POST" {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream.write_all(request.as_bytes()).expect("write");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {head:?}"));
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if chunked {
        dechunk(rest)
    } else {
        rest.to_owned()
    };
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body,
    }
}

fn dechunk(mut rest: &str) -> String {
    let mut out = String::new();
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).unwrap_or(0);
        if n == 0 || tail.len() < n {
            break;
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].trim_start_matches("\r\n");
    }
    out
}

/// The flow `password grant on A, refresh on B, logout on B, A's refresh refused` against `cluster`, where node `A` is
/// `nodes[0]` and node `B` is `nodes[1]`, or the one node twice. Each step is reduced to what is contract: the status,
/// the error pair, the token type and scope, and whether the session id is the one the grant opened. Tokens, ids and
/// times are random per run and are not compared.
pub fn session_flow(a: &Node, b: &Node) -> Value {
    const TOKEN: &str = "/realms/master/protocol/openid-connect/token";
    const LOGOUT: &str = "/realms/master/protocol/openid-connect/logout";
    let mut steps: Vec<Value> = Vec::new();
    let mut session = String::new();
    let mut record = |step: &str, node: &str, r: &Reply, session: &mut String| -> Option<String> {
        let json = r.json();
        let field = |k: &str| json.as_ref().and_then(|j| j[k].as_str()).map(str::to_owned);
        let mut entry = serde_json::json!({ "step": step, "node": node, "status": r.status });
        if let Some(e) = field("error") {
            entry["error"] = e.into();
            entry["error_description"] = field("error_description").into();
        }
        if let Some(t) = field("token_type") {
            entry["token_type"] = t.into();
            // The scope is a set: Keycloak orders it by a hash set, so it differs between runs (collection order is
            // not contract), and it is compared sorted.
            let mut scope: Vec<String> = field("scope")
                .unwrap_or_default()
                .split(' ')
                .map(str::to_owned)
                .collect();
            scope.sort();
            entry["scope"] = scope.join(" ").into();
            entry["has_access_token"] = field("access_token").is_some().into();
            entry["has_refresh_token"] = field("refresh_token").is_some().into();
            let state = field("session_state").unwrap_or_default();
            if session.is_empty() {
                *session = state.clone();
            }
            entry["same_session"] = (state == *session).into();
        }
        steps.push(entry);
        field("refresh_token")
    };
    let grant = a.request(
        "POST",
        TOKEN,
        &[
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", "admin"),
            ("password", "admin"),
        ],
    );
    let first = record("password grant", "A", &grant, &mut session).unwrap_or_default();
    let refresh = |node: &Node, token: &str| {
        node.request(
            "POST",
            TOKEN,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "admin-cli"),
                ("refresh_token", token),
            ],
        )
    };
    let second = refresh(b, &first);
    let rotated = record("refresh with A's token", "B", &second, &mut session).unwrap_or_default();
    let logout = b.request(
        "POST",
        LOGOUT,
        &[("client_id", "admin-cli"), ("refresh_token", &rotated)],
    );
    record("logout", "B", &logout, &mut session);
    let after = refresh(a, &rotated);
    record(
        "refresh with the rotated token after the logout",
        "A",
        &after,
        &mut session,
    );
    let old = refresh(a, &first);
    record(
        "refresh with the first token after the logout",
        "A",
        &old,
        &mut session,
    );
    Value::Array(steps)
}

fn golden_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/cluster")
        .join(format!("{name}.golden.json"))
}

/// The recorded golden `tests/cluster/<name>.golden.json`.
pub fn golden(name: &str) -> Value {
    let path = golden_path(name);
    let golden = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (KEYCLOAK_RS_RECORD=1 records it)", path.display()));
    serde_json::from_str(&golden).unwrap()
}

/// The golden of the flow: `tests/cluster/<name>.golden.json`. `KEYCLOAK_RS_RECORD=1` writes it (from the two-oracle
/// run); otherwise `actual` must equal it.
pub fn check_golden(name: &str, actual: &Value) {
    let path = golden_path(name);
    let text = serde_json::to_string_pretty(actual).unwrap() + "\n";
    if std::env::var_os("KEYCLOAK_RS_RECORD").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let golden = golden(name);
    assert_eq!(
        &golden,
        actual,
        "the flow differs from {}\nactual:\n{text}",
        path.display()
    );
}
