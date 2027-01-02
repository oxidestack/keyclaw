//! Process scenarios: each `tests/process/<name>.json` runs one or more `kc.sh` invocations against a shared server
//! home and compares them with `<name>.golden.json`, recorded from the real Keycloak 26.5.3 image.
//!
//! What is compared: the exit code and HTTP answers exactly; CLI output exactly and in order
//! (the lines picocli writes itself: help, `show-config`, `build` progress, `INFO: `/`WARNING: ` lines, `ERROR: ...`
//! before the server started); and of each log record only its level and its text (the `KC-*` code included), in
//! order, as `<LEVEL> text`. A line starts a record when it parses as one of the invocation's formats
//! ([`LogFormats`]): the oracle's default pattern family (with its MDC and tracing prefixes), every `log-*-format`
//! pattern the invocation sets, Quarkus' JSON (masked lines included), and keyclaw's own `tracing-subscriber`
//! `fmt` and JSON lines. A record's continuation lines and every other line are compared as they are, except Java
//! stack frames (`\tat ...`, `\t... N more`) and the empty line after a trace, which are dropped. The JVM's
//! `Exception in thread "..."` line ends a record. When the oracle fails before logging is configured, JBoss's
//! `DelayedHandler` dumps its queue to stderr; that dump's header, separator lines and records below INFO are envelope
//! on the oracle's side. Records the oracle logs under a JVM library's category ([`LIBRARY_CATEGORIES`]: Hibernate,
//! Liquibase, Narayana, Agroal, Vert.x, Infinispan/JGroups, `io.quarkus.deployment`, `io.quarkus.hibernate`, SmallRye
//! Config, ...) are dropped from the oracle's side with their continuation lines, unless an upstream test reads them
//! ([`KEPT_LIBRARY_RECORDS`]: compared by level and by what the test reads, or dropped from both sides while
//! keyclaw owes them to a later milestone); a library record keyclaw prints stays a difference. Keycloak
//! records the current goldens lack because the old drop list removed them at recording time
//! ([`UNRECORDED_RECORDS`]: Keycloak's Infinispan/JGroups categories, M7) are dropped from both sides until
//! re-recorded. A record the oracle logs once per Vert.x event loop for one event ([`PER_EVENT_LOOP_RECORDS`]: the
//! TLS reload failure) is compared as a set on both sides: identical copies after the first are dropped.
//! Syslog records keep their normalised header (PRI, version, app name, the MSGID when it is
//! `org.keycloak.events`), the part the new test framework's `SysLog.parse` reads, and compare their payload like
//! console lines; of an `org.keycloak.events` record, what `EventParser` / `AdminEventsParser` read after the first
//! `)` must be its event text. Where an invocation sets `log-syslog-max-length`, a record's trailing line
//! end (whether it was cut) is not compared, and every record must fit the length. Goldens keep the oracle's normalised output whole; these rules apply at comparison time on both
//! sides.
//!
//! Scenario fields:
//! - `mdc_keys` (`true`): each record is compared with the names of the MDC keys its line carries too (`[mdc kc.clientId,
//!   kc.realmName]`), not their values: for a scenario whose invocations print `%X` in text lines. There a mask's
//!   `masked` group, when it has one, is all it replaces, so a mask of an MDC value keeps the key's name.
//! - `files`: `{ "<path relative to /opt/keycloak>": "<content>" }`, written before the first invocation. A value is a
//!   string, `{"base64": "..."}` or `{"fixture": "<path under tests/fixtures/>"}`; the bytes are copied unchanged.
//! - `invocations`: `[{ "args": [...], "env": {...}, "server": bool, "ready": "http", "steps": [...] }]`. A `server`
//!   invocation is stopped with SIGTERM once its stdout holds the started record's text ` started in `, whatever the
//!   envelope around it (or, with `"ready": "http"`, once its main port answers) and its `steps` ran; the others run to their exit. All invocations share the home, so a `build`
//!   persists for a later `start --optimized`.
//! - `mask`: regexes whose matches become `<masked>`.
//! - `exit_only` on an invocation (a string naming why): only the exit code is compared with the oracle's, for a
//!   launcher setting that configures the JVM (`--debug`, `PRINT_ENV`): the oracle's JVM prints its own lines for it,
//!   keyclaw has no JVM and prints a warning that it ignores it. Each use is a row in `docs/divergences.md`.
//! - `unordered_stdout` on an invocation compares its stdout lines as a sorted list; each use is a row in
//!   `docs/divergences.md`.
//! - A step may `capture` values from its raw answer body (`{"token": "\"access_token\":\"([^\"]+)\""}`, the first
//!   group of the regex) that later steps of the same invocation use as `{{token}}` in their path, headers and body,
//!   as in `tests/oracle.rs`.
//! - A step's `body` is a string, `{"base64": "..."}`, `{"fixture": "<path under tests/fixtures/>"}` or an array of
//!   them concatenated (`common::body_bytes`), sent byte-exact as in `tests/oracle.rs`.
//! - `read_files` on an invocation: paths relative to `/opt/keycloak` (`data/log/keycloak.log`) read once it exited;
//!   the result's `read_files` maps each to its normalised lines, or `null` when it does not exist. The oracle's are
//!   copied out of its container, keyclaw's read from its home.
//! - `read_json` on an invocation: paths read like `read_files` (and listed under the result's `read_files`, their
//!   lines split at every `\n`, so a final line end shows as a last empty line) whose content is a JSON document, as
//!   `kc.sh export` writes them. Each side's text must be Jackson's `DefaultPrettyPrinter` print of its
//!   own content, whitespace included ([`json_layout_failure`]); the contents are then compared in
//!   `common::canonical` form under the scenario's set rules, a root array's elements each as a document
//!   of its own in the export scenarios ([`compared_json`]). Masks apply to the lines first, so a masked value or
//!   member (`<masked>`) stands in the document.
//! - `syslog` on an invocation (`"tcp"`, `"ssl-tcp"` or `"udp"`): a listener on the host for the invocation's lifetime, whose
//!   address replaces `{{syslog-endpoint}}` in `args` and `env` (`host.docker.internal:<port>` for containers). The
//!   result's `syslog` lists what arrived: one entry per datagram, or per frame of a TCP stream, where an
//!   octet-counted frame (`<n> <frame>`, RFC 6587) whose count is exact becomes `{{octets}} <frame>` and other frames
//!   end at `\n`. The header's timestamp, hostname and process id become `{{timestamp}}`, `{{hostname}}` and
//!   `{{pid}}` once their RFC 5424 or RFC 3164 shape is checked (any RFC 3339 precision and offset).
//!   `"ssl-tcp"` accepts TLS with the key and certificate of the PEM fixture `syslog_certificate` names (a path under
//!   `tests/fixtures/`); a connection whose handshake fails delivers nothing.
//! - `smtp` on an invocation (`true`): the SMTP sink of `common::smtp` runs for the invocation's lifetime on
//!   the host; its address is `{{smtp-host}}` (`host.docker.internal` for containers, `127.0.0.1` for keyclaw) and
//!   `{{smtp-port}}` in the invocation's steps. A step's `smtp_script` (an object from phase to reply, the format in
//!   the header of `tests/common/smtp.rs`) replaces what the sink answers for the connections that step makes; it
//!   stays in force until the next one. `{{smtp-host}}:{{smtp-port}}` in any output stands for the sink's address.
//!   The script's TLS keys (`tls_cert`, `tls`, `tls_fail`, phase `starttls`) make the sink speak TLS with a
//!   fixture of `tests/fixtures/smtp-tls/`, documented in the header of `tests/common/smtp.rs`; a scenario that makes
//!   the oracle trust the fixtures' CA lists `ca.pem` in `files` under `conf/truststores/`.
//! - `ldap` on an invocation (`"<LDIF under tests/fixtures/>"`): a directory sidecar of `common::ldap` (upstream's
//!   embedded ApacheDS, bind `uid=admin,ou=system` / `secret`, as `tests/oracle.rs`'s `ldap`) seeded from the LDIF for the
//!   invocation's lifetime; its address is `{{ldap-host}}` (`host.docker.internal` for containers, `127.0.0.1` for
//!   keyclaw) and `{{ldap-port}}` in the invocation's steps, and `{{ldap-host}}:{{ldap-port}}` in any output stands for
//!   it (its `ldaps` port is `{{ldap-tls-port}}`;
//!   `ldap_key_store` names the key store under `tests/fixtures/` its TLS listeners serve). Steps drive the admin REST API (provider creation,
//!   `triggerFullSync`), so the sync's log records are compared like any other; the sidecar is removed when the invocation ends. Needs Docker.
//!   An LDAP map in a record (`LDAP Configuration: {k=[v], ...}`, `attributes from LDAP: {k=[v], ...}`) is a Java
//!   `HashMap`'s print: its entries are compared sorted ([`ldap_maps_as_sets`]).
//! - A step's `port` may also be `https` (the oracle's 8443, published like the other two; keyclaw's ephemeral HTTPS
//!   port): `"scheme": "https"` sends the step over TLS, `"http2": true` over HTTP/2 (prior knowledge in clear text, ALPN
//!   `h2` with `"scheme": "https"`), both as in `tests/oracle.rs`.
//! - `{{self-url}}` in a step's path, headers and body: the server's own address as it reaches itself,
//!   `http://localhost:8080` inside the oracle's container and `http://127.0.0.1:<http>` for keyclaw, for a URL the
//!   server calls back on itself (a brokered login's token endpoint). In the answers and records of an invocation
//!   whose steps name it, that address reads back as `{{self-url}}`.
//! - Action steps act on a running server's surroundings, send nothing and add no entry to the result's
//!   `steps`, so the answers keep their positions among the request steps. `{"write_file": {"path": "<relative to
//!   /opt/keycloak>", "content": ...}}` (a content as in `files`) replaces or creates a file while the server runs:
//!   by `docker cp` into the oracle's running container, directly in keyclaw's home. `{"sleep_ms": N}` waits N
//!   milliseconds (a reload period). An action step carries its one key and nothing else.
//!
//! - A jboss-logging event line (`type=...` / `operationType=...`) compares its details as a set: they
//!   follow a Java `HashMap`'s order on the oracle (not contract), so they are sorted among the detail positions
//!   ([`event_details_as_set`]); the fixed fields keep their order, the words of a `scope` value are a set, and a
//!   `code_id` (24 random base64url characters) is compared by its shape. `ipAddress=<a>` becomes `{{client-ip}}` at
//!   normalisation when `<a>` is the target's own client address (the default bridge's gateway for the oracle's
//!   container, `127.0.0.1` for keyclaw) and, on both targets, when it is `127.0.0.1` (the server calling itself through
//!   `{{self-url}}`); any other address stays and differs.
//!
//! - `cargo test --test process` runs every scenario against keyclaw.
//! - `KEYCLOAK_RS_RECORD=1 cargo test --test process` (or `make record`) writes the goldens from the oracle. An
//!   invocation whose HTTP steps on one port were all `connection refused` (or all closed with nothing received) while
//!   the oracle listens there inside its container (host port forwarding is down) fails its scenario, by name and
//!   port, and no golden is written for it. A step closed with nothing received is recorded as `closed` when the
//!   server listens on that port inside its container and an idle connection through the forward stays open, and as
//!   `connection refused` otherwise (`common::closed_or_refused`).
//! - `KEYCLOAK_RS_IMAGE=<image> cargo test --test process` (or `make image-process`) runs every scenario against
//!   keyclaw's image instead of its binary, the way the oracle is recorded.
//! - `KEYCLOAK_RS_STARTUP_TIMEOUT=<seconds>` sets how long an oracle invocation may take (default 240), and how long a
//!   keyclaw invocation may take to finish or to become ready for its steps (default 120, see [`rs_timeout`]). A
//!   keyclaw invocation that runs out of it fails its scenario, and the remaining scenarios still run.
//! - `KEYCLOAK_RS_NO_DOCKER` (CI's `test-process` job, which has no Docker socket) skips the scenarios with an `ldap`
//!   invocation and names them (stderr and `<KEYCLOAK_RS_DUMP>/not-run.txt`, `run by the test-process-docker job:<name>`);
//!   `KEYCLOAK_RS_ONLY_DOCKER` is its complement (CI's `test-process-docker` job on the socket runner): only those
//!   scenarios, by the same `needs_docker` predicate, and a run that selects none fails. Both set is an error. Neither
//!   set: a missing Docker fails the scenario. Recording ignores them (as `tests/oracle.rs` does).
//! - `KEYCLOAK_RS_SCENARIO=<substring>` narrows the run; `KEYCLOAK_RS_DUMP=<dir>` writes actual results there.
//! - `asserts` on an invocation: the envelope substrings an upstream distribution test reads (the log-semantics rule's `CLIResult`
//!   exception), checked as that test
//!   checks them on each side's normalised output instead of being compared: `[{ "test": "<path:line under
//!   upstream/keycloak>", "in": "stdout" | "stderr" | "syslog" | "<read_files path>", "contains": "<substring>" }]`
//!   (`syslog`: each record the invocation's listener received, its syslog header cut off), or
//!   `"absent"` for a substring that must not appear, or `"json_keys": [...]` for keys every line starting with `{`
//!   must have, at least one such line (`CLIResult.assertJsonLogDefaultsApplied`). keyclaw's side is checked on
//!   every replay, except that an assert with `"ported_by": "<file>::<fn>"` (a record keyclaw owes as a Rust test,
//!   the log-semantics rule) is skipped on keyclaw's side while that test exists, and fails if it does not; the oracle's when recording and on the goldens ([`asserts_hold_on_the_goldens`]). A scenario
//!   without a golden still replays and checks its asserts, and fails for the missing golden.
//!
//! The oracle runs each invocation in its own container with named volumes on `lib/quarkus`, `conf` and `data`.
//! keyclaw runs from a temporary directory shaped like `/opt/keycloak`, with its binary copied to `bin/kc.sh`
//! (it derives its home from its own path, as `kc.sh` does), and binds its listeners on port 0 through the test
//! seam `KEYCLOAK_RS_BIND_PORTS` while printing the configured ones; it reports the ports it bound through
//! `KEYCLOAK_RS_PORTS_FILE`, so no other process can take them between choice and bind.

mod common;

use common::BoundPorts;
use common::capture::{Vars, capture, substitute};
use regex::Regex;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
/// How long an oracle invocation may take: `KEYCLOAK_RS_STARTUP_TIMEOUT` seconds, or 240.
fn timeout() -> Duration {
    match std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT") {
        Ok(value) => Duration::from_secs(value.trim().parse().unwrap_or_else(|_| {
            panic!("KEYCLOAK_RS_STARTUP_TIMEOUT must be a whole number of seconds, got {value:?}")
        })),
        Err(_) => Duration::from_secs(240),
    }
}
/// The file keyclaw appends its shutdown phases to (`KEYCLOAK_RS_SHUTDOWN_TRACE`, `launcher::trace_phase`).
const SHUTDOWN_TRACE: &str = "shutdown-trace.txt";

/// The shutdown phases keyclaw reached, `<epoch seconds> <phase>` each, for a failure report: the last one names the
/// phase a process that did not end is stuck in.
fn shutdown_trace(home: &std::path::Path) -> String {
    match std::fs::read_to_string(home.join(SHUTDOWN_TRACE)) {
        Ok(text) if !text.trim().is_empty() => text.lines().collect::<Vec<_>>().join(" | "),
        _ => "none reached (the command itself had not returned)".into(),
    }
}

/// The state of a child that is about to be killed on a timeout, for the failure text. On Linux it is
/// `/proc/<pid>`: status, kernel wait channel, and per thread name, state, wait channel, kernel stack and syscall,
/// plus the open fds. Elsewhere (macOS has no /proc) it is a one-second `sample` when that tool exists. Every part
/// that is unavailable (permissions, no ptrace, no tool) is skipped; the capture never fails and never waits long.
fn child_state(pid: u32) -> String {
    let read = |path: String| {
        std::fs::read_to_string(path)
            .ok()
            .map(|t| t.trim().to_owned())
    };
    let proc = PathBuf::from(format!("/proc/{pid}"));
    if proc.is_dir() {
        let mut out = String::new();
        if let Some(status) = read(format!("/proc/{pid}/status")) {
            let keep: Vec<&str> = status
                .lines()
                .filter(|l| {
                    ["State:", "Threads:", "VmRSS:", "SigBlk:", "SigCgt:"]
                        .iter()
                        .any(|k| l.starts_with(k))
                })
                .collect();
            out.push_str(&format!("status [{}]; ", keep.join(", ")));
        }
        if let Some(w) = read(format!("/proc/{pid}/wchan")) {
            out.push_str(&format!("wchan {w}; "));
        }
        let mut tids: Vec<String> = std::fs::read_dir(proc.join("task"))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        tids.sort_by_key(|t| t.parse::<u64>().unwrap_or(0));
        for tid in tids {
            let t = |f: &str| read(format!("/proc/{pid}/task/{tid}/{f}"));
            let state = t("stat")
                .and_then(|s| {
                    s.rsplit_once(')')
                        .map(|(_, rest)| rest.split_whitespace().next().unwrap_or("?").to_owned())
                })
                .unwrap_or_else(|| "?".into());
            out.push_str(&format!(
                "thread {tid} {} state={state} wchan={} syscall={} stack={}; ",
                t("comm").unwrap_or_default(),
                t("wchan").unwrap_or_default(),
                t("syscall").unwrap_or_default(),
                t("stack").map_or_else(
                    || "n/a".into(),
                    |s| s.lines().collect::<Vec<_>>().join(" < ")
                )
            ));
        }
        let fds: Vec<String> = std::fs::read_dir(proc.join("fd"))
            .map(|d| {
                d.flatten()
                    .filter_map(|e| {
                        let target = std::fs::read_link(e.path()).ok()?;
                        Some(format!(
                            "{}={}",
                            e.file_name().to_string_lossy(),
                            target.display()
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push_str(&format!("fds [{}]", fds.join(", ")));
        return out;
    }
    // No /proc: `sample <pid> 1` (macOS). A missing tool or a refusal yields a one-line note, not an error.
    match std::process::Command::new("sample")
        .args([pid.to_string().as_str(), "1"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let graph: Vec<&str> = text
                .lines()
                .skip_while(|l| !l.contains("Call graph"))
                .take(60)
                .collect();
            graph.join(" / ")
        }
        _ => "unavailable (no /proc, no sample)".into(),
    }
}

/// How long a keyclaw invocation may take to exit, or to become ready for its steps: `KEYCLOAK_RS_STARTUP_TIMEOUT`
/// seconds, or 120. keyclaw starts in about 2 s, but on a developer Mac the test binary and every keyclaw it spawns
/// run at QoS "utility" (`~/.cargo/config.toml`'s `runner = taskpolicy -c utility`), where a fresh `start-dev`'s
/// CPU-bound dev-file schema replay took 19-73 s under load 50-220, past the former 30 s.
fn rs_timeout() -> Duration {
    match std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT") {
        Ok(_) => timeout(),
        Err(_) => Duration::from_secs(120),
    }
}
const RECORD_PARALLELISM: usize = 6;

/// Categories of JVM libraries the oracle logs under: their records are envelope, not Keycloak's
/// semantics, and are dropped from the oracle's side with their continuation lines. A category matches itself and
/// every dotted descendant. Permanent: keyclaw owes none of these records.
const LIBRARY_CATEGORIES: &[&str] = &[
    "org.hibernate",
    "liquibase",
    "com.arjuna",
    "io.narayana",
    // NarayanaJtaRecorder's `The recovery manager has already been shutdown` WARN when a start fails early.
    "io.quarkus.narayana",
    "io.agroal",
    "io.quarkus.agroal",
    "io.micrometer",
    "io.opentelemetry",
    "io.quarkus.opentelemetry",
    "io.vertx",
    "io.netty",
    // NettyRecorder's `Netty DefaultChannelId initialization (with io.netty.machineId ...) took more than a second`:
    // Netty's start-up timing on a loaded host, with a random machine id.
    "io.quarkus.netty",
    "org.infinispan",
    "org.jgroups",
    "io.quarkus.deployment",
    "io.quarkus.config",
    "io.quarkus.hibernate",
    "io.smallrye.config",
    "org.jboss.resteasy",
    "org.jboss.threads",
    "org.h2",
];

/// Keycloak's own records the current goldens lack: they were recorded through the old drop list (`LATER_TICKETS`,
/// removed), which removed these lines from the oracle's output before writing the golden. Until the
/// owning ticket re-records the goldens and takes its entry out, they are dropped from both sides; each is a row in
/// `docs/divergences.md`. (category prefix or `None`, text regex or `None`, owner).
const UNRECORDED_RECORDS: &[(Option<&str>, Option<&str>, &str)] = &[
    (Some("org.keycloak.spi.infinispan"), None, "Infinispan (M7)"),
    // Not `Node name: ...` (printed by `init_services`, compared with the name masked: `named_transaction`): the records
    // keycloak-rs does not print, each anchored.
    (
        Some("org.keycloak.connections.infinispan"),
        Some(
            r"^(?:Infinispan configuration:|Closing provider$|Using container managed Infinispan cache container|Remote Cache feature is (?:enabled|disabled)$|Configured jgroups transport with the channel name: |Clustered configuration used, but node name is not properly set|Address not found in NameCache\. Fallback to |Revert set KeycloakIspnTimeService to the infinispan cacheManager$|Calling revert of the TimeService when testing TimeService was already reverted$)",
        ),
        "Infinispan (M7)",
    ),
    (Some("org.keycloak.jgroups"), None, "JGroups (M7)"),
];

/// Records of an [`UNRECORDED_RECORDS`] category that keyclaw prints and the goldens of their scenarios carry,
/// compared on both sides (a text regex, anchored, and the ticket that took it out of the drop).
const RECORDED_DESPITE_CATEGORY: &[(&str, &str)] = &[
    (
        r"^Ignoring unbounded max-count for cache '[^']+', reverting to default max of \d+ entries\.$",
        "1111: CacheConfigurator.configureCacheMaxCount, tests/process/cache_max_count_unbounded",
    ),
    (
        r"^Stack '[^']+' is deprecated\. We recommend to use 'jdbc-ping' instead$",
        "1112: JGroupsConfigurator.warnDeprecatedStack, tests/process/cache_stack_{failures,deprecated}",
    ),
    (
        r"^Modifying the default cache configuration in the config file without setting cache-config-mutate=true is deprecated\.$",
        "1113: CacheConfigurator.applyDefaultConfiguration, tests/process/cache_config_{file,shipped}",
    ),
];

/// keyclaw's own records the oracle has no counterpart of by decision, dropped from keyclaw's side only (a text
/// regex, anchored at both ends, and the decision). Each is a row in `docs/divergences.md`.
const KEYCLAW_DECIDED_RECORDS: &[(&str, &str)] = &[(
    r"^Log category '[^']+' names a library keyclaw does not have; its level is ignored$",
    "Category list: one startup warning per category of a library keyclaw does not have",
)];

/// A record of [`KEYCLAW_DECIDED_RECORDS`].
fn keyclaw_decided(record: &LogRecord) -> bool {
    KEYCLAW_DECIDED_RECORDS
        .iter()
        .any(|(text, _)| Regex::new(text).unwrap().is_match(&record.text))
}

/// One record shape of a Java mechanism keycloak-rs has no counterpart of, dropped from the oracle's side only
/// (the records in `docs/divergences.md`'s row "Records upstream's distribution tests read by their
/// envelope"). A record is dropped only when its category is exactly `category` and its text matches `text` (a regex
/// anchored at both ends, loose only in the parts that vary per run: ids, hashes, paths, counts); nothing here matches
/// a stream or a level, and a record keycloak-rs prints is never dropped, since its side is not filtered.
struct JavaMechanismRecord {
    category: &'static str,
    text: &'static str,
    /// The oracle prints the shape once per Quarkus build class loader and once at runtime, keycloak-rs once at
    /// runtime: only the last record of each text in a stream is compared.
    last_only: bool,
    /// A phrase of the divergence row that lists the shape ([`java_mechanism_records_are_each_a_divergence`]).
    row: &'static str,
}

const fn jm(category: &'static str, text: &'static str, row: &'static str) -> JavaMechanismRecord {
    JavaMechanismRecord {
        category,
        text,
        last_only: false,
        row,
    }
}

const JAVA_MECHANISM_RECORDS: &[JavaMechanismRecord] = &[
    // The augmentation's (`build`, auto-build) records.
    jm(
        "org.keycloak.quarkus.deployment.KeycloakProcessor",
        r"SPI \S+ provider \S+ disabled",
        "SPI <spi> provider <id> disabled",
    ),
    jm(
        "org.keycloak.quarkus.deployment.KeycloakProcessor",
        r"Parsing default configuration for the User Profile provider",
        "Parsing default configuration for the User Profile provider",
    ),
    jm(
        "org.keycloak.provider.ProviderManager",
        r"Provider loaders \[.*\]",
        "Provider loaders",
    ),
    jm(
        "org.keycloak.provider.ProviderManager",
        r"Found multiple provider factories of same provider ID implementing same SPI\. SPI is '[^']+', providerFactory ID '[^']+'\. Factories are .*",
        "Found multiple provider factories",
    ),
    jm(
        "org.keycloak.services.DefaultKeycloakSessionFactory",
        r"Set default provider for \S+ to \S+",
        "Set default provider for",
    ),
    jm(
        "org.keycloak.services.DefaultKeycloakSessionFactory",
        r"No default provider for \S+",
        "No default provider for",
    ),
    jm(
        "org.keycloak.federation.sssd.impl.AvailabilityChecker",
        r"SSSD is not available in your system\..*",
        "AvailabilityChecker",
    ),
    jm(
        "org.keycloak.services.resources.KeycloakApplication",
        r"PlatformProvider: [\w.$]+",
        "PlatformProvider: <class>",
    ),
    JavaMechanismRecord {
        category: "org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers",
        text: r"No datasource option found for '[^']+'",
        last_only: true,
        row: "No datasource option found",
    },
    // Crypto and the JDK trust store.
    jm(
        "org.keycloak.common.crypto.CryptoIntegration",
        r"Using the crypto provider: [\w.$]+",
        "naming the BouncyCastle JCA class",
    ),
    jm(
        "org.keycloak.crypto.def.DefaultCryptoProvider",
        r"Loaded [\w.$]+ security provider",
        "naming the BouncyCastle JCA class",
    ),
    jm(
        "org.keycloak.common.crypto.CryptoIntegration",
        r"Java security providers: \[.*",
        "Java security providers",
    ),
    jm(
        "org.keycloak.common.crypto.CryptoIntegration",
        r"Security properties: \[.*",
        "Security properties",
    ),
    jm(
        "org.keycloak.truststore.FileTruststoreProviderFactory",
        r"File truststore provider initialized: .*",
        "File truststore provider initialized",
    ),
    jm(
        "org.keycloak.truststore.FileTruststoreProviderFactory",
        r"Checking \d+ entries from the truststore\.",
        "entries from the truststore",
    ),
    jm(
        "org.keycloak.truststore.FileTruststoreProviderFactory",
        r"Trusted root CA found in truststore : alias : .*",
        "Trusted root CA found in truststore",
    ),
    jm(
        "org.keycloak.truststore.FileTruststoreProviderFactory",
        r"certificate .* detected as root CA",
        "detected as root CA",
    ),
    // Liquibase's connection and lock providers.
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider",
        r"liquibaseType is [\w.$]+",
        "liquibaseType is",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider",
        r"DB Product Name: .*",
        "DB Product Name",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider",
        r"Using changelog file \S+ and changelogTableName \S+",
        "Using changelog file",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProvider",
        r"Going to lock namespace=\w+",
        "Going to lock namespace",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProvider",
        r"Going to release database lock namespace=\w+",
        "Going to release database lock",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService",
        r"Trying to lock database",
        "Trying to lock database",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService",
        r"Successfully acquired database lock",
        "Successfully acquired database lock",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService",
        r"Going to release database lock",
        "Going to release database lock",
    ),
    jm(
        "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockDatabaseChangeLogGenerator",
        r"SQL command for pessimistic lock: .*",
        "SQL command for pessimistic lock",
    ),
    jm(
        "org.keycloak.quarkus.runtime.storage.database.liquibase.FastServiceLocator",
        r"Loaded liquibase\.\S+ instance \S+",
        "Loaded liquibase",
    ),
    // Sessions, caches and the mapper synchronizers.
    jm(
        "org.keycloak.services.DefaultKeycloakSession",
        r"Created session @ \w+",
        "Created session @",
    ),
    jm(
        "org.keycloak.services.DefaultKeycloakSession",
        r"Closing session @ \w+( \(transaction active\))?",
        "Closing session @",
    ),
    jm(
        "org.keycloak.connections.jpa.DefaultJpaConnectionProvider",
        r"DefaultJpaConnectionProvider close\(\)",
        "DefaultJpaConnectionProvider close()",
    ),
    jm(
        "org.keycloak.broker.provider.AbstractIdentityProviderMapper",
        r"Registering class [\w.$]+",
        "Registerin",
    ),
    jm(
        "org.keycloak.broker.provider.mappersync.ConfigSyncEventListener",
        r"Synchronizer \S+ does not match event: \S+",
        "does not match event",
    ),
    jm(
        "org.keycloak.quarkus.runtime.transaction.QuarkusJtaTransactionManagerLookup",
        r"TransactionManager = \S+",
        "TransactionManager = ",
    ),
    jm(
        "org.keycloak.services.DefaultComponentFactoryProviderFactory",
        r"Invalidating COMPONENT: \[[^\]]*\]",
        "Invalidating COMPONENT",
    ),
    jm(
        "org.keycloak.models.cache.infinispan.RealmCacheSession",
        r"(realm by name|by id) cache hit: \S+",
        "cache hit",
    ),
    jm(
        "org.keycloak.models.jpa.JpaRealmProvider",
        r"getClientById\(.*",
        "getClientById(",
    ),
    // Infinispan (M7) and the other factories' start-up and stop records.
    jm(
        "org.keycloak.cluster.infinispan.InfinispanClusterProviderFactory",
        r"Initialized cluster startup time to .*",
        "Initialized cluster startup time",
    ),
    jm(
        "org.keycloak.cluster.infinispan.InfinispanClusterProviderFactory",
        r"Added listener for infinispan cache: work",
        "Added listener for infinispan cache: work",
    ),
    jm(
        "org.keycloak.models.sessions.infinispan.PersistentUserSessionProvider",
        r"Clear caches to migrate to Infinispan Protostream",
        "Clear caches to migrate",
    ),
    jm(
        "org.keycloak.models.sessions.infinispan.PersistentUserSessionProvider",
        r"Clear caches as client session entries are now outdated and are not migrated",
        "Clear caches as client session",
    ),
    jm(
        "org.keycloak.models.cache.infinispan.InfinispanCacheRealmProviderFactory",
        r"Registered cluster listeners",
        "Registered cluster listeners",
    ),
    jm(
        "org.keycloak.models.cache.infinispan.InfinispanUserCacheProviderFactory",
        r"Registered cluster listeners",
        "Registered cluster listeners",
    ),
    jm(
        "org.keycloak.models.sessions.infinispan.InfinispanUserSessionProviderFactory",
        r"Registered cluster listeners",
        "Registered cluster listeners",
    ),
    jm(
        "org.keycloak.models.sessions.infinispan.InfinispanUserLoginFailureProviderFactory",
        r"Registered cluster listeners",
        "Registered cluster listeners",
    ),
    jm(
        "org.keycloak.models.sessions.infinispan.InfinispanAuthenticationSessionProviderFactory",
        r"Registered cluster listeners",
        "Registered cluster listeners",
    ),
    jm(
        "org.keycloak.executors.DefaultExecutorsProviderFactory",
        r"We are not in managed environment\. Executor '[^']+' was not available\.",
        "not in managed environment",
    ),
    jm(
        "org.keycloak.executors.DefaultExecutorsProviderFactory",
        r"Creating pool for task '[^']+': min=\d+, max=\d+",
        "Creating pool for task",
    ),
    jm(
        "org.keycloak.executors.DefaultExecutorsProviderFactory",
        r"Shutting down executor for task '[^']+'",
        "Shutting down executor",
    ),
    jm(
        "org.keycloak.services.resources.WelcomeResource",
        r"Checking isLocal\. Remote address: .*",
        "Checking isLocal",
    ),
    jm(
        "org.keycloak.services.DefaultKeycloakSessionFactory",
        r"Closing ProviderFactory: [\w.$]+",
        "Closing ProviderFactory",
    ),
];

/// The [`JAVA_MECHANISM_RECORDS`] entry a record is, if any.
fn java_mechanism_record(record: &LogRecord) -> Option<usize> {
    static TEXTS: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
        JAVA_MECHANISM_RECORDS
            .iter()
            .map(|e| Regex::new(&format!("^(?s:{})$", e.text)).unwrap())
            .collect()
    });
    let category = record.category.as_deref()?;
    JAVA_MECHANISM_RECORDS
        .iter()
        .enumerate()
        .find(|(i, e)| e.category == category && TEXTS[*i].is_match(&record.text))
        .map(|(i, _)| i)
}

/// The compared lines of the five `PostMigrationEvent` listeners' own jobs, which keycloak-rs has no listeners for
/// (Infinispan cluster listeners, one node; user-storage sync rescheduling): the oracle logs `new`, `commit` and
/// `end` of `JtaTransactionWrapper` for each of the five, after the startup job's own records and before the started
/// record, in provider-map order, so between the timer records of [`POST_MIGRATION_TIMER_RECORDS`] in some
/// runs. The short and the detailed (TRACE) forms of the records both match; the start-up jobs' own triples come
/// earlier and stay.
const POST_MIGRATION_JOB_TRIPLE: [&str; 3] = [
    r"<DEBUG> new JtaTransactionWrapper\. Was existing transaction suspended: false Request [Cc]ontext: Non-HTTP task",
    r"<DEBUG> JtaTransactionWrapper  commit\. Request [Cc]ontext: Non-HTTP task",
    r"<DEBUG> JtaTransactionWrapper end\. Request [Cc]ontext: Non-HTTP task",
];
const POST_MIGRATION_JOBS: usize = 5;

/// Removes the last [`POST_MIGRATION_JOBS`] triples in front of the started record from the oracle's compared lines;
/// none when there are fewer. A stream missing one of the jobs' records then keeps a startup job's triple removed
/// from the oracle's side that keycloak-rs prints, so it still differs.
fn drop_post_migration_jobs(lines: &mut Vec<Value>) {
    static TRIPLE: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
        POST_MIGRATION_JOB_TRIPLE
            .iter()
            .map(|r| Regex::new(&format!("^{r}$")).unwrap())
            .collect()
    });
    let text = |l: &Value| l.as_str().unwrap_or_default().to_owned();
    // The jobs end at the started record, or at the first request when the level hides it.
    let started = lines
        .iter()
        .position(|l| {
            let l = text(l);
            (l.starts_with("<INFO> Keycloak ") && l.contains(" started in "))
                || l.contains(" Request Context: HTTP ")
                || l.contains(" Request context: HTTP ")
        })
        .unwrap_or(lines.len());
    let mut triples = Vec::new();
    let mut end = started;
    // Walk back over consecutive triples and the lines between them that are not one, collecting triples.
    while end >= 3 {
        if (0..3).all(|k| TRIPLE[k].is_match(&text(&lines[end - 3 + k]))) {
            triples.push(end - 3);
            end -= 3;
            if triples.len() == POST_MIGRATION_JOBS {
                break;
            }
        } else {
            end -= 1;
        }
    }
    if triples.len() == POST_MIGRATION_JOBS {
        for start in triples {
            lines.drain(start..start + 3);
        }
    }
}

/// What a `JtaTransactionWrapper` record's transaction is called: Narayana's `TransactionImple < ac, BasicAction:
/// <uid> status: ... >` on the oracle's side, `Transaction #<n> (active)` on keycloak-rs's (`docs/divergences.md`). Both are `<transaction>` in a record that names its suspended transaction, whose other words stay
/// compared. The detailed (TRACE) form's Narayana suffix `, Transaction: TransactionImple < ... >` and its absolute
/// request URI are not printed here either (the row's "stops after the short context"): the suffix is removed and the
/// URI is reduced to its path, on both sides.
fn named_transaction(record: &LogRecord) -> String {
    static NAME: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"TransactionImple < [^>]*>|Transaction #\d+ \(active\)").unwrap()
    });
    static DETAIL: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r", Transaction: TransactionImple < [^>]*>$").unwrap()
    });
    static URI: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(Request [Cc]ontext: HTTP \w+ )https?://[^/\s,]+").unwrap()
    });
    // Infinispan's `Node name: <name>, Site name: null`: the name is random (`node_<n>`) or the host's
    // with a JGroups suffix; the site name stays compared.
    static NODE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^Node name: \S+, Site name: ").unwrap());
    if record
        .category
        .as_deref()
        .is_some_and(|c| within(c, "org.keycloak.connections.infinispan"))
        && NODE.is_match(&record.text)
    {
        let text = NODE.replace(&record.text, "Node name: {{node}}, Site name: ");
        return format!("<{}> {}", record.level, text);
    }
    if record.category.as_deref() != Some("org.keycloak.transaction.JtaTransactionWrapper") {
        return record.compared();
    }
    let text = DETAIL.replace(&record.text, "");
    let text = URI.replace(&text, "$1");
    let text = if text.contains("Suspended transaction: ")
        || text.starts_with("JtaTransactionWrapper resuming suspended user transaction: ")
    {
        NAME.replace_all(&text, "<transaction>")
    } else {
        text
    };
    format!("<{}> {}", record.level, text)
}

/// A library record an upstream test reads anyway, kept under the log-semantics rule's per-test exception (the inventory of `CLIResult`
/// substrings).
struct KeptRecord {
    /// The oracle's category, matched exactly.
    category: &'static str,
    /// What the record's text starts with (leading line ends ignored: Liquibase's summary opens with one).
    text: &'static str,
    /// What the test reads of the record, a regex over its text and continuation lines: the record is compared as
    /// `<LEVEL> ` and the matches joined by `{{...}}`, and its continuation lines are not compared. `None`: the whole
    /// record is compared like Keycloak's own.
    reads: Option<&'static str>,
    /// The owner of a record keyclaw does not print yet: until then it is dropped from both sides, and it is a row
    /// in `docs/divergences.md` (the way [`UNRECORDED_RECORDS`] and `tests/image.rs` `LATER_CHECKS` defer M7 output).
    deferred: Option<&'static str>,
    /// The test that reads it.
    test: &'static str,
}

/// One record of Liquibase's `UPDATE SUMMARY` (`liquibase.util.ShowSummaryUtil`, DEBUG), kept and compared whole. keyclaw
/// prints the same texts under `keyclaw.storage.migration`, the target the log-semantics rule's alias `liquibase` selects
/// ([`SUMMARY_TARGET`]); [`compared_record`] reads the two categories as one.
const fn summary_record(text: &'static str) -> KeptRecord {
    KeptRecord {
        category: SUMMARY_CATEGORY,
        text,
        reads: None,
        deferred: None,
        test: "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/LoggingDistTest.java:114",
    }
}

/// The oracle's category of the update summary, and keyclaw's counterpart (the alias target).
const SUMMARY_CATEGORY: &str = "liquibase.util.ShowSummaryUtil";
const SUMMARY_TARGET: &str = "keyclaw.storage.migration";

/// Library records an upstream test reads anyway (the log-semantics rule's `CLIResult` exception). They are compared by level and
/// by what the test reads instead of being dropped from the oracle's side. The oracle's level is in each comment.
/// Liquibase's `UPDATE SUMMARY` and the OpenTelemetry SDK's `Global OpenTelemetry set to ...` and `Failed to export
/// LogsRequestMarshaler.` are not here: the log-semantics rule's 2026-10-15 amendment drops them as records of libraries keyclaw does
/// not have, their asserts ported onto keyclaw's targets.
const KEPT_LIBRARY_RECORDS: &[KeptRecord] = &[
    // INFO.
    KeptRecord {
        category: "io.quarkus.deployment.QuarkusAugmentor",
        text: "Quarkus augmentation completed",
        reads: None,
        deferred: None,
        test: "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/BuildCommandDistTest.java:46",
    },
    // INFO; `CLIResult.isClustered` (`quarkus/tests/junit5/.../CLIResult.java:119-121`) reads its first words too.
    KeptRecord {
        category: "org.infinispan.CLUSTER",
        text: "ISPN000078: Starting JGroups channel `ISPN` with stack `",
        reads: None,
        deferred: Some("M7 clustering"),
        test: "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/ClusterConfigDistTest.java:49",
    },
    // INFO; the node name before the addresses is not read.
    KeptRecord {
        category: "org.infinispan.CLUSTER",
        text: "ISPN000079: Channel `ISPN` local address is `",
        reads: Some(r"physical addresses are `\[[^\]]*\]`"),
        deferred: Some("M7 clustering"),
        test: "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/ClusterConfigDistTest.java:56",
    },
    // DEBUG; the test reads `JGroups protocol stack: TCP`, the stack's first protocol. Recorded from the oracle
    // (`tests/process/jgroups_debug_records`): `JGroups protocol stack: TCP(defer_client_bind_addr=...`
    // with the rest of the stack on continuation lines; the regex matches that first line.
    KeptRecord {
        category: "org.infinispan.remoting.transport.jgroups.JGroupsTransport",
        text: "JGroups protocol stack: ",
        reads: Some(r"^JGroups protocol stack: [A-Za-z0-9_]+"),
        deferred: Some("M7 clustering"),
        test: "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/ClusterConfigDistTest.java:144",
    },
    // DEBUG; the seven records of Liquibase's update summary, which keyclaw prints under its alias target
    // (`liquibase` -> `keyclaw.storage.migration`): compared by level and text on both sides, see
    // [`summary_record`].
    summary_record("UPDATE SUMMARY"),
    summary_record("Run:"),
    summary_record("Previously run:"),
    summary_record("Filtered out:"),
    summary_record("-------------------------------"),
    summary_record("Total change sets:"),
    summary_record("Update summary generated"),
];

/// Records provider factories log from their `init`, as compared (regexes over `<LEVEL> text`, anchored at the start),
/// one entry per factory. `QuarkusKeycloakSessionFactory`'s constructor inits factories while iterating a map keyed by `Spi`
/// instances (`quarkus/runtime/src/main/java/org/keycloak/quarkus/runtime/integration/QuarkusKeycloakSessionFactory.java:60-77`),
/// so which factory's records come first differs between oracle runs (`dist_logging_levels.golden.json` invocations 0
/// and 1); per the collection-order rule that order is not contract and [`factory_init_order`] normalises it. The order of one
/// factory's own records is contract. (factory, record regexes).
const FACTORY_INIT_RECORDS: &[(&str, &[&str])] = &[
    // `DefaultLiquibaseConnectionProvider.init` (`QuarkusLiquibaseConnectionProvider`), :99-110.
    (
        "DefaultLiquibaseConnectionProvider",
        &[
            r"<DEBUG> indexCreationThreshold is ",
            r"<DEBUG> dbAlias is ",
            r"<DEBUG> liquibaseType is ",
        ],
    ),
    // `LiquibaseDBLockProviderFactory.init`, :47-51.
    (
        "LiquibaseDBLockProviderFactory",
        &[r"<DEBUG> Liquibase lock provider configured with lockWaitTime: "],
    ),
    // `DefaultScriptingProviderFactory.init`, :51-54.
    (
        "DefaultScriptingProviderFactory",
        &[r"<DEBUG> Enable script engine cache: "],
    ),
    // `InfinispanStickySessionEncoderProviderFactory.init`, :63-70.
    (
        "InfinispanStickySessionEncoderProviderFactory",
        &[r"<DEBUG> Should attach route to the sticky session cookie: "],
    ),
    // `OIDCWellKnownProviderFactory.init`, :54-58, and `OAuth2WellKnownProviderFactory`, which extends it: the same
    // text, so their relative order cannot show.
    (
        "OIDCWellKnownProviderFactory",
        &[r"<DEBUG> Include Client Scopes in OIDC Well-known endpoint: "],
    ),
    // `FileTruststoreProviderFactory.init`, `services/src/main/java/org/keycloak/truststore/
    // FileTruststoreProviderFactory.java:134`, `:199`, `:223`, `:232`, `:235`, `:251-258`.
    (
        "FileTruststoreProviderFactory",
        &[
            r"<TRACE> Checking \d+ entries from the truststore\.$",
            r"<DEBUG> Trusted root CA found in truststore : alias : ",
            r"<DEBUG> Intermediate CA found in truststore : alias : ",
            r"<INFO> Skipping certificate with alias \[",
            r"<TRACE> certificate .* detected as (root|intermediate) CA$",
            r"<DEBUG> File truststore provider initialized: ",
        ],
    ),
    // `InfinispanPublicKeyStorageProviderFactory.init`, :103-112.
    (
        "InfinispanPublicKeyStorageProviderFactory",
        &[r"<DEBUG> minTimeBetweenRequests is \d+ maxCacheTime is "],
    ), // The `x509cert-lookup` factories' (`AbstractClientCertificateFromHttpHeadersLookupFactory` and its five subclasses)
    // TRACE settings, which print only at TRACE (`dist_logging_levels` invocation 4).
    (
        "ClientCertificateLookupFactories",
        &[
            r"<TRACE> (?:certificateChainLength|sslClientCert|sslCertChain|trust-proxy-verification|cert-is-url-encoded): ",
            r"<TRACE> certificateChainLength:   ",
            r"<TRACE> sslClientCert:   ",
            r"<TRACE> sslCertChain:   ",
            r"<TRACE> sslCertChainPrefix was not configured",
        ],
    ),
];

/// The [`FACTORY_INIT_RECORDS`] rank of the factory a compared line is a record of, if any.
fn factory_init_rank(line: &Value) -> Option<usize> {
    static RECORDS: std::sync::LazyLock<Vec<Vec<Regex>>> = std::sync::LazyLock::new(|| {
        FACTORY_INIT_RECORDS
            .iter()
            .map(|(_, records)| {
                records
                    .iter()
                    .map(|r| Regex::new(&format!("^(?:{r})")).unwrap())
                    .collect()
            })
            .collect()
    });
    let line = line.as_str()?;
    RECORDS
        .iter()
        .position(|records| records.iter().any(|r| r.is_match(line)))
}

/// Sorts each run of consecutive `KC-SERVICES0046` records: one per claim mapper of a token, in the order of the
/// oracle's `HashSet` of mapper models, which is not contract. Any other line ends a run.
fn mapper_warning_order(lines: &mut [Value]) {
    let mut start = 0;
    while start < lines.len() {
        let end = start
            + lines[start..]
                .iter()
                .take_while(|l| l.as_str().is_some_and(|l| l.contains("KC-SERVICES0046: ")))
                .count();
        lines[start..end].sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        start = end + 1;
    }
}

/// Puts each run of consecutive compared lines that are all [`FACTORY_INIT_RECORDS`] records in the table's factory
/// order, keeping each factory's own records in the order printed (a stable sort by factory). Any other line ends a
/// run and never moves.
fn factory_init_order(lines: &mut [Value]) {
    order_runs(lines, factory_init_rank);
}

/// Stably sorts each run of consecutive lines `rank` ranks by their rank; a line it does not rank ends a run and never
/// moves.
fn order_runs(lines: &mut [Value], rank: impl Fn(&Value) -> Option<usize>) {
    let mut start = 0;
    while start < lines.len() {
        if rank(&lines[start]).is_none() {
            start += 1;
            continue;
        }
        let end = start
            + lines[start..]
                .iter()
                .take_while(|l| rank(l).is_some())
                .count();
        lines[start..end].sort_by_key(|l| rank(l));
        start = end;
    }
}

/// Records `PostMigrationEvent` listeners log as they schedule their timer tasks (`BasicTimerProvider.schedule`,
/// `services/src/main/java/org/keycloak/timer/basic/BasicTimerProvider.java:64`), as compared (regexes over
/// `<LEVEL> text`, anchored at both ends), one entry per listener. `DefaultDatastoreProviderFactory.onEvent` schedules
/// its four tasks in its list's order (`model/storage-private/src/main/java/org/keycloak/storage/datastore/
/// DefaultDatastoreProviderFactory.java:122-148`), contract; `InfinispanSingleUseObjectProviderFactory.postInit`
/// registers a listener that schedules `ClearExpiredRevokedTokens` (`model/infinispan/src/main/java/org/keycloak/
/// models/sessions/infinispan/InfinispanSingleUseObjectProviderFactory.java:114-118`). Which listener runs first is
/// the order the factories registered in, Java collection order: the oracle starts `ClearExpiredRevokedTokens`
/// first under `start` (`dist_quarkus_properties_conf`) and last under `start-dev` (`dist_logging_levels`), so
/// [`post_migration_order`] normalises it. (listener, record regexes).
const POST_MIGRATION_TIMER_RECORDS: &[(&str, &[&str])] = &[
    (
        "DefaultDatastoreProviderFactory",
        &[
            r"<DEBUG> Starting task '(?:ClearExpiredEvents|ClearExpiredAdminEvents|ClearExpiredClientInitialAccessTokens|ClearExpiredUserSessions)' with interval '\d+'",
            r"<DEBUG> Scheduled cluster task (?:ClearExpiredEvents|ClearExpiredAdminEvents|ClearExpiredClientInitialAccessTokens|ClearExpiredUserSessions) with interval \d+ ms",
        ],
    ),
    (
        "InfinispanSingleUseObjectProviderFactory",
        &[
            r"<DEBUG> Starting task 'ClearExpiredRevokedTokens' with interval '\d+'",
            r"<DEBUG> Scheduled cluster task ClearExpiredRevokedTokens with interval \d+ ms",
        ],
    ),
];

/// The [`POST_MIGRATION_TIMER_RECORDS`] rank of the listener a compared line is a record of, if any.
fn post_migration_rank(line: &Value) -> Option<usize> {
    static RECORDS: std::sync::LazyLock<Vec<Vec<Regex>>> = std::sync::LazyLock::new(|| {
        POST_MIGRATION_TIMER_RECORDS
            .iter()
            .map(|(_, records)| {
                records
                    .iter()
                    .map(|r| Regex::new(&format!("^(?:{r})$")).unwrap())
                    .collect()
            })
            .collect()
    });
    let line = line.as_str()?;
    RECORDS
        .iter()
        .position(|records| records.iter().any(|r| r.is_match(line)))
}

/// Puts each run of consecutive [`POST_MIGRATION_TIMER_RECORDS`] records in the table's listener order, keeping each
/// listener's own records in the order printed, as [`factory_init_order`] does for factories' `init` records.
fn post_migration_order(lines: &mut [Value]) {
    order_runs(lines, post_migration_rank);
}

struct Outcome {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
    steps: Vec<Value>,
    http: u16,
    management: u16,
    https: u16,
    /// `read_files` and `read_json`: each path with its content, `None` when it does not exist.
    files: Vec<(String, Option<String>)>,
    /// The `read_json` paths, whose lines keep a final line end.
    json: Vec<String>,
    /// `syslog`: the records the listener received.
    syslog: Option<Vec<String>>,
    /// The address `{{syslog-endpoint}}` stood for, turned back into the placeholder in every output.
    endpoint: Option<String>,
    /// The `smtp` sink's `host:port`, turned back into `{{smtp-host}}:{{smtp-port}}` in every output.
    smtp: Option<String>,
    /// The `ldap` sidecar's addresses ([`LdapSidecar::addresses`]), turned back into `{{ldap-host}}:{{ldap-port}}`
    /// and `{{ldap-host}}:{{ldap-tls-port}}` in every output.
    ldap: Option<[String; 2]>,
    /// The address `{{self-url}}` stood for, turned back into the placeholder in every output.
    self_url: Option<String>,
    /// The source address the target sees for the harness's own requests, turned back into `{{client-ip}}` where an event
    /// line names it as `ipAddress`.
    client_ip: Option<String>,
}

/// The SMTP sink of an invocation with `"smtp": true`: `common::smtp` on the host, its address as the
/// target reaches it.
struct SmtpSink(common::smtp::Sink, String);

impl SmtpSink {
    async fn start(invocation: &Value, host: &str) -> Option<SmtpSink> {
        if invocation["smtp"].as_bool() != Some(true) {
            return None;
        }
        Some(SmtpSink(common::smtp::Sink::start().await, host.to_owned()))
    }

    fn seed(&self, vars: &mut Vars) {
        vars.insert("smtp-host".to_owned(), self.1.clone());
        vars.insert("smtp-port".to_owned(), self.0.port.to_string());
    }

    fn address(&self) -> String {
        format!("{}:{}", self.1, self.0.port)
    }
}

/// The directory sidecar of an invocation with `"ldap": "<LDIF>"`: `common::ldap::Directory` seeded from
/// the fixture, its address as the target reaches it.
struct LdapSidecar(common::ldap::Directory, String);

impl LdapSidecar {
    async fn start(
        name: &str,
        invocation: &Value,
        host: &str,
    ) -> Result<Option<LdapSidecar>, String> {
        let Some(ldif) = invocation["ldap"].as_str() else {
            return Ok(None);
        };
        let relative = Path::new(ldif);
        assert!(
            relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "ldap: fixture {ldif} must be a plain path under tests/fixtures/"
        );
        let local = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative);
        let bytes =
            std::fs::read(&local).unwrap_or_else(|e| panic!("ldap: {}: {e}", local.display()));
        let directory = match invocation["ldap_key_store"].as_str() {
            Some(store) => {
                let store = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .join(store);
                common::ldap::Directory::start_with_key_store(name, &bytes, &store, timeout())
                    .await?
            }
            None => common::ldap::Directory::start(name, &bytes, timeout()).await?,
        };
        Ok(Some(LdapSidecar(directory, host.to_owned())))
    }

    fn seed(&self, vars: &mut Vars) {
        vars.insert("ldap-host".to_owned(), self.1.clone());
        vars.insert("ldap-port".to_owned(), self.0.port.to_string());
        vars.insert("ldap-tls-port".to_owned(), self.0.tls_port.to_string());
    }

    /// The sidecar's `host:port` of the plain and of the `ldaps` listener.
    fn addresses(&self) -> [String; 2] {
        [self.0.port, self.0.tls_port].map(|port| format!("{}:{port}", self.1))
    }
}

/// A syslog listener for one invocation (`"syslog": "tcp" | "ssl-tcp" | "udp"`).
struct SyslogCapture {
    port: u16,
    /// One entry per TCP connection or per UDP datagram.
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    udp: bool,
    task: tokio::task::JoinHandle<()>,
}

impl SyslogCapture {
    async fn start(invocation: &Value, host: &str) -> Option<SyslogCapture> {
        let protocol = invocation["syslog"].as_str()?;
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        let (port, udp, task) = match protocol {
            "udp" => {
                let socket = tokio::net::UdpSocket::bind((host, 0)).await.unwrap();
                let port = socket.local_addr().unwrap().port();
                let task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    while let Ok(n) = socket.recv(&mut buf).await {
                        sink.lock().await.push(buf[..n].to_vec());
                    }
                });
                (port, true, task)
            }
            "tcp" | "ssl-tcp" => {
                let tls = (protocol == "ssl-tcp").then(|| syslog_tls_acceptor(invocation));
                let listener = tokio::net::TcpListener::bind((host, 0)).await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let task = tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let index = {
                            let mut all = sink.lock().await;
                            all.push(Vec::new());
                            all.len() - 1
                        };
                        let sink = sink.clone();
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            // A TLS connection whose handshake fails delivers nothing.
                            let mut stream: Box<dyn AsyncRead + Unpin + Send> = match tls {
                                None => Box::new(stream),
                                Some(acceptor) => match acceptor.accept(stream).await {
                                    Ok(s) => Box::new(s),
                                    Err(_) => return,
                                },
                            };
                            use tokio::io::AsyncReadExt;
                            let mut buf = vec![0u8; 65_536];
                            while let Ok(n) = stream.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                sink.lock().await[index].extend_from_slice(&buf[..n]);
                            }
                        });
                    }
                });
                (port, false, task)
            }
            other => panic!("syslog capture protocol {other}: expected tcp, ssl-tcp or udp"),
        };
        Some(SyslogCapture {
            port,
            received,
            udp,
            task,
        })
    }

    /// Waits for late records, stops listening and splits what arrived into records.
    async fn finish(self) -> Vec<String> {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        self.task.abort();
        let received = self.received.lock().await.clone();
        if self.udp {
            // A datagram is one record, octet-counted or not.
            return received
                .iter()
                .map(|d| match syslog_frames(d).as_slice() {
                    [counted] if counted.starts_with("{{octets}} ") => counted.clone(),
                    _ => String::from_utf8_lossy(d).into_owned(),
                })
                .collect();
        }
        received.iter().flat_map(|c| syslog_frames(c)).collect()
    }
}

/// The TLS side of an `"ssl-tcp"` capture: the private key and certificate of the PEM fixture named by
/// `syslog_certificate` (a path under `tests/fixtures/`), TLS 1.3 and 1.2 on the ring provider.
fn syslog_tls_acceptor(invocation: &Value) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let fixture = invocation["syslog_certificate"]
        .as_str()
        .expect("an ssl-tcp syslog capture names its syslog_certificate");
    let pem = file_bytes("syslog_certificate", &json!({ "fixture": fixture }));
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .expect("syslog_certificate certificates");
    let key = PrivateKeyDer::from_pem_slice(&pem).expect("syslog_certificate private key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .expect("syslog_certificate key pair");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// The syslog header fields that differ between hosts and runs, once their shape is checked: an RFC 5424 header's
/// timestamp (RFC 3339, any fraction, `Z` or an offset), hostname and process id; an RFC 3164 header's timestamp,
/// hostname and pid. A header of another shape stays as it is.
fn normalise_syslog_header(record: &str) -> String {
    let rfc5424 = Regex::new(
        r"^(\{\{octets\}\} )?<(\d+)>1 \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2}) \S+ (\S+) \d+ ",
    )
    .unwrap();
    let rfc3164 = Regex::new(
        r"^(\{\{octets\}\} )?<(\d+)>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \S+ ([^\[\s]+)\[\d+\]: ",
    )
    .unwrap();
    let r = rfc5424.replace(
        record,
        "${1}<${2}>1 {{timestamp}} {{hostname}} ${5} {{pid}} ",
    );
    rfc3164
        .replace(&r, "${1}<${2}>{{timestamp}} {{hostname}} ${3}[{{pid}}]: ")
        .into_owned()
}

/// Splits a syslog stream into frames: octet-counted (`<n> <frame>`) when the count is exact, else up to `\n`.
fn syslog_frames(mut stream: &[u8]) -> Vec<String> {
    let mut frames = Vec::new();
    while !stream.is_empty() {
        let digits = stream.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && stream.get(digits) == Some(&b' ') {
            let n: usize = std::str::from_utf8(&stream[..digits])
                .unwrap()
                .parse()
                .unwrap_or(usize::MAX);
            let start = digits + 1;
            if n != usize::MAX && stream.len() >= start + n {
                frames.push(format!(
                    "{{{{octets}}}} {}",
                    String::from_utf8_lossy(&stream[start..start + n])
                ));
                stream = &stream[start + n..];
                continue;
            }
        }
        let end = stream
            .iter()
            .position(|b| *b == b'\n')
            .map_or(stream.len(), |p| p + 1);
        frames.push(String::from_utf8_lossy(&stream[..end]).into_owned());
        stream = &stream[end..];
    }
    frames
}

/// The `log-syslog-max-length` an invocation sets (argument or `KC_LOG_SYSLOG_MAX_LENGTH`), in bytes as the syslog
/// handler applies it: a memory size (`k`, `m`, `g` suffixes binary), never below 128. `None` when unset or unreadable.
fn syslog_max_length(invocation: &Value) -> Option<usize> {
    let arg = strings(&invocation["args"]).iter().find_map(|a| {
        a.strip_prefix("--log-syslog-max-length=")
            .map(str::to_owned)
    });
    let value = arg.or_else(|| {
        env_of(invocation)
            .into_iter()
            .find_map(|(k, v)| (k == "KC_LOG_SYSLOG_MAX_LENGTH").then_some(v))
    })?;
    let v = value.trim();
    let (digits, shift) = match v.chars().last()?.to_ascii_lowercase() {
        'k' => (&v[..v.len() - 1], 10),
        'm' => (&v[..v.len() - 1], 20),
        'g' => (&v[..v.len() - 1], 30),
        'b' => (&v[..v.len() - 1], 0),
        _ => (v, 0),
    };
    let n: usize = digits.parse().ok()?;
    Some(n.checked_shl(shift).unwrap_or(usize::MAX).max(128))
}

/// Where `log-syslog-max-length` is set, the records longer than it: one `{{a record longer than
/// log-syslog-max-length}}` entry each, after the records (the octet count in front of a frame not counted).
fn max_length_overruns(records: &[String], invocation: &Value) -> Vec<String> {
    let Some(max) = syslog_max_length(invocation) else {
        return Vec::new();
    };
    records
        .iter()
        .filter(|r| r.strip_prefix("{{octets}} ").unwrap_or(r).len() > max)
        .map(|_| "{{a record longer than log-syslog-max-length}}".to_owned())
        .collect()
}

/// Replaces `{{syslog-endpoint}}` with the capture's address as the target sees it.
fn with_endpoint(s: &str, capture: Option<&SyslogCapture>, host: &str) -> String {
    match capture {
        Some(c) => s.replace("{{syslog-endpoint}}", &format!("{host}:{}", c.port)),
        None => s.to_owned(),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .map(|x| x.as_str().expect("strings").to_owned())
            .collect()
    })
}

fn env_of(v: &Value) -> Vec<(String, String)> {
    v["env"].as_object().map_or_else(Vec::new, |m| {
        m.iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str().expect("env values are strings").to_owned(),
                )
            })
            .collect()
    })
}

/// A `files` value as bytes: a string is its UTF-8, `{"base64": "..."}` its decoded bytes, and
/// `{"fixture": "<path>"}` the bytes of `tests/fixtures/<path>`, copied unchanged.
fn file_bytes(path: &str, value: &Value) -> Vec<u8> {
    use base64::Engine;
    if let Some(s) = value.as_str() {
        return s.as_bytes().to_vec();
    }
    if let Some(b64) = value["base64"].as_str() {
        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap_or_else(|e| panic!("files[{path}]: bad base64: {e}"));
    }
    if let Some(fixture) = value["fixture"].as_str() {
        let relative = Path::new(fixture);
        assert!(
            relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "files[{path}]: fixture {fixture} must be a plain path under tests/fixtures/"
        );
        let local = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative);
        return std::fs::read(&local)
            .unwrap_or_else(|e| panic!("files[{path}]: {}: {e}", local.display()));
    }
    panic!("files[{path}]: a string, {{\"base64\": ...}} or {{\"fixture\": ...}}, not {value}")
}

fn files_of(scenario: &Value) -> Vec<(String, Vec<u8>)> {
    scenario["files"].as_object().map_or_else(Vec::new, |m| {
        m.iter()
            .map(|(k, v)| (k.clone(), file_bytes(k, v)))
            .collect()
    })
}

/// Whether an invocation's steps name `{{self-url}}`; only those read the address back in outputs.
fn names_self_url(invocation: &Value) -> bool {
    invocation["steps"].to_string().contains("{{self-url}}")
}

/// A step that acts on the running server's surroundings instead of sending a request.
#[derive(Debug, PartialEq)]
enum StepAction {
    /// `{"write_file": {"path": "<relative to /opt/keycloak>", "content": <as in files>}}`.
    WriteFile(String, Vec<u8>),
    /// `{"sleep_ms": N}`.
    Sleep(Duration),
}

/// The step's action, or `None` for a request step. An action step carries its one key and nothing else.
fn step_action(step: &Value) -> Option<StepAction> {
    let action = if let Some(write) = step.get("write_file") {
        let path = write["path"]
            .as_str()
            .unwrap_or_else(|| panic!("write_file needs a string path: {step}"));
        assert!(
            !path.is_empty()
                && Path::new(path)
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_))),
            "write_file: {path} must be a plain path relative to /opt/keycloak"
        );
        StepAction::WriteFile(path.to_owned(), file_bytes(path, &write["content"]))
    } else if let Some(ms) = step.get("sleep_ms") {
        let ms = ms
            .as_u64()
            .unwrap_or_else(|| panic!("sleep_ms needs a whole number of milliseconds: {step}"));
        StepAction::Sleep(Duration::from_millis(ms))
    } else {
        return None;
    };
    assert!(
        step.as_object().is_some_and(|o| o.len() == 1),
        "an action step carries only its action: {step}"
    );
    Some(action)
}

/// Applies an action to keyclaw, whose home is a directory on the host.
async fn apply_in_home(home: &Path, action: &StepAction) {
    match action {
        StepAction::WriteFile(path, content) => {
            let local = home.join(path);
            std::fs::create_dir_all(local.parent().unwrap()).unwrap();
            std::fs::write(&local, content)
                .unwrap_or_else(|e| panic!("write_file {}: {e}", local.display()));
        }
        StepAction::Sleep(duration) => tokio::time::sleep(*duration).await,
    }
}

/// Applies an action to a running container: a file goes in by `docker cp`, as `files` do before the start.
async fn apply_in_container(container: &str, action: &StepAction) {
    match action {
        StepAction::WriteFile(path, content) => {
            common::copy_files(
                container,
                &format!("{container}-write"),
                vec![(path.clone(), content.clone())],
            )
            .await;
        }
        StepAction::Sleep(duration) => tokio::time::sleep(*duration).await,
    }
}

async fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker")
        .args(args)
        .output()
        .await
        .expect("docker")
}

async fn container_running(name: &str) -> bool {
    let out = docker(&["inspect", "-f", "{{.State.Running}}", name]).await;
    String::from_utf8_lossy(&out.stdout).trim() == "true"
}

async fn oracle_logs(name: &str) -> (String, String) {
    let out = docker(&["logs", name]).await;
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One request step as `tests/oracle.rs` sends it: `"http2": true` over HTTP/2 (prior knowledge, or ALPN `h2` with
/// `"scheme": "https"`), otherwise HTTP/1.x in clear text or over TLS.
async fn send_step(port: u16, step: &Value) -> Value {
    let tls = match step["scheme"].as_str().unwrap_or("http") {
        "http" => false,
        "https" => true,
        other => panic!("unknown scheme {other:?}; use \"http\" or \"https\""),
    };
    match (step["http2"].as_bool() == Some(true), tls) {
        (true, tls) => common::http2::send(port, step, tls).await,
        (false, false) => common::send(port, step).await,
        (false, true) => common::send_tls(port, step).await,
    }
}

async fn mapped_port(container: &str, port: u16) -> u16 {
    let out = docker(&["port", container, &format!("{port}/tcp")]).await;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(0)
}

/// Readiness for servers that print no started line: the main port answers an HTTP request.
async fn answers_http(port: u16) -> bool {
    port != 0
        && common::send(port, &json!({ "method": "GET", "path": "/" }))
            .await
            .get("status")
            .is_some()
}

async fn record(name: &str, scenario: &Value) -> (Vec<Value>, Vec<String>) {
    let image =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.to_owned());
    run_in_image(&image, name, scenario).await
}

/// Runs a scenario's invocations in containers of `image`: the oracle's when recording, keyclaw's with
/// `KEYCLOAK_RS_IMAGE`. Next to the results: per invocation, the ports [`common::refused_by_forwarding`] names
/// (`invocation <i>: <ports>`); recording fails on them.
async fn run_in_image(image: &str, name: &str, scenario: &Value) -> (Vec<Value>, Vec<String>) {
    let tag = format!(
        "keycloak-rs-proc-{}-{}",
        name.replace('_', "-"),
        std::process::id()
    );
    let volumes = [
        (format!("{tag}-lib"), "/opt/keycloak/lib/quarkus"),
        (format!("{tag}-conf"), "/opt/keycloak/conf"),
        (format!("{tag}-data"), "/opt/keycloak/data"),
    ];
    let mut results = Vec::new();
    let mut refused_by_forwarding = Vec::new();
    for (i, invocation) in scenario["invocations"]
        .as_array()
        .expect("invocations")
        .iter()
        .enumerate()
    {
        let container = format!("{tag}-{i}");
        let listener = SyslogCapture::start(invocation, "0.0.0.0").await;
        let endpoint = |s: &str| with_endpoint(s, listener.as_ref(), "host.docker.internal");
        let smtp = SmtpSink::start(invocation, "host.docker.internal").await;
        let ldap = match LdapSidecar::start(
            &format!("{container}-ldap"),
            invocation,
            "host.docker.internal",
        )
        .await
        {
            Ok(ldap) => ldap,
            Err(error) => panic!("ldap sidecar: {error}"),
        };
        let self_url = names_self_url(invocation)
            .then(|| format!("http://localhost:{}", common::inner_port("http")));
        let mut create: Vec<String> = [
            "create",
            "--name",
            &container,
            "-p",
            "127.0.0.1::8080",
            "-p",
            "127.0.0.1::9000",
            "-p",
            "127.0.0.1::8443",
        ]
        .map(String::from)
        .to_vec();
        for (vol, path) in &volumes {
            create.push("-v".into());
            create.push(format!("{vol}:{path}"));
        }
        if listener.is_some() || smtp.is_some() || ldap.is_some() {
            // Docker Desktop resolves the name itself; Linux engines need it mapped.
            create.push("--add-host=host.docker.internal:host-gateway".into());
        }
        for (k, v) in env_of(invocation) {
            // The binary harness's port seam: in a container it would move the listeners off the published ports
            // (the steps are refused, no request reaches the server, no access line is written).
            if k == "KEYCLOAK_RS_BIND_PORTS" {
                continue;
            }
            create.push("-e".into());
            create.push(format!("{k}={}", endpoint(&v)));
        }
        create.push(image.to_owned());
        create.extend(strings(&invocation["args"]).iter().map(|a| endpoint(a)));
        let refs: Vec<&str> = create.iter().map(String::as_str).collect();
        let out = docker(&refs).await;
        assert!(
            out.status.success(),
            "docker create: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if i == 0 {
            common::copy_files(&container, &tag, files_of(scenario)).await;
        }
        let out = docker(&["start", &container]).await;
        assert!(
            out.status.success(),
            "docker start: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let server = invocation["server"].as_bool().unwrap_or(false);
        let deadline = Instant::now() + timeout();
        let mut steps = Vec::new();
        let (mut http, mut management, mut https) = (0, 0, 0);
        loop {
            let running = container_running(&container).await;
            let ready = server
                && running
                && match invocation["ready"].as_str() {
                    Some("http") => answers_http(mapped_port(&container, 8080).await).await,
                    _ => oracle_logs(&container).await.0.contains(" started in "),
                };
            if ready {
                http = mapped_port(&container, 8080).await;
                management = mapped_port(&container, 9000).await;
                https = mapped_port(&container, 8443).await;
                let mut vars = Vars::new();
                if let Some(sink) = &smtp {
                    sink.seed(&mut vars);
                }
                if let Some(sidecar) = &ldap {
                    sidecar.seed(&mut vars);
                }
                if let Some(url) = &self_url {
                    vars.insert("self-url".to_owned(), url.clone());
                }
                for step in invocation["steps"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                {
                    if let Some(action) = step_action(step) {
                        apply_in_container(&container, &action).await;
                        continue;
                    }
                    if let (Some(sink), Some(script)) = (&smtp, step.get("smtp_script")) {
                        sink.0.set_script(script);
                    }
                    let step = &substitute(step, &vars);
                    let port = match step["port"].as_str() {
                        Some("management") => management,
                        Some("https") => https,
                        _ => http,
                    };
                    let result = send_step(port, step).await;
                    capture(step, &result, &mut vars);
                    // A close with nothing received stays `closed` only when the server listens there and the
                    // forward reaches it; Docker's port proxy also closes for a port nothing listens on.
                    let inner = common::inner_port(step["port"].as_str().unwrap_or("http"));
                    let result = common::closed_or_refused(&container, inner, port, result).await;
                    steps.push(result);
                }
                let broken = common::refused_by_forwarding(&container, invocation, &steps).await;
                if !broken.is_empty() {
                    refused_by_forwarding.push(format!("invocation {i}: {}", broken.join(", ")));
                }
                docker(&["stop", &container]).await;
                break;
            }
            if !running {
                break;
            }
            if Instant::now() > deadline {
                docker(&["rm", "-f", &container]).await;
                for (vol, _) in &volumes {
                    docker(&["volume", "rm", "-f", vol]).await;
                }
                panic!("{name}: invocation {i} did not finish in time");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let wait = docker(&["wait", &container]).await;
        let exit = String::from_utf8_lossy(&wait.stdout).trim().parse().ok();
        let (stdout, stderr) = oracle_logs(&container).await;
        let mut files = Vec::new();
        for path in read_paths(invocation) {
            let local = std::env::temp_dir().join(format!("{container}-read"));
            let _ = std::fs::remove_file(&local);
            let out = docker(&[
                "cp",
                &format!("{container}:/opt/keycloak/{path}"),
                local.to_str().unwrap(),
            ])
            .await;
            let content = if out.status.success() {
                std::fs::read_to_string(&local).ok()
            } else {
                None
            };
            let _ = std::fs::remove_file(&local);
            files.push((path, content));
        }
        docker(&["rm", "-f", &container]).await;
        let endpoint = listener.as_ref().map(|_| endpoint("{{syslog-endpoint}}"));
        let syslog = match listener {
            Some(c) => {
                let mut records = c.finish().await;
                records.extend(max_length_overruns(&records, invocation));
                Some(records)
            }
            None => None,
        };
        let outcome = Outcome {
            exit,
            stdout,
            stderr,
            steps,
            http,
            management,
            https,
            files,
            json: strings(&invocation["read_json"]),
            syslog,
            endpoint,
            smtp: smtp.as_ref().map(SmtpSink::address),
            ldap: ldap.as_ref().map(LdapSidecar::addresses),
            self_url: self_url.clone(),
            client_ip: bridge_gateway(),
        };
        results.push(normalise(outcome, scenario, None));
    }
    for (vol, _) in &volumes {
        docker(&["volume", "rm", "-f", vol]).await;
    }
    (results, refused_by_forwarding)
}

/// The paths an invocation reads back once it exited: its `read_files`, then its `read_json`.
fn read_paths(invocation: &Value) -> Vec<String> {
    let mut paths = strings(&invocation["read_files"]);
    paths.extend(strings(&invocation["read_json"]));
    paths
}

fn rs_home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("keycloak-rs-proc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
    std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
    // keyclaw prints its home as the canonical path of its binary's directory, followed by `/..`.
    std::fs::canonicalize(home).unwrap()
}

async fn drain(stream: impl AsyncRead + Unpin + Send + 'static, sink: Arc<Mutex<String>>) {
    let mut lines = BufReader::new(stream).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let mut s = sink.lock().await;
        s.push_str(&line);
        s.push('\n');
    }
}

/// Replays `scenario` on keyclaw: one result per invocation, or why an invocation could not be replayed (it did
/// not finish, or become ready for its steps, within [`rs_timeout`]; it did not exit after SIGTERM).
async fn replay(name: &str, scenario: &Value) -> Result<Vec<Value>, String> {
    let home = rs_home(name);
    for (path, content) in files_of(scenario) {
        let local = home.join(&path);
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(local, content).unwrap();
    }
    let mut results = Vec::new();
    for (index, invocation) in scenario["invocations"]
        .as_array()
        .expect("invocations")
        .iter()
        .enumerate()
    {
        // A start writes to the home (data, keys): a restart on other ports (a stranger on keyclaw's, see
        // `common::port_guard`) begins from the home as this invocation found it.
        let snapshot = common::port_guard::snapshot(&home);
        let mut attempt = 0;
        'attempt: loop {
            attempt += 1;
            let ports_file = BoundPorts::file(&home);
            let _ = std::fs::remove_file(&ports_file);
            let mut ports: Option<BoundPorts> = None;
            // Paths in the scenario name the image's home; keyclaw's home is the temporary directory.
            let home_str = home.to_string_lossy().into_owned();
            let listener = SyslogCapture::start(invocation, "127.0.0.1").await;
            let smtp = SmtpSink::start(invocation, "127.0.0.1").await;
            let ldap = match LdapSidecar::start(
                &format!(
                    "keycloak-rs-proc-ldap-{}-{}-{index}",
                    name.replace('_', "-"),
                    std::process::id()
                ),
                invocation,
                "127.0.0.1",
            )
            .await
            {
                Ok(ldap) => ldap,
                Err(error) => return Err(format!("ldap sidecar: {error}")),
            };
            let self_url = names_self_url(invocation).then(String::new);
            let endpoint = |s: &str| with_endpoint(s, listener.as_ref(), "127.0.0.1");
            let args: Vec<String> = strings(&invocation["args"])
                .iter()
                .map(|a| endpoint(&a.replace("/opt/keycloak", &home_str)))
                .collect();
            let env: Vec<(String, String)> = env_of(invocation)
                .into_iter()
                .map(|(k, v)| (k, endpoint(&v.replace("/opt/keycloak", &home_str))))
                .collect();
            let mut child = common::keyclaw_home::spawn_retrying_tokio(
                Command::new(home.join("bin/kc.sh"))
                    .args(args)
                    .env_clear()
                    .env("KC_RUN_IN_CONTAINER", "true")
                    .env("KEYCLOAK_RS_BIND_PORTS", common::BIND_EPHEMERAL)
                    .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
                    .env("KEYCLOAK_RS_SHUTDOWN_TRACE", home.join(SHUTDOWN_TRACE))
                    .envs(env)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true),
            )
            .expect("spawn keyclaw");
            let stdout = Arc::new(Mutex::new(String::new()));
            let stderr = Arc::new(Mutex::new(String::new()));
            let out_task = tokio::spawn(drain(child.stdout.take().unwrap(), stdout.clone()));
            let err_task = tokio::spawn(drain(child.stderr.take().unwrap(), stderr.clone()));
            let server = invocation["server"].as_bool().unwrap_or(false);
            let budget = rs_timeout();
            let deadline = Instant::now() + budget;
            let mut steps = Vec::new();
            loop {
                if let Some(_status) = child.try_wait().unwrap() {
                    break;
                }
                // The server writes its bound ports before its started line.
                if server && ports.is_none() {
                    ports = BoundPorts::read(&ports_file);
                }
                let ready = match (&ports, invocation["ready"].as_str()) {
                    (None, _) => false,
                    (Some(ports), Some("http")) => answers_http(ports.http).await,
                    (Some(_), _) => stdout.lock().await.contains(" started in "),
                };
                if let Some(ports) = ready.then_some(ports.as_ref()).flatten() {
                    let bound = [ports.http, ports.management, ports.https]
                        .into_iter()
                        .filter(|p| !ports.unbound.contains(p))
                        .collect::<Vec<_>>();
                    let pid = child.id().expect("keyclaw runs");
                    let strangers = common::port_guard::foreign_listeners(pid, &bound);
                    if !strangers.is_empty() {
                        eprintln!(
                            "harness: another process listens on keyclaw's port for {name} invocation {index} \
                         (attempt {attempt}): {}",
                            strangers.join("; ")
                        );
                        let _ = child.kill().await;
                        out_task.abort();
                        err_task.abort();
                        let _ = std::fs::remove_file(&ports_file);
                        if attempt >= common::port_guard::ATTEMPTS {
                            let _ = std::fs::remove_dir_all(&home);
                            return Err(format!(
                                "harness error: another process listens on the port keyclaw bound for {name} invocation \
                             {index}, {attempt} starts in a row: {}",
                                strangers.join("; ")
                            ));
                        }
                        common::port_guard::restore(&home, &snapshot);
                        continue 'attempt;
                    }
                    let mut vars = Vars::new();
                    if let Some(sink) = &smtp {
                        sink.seed(&mut vars);
                    }
                    if let Some(sidecar) = &ldap {
                        sidecar.seed(&mut vars);
                    }
                    if self_url.is_some() {
                        vars.insert(
                            "self-url".to_owned(),
                            format!("http://127.0.0.1:{}", ports.http),
                        );
                    }
                    for step in invocation["steps"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                    {
                        if let Some(action) = step_action(step) {
                            apply_in_home(&home, &action).await;
                            continue;
                        }
                        if let (Some(sink), Some(script)) = (&smtp, step.get("smtp_script")) {
                            sink.0.set_script(script);
                        }
                        let step = &substitute(step, &vars);
                        let port = match step["port"].as_str() {
                            Some("management") => ports.management,
                            Some("https") => ports.https,
                            _ => ports.http,
                        };
                        let result = send_step(port, step).await;
                        common::check_unbound(port, &ports.unbound, &result);
                        capture(step, &result, &mut vars);
                        steps.push(result);
                    }
                    let pid = child.id().expect("pid").to_string();
                    Command::new("kill")
                        .args(["-TERM", &pid])
                        .status()
                        .await
                        .unwrap();
                    break;
                }
                if Instant::now() > deadline {
                    let state = child
                        .id()
                        .map_or_else(|| "child already reaped".into(), child_state);
                    let _ = child.kill().await;
                    out_task.abort();
                    err_task.abort();
                    let _ = std::fs::remove_file(&ports_file);
                    let trace = shutdown_trace(&home);
                    let _ = std::fs::remove_dir_all(&home);
                    let stdout = stdout.lock().await;
                    let last: Vec<&str> = stdout.lines().rev().take(3).collect();
                    return Err(format!(
                        "{name} invocation {index}: keyclaw did not finish in time ({} s, {}; last stdout lines, newest \
                     first: {last:?}; shutdown phases: {trace}; child state at the timeout: {state})",
                        budget.as_secs(),
                        match (server, &ports) {
                            (false, _) => "still running",
                            (true, None) => "no bound ports reported",
                            (true, Some(_)) => "not ready for its steps",
                        }
                    ));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Shutdown is bounded work (runtime drop, H2 close, output drain of at most 5 s): 0.05-0.5 s idle. On CI runners
            // at load ~60 the same work crossed the former 20 s in a different scenario each pipeline, with no
            // in-process hang; the budget is the one a start is given on those runners ([`rs_timeout`]).
            let stopping = Instant::now();
            let status = match tokio::time::timeout(rs_timeout(), child.wait()).await {
                Ok(status) => status.unwrap(),
                Err(_) => {
                    let state = child
                        .id()
                        .map_or_else(|| "child already reaped".into(), child_state);
                    let _ = child.kill().await;
                    let _ = std::fs::remove_file(&ports_file);
                    let trace = shutdown_trace(&home);
                    let _ = std::fs::remove_dir_all(&home);
                    return Err(format!(
                        "{name} invocation {index}: keyclaw did not exit within {} s of SIGTERM (host load {}; shutdown \
                     phases: {trace}; child state at the timeout: {state})",
                        stopping.elapsed().as_secs(),
                        common::load_note()
                    ));
                }
            };
            let _ = out_task.await;
            let _ = err_task.await;
            let _ = std::fs::remove_file(&ports_file);
            let exit = status.code().or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                status.signal().map(|s| 128 + s)
            });
            let files = read_paths(invocation)
                .into_iter()
                .map(|path| {
                    let content = std::fs::read_to_string(home.join(&path)).ok();
                    (path, content)
                })
                .collect();
            let endpoint = listener.as_ref().map(|_| endpoint("{{syslog-endpoint}}"));
            let syslog = match listener {
                Some(c) => {
                    let mut records = c.finish().await;
                    records.extend(max_length_overruns(&records, invocation));
                    Some(records)
                }
                None => None,
            };
            let outcome = Outcome {
                exit,
                stdout: stdout.lock().await.clone(),
                stderr: stderr.lock().await.clone(),
                steps,
                // Steps, the only text these normalise, ran only once the ports were known.
                http: ports.as_ref().map_or(0, |p| p.http),
                management: ports.as_ref().map_or(0, |p| p.management),
                https: ports.as_ref().map_or(0, |p| p.https),
                files,
                json: strings(&invocation["read_json"]),
                syslog,
                endpoint,
                smtp: smtp.as_ref().map(SmtpSink::address),
                ldap: ldap.as_ref().map(LdapSidecar::addresses),
                self_url: ports
                    .as_ref()
                    .and(self_url.as_ref())
                    .map(|_| format!("http://127.0.0.1:{}", ports.as_ref().map_or(0, |p| p.http))),
                client_ip: Some("127.0.0.1".to_owned()),
            };
            results.push(normalise(outcome, scenario, Some(&home)));
            break;
        }
        let _ = std::fs::remove_dir_all(&snapshot);
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(results)
}

/// What every output line has normalised, golden or actual (goldens recorded before a rule existed get it on load).
fn fixed_normalisations() -> Vec<(Regex, &'static str)> {
    vec![
        (
            Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}").unwrap(),
            "{{timestamp}}",
        ),
        (
            Regex::new(r"(started|stopped) in \d+\.\d+s").unwrap(),
            "$1 in {{seconds}}s",
        ),
        (
            Regex::new(r"completed in \d+ms").unwrap(),
            "completed in {{millis}}ms",
        ),
        // The oracle logs its stopped line from `main` or from `Shutdown thread`, depending on whether SIGTERM
        // arrives before its main thread finished starting up.
        (
            Regex::new(r"\((main|Shutdown thread)\) Keycloak stopped in").unwrap(),
            "({{shutdown-thread}}) Keycloak stopped in",
        ),
    ]
}

/// The datasource name lists of two messages, sorted on both sides: `checkMultipleDatasourcesUseXA`'s `more than 1
/// (user-store3, <default>) is using non-XA transactions` and the build's `Multiple datasources are specified:
/// user-store3, <default>`. The oracle lists them in `HashSet` order, which is not contract (`docs/divergences.md`,
/// "Order inside validation lists"). Only these two lists are touched.
fn sorted_non_xa_names(text: &str) -> String {
    static XA: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"more than 1 \(([^)]*)\) is using non-XA transactions").unwrap()
    });
    static SPECIFIED: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(Multiple datasources are specified: )([^\n]*)$").unwrap()
    });
    let sorted = |list: &str| {
        let mut names: Vec<&str> = list.split(", ").collect();
        names.sort_unstable();
        names.join(", ")
    };
    let text = XA.replace_all(text, |caps: &regex::Captures| {
        format!(
            "more than 1 ({}) is using non-XA transactions",
            sorted(&caps[1])
        )
    });
    SPECIFIED
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}{}", &caps[1], sorted(&caps[2]))
        })
        .into_owned()
}

/// Re-applies the fixed normalisations to a golden's stdout, stderr, files read and syslog records.
fn renormalise(golden: &mut Value) {
    let fixed = fixed_normalisations();
    let apply = |lines: &mut Value| {
        for line in lines.as_array_mut().into_iter().flatten() {
            if let Some(text) = line.as_str() {
                let mut t = text.to_owned();
                for (re, with) in &fixed {
                    t = re.replace_all(&t, *with).into_owned();
                }
                t = sorted_non_xa_names(&t);
                *line = Value::String(t);
            }
        }
    };
    for result in golden["results"].as_array_mut().into_iter().flatten() {
        for field in ["stdout", "stderr", "syslog"] {
            apply(&mut result[field]);
        }
        if let Some(files) = result.get_mut("read_files").and_then(Value::as_object_mut) {
            files.values_mut().for_each(apply);
        }
    }
}

/// Timestamps, durations and the home path are always normalised; the scenario's `mask` regexes replace further
/// values with `<masked>`. Every line is kept: what a comparison ignores is decided at comparison time
/// ([`compared_result`]), so goldens keep the oracle's records whole.
fn normalise(outcome: Outcome, scenario: &Value, home: Option<&Path>) -> Value {
    let masks: Vec<Regex> = strings(&scenario["mask"])
        .iter()
        .map(|m| Regex::new(m).expect("mask regex"))
        .collect();
    let fixed = fixed_normalisations();
    let home = home.map(|h| h.to_string_lossy().into_owned());
    let endpoint = outcome.endpoint.clone();
    let smtp = outcome.smtp.clone();
    let ldap = outcome.ldap.clone();
    let self_url = outcome.self_url.clone();
    let client_ip = outcome.client_ip.clone();
    let fix = |s: &str| -> String {
        let mut s = s.to_owned();
        if let Some(url) = &self_url {
            s = s.replace(url.as_str(), "{{self-url}}");
        }
        if let Some(endpoint) = &endpoint {
            s = s.replace(endpoint.as_str(), "{{syslog-endpoint}}");
        }
        if let Some(address) = &smtp {
            s = s.replace(address.as_str(), "{{smtp-host}}:{{smtp-port}}");
            // Angus Mail's `host, port: <port>` form (`Got bad greeting from SMTP host`).
            let (host, port) = address.rsplit_once(':').expect("host:port");
            s = s.replace(
                &format!("{host}, port: {port}"),
                "{{smtp-host}}, port: {{smtp-port}}",
            );
        }
        if let Some([plain, tls]) = &ldap {
            s = s.replace(plain.as_str(), "{{ldap-host}}:{{ldap-port}}");
            s = s.replace(tls.as_str(), "{{ldap-host}}:{{ldap-tls-port}}");
        }
        if let Some(ip) = &client_ip {
            s = client_ip_placeholder(&s, ip);
        }
        // The server calling itself (a `{{self-url}}` token endpoint) is loopback on both targets: the oracle's
        // own client address is the bridge gateway, so its loopback `ipAddress` is folded the same way as keyclaw's.
        s = client_ip_placeholder(&s, "127.0.0.1");
        if let Some(home) = &home {
            s = s
                .replace(&format!("{home}/bin/.."), "/opt/keycloak/bin/..")
                .replace(home.as_str(), "/opt/keycloak");
        }
        for (re, with) in &fixed {
            s = re.replace_all(&s, *with).into_owned();
        }
        s = sorted_non_xa_names(&s);
        for m in &masks {
            s = match scenario["mdc_keys"] == true && m.capture_names().any(|n| n == Some("masked"))
            {
                true => m
                    .replace_all(&s, |c: &regex::Captures| {
                        let (whole, group) = (c.get(0).unwrap(), c.name("masked").unwrap());
                        let head = &s[whole.start()..group.start()];
                        format!("{head}<masked>{}", &s[group.end()..whole.end()])
                    })
                    .into_owned(),
                false => m.replace_all(&s, "<masked>").into_owned(),
            };
        }
        s
    };
    let lines =
        |text: &str| -> Vec<Value> { text.lines().map(|l| Value::String(fix(l))).collect() };
    let mut steps = Value::Array(outcome.steps);
    let (http, management, https) = (
        outcome.http.to_string(),
        outcome.management.to_string(),
        outcome.https.to_string(),
    );
    common::walk_strings(&mut steps, &|s: &str| {
        let s = common::replace_port(s, &http, ":{{http-port}}");
        let s = common::replace_port(&s, &management, ":{{management-port}}");
        // An unpublished HTTPS port is 0: nothing to fold.
        let s = if outcome.https == 0 {
            s
        } else {
            common::replace_port(&s, &https, ":{{https-port}}")
        };
        fix(&s)
    });
    let mut result = json!({
        "exit": outcome.exit,
        "stdout": lines(&outcome.stdout),
        "stderr": lines(&outcome.stderr),
    });
    if steps.as_array().is_some_and(|a| !a.is_empty()) {
        result["steps"] = steps;
    }
    if !outcome.files.is_empty() {
        let mut files = serde_json::Map::new();
        for (path, content) in &outcome.files {
            files.insert(
                path.clone(),
                content.as_deref().map_or(Value::Null, |c| {
                    if outcome.json.contains(path) {
                        Value::Array(c.split('\n').map(|l| Value::String(fix(l))).collect())
                    } else {
                        Value::Array(lines(c))
                    }
                }),
            );
        }
        result["read_files"] = Value::Object(files);
    }
    if let Some(records) = &outcome.syslog {
        result["syslog"] = records
            .iter()
            .map(|r| Value::String(fix(&normalise_syslog_header(r))))
            .collect();
    }
    result
}

/// `ipAddress=<ip>` (quoted or not) in `text` as `ipAddress={{client-ip}}`, when `<ip>` is `ip`, the target's own client
/// address; any other address stays and so differs.
fn client_ip_placeholder(text: &str, ip: &str) -> String {
    Regex::new(&format!(
        r#"\bipAddress=("?){}("?)(,|\s|$)"#,
        regex::escape(ip)
    ))
    .unwrap()
    .replace_all(text, "ipAddress=${1}{{client-ip}}${2}${3}")
    .into_owned()
}

/// The gateway of Docker's default bridge: the source address of a connection to a published port, hence the
/// `ipAddress` the oracle's event lines carry for the harness's requests. `None` when it cannot be read.
fn bridge_gateway() -> Option<String> {
    let out = std::process::Command::new("docker")
        .args([
            "network",
            "inspect",
            "bridge",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
        ])
        .output()
        .ok()?;
    let ip = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (out.status.success() && !ip.is_empty()).then_some(ip)
}

fn scenarios_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/process")
}

fn scenario_files() -> Vec<(String, PathBuf)> {
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").ok();
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(scenarios_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p.to_string_lossy().ends_with(".golden.json")
        })
        .map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), p))
        .filter(|(name, _)| filter.as_deref().is_none_or(|f| name.contains(f)))
        .collect();
    files.sort();
    files
}

/// A scenario that cannot replay without a Docker engine: an invocation's `ldap` sidecar builds and runs an image.
fn needs_docker(scenario: &Value) -> bool {
    scenario["invocations"]
        .as_array()
        .is_some_and(|all| all.iter().any(|i| i.get("ldap").is_some()))
}

#[test]
fn scenarios_with_a_directory_sidecar_need_docker() {
    assert!(needs_docker(
        &json!({ "invocations": [{ "args": [] }, { "ldap": "ldap/default-users.ldif" }] })
    ));
    assert!(!needs_docker(&json!({ "invocations": [{ "args": [] }] })));
    assert!(!needs_docker(&json!({})));
    // The checked-in set has some: a run of the Docker job that selects none fails (below).
    assert!(scenario_files().iter().any(|(_, p)| needs_docker(&load(p))));
}

fn golden_path(name: &str) -> PathBuf {
    scenarios_dir().join(format!("{name}.golden.json"))
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

fn load(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[tokio::test(flavor = "multi_thread")]
async fn process_scenarios_match_the_oracle() {
    // Steps get the loaded-runner budget as starts do: POST 120 s, others 40 s.
    common::set_step_scale(4);
    let files = scenario_files();
    let recording = std::env::var_os("KEYCLOAK_RS_RECORD").is_some();
    let no_docker = std::env::var_os("KEYCLOAK_RS_NO_DOCKER").is_some();
    let only_docker = std::env::var_os("KEYCLOAK_RS_ONLY_DOCKER").is_some();
    assert!(
        !(no_docker && only_docker),
        "KEYCLOAK_RS_NO_DOCKER and KEYCLOAK_RS_ONLY_DOCKER select complementary sets; set one"
    );
    if recording {
        let gate = Arc::new(tokio::sync::Semaphore::new(RECORD_PARALLELISM));
        let mut tasks = Vec::new();
        for (name, path) in files {
            let gate = gate.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = gate.acquire().await.unwrap();
                let scenario = load(&path);
                let (results, broken) = record(&name, &scenario).await;
                if !broken.is_empty() {
                    return Some(format!(
                        "{name}: every HTTP step on port(s) ({}) was `connection refused` while the oracle listens \
                         there inside its container (host port forwarding is down); no golden written",
                        broken.join("; ")
                    ));
                }
                std::fs::write(golden_path(&name), pretty(&json!({ "results": results }))).unwrap();
                eprintln!("recorded {name}");
                let mut unmet = Vec::new();
                for (i, result) in results.iter().enumerate() {
                    for f in assert_failures(result, &scenario["invocations"][i], Side::Oracle) {
                        unmet.push(format!("{name} invocation {i} on the oracle: {f}"));
                    }
                    for f in json_layout_failures(result, &scenario["invocations"][i]) {
                        unmet.push(format!("{name} invocation {i} on the oracle: {f}"));
                    }
                }
                (!unmet.is_empty()).then(|| unmet.join("\n"))
            }));
        }
        let mut failures = Vec::new();
        for t in tasks {
            failures.extend(t.await.unwrap());
        }
        assert!(
            failures.is_empty(),
            "{} failure(s):\n{}",
            failures.len(),
            failures.join("\n")
        );
        return;
    }
    let mut failures = Vec::new();
    let mut not_run = Vec::new();
    let mut docker_run = 0usize;
    let mut other_skipped = 0usize;
    for (name, path) in files {
        let scenario = load(&path);
        if no_docker && needs_docker(&scenario) {
            eprintln!("run by the test-process-docker job:{name}");
            not_run.push(format!("run by the test-process-docker job:{name}"));
            continue;
        }
        if only_docker {
            if !needs_docker(&scenario) {
                other_skipped += 1;
                continue;
            }
            docker_run += 1;
            eprintln!("docker scenario:{name}");
        }
        let golden = match std::fs::read_to_string(golden_path(&name)) {
            Ok(s) => {
                let mut g = serde_json::from_str::<Value>(&s).unwrap();
                renormalise(&mut g);
                g
            }
            Err(_) => {
                failures.push(format!("{name}: no golden; run `make record`"));
                // Its asserts can be checked on keyclaw all the same.
                if !scenario["invocations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|i| i.get("asserts").is_some())
                {
                    continue;
                }
                Value::Null
            }
        };
        let results = match std::env::var("KEYCLOAK_RS_IMAGE") {
            Ok(image) => run_in_image(&image, &name, &scenario).await.0,
            Err(_) => match replay(&name, &scenario).await {
                Ok(results) => results,
                // One invocation that never got going fails its scenario; the remaining scenarios still run.
                Err(failure) => {
                    failures.push(failure);
                    continue;
                }
            },
        };
        for (i, result) in results.iter().enumerate() {
            for f in assert_failures(result, &scenario["invocations"][i], Side::KeycloakRs) {
                failures.push(format!("{name} invocation {i} on keyclaw: {f}"));
            }
        }
        if let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                Path::new(&dir).join(format!("{name}.actual.json")),
                pretty(&json!({ "results": results })),
            )
            .unwrap();
        }
        if golden.is_null() {
            continue;
        }
        let expected = golden["results"].as_array().cloned().unwrap_or_default();
        if expected.len() != results.len() {
            failures.push(format!(
                "{name}: {} invocations recorded, {} replayed",
                expected.len(),
                results.len()
            ));
            continue;
        }
        for (i, (want, got)) in expected.iter().zip(&results).enumerate() {
            // Log records compare by level and text, CLI lines exactly.
            let invocation = &scenario["invocations"][i];
            for (side, result) in [("oracle", want), ("keyclaw", got)] {
                for f in json_layout_failures(result, invocation) {
                    failures.push(format!("{name} invocation {i} on {side}: {f}"));
                }
            }
            let mut want = compared_result(want, &scenario, invocation, Side::Oracle);
            let mut got = compared_result(got, &scenario, invocation, Side::KeycloakRs);
            compared_json(&mut want, invocation, &name);
            compared_json(&mut got, invocation, &name);
            if invocation["unordered_stdout"].as_bool() == Some(true) {
                // Line order is a recorded divergence for this invocation (docs/divergences.md); the lines must match.
                for v in [&mut want, &mut got] {
                    if let Some(lines) = v["stdout"].as_array_mut() {
                        lines.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    }
                }
            }
            let fields: &[&str] = if invocation["exit_only"].is_string() {
                &["exit"]
            } else {
                &["exit", "stdout", "stderr", "steps", "read_files", "syslog"]
            };
            for field in fields {
                if want[field] != got[field] {
                    failures.push(format!(
                        "{name} invocation {i} {field}:\n  oracle:      {}\n  keyclaw: {}",
                        serde_json::to_string_pretty(&want[field]).unwrap(),
                        serde_json::to_string_pretty(&got[field]).unwrap()
                    ));
                }
            }
        }
    }
    if only_docker {
        eprintln!(
            "KEYCLOAK_RS_ONLY_DOCKER: {docker_run} Docker scenario(s) replayed, {other_skipped} left to the other job"
        );
        if docker_run == 0 {
            failures.push(
                "KEYCLOAK_RS_ONLY_DOCKER selected no scenario that needs Docker (a filter that excludes them all, or none left); a run that checks nothing is a failure"
                    .to_owned(),
            );
        }
    }
    if !not_run.is_empty()
        && let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP")
    {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            Path::new(&dir).join("not-run.txt"),
            not_run.join("\n") + "\n",
        )
        .unwrap();
    }
    assert!(
        failures.is_empty(),
        "{} difference(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The text an assert reads: `stdout` or `stderr` (`CLIResult.getOutput()` / `getErrorOutput()`), `syslog` (the
/// payloads the invocation's listener received, [`syslog_payload`]), else a `read_files` path; `None` when that file
/// does not exist or the invocation captured no syslog.
fn asserted_text(result: &Value, stream: &str) -> Option<String> {
    if stream == "syslog" {
        let records = result["syslog"].as_array()?;
        return Some(
            records
                .iter()
                .map(|r| syslog_payload(r.as_str().unwrap_or_default()))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    let lines = match stream {
        "stdout" | "stderr" => &result[stream],
        path => &result["read_files"][path],
    };
    let lines = lines.as_array()?;
    Some(
        lines
            .iter()
            .map(|l| l.as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// A syslog record's payload, raw or normalised ([`normalise_syslog_header`]): the RFC 5424 header (structured data
/// `-` or bracketed, then the UTF-8 BOM if any) or the RFC 3164 one up to `]: ` cut off, the octet count with it, and
/// the trailing line end. A record matching neither header is returned whole.
fn syslog_payload(record: &str) -> &str {
    let header = Regex::new(
        r"^(?:\{\{octets\}\} |\d+ )?<\d+>(?:1 \S+ \S+ \S+ \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+) ?\x{FEFF}?|(?:\{\{timestamp\}\}|[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) \S+ [^\[\s]+\[[^\]]*\]: )",
    )
    .unwrap();
    let payload = header.find(record).map_or(record, |m| &record[m.end()..]);
    payload.trim_end_matches(['\n', '\r'])
}

/// Why an assert's `ported_by` (`<path under the repository root>::<test fn>`) names no Rust test: the file is
/// missing or has no `fn <name>(`. `None` when the port exists.
fn ported_by_unknown(target: &str) -> Option<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some((file, function)) = target.split_once("::") else {
        return Some(format!("ported_by {target:?} is not <file>::<fn>"));
    };
    let Ok(source) = std::fs::read_to_string(root.join(file)) else {
        return Some(format!("ported_by {target:?}: {file} does not exist"));
    };
    let declared = Regex::new(&format!(
        r"(?m)^\s*(?:pub\s+)?(?:async\s+)?fn {}\s*\(",
        regex::escape(function)
    ))
    .unwrap();
    (!declared.is_match(&source))
        .then(|| format!("ported_by {target:?}: {file} has no fn {function}"))
}

/// The invocation's `asserts` that `result` does not meet, each as `<test>: <what failed>`. An assert with
/// `ported_by` reads a record keyclaw owes in another form: on keyclaw's side it is skipped, provided its
/// Rust port exists; on the oracle's side it is checked like any other.
fn assert_failures(result: &Value, invocation: &Value, side: Side) -> Vec<String> {
    let mut failures = Vec::new();
    for assert in invocation["asserts"].as_array().into_iter().flatten() {
        let test = assert["test"].as_str().expect("an assert names its test");
        if let (Side::KeycloakRs, Some(target)) = (side, assert["ported_by"].as_str()) {
            failures.extend(ported_by_unknown(target).map(|f| format!("{test}: {f}")));
            continue;
        }
        let stream = assert["in"].as_str().unwrap_or("stdout");
        let text = asserted_text(result, stream);
        let failed = if let Some(want) = assert["contains"].as_str() {
            (!text.as_deref().is_some_and(|t| t.contains(want)))
                .then(|| format!("{stream} lacks {want:?}"))
        } else if let Some(unwanted) = assert["absent"].as_str() {
            text.as_deref()
                .is_some_and(|t| t.contains(unwanted))
                .then(|| format!("{stream} contains {unwanted:?}"))
        } else if let Some(keys) = assert["json_keys"].as_array() {
            let text = text.unwrap_or_default();
            let objects: Vec<&str> = text
                .lines()
                // `{{...}}` opens a normalised pattern line (`{{timestamp}}`), not JSON.
                .filter(|l| l.trim().starts_with('{') && !l.trim().starts_with("{{"))
                .collect();
            let lacking = objects.iter().find(|line| {
                let parsed = serde_json::from_str::<Value>(line.trim()).unwrap_or(Value::Null);
                keys.iter()
                    .any(|k| parsed.get(k.as_str().unwrap_or_default()).is_none())
            });
            match (objects.is_empty(), lacking) {
                (true, _) => Some(format!("{stream} has no JSON line")),
                (false, Some(line)) => {
                    Some(format!("{stream} has a JSON line without {keys:?}: {line}"))
                }
                (false, None) => None,
            }
        } else {
            panic!("{test}: an assert needs contains, absent or json_keys");
        };
        failures.extend(failed.map(|f| format!("{test}: {f}")));
    }
    failures
}

/// Which side of a comparison a result comes from: library records are dropped from the oracle's side only, so a
/// library line keyclaw prints stays a difference.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Oracle,
    KeycloakRs,
}

/// A log record read out of one output line: its level, the category when the format names one, and its text (the
/// `KC-*` code included). Everything else on the line is envelope.
#[derive(Debug, PartialEq, Eq)]
struct LogRecord {
    level: String,
    category: Option<String>,
    text: String,
}

impl LogRecord {
    /// What a record is compared as: `<LEVEL> text`.
    fn compared(&self) -> String {
        format!("<{}> {}", self.level, self.text)
    }
}

/// jboss-logmanager's level names, and the `java.util.logging` ones records of JUL loggers (OpenTelemetry, Liquibase)
/// print with (`WARNING`, `FINE`, ...).
const LEVELS: &str = "TRACE|DEBUG|INFO|WARNING|WARN|ERROR|FATAL|SEVERE|CONFIG|FINEST|FINER|FINE";

/// The record formats one invocation can print in, tried in order: Quarkus' and `tracing-subscriber`'s JSON, the
/// oracle's default pattern family (`%d{yyyy-MM-dd HH:mm:ss,SSS} [%X |traceId=..., ]%-5p [%c] (%t) %s%e%n`,
/// `LoggingOptions.DEFAULT_LOG_FORMAT_FUNC`), every `log-*-format` pattern the invocation sets, and
/// `tracing-subscriber`'s default `fmt` line (`<RFC 3339> <LEVEL> <target>: <text>`).
struct LogFormats {
    patterns: Vec<Regex>,
    /// What `conf/quarkus.properties` handlers whose format has no line break print per record
    /// ([`LogFormats::with_handler_literals`]).
    handler_literals: Vec<String>,
    /// The scenario's `mdc_keys`.
    mdc_keys: bool,
}

impl LogFormats {
    fn of(invocation: &Value) -> LogFormats {
        let default = Regex::new(&format!(
            r"^\{{\{{timestamp\}}\}} (?:.*? )?(?P<level>{LEVELS}) +\[(?P<category>[^\]\s]*)\] \(.*?\) (?P<text>.*)$"
        ))
        .unwrap();
        let mut patterns = vec![default];
        let option = Regex::new(r"^--log-(console|file|syslog)-format=(.*)$").unwrap();
        let variable = Regex::new(r"^KC_LOG_(CONSOLE|FILE|SYSLOG)_FORMAT$").unwrap();
        let mut custom: Vec<String> = strings(&invocation["args"])
            .iter()
            .filter_map(|a| option.captures(a).map(|c| c[2].to_owned()))
            .collect();
        custom.extend(
            env_of(invocation)
                .into_iter()
                .filter(|(k, _)| variable.is_match(k))
                .map(|(_, v)| v),
        );
        patterns.extend(custom.iter().filter_map(|p| pattern_regex(p)));
        patterns.push(
            Regex::new(&format!(
                r"^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?(?:Z|[+-]\d{{2}}:?\d{{2}}) +(?P<level>{LEVELS}) (?P<category>[\w:.\-]+): (?P<text>.*)$"
            ))
            .unwrap(),
        );
        LogFormats {
            patterns,
            handler_literals: Vec::new(),
            mdc_keys: false,
        }
    }

    /// Adds the output of the scenario's `conf/quarkus.properties` handlers whose `format` is literal text without a
    /// line break (`quarkus.log.handler.console."console-2".format=Keycloak is the best`, `QuarkusPropertiesDistTest`). Such a handler prints its text after every record another handler ends with a line break, so the
    /// text opens the next output line: `Keycloak is the best{{timestamp}} INFO  [...] ...`. The text carries nothing
    /// of the record (no conversion), so it is envelope where a record follows it; elsewhere (a CLI line it
    /// runs into, the lone text after the last record) the line stays compared as it is. The upstream test reads the
    /// text through the scenario's `asserts`.
    fn with_handler_literals(mut self, scenario: &Value) -> LogFormats {
        self.mdc_keys = scenario["mdc_keys"] == true;
        let format =
            Regex::new(r#"^\s*quarkus\.log\.handler\.[a-z]+\."[^"]+"\.format\s*[=:]\s*(.*?)\s*$"#)
                .unwrap();
        for (path, bytes) in files_of(scenario) {
            if path != "conf/quarkus.properties" {
                continue;
            }
            let content = String::from_utf8_lossy(&bytes).into_owned();
            self.handler_literals.extend(
                content
                    .lines()
                    .filter_map(|l| format.captures(l).map(|c| c[1].to_owned()))
                    .filter(|f| !f.is_empty() && !f.contains('%')),
            );
        }
        self
    }

    /// The record `line` starts, or `None` for a CLI line or a record's continuation line. A record line that
    /// [`LogFormats::with_handler_literals`] text runs into is that record.
    fn record(&self, line: &str) -> Option<LogRecord> {
        if let Some(record) = self.record_alone(line) {
            return Some(record);
        }
        let mut rest = line;
        while let Some(after) = self
            .handler_literals
            .iter()
            .find_map(|literal| rest.strip_prefix(literal.as_str()))
        {
            rest = after;
        }
        (rest.len() < line.len())
            .then(|| self.record_alone(rest))
            .flatten()
    }

    /// The record `line` starts on its own.
    fn record_alone(&self, line: &str) -> Option<LogRecord> {
        if let Some(record) = line.starts_with('{').then(|| json_record(line)).flatten() {
            return Some(record);
        }
        self.patterns.iter().find_map(|re| {
            let c = re.captures(line)?;
            Some(LogRecord {
                level: c.name("level")?.as_str().to_owned(),
                category: c.name("category").map(|m| m.as_str().to_owned()),
                text: c.name("text")?.as_str().to_owned(),
            })
        })
    }
}

/// A JBoss log pattern (`%-6p|%c|%t|%s%n`) as a regex over the lines it prints, or `None` when the pattern prints no
/// level or no message (its lines cannot be told from CLI output). `%p` is the level, `%c` the category, `%s`/`%m`
/// the text; `%e`, `%E` and `%n` print nothing on the record's line; every other conversion is envelope.
fn pattern_regex(pattern: &str) -> Option<Regex> {
    let mut re = String::from("^");
    // Literal text after the last `%n` opens the next line: a format passed in quotes, as `LoggingDistTest` passes
    // `--log-console-format="... %s%e%n"` through `ProcessBuilder`, prints `"<record>`, then `""<record>`.
    let pattern = match pattern.rsplit_once("%n") {
        Some((head, tail)) if !tail.is_empty() && !tail.contains('%') => {
            re.push_str(&format!("(?:{})?", regex::escape(tail)));
            head
        }
        _ => pattern,
    };
    let (mut level, mut category, mut text) = (false, false, false);
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            re.push_str(&regex::escape(&ch.to_string()));
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            re.push('%');
            continue;
        }
        let left = chars.next_if_eq(&'-').is_some();
        let mut width = false;
        while chars.next_if(|c| c.is_ascii_digit() || *c == '.').is_some() {
            width = true;
        }
        let Some(conversion) = chars.next() else {
            break;
        };
        if chars.peek() == Some(&'{') {
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
            }
        }
        match conversion {
            'p' if !level => {
                level = true;
                let group = format!("(?P<level>{LEVELS})");
                match (width, left) {
                    (true, true) => re.push_str(&format!("{group} *")),
                    (true, false) => re.push_str(&format!(" *{group}")),
                    _ => re.push_str(&group),
                }
            }
            'c' if !category => {
                category = true;
                re.push_str(r"(?P<category>\S*?) *");
            }
            's' | 'm' if !text => {
                text = true;
                re.push_str("(?P<text>.*)");
            }
            'e' | 'E' | 'n' => {}
            _ => re.push_str(".*?"),
        }
    }
    re.push('$');
    (level && text).then(|| Regex::new(&re).ok()).flatten()
}

/// A JSON record, Quarkus' (`loggerName`, `level`, `message`) or `tracing-subscriber`'s (`level`, `target`,
/// `fields.message`). Scenario masks may have made the line invalid JSON, so the fields are read with regexes; the
/// first `message` is the record's, an exception's comes later.
fn json_record(line: &str) -> Option<LogRecord> {
    let field = |name: &str| {
        let name = regex::escape(name);
        let re = Regex::new(&format!(r#"[{{,]"{name}":("(?:[^"\\]|\\.)*")"#)).unwrap();
        re.captures(line)
            .and_then(|c| serde_json::from_str::<String>(&c[1]).ok())
    };
    // Quarkus' default layout, `tracing-subscriber`'s, or ECS (`log.level`, `log.logger`).
    let level = field("level").or_else(|| field("log.level"))?;
    let text = field("message")?;
    Some(LogRecord {
        level: level.to_uppercase(),
        category: field("loggerName")
            .or_else(|| field("log.logger"))
            .or_else(|| field("target")),
        text,
    })
}

/// `category` is `prefix` or one of its dotted descendants.
fn within(category: &str, prefix: &str) -> bool {
    if category == prefix
        || category
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
    {
        return true;
    }
    // A category a `%c{1.}`-style precision abbreviated (`o.h.o.j.batch`): each of the prefix's segments, the record's
    // segment is it or a non-empty start of it, and the category goes on past the prefix.
    let segments: Vec<&str> = category.split('.').collect();
    let wanted: Vec<&str> = prefix.split('.').collect();
    segments.len() > wanted.len()
        && segments.iter().any(|s| s.len() < 3)
        && wanted
            .iter()
            .zip(&segments)
            .all(|(w, s)| !s.is_empty() && w.starts_with(s))
}

fn is_library(category: &str) -> bool {
    LIBRARY_CATEGORIES.iter().any(|lib| within(category, lib))
}

/// A record of [`UNRECORDED_RECORDS`], dropped from both sides. Without a category in the format, the text decides
/// (an entry with only a category then never matches).
fn unrecorded(record: &LogRecord) -> bool {
    if RECORDED_DESPITE_CATEGORY
        .iter()
        .any(|(text, _)| Regex::new(text).unwrap().is_match(&record.text))
    {
        return false;
    }
    UNRECORDED_RECORDS.iter().any(|(category, text, _)| {
        let category_matches = match (category, record.category.as_deref()) {
            (None, _) => true,
            (Some(prefix), Some(c)) => within(c, prefix),
            (Some(_), None) => false,
        };
        category_matches && text.is_none_or(|t| Regex::new(t).unwrap().is_match(&record.text))
    })
}

/// The line the JVM prints for an exception nothing caught (`ThreadGroup.uncaughtException`), straight to stderr:
/// never a log record's continuation line, so it ends the record before it.
fn uncaught_exception(line: &str) -> bool {
    line.starts_with("Exception in thread \"")
}

/// The line JBoss's `DelayedHandler` opens its dump with when the process ends before logging is configured
/// (item 381: a config-keystore error in `Picocli.initConfig`). The queued records follow, each with an empty line
/// after it, written to stderr whatever level logging would have been configured with.
const DELAYED_HANDLER_DUMP_HEADER: &str = "The DelayedHandler was closed before any children handlers were configured. Messages will be written to stderr.";

/// Levels below INFO, the root level: in a [`DELAYED_HANDLER_DUMP_HEADER`] dump, records at these levels were queued
/// only because no level was configured yet.
const BELOW_INFO: &[&str] = &["TRACE", "DEBUG", "CONFIG", "FINE", "FINER", "FINEST"];

/// The record a `java.util.logging` `SimpleFormatter` pair starts: its default format
/// (`%1$tb %1$td, %1$tY %1$tl:%1$tM:%1$tS %1$Tp %2$s%n%4$s: %5$s%6$s%n`) prints a header line, date, time and source
/// (the logger's name, or `<class> <method>` when the caller is known), then `<LEVEL>: <text>`. The oracle writes it
/// to stderr when a library logs through JUL before JBoss logging is configured (Hibernate during SmallRye's runtime
/// config validation). The source is the record's category; the lines of a multi-line message follow
/// tab-indented ([`compared_lines_in`] takes those as its continuation lines). `None` unless `header` is such a header
/// and `next` such a level line.
fn jul_record(header: &str, next: Option<&str>) -> Option<LogRecord> {
    static HEADER: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"^[A-Z][a-z]{2} \d{1,2}, \d{4} \d{1,2}:\d{2}:\d{2} [AP]M (?P<category>[\w.$]+)(?: [\w$<>]+)?$",
        )
        .unwrap()
    });
    static LEVEL: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(&format!(r"^(?P<level>{LEVELS}): (?P<text>.*)$")).unwrap()
    });
    let category = HEADER.captures(header)?["category"].to_owned();
    let c = LEVEL.captures(next?)?;
    Some(LogRecord {
        level: c["level"].to_owned(),
        category: Some(category),
        text: c["text"].to_owned(),
    })
}

/// A record's text with its continuation lines: the lines after it up to the next record (or an
/// [`uncaught_exception`] line), ANSI colours removed.
fn whole_text(record: &LogRecord, rest: &[Value], formats: &LogFormats) -> String {
    let ansi = Regex::new(r"\x1b\[[0-9;]*m").unwrap();
    let mut whole = record.text.clone();
    for line in rest {
        let Some(line) = line.as_str() else { break };
        let line = ansi.replace_all(line, "");
        if formats.record(&line).is_some() || uncaught_exception(&line) {
            break;
        }
        whole.push('\n');
        whole.push_str(&line);
    }
    whole
}

/// The [`KEPT_LIBRARY_RECORDS`] entry a record is, given its text with continuation lines. Without a category in the
/// format, the text decides.
fn kept_record(record: &LogRecord, whole: &str) -> Option<&'static KeptRecord> {
    let text = whole.trim_start_matches(['\n', '\r']);
    KEPT_LIBRARY_RECORDS.iter().find(|kept| {
        record
            .category
            .as_deref()
            .is_none_or(|c| c == kept.category)
            && text.starts_with(kept.text)
    })
}

/// The category of Hibernate's statement records, which keyclaw's dev-file store prints under the same name (the log-semantics rule's
/// alias for `keyclaw.storage.sql`). `LoggingDistTest.java:244` reads `DEBUG [org.hibernate` and :245 its absence at
/// `TRACE`. Hibernate's text is generated SQL (`select re1_0.ID from REALM re1_0 ...`) and one record per entity load;
/// keyclaw's is its own statement per table scan: neither text nor count nor later placement is contract, so
/// [`compared_record`] reads a statement record as [`STATEMENT_RECORD`] at its level and [`collapse_statements`] keeps
/// the first of them on both sides.
const STATEMENT_CATEGORY: &str = "org.hibernate.SQL";
const STATEMENT_RECORD: &str = "{{SQL statement}}";

fn statement_record(record: &LogRecord) -> bool {
    record.category.as_deref() == Some(STATEMENT_CATEGORY)
}

/// Keeps the first [`STATEMENT_RECORD`] line and drops the rest: how many statements the store runs, and when after the
/// first, is how it loads its data, not what a test reads. A statement record that comes at another level, or before
/// or after the records around the first one, still differs.
fn collapse_statements(lines: &mut Vec<Value>) {
    let mut seen = false;
    lines.retain(|line| {
        let is_statement = line
            .as_str()
            .is_some_and(|l| l.ends_with(&format!("> {STATEMENT_RECORD}")));
        !is_statement || !std::mem::replace(&mut seen, true)
    });
}

/// Records the oracle logs once per Vert.x event-loop thread for one event (the thread and the
/// repetition are envelope), as text regexes of the compared `<LEVEL> text` line. Each is compared as a set: of the
/// matching lines that are identical, the first stays in its place and the rest are dropped, on both sides, so a
/// different level, text or cause still differs.
const PER_EVENT_LOOP_RECORDS: &[(&str, &str)] = &[(
    r"^<ERROR> Unable to reload the TLS certificate, keeping the current one\.: ",
    "Quarkus TlsCertificateReloader: the reload runs on every event loop",
)];

/// Keeps the first of each set of identical [`PER_EVENT_LOOP_RECORDS`] lines and drops the rest.
fn collapse_per_event_loop(lines: &mut Vec<Value>) {
    static RECORDS: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
        PER_EVENT_LOOP_RECORDS
            .iter()
            .map(|(text, _)| Regex::new(text).unwrap())
            .collect()
    });
    let mut seen = std::collections::HashSet::new();
    lines.retain(|line| match line.as_str() {
        Some(l) if RECORDS.iter().any(|r| r.is_match(l)) => seen.insert(l.to_owned()),
        _ => true,
    });
}

/// An oracle record that is library output nobody reads: a [`LIBRARY_CATEGORIES`] category not kept by
/// [`KEPT_LIBRARY_RECORDS`] and not a [`statement_record`].
fn dropped_library_record(record: &LogRecord, whole: &str) -> bool {
    record.category.as_deref().is_some_and(is_library)
        && !statement_record(record)
        && kept_record(record, whole).is_none()
}

/// A record left out of the comparison on `side`: a library record nobody reads (the oracle's side), a record of
/// [`UNRECORDED_RECORDS`] or a kept record keyclaw owes later (both sides).
fn not_compared(record: &LogRecord, whole: &str, side: Side) -> bool {
    (side == Side::Oracle && dropped_library_record(record, whole))
        || (side == Side::KeycloakRs && keyclaw_decided(record))
        || unrecorded(record)
        || kept_record(record, whole).is_some_and(|kept| kept.deferred.is_some())
}

/// A record as compared, and whether its continuation lines are compared too: `<LEVEL> text` with them, or for a
/// kept record whose test reads only part of it, `<LEVEL> ` and what the test reads, without them.
fn compared_record(record: &LogRecord, whole: &str) -> (String, bool) {
    if statement_record(record) {
        return (format!("<{}> {STATEMENT_RECORD}", record.level), false);
    }
    match kept_record(record, whole).and_then(|kept| kept.reads) {
        Some(reads) => {
            let text = whole.trim_start_matches(['\n', '\r']);
            let read: Vec<&str> = Regex::new(reads)
                .unwrap()
                .find_iter(text)
                .map(|m| m.as_str())
                .collect();
            (
                format!("<{}> {}", record.level, read.join("{{...}}")),
                false,
            )
        }
        None => (
            ldap_maps_as_sets(&event_details_as_set(&named_transaction(record))),
            true,
        ),
    }
}

/// The LDAP provider's Java maps as sets: `LDAP Configuration: {k=[v],...}` (`LDAPConfig.toString`,
/// `LDAPIdentityStoreRegistry`) and `attributes from LDAP: {k=[v], ...}` (`LDAPObject.getAttributes`) print a `HashMap`,
/// whose order is no contract; their `k=[v]` entries are sorted. Any other record is returned as it is.
fn ldap_maps_as_sets(compared: &str) -> String {
    let mut out = compared.to_owned();
    for marker in ["LDAP Configuration: {", "attributes from LDAP: {"] {
        let Some(at) = out.find(marker) else { continue };
        let start = at + marker.len();
        // The map ends at the first `}` after a closing `]`; values hold no braces in the compared scenarios.
        let Some(len) = out[start..].find("]}") else {
            continue;
        };
        let end = start + len + 1;
        // An entry is `name=[values]`, or a masked one (`<masked>`, a mask over a whole entry).
        static ENTRY: std::sync::LazyLock<Regex> =
            std::sync::LazyLock::new(|| Regex::new(r"<masked>|[A-Za-z_.]+=\[[^\]]*\]").unwrap());
        let mut entries: Vec<String> = ENTRY
            .find_iter(&out[start..end])
            .map(|m| m.as_str().to_owned())
            .collect();
        entries.sort();
        out = format!("{}{}{}", &out[..start], entries.join(", "), &out[end..]);
    }
    out
}

/// The `jboss-logging` listener's event line with its details as a set. A line `<LEVEL> type=...` or
/// `<LEVEL> operationType=...` is `, key=value` fields: a fixed prefix (type, realmId, realmName, clientId, userId,
/// sessionId, ipAddress, error), then the event's details in a Java `HashMap`'s iteration order, which is not contract,
/// then `authSessionParentId` and `authSessionTabId`. Only the details move: they are sorted among the detail
/// positions, every fixed field keeps its place and its value. The words of a `scope` value (a Java `Set`) are sorted
/// too. Any other record is returned as it is.
fn event_details_as_set(compared: &str) -> String {
    static START: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^(<[A-Z]+> )((?:type|operationType)=.*)$").unwrap()
    });
    static FIELD: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r#", ([A-Za-z][A-Za-z_]*(?:=|<masked>)|<masked>)"#).unwrap()
    });
    const FIXED: [&str; 14] = [
        "type=",
        "operationType=",
        "realmId=",
        "realmName=",
        "clientId=",
        "userId=",
        "sessionId=",
        "ipAddress=",
        "error=",
        "resourceType=",
        "resourcePath=",
        "representation=",
        "authSessionParentId=",
        "authSessionTabId=",
    ];
    let Some(c) = START.captures(compared) else {
        return compared.to_owned();
    };
    let body = &c[2];
    let mut cuts: Vec<usize> = vec![0];
    cuts.extend(FIELD.find_iter(body).map(|m| m.start()));
    cuts.push(body.len());
    let mut fields: Vec<String> = cuts
        .windows(2)
        .map(|w| body[w[0]..w[1]].to_owned())
        .collect();
    let is_detail = |f: &str| {
        let f = f.strip_prefix(", ").unwrap_or(f);
        f.contains('=')
            && !f.starts_with("<masked>")
            && !f.starts_with("authSession")
            && !FIXED.iter().any(|k| f.starts_with(k))
    };
    let slots: Vec<usize> = (0..fields.len())
        .filter(|i| is_detail(&fields[*i]))
        .collect();
    let mut details: Vec<String> = slots
        .iter()
        .map(|i| {
            let f = fields[*i].clone();
            match f.strip_prefix(", scope=") {
                Some(value) => {
                    let quoted = value.starts_with('"');
                    let mut words: Vec<&str> = value.trim_matches('"').split(' ').collect();
                    words.sort_unstable();
                    let q = if quoted { "\"" } else { "" };
                    format!(", scope={q}{}{q}", words.join(" "))
                }
                None => match f.strip_prefix(", code_id=") {
                    // A random id in base64url, 24 characters (`SecretGenerator`): its shape is compared, not its value.
                    Some(value)
                        if value.trim_matches('"').len() == 24
                            && value
                                .trim_matches('"')
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
                    {
                        ", code_id=<random>".to_owned()
                    }
                    _ => f,
                },
            }
        })
        .collect();
    details.sort();
    for (slot, detail) in slots.into_iter().zip(details) {
        fields[slot] = detail;
    }
    format!("{}{}", &c[1], fields.concat())
}

/// Output lines as compared: CLI lines and a record's continuation lines stay exact; a line that starts a
/// log record becomes `<LEVEL> text` ([`compared_record`]); ANSI colours, Java stack frames (`\tat ...`,
/// `\t... N more`, any tab depth) and the one empty line after a trace's last frame are dropped. A record
/// [`not_compared`] is dropped with its continuation lines, every line up to the next record (Hibernate's statement
/// lines); a CLI line the oracle printed there would go with them and show up as a line keyclaw prints extra,
/// never as a silent pass. The JVM's [`uncaught_exception`] line ends a record, so the exception lines after it are
/// compared. On the oracle's side, a JBoss `DelayedHandler` dump ([`DELAYED_HANDLER_DUMP_HEADER`]) up to the
/// uncaught-exception line is envelope: its header line, its empty separator lines, and its records below
/// INFO with their continuation lines; its records of INFO and above are compared as any other. Runs of provider
/// factories' `init` records are put in one factory order ([`factory_init_order`]), and so are runs of the
/// post-migration listeners' timer records ([`post_migration_order`]).
fn compared_lines(lines: &[Value], formats: &LogFormats, side: Side) -> Vec<Value> {
    compared_lines_in(lines, formats, side, true)
}

/// [`compared_lines`], with the oracle's [`JAVA_MECHANISM_RECORDS`] dropped only when `mechanisms` (the tests of the
/// ordering rules read those records).
fn compared_lines_in(
    lines: &[Value],
    formats: &LogFormats,
    side: Side,
    mechanisms: bool,
) -> Vec<Value> {
    let mechanisms = mechanisms && side == Side::Oracle;
    let ansi = Regex::new(r"\x1b\[[0-9;]*m").unwrap();
    let frame = Regex::new(r"^\t+(at \S|\.\.\. \d+ more$)").unwrap();
    let mut kept = Vec::with_capacity(lines.len());
    let (mut after_frame, mut in_dropped, mut in_dump) = (false, false, false);
    // A JUL record's level line, already read with its header ([`jul_record`]); whether its tab-indented message lines
    // are still coming.
    let (mut jul_level_line, mut in_jul) = (false, false);
    // How many records of each `last_only` text the oracle's stream still has to print.
    let mut to_come = std::collections::HashMap::<(usize, String), usize>::new();
    if mechanisms {
        for line in lines.iter().filter_map(Value::as_str) {
            let line = ansi.replace_all(line, "");
            if let Some(record) = formats.record(&line)
                && let Some(entry) = java_mechanism_record(&record)
                && JAVA_MECHANISM_RECORDS[entry].last_only
            {
                *to_come.entry((entry, record.text)).or_default() += 1;
            }
        }
    }
    for (i, line) in lines.iter().enumerate() {
        let Some(text) = line.as_str() else {
            kept.push(line.clone());
            continue;
        };
        let text = ansi.replace_all(text, "");
        if std::mem::take(&mut jul_level_line) {
            continue;
        }
        // A JUL record's message lines are tab-indented: the first other line ends it, whatever it is.
        if in_jul && !text.starts_with('\t') {
            (in_jul, in_dropped) = (false, false);
        }
        if frame.is_match(&text) {
            after_frame = true;
            continue;
        }
        if std::mem::take(&mut after_frame) && text.is_empty() {
            continue;
        }
        // The CLI's own `ERROR: Failed to run '<command>' command.` and what follows it are output, not the end of a
        // dropped record's continuation or of a DelayedHandler dump.
        if uncaught_exception(&text) || text.starts_with("ERROR: Failed to run") {
            (in_dropped, in_dump) = (false, false);
        }
        // The CLI's dev-mode notice is printed while the build's records are still coming (the oracle's `build`
        // class loaders log on their own threads), so a dropped record's continuation never includes it.
        if text.starts_with("Running the server in development mode.") {
            in_dropped = false;
        }
        if side == Side::Oracle && text == DELAYED_HANDLER_DUMP_HEADER {
            in_dump = true;
            continue;
        }
        if in_dump && text.is_empty() {
            continue;
        }
        let next = lines
            .get(i + 1)
            .and_then(Value::as_str)
            .map(|l| ansi.replace_all(l, ""));
        if let Some(record) = jul_record(&text, next.as_deref()) {
            let mut whole = record.text.clone();
            for line in lines[i + 2..].iter().map_while(Value::as_str) {
                if !line.starts_with('\t') {
                    break;
                }
                whole.push('\n');
                whole.push_str(line);
            }
            (jul_level_line, in_jul) = (true, true);
            in_dropped = not_compared(&record, &whole, side);
            if !in_dropped {
                let (compared, continued) = compared_record(&record, &whole);
                kept.push(Value::String(compared));
                in_dropped = !continued;
            }
            continue;
        }
        match formats.record(&text) {
            Some(record) => {
                in_jul = false;
                let whole = whole_text(&record, &lines[i + 1..], formats);
                let mechanism = mechanisms
                    .then(|| java_mechanism_record(&record))
                    .flatten()
                    .is_some_and(|entry| {
                        !JAVA_MECHANISM_RECORDS[entry].last_only
                            || to_come
                                .get_mut(&(entry, record.text.clone()))
                                .is_some_and(|n| {
                                    *n -= 1;
                                    *n > 0
                                })
                    });
                in_dropped = (in_dump && BELOW_INFO.contains(&record.level.as_str()))
                    || mechanism
                    || not_compared(&record, &whole, side);
                if !in_dropped {
                    let (mut compared, continued) = compared_record(&record, &whole);
                    if formats.mdc_keys {
                        compared.push_str(&mdc_keys(&text, &record.level));
                    }
                    kept.push(Value::String(compared));
                    in_dropped = !continued;
                }
            }
            None if in_dropped => {}
            None => kept.push(Value::String(text.into_owned())),
        }
    }
    // Before the post-migration jobs go: a statement record inside a job's three transaction records would hide it.
    collapse_statements(&mut kept);
    collapse_per_event_loop(&mut kept);
    if mechanisms {
        drop_post_migration_jobs(&mut kept);
    }
    factory_init_order(&mut kept);
    mapper_warning_order(&mut kept);
    post_migration_order(&mut kept);
    kept
}

/// ` [mdc a,b]`: the names of the `kc.` MDC keys a text line prints before its level, sorted; empty without any.
fn mdc_keys(line: &str, level: &str) -> String {
    static KEY: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"(kc\.[A-Za-z]+)=").unwrap());
    let before = line.find(level).map_or("", |at| &line[..at]);
    let mut keys: Vec<&str> = KEY
        .captures_iter(before)
        .map(|c| c.get(1).map_or("", |m| m.as_str()))
        .collect();
    keys.sort_unstable();
    match keys.is_empty() {
        true => String::new(),
        false => format!(" [mdc {}]", keys.join(",")),
    }
}

/// A record that lost an MDC key differs from the golden's in an `mdc_keys` scenario, and in no other.
#[test]
fn an_mdc_key_that_is_lost_is_a_difference() {
    let invocation = json!({});
    let lines = |mdc: &str| {
        vec![json!(format!(
            "{{{{timestamp}}}} {{{mdc}}} WARN  [a.b] (t) text"
        ))]
    };
    let compared = |scenario: &Value, mdc: &str| {
        let formats = LogFormats::of(&invocation).with_handler_literals(scenario);
        compared_lines(&lines(mdc), &formats, Side::Oracle)
    };
    let (both, one) = ("kc.clientId=a, kc.realmName=b", "kc.realmName=b");
    let on = json!({ "mdc_keys": true });
    assert_eq!(
        compared(&on, both),
        [json!("<WARN> text [mdc kc.clientId,kc.realmName]")]
    );
    assert_ne!(compared(&on, both), compared(&on, one));
    assert_eq!(compared(&json!({}), both), compared(&json!({}), one));
}

/// A syslog record as compared: the normalised header (the log-semantics rule's syslog exception, read by the new test framework's
/// `SysLog.parse`: PRI, version, app name, the MSGID that `EventParser` and `AdminEventsParser` match against
/// `org.keycloak.events`, and the ` - \u{feff}` separator), then the payload's lines as [`compared_lines`]. The
/// MSGID is kept only when it is `org.keycloak.events`, the one value those parsers read; any other becomes
/// `{{category}}`. An `org.keycloak.events` record also goes through [`event_parser_reading`]: when what the parsers
/// read is not the record's event text, a `{{EventParser reads: ...}}` line follows. `None` for a library record on
/// the oracle's side.
fn compared_syslog(record: &str, formats: &LogFormats, side: Side) -> Option<String> {
    let rfc5424 = Regex::new(
        r"(?s)^((?:\{\{octets\}\} )?<\d+>1 \{\{timestamp\}\} \{\{hostname\}\} \S+ \{\{pid\}\} )(\S+)( \S+ \x{feff}?)(.*)$",
    )
    .unwrap();
    let rfc3164 = Regex::new(
        r"(?s)^((?:\{\{octets\}\} )?<\d+>\{\{timestamp\}\} \{\{hostname\}\} [^\[\s]+\[\{\{pid\}\}\]: )(.*)$",
    )
    .unwrap();
    let (header, payload, event) = if let Some(c) = rfc5424.captures(record) {
        let event = &c[2] == "org.keycloak.events";
        let msgid = if event {
            "org.keycloak.events"
        } else {
            "{{category}}"
        };
        (format!("{}{msgid}{}", &c[1], &c[3]), c[4].to_owned(), event)
    } else if let Some(c) = rfc3164.captures(record) {
        (c[1].to_owned(), c[2].to_owned(), false)
    } else {
        return Some(record.to_owned());
    };
    // The line end the record closes with stays: whether it has one tells a cut record from a whole one.
    let body = payload.trim_end_matches(['\n', '\r']);
    let end = &payload[body.len()..];
    let lines: Vec<Value> = body.split('\n').map(|l| json!(l)).collect();
    if formats
        .record(lines[0].as_str().unwrap())
        .is_some_and(|r| not_compared(&r, &whole_text(&r, &lines[1..], formats), side))
    {
        return None;
    }
    let mut compared: Vec<String> = compared_lines(&lines, formats, side)
        .iter()
        .map(|v| v.as_str().unwrap_or_default().to_owned())
        .collect();
    if event {
        let first = formats.record(lines[0].as_str().unwrap());
        let text = first.map(|r| {
            let mut text = vec![r.text];
            text.extend(body.split('\n').skip(1).map(str::to_owned));
            text.join("\n")
        });
        let is_event = |t: &str| t.starts_with("type=") || t.starts_with("operationType=");
        let expected = text
            .as_deref()
            .map(|t| t.trim_matches(|c: char| c <= ' '))
            .filter(|t| is_event(t));
        let reading = event_parser_reading(&payload);
        if reading != expected {
            compared.push(format!(
                "{{{{EventParser reads: {}}}}}",
                reading.unwrap_or("nothing")
            ));
        }
    }
    Some(format!("{header}{}{end}", compared.join("\n")))
}

/// The event text the new test framework's `EventParser` / `AdminEventsParser` read off a syslog record's message
/// (after the ` - \u{feff}` separator): everything after its first `)`, trimmed
/// (`message.substring(message.indexOf(')') + 1).trim()`), when it starts with `type=` or `operationType=`;
/// `None` when both parsers return `null` (`test-framework/core/src/main/java/org/keycloak/testframework/events/
/// EventParser.java:19-23`, `AdminEventsParser.java:20-24`). The rest of the envelope is not read.
fn event_parser_reading(message: &str) -> Option<&str> {
    let message = message.strip_prefix('\u{feff}').unwrap_or(message);
    let text = message[message.find(')').map_or(0, |i| i + 1)..].trim_matches(|c: char| c <= ' ');
    (text.starts_with("type=") || text.starts_with("operationType=")).then_some(text)
}

/// The wrapper lines Quarkus prints above a synthetic bean's root cause (`Error creating synthetic bean [<id>]: ...`,
/// and `Unable to find datasource '<default>' for persistence unit ...: Error creating synthetic bean ...` when
/// Hibernate's startup thread, not `main`, creates the bean first). How many layers print is a thread race: the same
/// failing form printed 5 `ERROR:` lines in one oracle run and 7 in the next. Each such line is reduced
/// to the cause after its innermost `Error creating synthetic bean [<id>]: ` and a run of equal reductions becomes
/// one line, so the cause stays exact and the layer count is not compared; every other line is left as printed.
fn collapse_bean_wrappers(lines: &[Value]) -> Vec<Value> {
    let bean = Regex::new(r"Error creating synthetic bean \[[^\]]*\]: ").unwrap();
    let datasource = "ERROR: Unable to find datasource '<default>' for persistence unit ";
    let mut out: Vec<Value> = Vec::new();
    for line in lines {
        let reduced = line.as_str().and_then(|l| {
            let wrapper = l.starts_with("ERROR: Error creating synthetic bean [")
                || (l.starts_with(datasource) && bean.is_match(l));
            let cause = bean.find_iter(l).last()?;
            wrapper.then(|| format!("ERROR: <synthetic bean failed>: {}", &l[cause.end()..]))
        });
        match reduced {
            Some(r) if out.last().and_then(Value::as_str) == Some(r.as_str()) => {}
            Some(r) => out.push(Value::String(r)),
            None => out.push(line.clone()),
        }
    }
    out
}

/// One invocation's result as compared: stdout, stderr and every file read through [`compared_lines`], syslog
/// records through [`compared_syslog`] (without their trailing line end where `log-syslog-max-length` is set);
/// exit code and HTTP steps as they are. The scenario's `conf/quarkus.properties` handlers count among the formats
/// ([`LogFormats::with_handler_literals`]).
fn compared_result(result: &Value, scenario: &Value, invocation: &Value, side: Side) -> Value {
    let formats = LogFormats::of(invocation).with_handler_literals(scenario);
    let mut result = result.clone();
    let lines = |v: &Value| match v.as_array() {
        Some(a) => Value::Array(compared_lines(a, &formats, side)),
        None => v.clone(),
    };
    for field in ["stdout", "stderr"] {
        if !result[field].is_null() {
            result[field] = lines(&result[field]);
        }
    }
    if let Some(stderr) = result["stderr"].as_array_mut() {
        *stderr = collapse_bean_wrappers(stderr);
    }
    let json = strings(&invocation["read_json"]);
    if let Some(files) = result.get_mut("read_files").and_then(Value::as_object_mut) {
        for (path, content) in files.iter_mut() {
            // A JSON file is compared as a document ([`compared_json`]), not as log lines.
            if !json.contains(path) {
                *content = lines(content);
            }
        }
    }
    // Where `log-syslog-max-length` cuts records, whether one was cut (it lacks its trailing line end) depends on the
    // envelope's length, so it is not compared; that every record fits is ([`max_length_overruns`]).
    let cut = syslog_max_length(invocation).is_some();
    if let Some(records) = result.get_mut("syslog").and_then(Value::as_array_mut) {
        *records = records
            .iter()
            .filter_map(|r| match r.as_str() {
                Some(r) => compared_syslog(r, &formats, side).map(|c| match cut {
                    true => Value::String(c.trim_end_matches(['\n', '\r']).to_owned()),
                    false => Value::String(c),
                }),
                None => Some(r.clone()),
            })
            .collect();
    }
    result
}

/// A JSON document as written (`read_json`): strings, numbers and literals keep their lexemes, and a scenario mask
/// may stand for a value or, with no `:` after it, for a whole member (`<masked>`).
#[derive(Debug)]
enum Written {
    Object(Vec<(String, Option<Written>)>),
    Array(Vec<Written>),
    Scalar(String),
}

impl Written {
    /// Parses `text` with any JSON whitespace between tokens; `None` unless the whole text is one document.
    fn parse(text: &str) -> Option<Written> {
        struct Parser<'a> {
            s: &'a str,
            i: usize,
        }
        impl Parser<'_> {
            fn peek(&mut self) -> Option<u8> {
                let b = self.s.as_bytes();
                while b
                    .get(self.i)
                    .is_some_and(|c| matches!(c, b' ' | b'\n' | b'\r' | b'\t'))
                {
                    self.i += 1;
                }
                b.get(self.i).copied()
            }
            fn value(&mut self) -> Option<Written> {
                match self.peek()? {
                    b'{' => {
                        self.i += 1;
                        let mut members = Vec::new();
                        if self.peek()? == b'}' {
                            self.i += 1;
                            return Some(Written::Object(members));
                        }
                        loop {
                            let key = self.scalar()?;
                            if self.peek()? == b':' {
                                // Only a string names a member; a bare token is a masked member.
                                key.starts_with('"').then_some(())?;
                                self.i += 1;
                                members.push((key, Some(self.value()?)));
                            } else {
                                (!key.starts_with('"')).then_some(())?;
                                members.push((key, None));
                            }
                            match self.peek()? {
                                b',' => self.i += 1,
                                b'}' => {
                                    self.i += 1;
                                    return Some(Written::Object(members));
                                }
                                _ => return None,
                            }
                        }
                    }
                    b'[' => {
                        self.i += 1;
                        let mut items = Vec::new();
                        if self.peek()? == b']' {
                            self.i += 1;
                            return Some(Written::Array(items));
                        }
                        loop {
                            items.push(self.value()?);
                            match self.peek()? {
                                b',' => self.i += 1,
                                b']' => {
                                    self.i += 1;
                                    return Some(Written::Array(items));
                                }
                                _ => return None,
                            }
                        }
                    }
                    _ => self.scalar().map(Written::Scalar),
                }
            }
            /// A string lexeme with its quotes and escapes, or a number, literal or mask token.
            fn scalar(&mut self) -> Option<String> {
                let first = self.peek()?;
                let b = self.s.as_bytes();
                let start = self.i;
                if first == b'"' {
                    self.i += 1;
                    let mut escaped = false;
                    loop {
                        let c = *b.get(self.i)?;
                        self.i += 1;
                        match (escaped, c) {
                            (true, _) => escaped = false,
                            (false, b'\\') => escaped = true,
                            (false, b'"') => break,
                            _ => {}
                        }
                    }
                } else {
                    while b.get(self.i).is_some_and(|c| {
                        !matches!(c, b',' | b':' | b'{' | b'}' | b'[' | b']' | b'"')
                            && !c.is_ascii_whitespace()
                    }) {
                        self.i += 1;
                    }
                }
                (self.i > start).then(|| self.s[start..self.i].to_owned())
            }
        }
        let mut p = Parser { s: text, i: 0 };
        let doc = p.value()?;
        (p.peek().is_none()).then_some(doc)
    }

    /// Jackson's `DefaultPrettyPrinter` print, as `JsonSerialization.prettyMapper` (`INDENT_OUTPUT`,
    /// `core/src/main/java/org/keycloak/util/JsonSerialization.java:50`) writes an export file: members on lines of
    /// their own indented by two spaces per level as `"key" : value`, array elements inline as `[ a, b ]`, empty
    /// containers as `{ }` and `[ ]`, no final line end.
    fn jackson(&self, indent: usize, out: &mut String) {
        match self {
            Written::Object(members) if members.is_empty() => out.push_str("{ }"),
            Written::Object(members) => {
                out.push('{');
                for (i, (key, value)) in members.iter().enumerate() {
                    out.push_str(if i == 0 { "\n" } else { ",\n" });
                    out.push_str(&" ".repeat(indent + 2));
                    out.push_str(key);
                    if let Some(value) = value {
                        out.push_str(" : ");
                        value.jackson(indent + 2, out);
                    }
                }
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                out.push('}');
            }
            Written::Array(items) if items.is_empty() => out.push_str("[ ]"),
            Written::Array(items) => {
                out.push_str("[ ");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.jackson(indent, out);
                }
                out.push_str(" ]");
            }
            Written::Scalar(s) => out.push_str(s),
        }
    }

    /// The compact form (no whitespace outside strings) that `common::canonical` reads.
    fn compact(&self, out: &mut String) {
        match self {
            Written::Object(members) => {
                out.push('{');
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(key);
                    if let Some(value) = value {
                        out.push(':');
                        value.compact(out);
                    }
                }
                out.push('}');
            }
            Written::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.compact(out);
                }
                out.push(']');
            }
            Written::Scalar(s) => out.push_str(s),
        }
    }
}

/// The text of a file's normalised lines (`read_json` keeps a final line end as a last empty line).
fn file_text(lines: &[Value]) -> String {
    lines
        .iter()
        .map(|l| l.as_str().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Why a `read_json` file's text is not the Jackson `DefaultPrettyPrinter` print of its own content
/// ([`Written::jackson`]), naming the first line that differs; `None` when it is. Whitespace is contract.
fn json_layout_failure(lines: &[Value]) -> Option<String> {
    let text = file_text(lines);
    let Some(doc) = Written::parse(&text) else {
        return Some("is not one JSON document".to_owned());
    };
    let mut printed = String::new();
    doc.jackson(0, &mut printed);
    if printed == text {
        return None;
    }
    let (ours, jackson): (Vec<&str>, Vec<&str>) =
        (text.split('\n').collect(), printed.split('\n').collect());
    let n = (0..ours.len().max(jackson.len()))
        .find(|&n| ours.get(n) != jackson.get(n))
        .unwrap_or(0);
    Some(format!(
        "is not in Jackson DefaultPrettyPrinter layout at line {}: {:?}, Jackson writes {:?}",
        n + 1,
        ours.get(n).copied().unwrap_or("<end of file>"),
        jackson.get(n).copied().unwrap_or("<end of file>")
    ))
}

/// Each `read_json` file of `result` that exists and is not in Jackson layout, as `<path> <why>`.
fn json_layout_failures(result: &Value, invocation: &Value) -> Vec<String> {
    strings(&invocation["read_json"])
        .into_iter()
        .filter_map(|path| {
            let lines = result["read_files"][&path].as_array()?;
            json_layout_failure(lines).map(|why| format!("read_json {path} {why}"))
        })
        .collect()
}

/// A `read_json` file's content in canonical form for scenario `context` (`common::canonical::text_in`: member order
/// and the declared sets' element order are not compared), printed back in Jackson layout so a difference
/// names its line. In the export scenarios ([`common::canonical::EXPORT_CONTEXTS`]) a root array is a singleFile
/// export's list of realms, each canonicalised as a realm document; the realms' order stays compared. A text that is
/// not one document stays as it is ([`json_layout_failure`] reports it).
fn canonical_json(lines: &[Value], context: &str) -> Vec<Value> {
    let text = file_text(lines);
    let Some(doc) = Written::parse(&text) else {
        return lines.to_vec();
    };
    let canonical = match &doc {
        Written::Array(realms) if common::canonical::EXPORT_CONTEXTS.contains(&context) => {
            let each: Vec<String> = realms
                .iter()
                .map(|r| {
                    let mut c = String::new();
                    r.compact(&mut c);
                    common::canonical::text_in(&c, context)
                })
                .collect();
            format!("[{}]", each.join(","))
        }
        _ => {
            let mut c = String::new();
            doc.compact(&mut c);
            common::canonical::text_in(&c, context)
        }
    };
    let mut printed = String::new();
    Written::parse(&canonical)
        .expect("the canonical form of a document is one")
        .jackson(0, &mut printed);
    printed.split('\n').map(|l| json!(l)).collect()
}

/// Replaces each `read_json` file of a [`compared_result`] by its [`canonical_json`] form.
fn compared_json(result: &mut Value, invocation: &Value, context: &str) {
    // With `"canonical_bodies": true` on the invocation, a step's JSON answer body is compared under the scenario's set
    // rules too (a body that is not a document stays as is).
    if invocation["canonical_bodies"].as_bool() == Some(true)
        && let Some(steps) = result.get_mut("steps").and_then(Value::as_array_mut)
    {
        for step in steps {
            if let Some(body) = step.get_mut("body")
                && let Some(text) = body.as_str()
                && text.starts_with(['{', '['])
            {
                *body = Value::String(common::canonical::text_in(text, context));
            }
        }
    }
    let json = strings(&invocation["read_json"]);
    if let Some(files) = result.get_mut("read_files").and_then(Value::as_object_mut) {
        for (path, content) in files.iter_mut() {
            if let (true, Some(lines)) = (json.contains(path), content.as_array()) {
                *content = Value::Array(canonical_json(lines, context));
            }
        }
    }
}

fn lines_of(lines: &[&str]) -> Vec<Value> {
    lines.iter().map(|l| json!(l)).collect()
}

fn compared_of(lines: &[&str], invocation: &Value, side: Side) -> Vec<String> {
    compared_lines(&lines_of(lines), &LogFormats::of(invocation), side)
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn default_pattern_records_compare_by_level_and_text() {
    let lines = [
        "Updating the configuration and installing your custom providers, if any. Please wait.",
        "{{timestamp}} INFO  [io.quarkus.deployment.QuarkusAugmentor] (main) Quarkus augmentation completed in {{millis}}ms",
        "Running the server in development mode. DO NOT use this configuration in production.",
        "{{timestamp}} INFO  [io.quarkus.deployment.steps.X] (main) build step chatter",
        "{{timestamp}} {kc.realmName=master} WARN  [org.keycloak.services] (main) KC-SERVICES0110: Environment variable 'KEYCLOAK_ADMIN' is deprecated",
        "{{timestamp}} traceId=, parentId=, spanId=, sampled= INFO  [io.quarkus] (main) Profile dev activated. ",
        "{{timestamp}} traceId=, parentId=, spanId=, sampled= WARNING [io.quarkus.opentelemetry.runtime.exporter.otlp.sender.VertxGrpcSender] (vert.x-eventloop-thread-1) Failed to export TraceRequestMarshaler.",
        "{{timestamp}} FINE  [io.opentelemetry.sdk.trace.export.BatchSpanProcessor] (BatchSpanProcessor_WorkerThread-1) Exporter failed",
        "{{timestamp}} WARN  [org.hibernate.orm.jdbc.error] (executor-thread-1) HHH000247: ErrorCode: 23505",
        "insert into CLIENT (ID) values (?) [23505-230]",
        "{{timestamp}} ERROR [org.keycloak.services.error.KeycloakErrorHandler] (executor-thread-1) Uncaught server error: java.lang.IllegalStateException: outer",
        "\tat a.B.c(B.java:1)",
        "\tSuppressed: java.lang.RuntimeException: s",
        "\t\tat a.B.d(B.java:2)",
        "\t\t... 3 more",
        "Caused by: java.lang.NullPointerException: inner",
        "\t... 7 more",
        "",
        "",
        "{{timestamp}} INFO  [io.quarkus] ({{shutdown-thread}}) Keycloak stopped in {{seconds}}s",
        "\tat-not-a-frame",
    ];
    let invocation = json!({ "args": ["start-dev"] });
    let expected_oracle = [
        "Updating the configuration and installing your custom providers, if any. Please wait.",
        "<INFO> Quarkus augmentation completed in {{millis}}ms",
        "Running the server in development mode. DO NOT use this configuration in production.",
        "<WARN> KC-SERVICES0110: Environment variable 'KEYCLOAK_ADMIN' is deprecated",
        "<INFO> Profile dev activated. ",
        "<ERROR> Uncaught server error: java.lang.IllegalStateException: outer",
        "\tSuppressed: java.lang.RuntimeException: s",
        "Caused by: java.lang.NullPointerException: inner",
        "",
        "<INFO> Keycloak stopped in {{seconds}}s",
        "\tat-not-a-frame",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        expected_oracle
    );
    // A library record keyclaw prints stays a difference.
    let rs = compared_of(&lines, &invocation, Side::KeycloakRs);
    assert!(rs.contains(&"<WARN> HHH000247: ErrorCode: 23505".to_owned()));
    assert!(rs.contains(&"<INFO> build step chatter".to_owned()));
    assert!(rs.contains(&"<FINE> Exporter failed".to_owned()));
}

/// The JBoss DelayedHandler dump the oracle writes to stderr when it fails before logging is configured
/// (config-keystore probes), as a golden holds it.
const DELAYED_HANDLER_DUMP: &[&str] = &[
    "The DelayedHandler was closed before any children handlers were configured. Messages will be written to stderr.",
    "{{timestamp}} DEBUG [org.jboss.logging] (main) Logging Provider: org.jboss.logging.JBossLogManagerProvider",
    "",
    "{{timestamp}} DEBUG [org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers] (main) No datasource option found for 'db-postgres-target-server-type'",
    "",
    "{{timestamp}} DEBUG [org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers] (main) No datasource option found for 'db-url-path'",
    "",
    "{{timestamp}} DEBUG [io.smallrye.config] (main) SRCFG01006: Loaded ConfigSource io.smallrye.config.ConfigSourceContext$ConfigSourceContextConfigSource with ordinal 2147483647",
    "",
    "{{timestamp}} DEBUG [io.smallrye.config] (main) SRCFG01006: Loaded ConfigSource DefaultValuesConfigSource with ordinal -2147483648",
    "",
];

#[test]
fn a_crash_before_logging_compares_its_exception_not_the_delayed_handler_dump() {
    let invocation = json!({ "args": ["start", "--config-keystore=/opt/keycloak/conf/keystore", "--db=dev-file"] });
    // `testMissingSmallRyeKeyStorePasswordProperty` and `testInvalidSmallRyeKeyStorePathProperty`
    // (`dist_config_keystore_errors`), then the wrong store password (`config_keystore_wrong_password`), each with
    // what keyclaw prints (`src/config/keystore.rs`): the exception lines without stack frames.
    let cases: [(&[&str], &[&str]); 3] = [
        (
            &[
                "Exception in thread \"main\" io.smallrye.config.ConfigValidationException: Configuration validation failed:",
                "\tjava.lang.IllegalArgumentException: config-keystore-password must be specified",
                "\tat io.smallrye.config.SmallRyeConfig.buildMappings(SmallRyeConfig.java:136)",
                "\tat io.quarkus.bootstrap.runner.QuarkusEntryPoint.main(QuarkusEntryPoint.java:37)",
            ],
            &[
                "Exception in thread \"main\" io.smallrye.config.ConfigValidationException: Configuration validation failed:",
                "\tjava.lang.IllegalArgumentException: config-keystore-password must be specified",
            ],
        ),
        (
            &[
                "Exception in thread \"main\" io.smallrye.config.ConfigValidationException: Configuration validation failed:",
                "\tjava.lang.IllegalArgumentException: config-keystore path does not exist: /invalid/path",
                "\tat io.smallrye.config.SmallRyeConfig.buildMappings(SmallRyeConfig.java:136)",
                "\tat io.quarkus.bootstrap.runner.QuarkusEntryPoint.main(QuarkusEntryPoint.java:37)",
            ],
            &[
                "Exception in thread \"main\" io.smallrye.config.ConfigValidationException: Configuration validation failed:",
                "\tjava.lang.IllegalArgumentException: config-keystore path does not exist: /invalid/path",
            ],
        ),
        (
            &[
                "Exception in thread \"main\" java.lang.IllegalArgumentException: SRCFG00035: Failed to load resource file:/opt/keycloak/conf/keystore",
                "\tat io.smallrye.config.AbstractLocationConfigSourceLoader.loadConfigSource(AbstractLocationConfigSourceLoader.java:270)",
                "Caused by: java.io.IOException: Integrity check failed: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
                "\tat java.base/sun.security.pkcs12.PKCS12KeyStore.engineLoad(PKCS12KeyStore.java:2158)",
                "\t... 36 more",
                "Caused by: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
                "\t... 41 more",
            ],
            &[
                "Exception in thread \"main\" java.lang.IllegalArgumentException: SRCFG00035: Failed to load resource file:/opt/keycloak/conf/keystore",
                "Caused by: java.io.IOException: Integrity check failed: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
                "Caused by: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
            ],
        ),
    ];
    for (crash, rs) in cases {
        let oracle: Vec<&str> = DELAYED_HANDLER_DUMP.iter().chain(crash).copied().collect();
        assert_eq!(compared_of(&oracle, &invocation, Side::Oracle), rs);
        assert_eq!(compared_of(rs, &invocation, Side::KeycloakRs), rs);
    }
    // The dump is the oracle's envelope only: keyclaw printing it stays a difference.
    let rs = compared_of(DELAYED_HANDLER_DUMP, &invocation, Side::KeycloakRs);
    assert_eq!(rs[0], DELAYED_HANDLER_DUMP[0]);
    assert!(rs.contains(&"<DEBUG> No datasource option found for 'db-url-path'".to_owned()));
}

#[test]
fn a_delayed_handler_dump_keeps_records_of_info_and_above() {
    let invocation = json!({ "args": ["start"] });
    let lines = [
        DELAYED_HANDLER_DUMP[0],
        DELAYED_HANDLER_DUMP[1],
        "",
        "{{timestamp}} WARN  [org.keycloak.quarkus.runtime.configuration.mappers.PropertyMappers] (main) A warning queued before logging",
        "",
        "{{timestamp}} DEBUG [org.keycloak.x] (main) A debug record",
        "with a continuation line",
        "",
        "Exception in thread \"main\" java.lang.IllegalStateException: boom",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "<WARN> A warning queued before logging",
            "Exception in thread \"main\" java.lang.IllegalStateException: boom",
        ]
    );
}

#[test]
fn an_uncaught_exception_line_ends_a_dropped_record() {
    // Outside a dump too: a dropped library record's continuation lines stop at the JVM's uncaught-exception line.
    let invocation = json!({ "args": ["start"] });
    let lines = [
        "{{timestamp}} INFO  [io.smallrye.config] (main) SRCFG01006: Loaded ConfigSource X",
        "a continuation line",
        "Exception in thread \"main\" java.lang.IllegalStateException: boom",
        "Caused by: java.lang.RuntimeException: cause",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "Exception in thread \"main\" java.lang.IllegalStateException: boom",
            "Caused by: java.lang.RuntimeException: cause",
        ]
    );
    // A compared record's continuation lines stop there as well (the `whole_text` a kept record is matched on).
    let lines = [
        "{{timestamp}} ERROR [org.keycloak.x] (main) An error",
        "Exception in thread \"main\" java.lang.IllegalStateException: boom",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "<ERROR> An error",
            "Exception in thread \"main\" java.lang.IllegalStateException: boom",
        ]
    );
}

/// The oracle's stderr when SmallRye's runtime config validation fails after the dev-file datasource is up, before
/// JBoss logging is configured (`startup_validation_reload_period`): Hibernate logs through
/// `java.util.logging`'s default `SimpleFormatter`, a header line (date, time, source), a `<LEVEL>: <text>` line and the
/// message's own continuation lines.
const JUL_SIMPLE_FORMATTER_STDERR: &[&str] = &[
    "Nov 13, 2026 4:52:57 AM org.hibernate.Version",
    "INFO: HHH000412: Hibernate ORM core version 7.1.14.Final",
    "Nov 13, 2026 4:52:57 AM org.hibernate.orm.deprecation",
    "WARN: HHH90000025: H2Dialect does not need to be specified explicitly using 'hibernate.dialect' (remove the property setting and it will be selected by default)",
    "Nov 13, 2026 4:52:57 AM org.hibernate.orm.connections.pooling",
    "INFO: HHH10001005: Database info:",
    "\tDatabase JDBC URL [undefined/unknown]",
    "\tDatabase driver: undefined/unknown",
    "\tDatabase dialect: H2Dialect",
    "\tDatabase version: 2.3.230",
    "\tDefault catalog/schema: unknown/unknown",
    "\tAutocommit mode: undefined/unknown",
    "\tIsolation level: <unknown>",
    "\tJDBC fetch size: undefined/unknown",
    "\tPool: undefined/unknown",
    "\tMinimum pool size: undefined/unknown",
    "\tMaximum pool size: undefined/unknown",
    "ERROR: Failed to start server in (development) mode",
    "ERROR: Configuration validation failed:",
    "\tjava.lang.IllegalArgumentException: SRCFG00039: The config property <masked>.certificate.reload-period with the config value \"wrong\" threw an Exception whilst being converted java.time.format.DateTimeParseException: Text cannot be parsed to a Duration",
    "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.",
];

#[test]
fn jul_simple_formatter_library_records_are_dropped_from_the_oracle() {
    let invocation = json!({ "args": ["start-dev", "--https-certificates-reload-period=wrong"] });
    let cli = &JUL_SIMPLE_FORMATTER_STDERR[17..];
    assert_eq!(
        compared_of(JUL_SIMPLE_FORMATTER_STDERR, &invocation, Side::Oracle),
        cli
    );
    // The header may name the source method too (`SimpleFormatter`'s `%2$s` is `<class> <method>` when the caller
    // is known); a JUL record of a category that is not a library's stays, as a record by level and text, with its
    // continuation lines.
    let lines = [
        "Nov 13, 2026 12:05:09 PM org.hibernate.Version logVersion",
        "INFO: HHH000412: Hibernate ORM core version 7.1.14.Final",
        "Nov 13, 2026 12:05:09 PM org.keycloak.x.Y run",
        "SEVERE: something Keycloak said",
        "\tin two lines",
        "ERROR: Failed to start server in (development) mode",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "<SEVERE> something Keycloak said",
            "\tin two lines",
            "ERROR: Failed to start server in (development) mode",
        ]
    );
    // keyclaw's side drops nothing: a library record keyclaw printed would stay a difference.
    let rs = compared_of(&lines, &invocation, Side::KeycloakRs);
    assert!(rs.contains(&"<INFO> HHH000412: Hibernate ORM core version 7.1.14.Final".to_owned()));
    // A header without its `<LEVEL>: ` line is no record: both lines are compared as they are.
    let lines = [
        "Nov 13, 2026 4:52:57 AM org.hibernate.Version",
        "Running the server in development mode. DO NOT use this configuration in production.",
    ];
    assert_eq!(compared_of(&lines, &invocation, Side::Oracle), lines);
}

#[test]
fn quarkus_hibernate_records_are_library_records() {
    // `dist_logging_files` invocation 1: oracle-only, load-dependent (item dist-record).
    let invocation = json!({ "args": ["start-dev"] });
    let lines = [
        "{{timestamp}} WARN  [io.quarkus.hibernate.orm.runtime.service.QuarkusRuntimeInitDialectFactory] (JPA Startup Thread) Persistence unit keycloak-default: Could not retrieve the database version to check it is at least 2.3.230",
        "{{timestamp}} INFO  [io.quarkus] (main) Profile dev activated. ",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        ["<INFO> Profile dev activated. "]
    );
    assert_eq!(compared_of(&lines, &invocation, Side::KeycloakRs).len(), 2);
}

#[test]
fn custom_pattern_records_compare_by_level_and_text() {
    let invocation = json!({ "args": ["start-dev", "--log-console-format=%-6p|%c|%t|%s%n"] });
    assert_eq!(
        compared_of(
            &[
                "Running the server in development mode. DO NOT use this configuration in production.",
                "INFO  |io.quarkus|main|Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {{seconds}}s. Listening on: http://0.0.0.0:8080",
                "WARN  |org.hibernate.orm|main|HHH1",
                "ERROR |org.keycloak.services|Shutdown thread|KC-SERVICES0001: x|y",
            ],
            &invocation,
            Side::Oracle,
        ),
        [
            "Running the server in development mode. DO NOT use this configuration in production.",
            "<INFO> Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {{seconds}}s. Listening on: http://0.0.0.0:8080",
            "<ERROR> KC-SERVICES0001: x|y",
        ]
    );
    let file = json!({ "env": { "KC_LOG_FILE_FORMAT": "%-6p|%c|(%t) %s%n" } });
    assert_eq!(
        compared_of(
            &["INFO  |io.quarkus|(main) Profile dev activated. "],
            &file,
            Side::Oracle
        ),
        ["<INFO> Profile dev activated. "]
    );
    // A pattern without a level or a message cannot tell records from CLI lines; it is not used.
    assert!(pattern_regex("%s%n").is_none());
    assert!(pattern_regex("%d %c %s%n").is_none());
    assert_eq!(
        pattern_regex("%d{HH:mm} %5p %%[%c{1.}] %X{a} %s%e%n")
            .unwrap()
            .as_str(),
        r"^.*?  *(?P<level>TRACE|DEBUG|INFO|WARNING|WARN|ERROR|FATAL|SEVERE|CONFIG|FINEST|FINER|FINE) %\[(?P<category>\S*?) *\] .*? (?P<text>.*)$"
    );
}

#[test]
fn quoted_custom_patterns_open_the_next_line_with_their_tail() {
    let invocation = json!({ "args": ["start-dev", "--log-console-format=\"%d{yyyy-MM-dd HH:mm:ss,SSS} %-5p [%c{1.}] %s%e%n\""] });
    let lines = [
        "\"{{timestamp}} INFO  [i.quarkus] Keycloak stopped in {{seconds}}s",
        "\"\"{{timestamp}} WARNING [o.k.services] KC-SERVICES0110: x",
        "\"",
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::KeycloakRs),
        [
            "<INFO> Keycloak stopped in {{seconds}}s",
            "<WARNING> KC-SERVICES0110: x",
            "\""
        ]
    );
}

#[test]
fn json_records_compare_by_level_and_text_masked_or_not() {
    let invocation = json!({ "args": ["start-dev", "--log-console-output=json"] });
    let lines = [
        r#"{<masked>,<masked>,"loggerClassName":"org.jboss.logging.Logger","loggerName":"io.quarkus","level":"INFO","message":"Keycloak stopped in {{seconds}}s","mdc":{},"ndc":""}"#,
        r#"{"timestamp":"2026-10-11T10:00:00.1+02:00","loggerName":"org.keycloak.services","level":"WARN","message":"KC-SERVICES0110: \"quoted\" \\ x","exception":{"message":"later"}}"#,
        r#"{"loggerName":"org.hibernate.orm.jdbc.bind","level":"DEBUG","message":"select 1"}"#,
        r#"{"timestamp":"2026-10-11T10:00:00.123456Z","level":"INFO","fields":{"message":"KC-SERVICES0009: Added user"},"target":"keyclaw::bootstrap"}"#,
        r#"{"@timestamp":"2026-10-11T10:00:00.1Z","log.logger":"org.keycloak.services","log.level":"WARN","message":"KC-SERVICES0110: ecs","ecs.version":"1.12.2"}"#,
        r#"{"@timestamp":"2026-10-11T10:00:00.1Z","log.logger":"org.hibernate.orm.jdbc.bind","log.level":"DEBUG","message":"select 1"}"#,
    ];
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "<INFO> Keycloak stopped in {{seconds}}s",
            "<WARN> KC-SERVICES0110: \"quoted\" \\ x",
            "<INFO> KC-SERVICES0009: Added user",
            "<WARN> KC-SERVICES0110: ecs",
        ]
    );
}

#[test]
fn tracing_fmt_records_compare_by_level_and_text() {
    let invocation = json!({ "args": ["start-dev"] });
    assert_eq!(
        compared_of(
            &[
                "2026-10-11T18:08:00.123456Z  INFO keyclaw::server: Keycloak 26.5.3 started in {{seconds}}s. Listening on: http://0.0.0.0:8080",
                "\u{1b}[2m2026-10-11T18:08:00.123456Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m org.keycloak.services: KC-SERVICES0110: x",
                "Running the server in development mode. DO NOT use this configuration in production.",
            ],
            &invocation,
            Side::KeycloakRs,
        ),
        [
            "<INFO> Keycloak 26.5.3 started in {{seconds}}s. Listening on: http://0.0.0.0:8080",
            "<WARN> KC-SERVICES0110: x",
            "Running the server in development mode. DO NOT use this configuration in production.",
        ]
    );
}

#[test]
fn syslog_records_keep_the_header_the_test_framework_reads() {
    let formats = LogFormats::of(&json!({ "args": ["start-dev"] }));
    let event = "{{octets}} <14>1 {{timestamp}} {{hostname}} keycloak {{pid}} org.keycloak.events - \u{feff}{{timestamp}} DEBUG [org.keycloak.events] (executor-thread-1) type=\"LOGIN\", realmId=\"x\"\n";
    assert_eq!(
        compared_syslog(event, &formats, Side::Oracle).unwrap(),
        "{{octets}} <14>1 {{timestamp}} {{hostname}} keycloak {{pid}} org.keycloak.events - \u{feff}<DEBUG> type=\"LOGIN\", realmId=\"x\"\n"
    );
    let other = "<14>1 {{timestamp}} {{hostname}} kcapp {{pid}} io.quarkus - \u{feff}{{timestamp}} INFO  [io.quarkus] (main) Profile dev activated. \n";
    assert_eq!(
        compared_syslog(other, &formats, Side::KeycloakRs).unwrap(),
        "<14>1 {{timestamp}} {{hostname}} kcapp {{pid}} {{category}} - \u{feff}<INFO> Profile dev activated. \n"
    );
    let rfc3164 = "<14>{{timestamp}} {{hostname}} kcapp[{{pid}}]: {{timestamp}} INFO  [io.quarkus] (main) Profile dev activated. \n";
    assert_eq!(
        compared_syslog(rfc3164, &formats, Side::Oracle).unwrap(),
        "<14>{{timestamp}} {{hostname}} kcapp[{{pid}}]: <INFO> Profile dev activated. \n"
    );
    let library = "<12>1 {{timestamp}} {{hostname}} keycloak {{pid}} org.hibernate.orm.jdbc.bind - \u{feff}{{timestamp}} WARN  [org.hibernate.orm.jdbc.bind] (main) x\n";
    assert_eq!(compared_syslog(library, &formats, Side::Oracle), None);
    assert!(compared_syslog(library, &formats, Side::KeycloakRs).is_some());
    // A header of another shape (a mask over it, a cut record) is compared as it is.
    let cut = "<14>{{timestamp}} {{hostname}} keycloak[{{pid}}<masked>";
    assert_eq!(compared_syslog(cut, &formats, Side::Oracle).unwrap(), cut);
}

#[test]
fn event_records_keep_a_close_paren_before_their_text() {
    // the log-semantics rule's syslog exception: `EventParser` / `AdminEventsParser` read an `org.keycloak.events` record's text
    // after the first `)` of its message; whatever else the envelope holds is free.
    let header = "{{octets}} <14>1 {{timestamp}} {{hostname}} keycloak {{pid}} org.keycloak.events - \u{feff}";
    let formats = LogFormats::of(&json!({ "args": ["start-dev"] }));
    let oracle = format!(
        "{header}{{{{timestamp}}}} INFO  [org.keycloak.events] (executor-thread-1) type=\"LOGIN\", realmId=\"x\"\n"
    );
    let compared = compared_syslog(&oracle, &formats, Side::Oracle).unwrap();
    assert_eq!(
        compared,
        format!("{header}<INFO> type=\"LOGIN\", realmId=\"x\"\n")
    );
    // Any `)` ahead of the text serves, whichever conversion prints it; a `)` inside the text after it is read on.
    let level = LogFormats::of(&json!({ "args": ["--log-syslog-format=(%p) %s%n"] }));
    let admin = format!("{header}(INFO) operationType=\"CREATE\", error=\"a)b\"\n");
    assert_eq!(
        compared_syslog(&admin, &level, Side::KeycloakRs).unwrap(),
        format!("{header}<INFO> operationType=\"CREATE\", error=\"a)b\"\n")
    );
    // No `)` at all: the parsers read the whole message, which starts with the level, so nothing.
    let bare = LogFormats::of(&json!({ "args": ["--log-syslog-format=%p %s%n"] }));
    let unread = format!("{header}INFO type=\"LOGIN\", realmId=\"x\"\n");
    assert_eq!(
        compared_syslog(&unread, &bare, Side::KeycloakRs).unwrap(),
        format!(
            "{header}<INFO> type=\"LOGIN\", realmId=\"x\"\n{{{{EventParser reads: nothing}}}}\n"
        )
    );
    // A `)` only after the text: the parsers read nothing, though level and text match.
    let paren = LogFormats::of(&json!({ "args": ["--log-syslog-format=%p %s (%t)%n"] }));
    let moved = format!("{header}INFO type=\"LOGIN\", realmId=\"x\" (executor-thread-1)\n");
    assert_eq!(
        compared_syslog(&moved, &paren, Side::KeycloakRs).unwrap(),
        format!(
            "{header}<INFO> type=\"LOGIN\", realmId=\"x\"\n{{{{EventParser reads: nothing}}}}\n"
        )
    );
    // The first `)` inside the text: the parsers read from past it.
    let inner = format!("{header}INFO type=\"LOGIN\", error=\"a)b\"\n");
    assert_eq!(
        compared_syslog(&inner, &bare, Side::KeycloakRs).unwrap(),
        format!(
            "{header}<INFO> type=\"LOGIN\", error=\"a)b\"\n{{{{EventParser reads: nothing}}}}\n"
        )
    );
    // Not an event line: nothing to read, nothing added.
    let other = format!(
        "{header}{{{{timestamp}}}} WARN  [org.keycloak.events] (main) Failed to store events\n"
    );
    assert_eq!(
        compared_syslog(&other, &formats, Side::KeycloakRs).unwrap(),
        format!("{header}<WARN> Failed to store events\n")
    );
    assert_eq!(
        event_parser_reading("\u{feff}x (t) operationType=\"UPDATE\"\n"),
        Some("operationType=\"UPDATE\"")
    );
}

#[test]
fn max_length_cuts_compare_the_bound_not_the_cut() {
    let invocation = json!({ "args": ["start-dev", "--log-syslog-max-length=120"] });
    assert_eq!(syslog_max_length(&invocation), Some(128));
    assert_eq!(
        syslog_max_length(&json!({ "env": { "KC_LOG_SYSLOG_MAX_LENGTH": "2k" } })),
        Some(2048)
    );
    assert_eq!(syslog_max_length(&json!({ "args": ["start-dev"] })), None);
    let fits = format!("{{{{octets}}}} {}", "x".repeat(128));
    let over = "y".repeat(129);
    assert_eq!(
        max_length_overruns(&[fits, over], &invocation),
        vec!["{{a record longer than log-syslog-max-length}}"]
    );
    // A cut record and a whole one compare alike there; elsewhere the line end stays compared.
    let result = |end: &str| json!({ "syslog": [format!("<14>{{{{timestamp}}}} {{{{hostname}}}} keycloak[{{{{pid}}}}<masked>{end}")] });
    assert_eq!(
        compared_result(&result("\n"), &json!({}), &invocation, Side::Oracle),
        compared_result(&result(""), &json!({}), &invocation, Side::KeycloakRs)
    );
    let plain = json!({ "args": ["start-dev"] });
    assert_ne!(
        compared_result(&result("\n"), &json!({}), &plain, Side::Oracle),
        compared_result(&result(""), &json!({}), &plain, Side::KeycloakRs)
    );
}

#[test]
fn handler_literals_without_a_line_break_are_envelope_before_a_record() {
    // `dist_quarkus_properties_handler`: a `console-2` handler whose format is `Keycloak is the best`.
    let scenario = load(&scenarios_dir().join("dist_quarkus_properties_handler.json"));
    let invocation = &scenario["invocations"][1];
    let warning = "WARNING: With HTTPS not enabled, `proxy-headers` unset, and `hostname-strict=false`, the server is running in an insecure context.";
    let result = |stdout: &[&str]| json!({ "exit": 143, "stderr": [], "stdout": stdout });
    let compared = |stdout: &[&str], side| {
        compared_result(&result(stdout), &scenario, invocation, side)["stdout"].clone()
    };
    // The oracle's lines (golden invocation 1): its first record is a library one, so the text runs into the next.
    let oracle = compared(
        &[
            warning,
            "{{timestamp}} INFO  [org.infinispan.CONTAINER] (main) Virtual threads support enabled",
            "Keycloak is the best{{timestamp}} INFO  [org.hibernate.orm.jdbc.batch] (JPA Startup Thread) HHH100501: Automatic JDBC statement batching enabled (maximum batch size 32)",
            "Keycloak is the best{{timestamp}} INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml",
            "Keycloak is the best{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm",
            "Keycloak is the best{{timestamp}} INFO  [com.arjuna.ats.jbossatx] (Shutdown thread) ARJUNA032014: Stopping transaction recovery manager",
            "Keycloak is the best{{timestamp}} INFO  [io.quarkus] ({{shutdown-thread}}) Keycloak stopped in {{seconds}}s",
            "Keycloak is the best",
        ],
        Side::Oracle,
    );
    let expected = json!([
        warning,
        "<INFO> Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml",
        "<INFO> KC-SERVICES0050: Initializing master realm",
        "<INFO> Keycloak stopped in {{seconds}}s",
        "Keycloak is the best",
    ]);
    assert_eq!(oracle, expected);
    // keyclaw prints no library records, so its first Keycloak record is the one without the text.
    let rs = compared(
        &[
            warning,
            "{{timestamp}} INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml",
            "Keycloak is the best{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm",
            "Keycloak is the best{{timestamp}} INFO  [io.quarkus] ({{shutdown-thread}}) Keycloak stopped in {{seconds}}s",
            "Keycloak is the best",
        ],
        Side::KeycloakRs,
    );
    assert_eq!(rs, expected);
    // A record text, a CLI line the text runs into, a missing lone text, or another literal still differ.
    for (line, other) in [
        (
            4,
            "Keycloak is the best{{timestamp}} INFO  [io.quarkus] ({{shutdown-thread}}) Keycloak stopped",
        ),
        (4, "Keycloak is the bestKeycloak stopped in {{seconds}}s"),
        (5, ""),
        (
            3,
            "Keycloak is worse{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm",
        ),
    ] {
        let mut lines = vec![
            warning,
            "{{timestamp}} INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml",
            "Keycloak is the best{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm",
            "Keycloak is the best{{timestamp}} INFO  [io.quarkus] ({{shutdown-thread}}) Keycloak stopped in {{seconds}}s",
            "Keycloak is the best",
        ];
        if other.is_empty() {
            lines.remove(line - 1);
        } else {
            lines[line - 1] = other;
        }
        assert_ne!(compared(&lines, Side::KeycloakRs), expected, "{other:?}");
    }
    // The build's CLI line the text runs into stays compared whole, and without the handler nothing is stripped.
    let build = [
        "{{timestamp}} INFO  [io.quarkus.deployment.QuarkusAugmentor] (main) Quarkus augmentation completed in {{millis}}ms",
        "Keycloak is the bestServer configuration updated and persisted. Run the following command to review the configuration:",
    ];
    assert_eq!(
        compared(&build, Side::Oracle),
        json!([
            "<INFO> Quarkus augmentation completed in {{millis}}ms",
            "Keycloak is the bestServer configuration updated and persisted. Run the following command to review the configuration:",
        ])
    );
    let ran_into = "Keycloak is the best{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm";
    let plain = compared_result(
        &result(&[ran_into]),
        &json!({}),
        invocation,
        Side::KeycloakRs,
    );
    assert_eq!(plain["stdout"], json!([ran_into]));
    // The golden itself compares so.
    let golden = load(&golden_path("dist_quarkus_properties_handler"));
    for i in [1, 2] {
        let lines = compared_result(
            &golden["results"][i],
            &scenario,
            &scenario["invocations"][i],
            Side::Oracle,
        )["stdout"]
            .clone();
        assert!(
            lines
                .as_array()
                .unwrap()
                .iter()
                .all(|l| !l.as_str().unwrap().contains("{{timestamp}}")),
            "invocation {i}: {lines:#}"
        );
    }
}

/// The oracle's stdout lines of `dist_logging_levels` invocation `i` from its crypto-provider record to the
/// `PlatformProvider` record after it (the provider factories' init), compared on the oracle's side.
fn oracle_factory_init(i: usize) -> Vec<String> {
    let scenario = load(&scenarios_dir().join("dist_logging_levels.json"));
    let mut golden = load(&golden_path("dist_logging_levels"));
    renormalise(&mut golden);
    let stdout = golden["results"][i]["stdout"].as_array().unwrap();
    let text = |l: &Value| l.as_str().unwrap_or_default().to_owned();
    let start = stdout
        .iter()
        .position(|l| text(l).contains("(main) Using the crypto provider: "))
        .unwrap();
    let end = start
        + stdout[start..]
            .iter()
            .position(|l| text(l).contains("(main) PlatformProvider: "))
            .unwrap();
    compared_lines_in(
        &stdout[start..=end],
        &LogFormats::of(&scenario["invocations"][i]),
        Side::Oracle,
        false,
    )
    .iter()
    .map(|v| v.as_str().unwrap().to_owned())
    .collect()
}

#[test]
fn factory_init_records_compare_in_one_factory_order() {
    // The two orders the oracle printed; invocation 0 inits the truststore first and the Liquibase
    // connection provider after the lock and scripting factories, invocation 1 the other way round.
    let (first, second) = (oracle_factory_init(0), oracle_factory_init(1));
    let factories = |lines: &[String]| -> Vec<usize> {
        let mut ranks: Vec<usize> = lines
            .iter()
            .filter_map(|l| factory_init_rank(&json!(l)))
            .collect();
        ranks.dedup();
        ranks
    };
    assert_eq!(first, second);
    assert_eq!(
        factories(&first),
        // The last factory (the `x509cert-lookup` ones) logs at TRACE only.
        (0..FACTORY_INIT_RECORDS.len() - 1).collect::<Vec<_>>()
    );
    assert_eq!(
        first.first().unwrap(),
        "<DEBUG> Using the crypto provider: org.keycloak.crypto.def.DefaultCryptoProvider"
    );
    assert_eq!(
        first.last().unwrap(),
        "<DEBUG> PlatformProvider: org.keycloak.quarkus.runtime.integration.QuarkusPlatform"
    );
    // The run as keyclaw prints it (`src/storage/mod.rs` `factories_init`) is that order less the records it does
    // not port.
    let rs = compared_of(
        &[
            "{{timestamp}} DEBUG [org.keycloak.common.crypto.CryptoIntegration] (main) Using the crypto provider: org.keycloak.crypto.def.DefaultCryptoProvider",
            "{{timestamp}} DEBUG [org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProviderFactory] (main) Liquibase lock provider configured with lockWaitTime: 900 seconds",
            "{{timestamp}} DEBUG [org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider] (main) indexCreationThreshold is 300000",
            "{{timestamp}} DEBUG [org.keycloak.keys.infinispan.InfinispanPublicKeyStorageProviderFactory] (main) minTimeBetweenRequests is 10 maxCacheTime is 86400",
            "{{timestamp}} DEBUG [org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider] (main) dbAlias is dev-file",
            "{{timestamp}} DEBUG [org.keycloak.services.resources.KeycloakApplication] (main) PlatformProvider: org.keycloak.quarkus.runtime.integration.QuarkusPlatform",
        ],
        &json!({}),
        Side::KeycloakRs,
    );
    assert_eq!(
        rs,
        [
            "<DEBUG> Using the crypto provider: org.keycloak.crypto.def.DefaultCryptoProvider",
            "<DEBUG> indexCreationThreshold is 300000",
            "<DEBUG> dbAlias is dev-file",
            "<DEBUG> Liquibase lock provider configured with lockWaitTime: 900 seconds",
            "<DEBUG> minTimeBetweenRequests is 10 maxCacheTime is 86400",
            "<DEBUG> PlatformProvider: org.keycloak.quarkus.runtime.integration.QuarkusPlatform",
        ]
    );
}

#[test]
fn factory_init_order_moves_nothing_but_runs_of_factory_records() {
    let mut lines = lines_of(&[
        "<DEBUG> minTimeBetweenRequests is 10 maxCacheTime is 86400",
        "<DEBUG> dbAlias is dev-file",
        "<DEBUG> indexCreationThreshold is 300000",
        "<INFO> something else",
        "<DEBUG> Enable script engine cache: true",
        "<DEBUG> dbAlias is dev-file",
        "CLI line",
        "<DEBUG> File truststore provider initialized: x",
        "<DEBUG> Trusted root CA found in truststore : alias : b",
        "<DEBUG> Trusted root CA found in truststore : alias : a",
        "<DEBUG> Liquibase lock provider configured with lockWaitTime: 900 seconds",
    ]);
    factory_init_order(&mut lines);
    assert_eq!(
        lines,
        lines_of(&[
            // One factory's own records keep their order, even a wrong one.
            "<DEBUG> dbAlias is dev-file",
            "<DEBUG> indexCreationThreshold is 300000",
            "<DEBUG> minTimeBetweenRequests is 10 maxCacheTime is 86400",
            "<INFO> something else",
            "<DEBUG> dbAlias is dev-file",
            "<DEBUG> Enable script engine cache: true",
            "CLI line",
            "<DEBUG> Liquibase lock provider configured with lockWaitTime: 900 seconds",
            "<DEBUG> File truststore provider initialized: x",
            "<DEBUG> Trusted root CA found in truststore : alias : b",
            "<DEBUG> Trusted root CA found in truststore : alias : a",
        ])
    );
    // A factory record's text at another level, or another record that starts like one, is not one.
    for not_init in [
        "<INFO> minTimeBetweenRequests is 10 maxCacheTime is 86400",
        "<TRACE> Checking isLocal for request",
    ] {
        let mut other = lines_of(&[not_init, "<DEBUG> dbAlias is dev-file"]);
        factory_init_order(&mut other);
        assert_eq!(other[0], json!(not_init));
    }
}

#[test]
fn post_migration_timer_records_compare_in_one_listener_order() {
    let task = |name: &str| format!("<DEBUG> Starting task '{name}' with interval '900000'");
    let datastore = [
        "ClearExpiredEvents",
        "ClearExpiredAdminEvents",
        "ClearExpiredClientInitialAccessTokens",
        "ClearExpiredUserSessions",
    ];
    let ordered = |names: &[&str]| {
        let mut lines: Vec<Value> =
            std::iter::once(json!("<INFO> KC-SERVICES0050: Initializing master realm"))
                .chain(names.iter().map(|n| json!(task(n))))
                .chain([json!("<INFO> Profile prod activated. ")])
                .collect();
        post_migration_order(&mut lines);
        lines
    };
    // The oracle under `start` (`dist_quarkus_properties_conf`) and under `start-dev` (`dist_logging_levels`).
    let mut start = vec!["ClearExpiredRevokedTokens"];
    start.extend(datastore);
    let mut start_dev = datastore.to_vec();
    start_dev.push("ClearExpiredRevokedTokens");
    assert_eq!(ordered(&start), ordered(&start_dev));
    assert_eq!(ordered(&start)[5], json!(task("ClearExpiredRevokedTokens")));
    // One listener's own order is contract, a missing or extra task still shows, and so does another interval.
    let mut swapped = start_dev.clone();
    swapped.swap(0, 1);
    assert_ne!(ordered(&swapped), ordered(&start_dev));
    assert_ne!(ordered(&start_dev[1..]), ordered(&start_dev));
    let mut lines = lines_of(&[
        "<DEBUG> Starting task 'ClearExpiredRevokedTokens' with interval '60000'",
        "<DEBUG> Starting task 'ClearExpiredEvents' with interval '900000'",
    ]);
    post_migration_order(&mut lines);
    assert_eq!(lines[0], json!(task("ClearExpiredEvents")));
    // A record between them ends the run; other tasks and levels are not the listeners' records.
    for not_timer in [
        "<INFO> something else",
        "<DEBUG> Starting task 'PropagateLastSessionRefresh' with interval '60000'",
        "<INFO> Starting task 'ClearExpiredEvents' with interval '900000'",
    ] {
        let mut lines = lines_of(&[
            task("ClearExpiredRevokedTokens").as_str(),
            not_timer,
            task("ClearExpiredEvents").as_str(),
        ]);
        let before = lines.clone();
        post_migration_order(&mut lines);
        assert_eq!(lines, before, "{not_timer}");
    }
    // The goldens themselves: `start` and `start-dev` runs compare alike.
    let conf = load(&golden_path("dist_quarkus_properties_conf"));
    let scenario = load(&scenarios_dir().join("dist_quarkus_properties_conf.json"));
    let timers = |result: &Value, invocation: &Value| -> Vec<Value> {
        compared_result(result, &scenario, invocation, Side::Oracle)["stdout"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| post_migration_rank(l).is_some())
            .cloned()
            .collect()
    };
    let at_start = timers(&conf["results"][1], &scenario["invocations"][1]);
    assert_eq!(at_start, ordered(&start)[1..6].to_vec());
}

#[test]
fn unrecorded_records_are_dropped_from_both_sides() {
    let invocation = json!({ "args": ["start-dev"] });
    let lines = [
        "{{timestamp}} DEBUG [org.keycloak.connections.infinispan.DefaultInfinispanConnectionProviderFactory] (main) Infinispan configuration:",
        "<infinispan><cache-container name=\"keycloak\"/></infinispan>",
        "{{timestamp}} INFO  [org.keycloak.jgroups.certificates.DefaultJGroupsCertificateProviderFactory] (main) Starting JGroups certificate reload manager",
        "{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0009: Added user 'admin' to realm 'master'",
    ];
    for side in [Side::Oracle, Side::KeycloakRs] {
        assert_eq!(
            compared_of(&lines, &invocation, side),
            ["<INFO> KC-SERVICES0009: Added user 'admin' to realm 'master'"]
        );
    }
    for (_, text, _) in UNRECORDED_RECORDS {
        text.map(|t| Regex::new(t).unwrap());
    }
}

/// The Infinispan `Node name` record is compared on both sides with the name masked: one that goes
/// missing differs, the node's name does not, and the records keycloak-rs still does not print stay dropped.
#[test]
fn infinispan_node_name_record_is_compared_with_the_name_masked() {
    let invocation = json!({ "args": ["start-dev"] });
    let node = |name: &str| {
        format!(
            "{{{{timestamp}}}} INFO  [org.keycloak.connections.infinispan.DefaultInfinispanConnectionProviderFactory] (main) Node name: {name}, Site name: null"
        )
    };
    let started = "{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0009: Added user 'admin' to realm 'master'";
    let oracle = [node("node_283800").as_str(), started].map(String::from);
    let oracle: Vec<&str> = oracle.iter().map(String::as_str).collect();
    let expected = compared_of(&oracle, &invocation, Side::Oracle);
    assert_eq!(expected.len(), 2, "the record is compared: {expected:?}");
    // The name differs per run and per side.
    let rs = [node("node_4149").as_str(), started].map(String::from);
    let rs: Vec<&str> = rs.iter().map(String::as_str).collect();
    assert_eq!(compared_of(&rs, &invocation, Side::KeycloakRs), expected);
    let clustered = [node("host-31577").as_str(), started].map(String::from);
    let clustered: Vec<&str> = clustered.iter().map(String::as_str).collect();
    assert_eq!(
        compared_of(&clustered, &invocation, Side::KeycloakRs),
        expected
    );
    // The abbreviated category of a `%c{1.}` file format (`dist_logging_files`) is the same record.
    let short = "{{timestamp}} INFO  [o.k.c.i.DefaultInfinispanConnectionProviderFactory] (main) Node name: node_7, Site name: null";
    assert_eq!(
        compared_of(&[short, started], &invocation, Side::KeycloakRs),
        expected
    );
    // A missing record, or a changed site name, differs.
    assert_ne!(
        compared_of(&[started], &invocation, Side::KeycloakRs),
        expected
    );
    let site = node("node_1").replace("Site name: null", "Site name: dc1");
    assert_ne!(
        compared_of(&[site.as_str(), started], &invocation, Side::KeycloakRs),
        expected
    );
}

#[test]
fn kept_library_records_compare_what_their_test_reads() {
    let lines = [
        "{{timestamp}} INFO  [org.infinispan.CLUSTER] (main) ISPN000078: Starting JGroups channel `ISPN` with stack `jdbc-ping`",
        "{{timestamp}} INFO  [org.infinispan.CLUSTER] (main) ISPN000079: Channel `ISPN` local address is `n-1`, physical addresses are `[172.17.0.5:7800]`",
        "{{timestamp}} INFO  [org.infinispan.CLUSTER] (main) ISPN000094: Received new cluster view",
        "{{timestamp}} DEBUG [org.infinispan.remoting.transport.jgroups.JGroupsTransport] (main) JGroups protocol stack: TCP(bind_addr=1.2.3.4)",
        "  RED(...)",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) ",
        "UPDATE SUMMARY",
        "Run:                          2",
        "{{timestamp}} DEBUG [io.opentelemetry.sdk.autoconfigure.AutoConfiguredOpenTelemetrySdkBuilder] (main) Global OpenTelemetry set to OpenTelemetrySdk{resource=Resource{attributes={host.name=\"h\", service.name=\"keycloak\", some.key1=\"some.val1\"}}}",
        "{{timestamp}} WARN  [io.quarkus.opentelemetry.runtime.exporter.otlp.sender.VertxGrpcSender] (vert.x-eventloop-thread-1) Failed to export LogsRequestMarshaler. The request could not be executed. Full error message: Connection refused",
        "Caused by: io.netty.channel.ConnectException: Connection refused",
        "{{timestamp}} INFO  [io.quarkus.deployment.QuarkusAugmentor] (main) Quarkus augmentation completed in {{millis}}ms",
    ];
    let invocation = json!({ "args": ["start"] });
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            // Liquibase's summary is kept (see `update_summary_compares_under_the_alias_target`); the OpenTelemetry
            // SDK's records are dropped as library records: the log-semantics rule's 2026-10-15 amendment moved their asserts to
            // Rust ports on keyclaw's targets.
            "<DEBUG> ",
            "UPDATE SUMMARY",
            "Run:                          2",
            "<INFO> Quarkus augmentation completed in {{millis}}ms",
        ]
    );
    // A deferred record is dropped from both sides, the rest of its stack with it.
    assert!(
        compared_of(
            &[lines[0], lines[1], lines[3], lines[4]],
            &invocation,
            Side::KeycloakRs
        )
        .is_empty()
    );
}

/// keyclaw's warning for a category of a library it does not have ("Category list") is its own decided
/// record, dropped from keyclaw's side only; the same text on the oracle's side would stay a difference.
#[test]
fn the_ignored_category_warning_is_dropped_from_keyclaws_side_only() {
    let lines = [
        "{{timestamp}} WARN  [org.keycloak.logging] (main) Log category 'liquibase' names a library keyclaw does not have; its level is ignored",
        "{{timestamp}} WARN  [org.keycloak.logging] (main) Log category 'liquibase' is wrong",
    ];
    let invocation = json!({ "args": ["start-dev", "--log-level=liquibase:debug"] });
    assert_eq!(
        compared_of(&lines, &invocation, Side::KeycloakRs),
        ["<WARN> Log category 'liquibase' is wrong"]
    );
    assert_eq!(compared_of(&lines, &invocation, Side::Oracle).len(), 2);
}

#[test]
fn update_summary_compares_under_the_alias_target() {
    let oracle = [
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) UPDATE SUMMARY",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Run:                        179",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Previously run:               0",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Filtered out:                 0",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) -------------------------------",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Total change sets:          179",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Update summary generated",
        "{{timestamp}} DEBUG [liquibase.util.ShowSummaryUtil] (main) Something else",
    ];
    let keyclaw: Vec<String> = oracle
        .iter()
        .map(|l| l.replace(SUMMARY_CATEGORY, SUMMARY_TARGET))
        .collect();
    let keyclaw: Vec<&str> = keyclaw.iter().map(String::as_str).collect();
    let invocation = json!({ "args": ["start-dev"] });
    let seen = compared_of(&oracle, &invocation, Side::Oracle);
    assert_eq!(seen.len(), 7, "{seen:?}");
    // The unlisted record is library chatter and dropped; the seven match keyclaw's, by text, order and level.
    assert_eq!(
        seen,
        compared_of(&keyclaw[..7], &invocation, Side::KeycloakRs)
    );
    let mut changed = keyclaw[..7].to_vec();
    changed[1] =
        "{{timestamp}} DEBUG [keyclaw.storage.migration] (main) Run:                        178";
    assert_ne!(seen, compared_of(&changed, &invocation, Side::KeycloakRs));
}

#[test]
fn kept_library_records_name_their_test_and_deferred_ones_a_divergence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let divergences = std::fs::read_to_string(root.join("docs/divergences.md")).unwrap();
    for kept in KEPT_LIBRARY_RECORDS {
        assert!(is_library(kept.category), "{}", kept.category);
        kept.reads.map(|r| Regex::new(r).unwrap());
        let (path, line) = kept.test.rsplit_once(':').unwrap();
        let source = std::fs::read_to_string(root.join("upstream/keycloak").join(path))
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(
            source.lines().count() >= line.parse::<usize>().unwrap(),
            "{}",
            kept.test
        );
        if let Some(owner) = kept.deferred {
            let code = kept.text.split(':').next().unwrap();
            assert!(
                divergences
                    .lines()
                    .any(|row| row.contains(code) && row.contains(owner)),
                "docs/divergences.md lacks a row for {code} naming {owner}"
            );
        }
    }
}

#[test]
fn unrecorded_records_are_each_a_divergence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let divergences = std::fs::read_to_string(root.join("docs/divergences.md")).unwrap();
    for (category, text, owner) in UNRECORDED_RECORDS {
        let name = category.or(*text).expect("a category or a text");
        assert!(
            divergences
                .lines()
                .any(|row| row.contains(&format!("`{name}`")) && row.contains(owner)),
            "docs/divergences.md lacks a row for `{name}` naming {owner}"
        );
    }
}

const MECHANISM_LINES: [&str; 6] = [
    "{{timestamp}} DEBUG [org.keycloak.quarkus.deployment.KeycloakProcessor] (build-2) SPI vault provider file disabled",
    "{{timestamp}} DEBUG [org.keycloak.services.DefaultKeycloakSessionFactory] (build-7) Set default provider for realm to jpa",
    "{{timestamp}} DEBUG [org.keycloak.scripting.DefaultScriptingProviderFactory] (main) Enable script engine cache: true",
    "{{timestamp}} DEBUG [org.keycloak.truststore.FileTruststoreProviderFactory] (main) Trusted root CA found in truststore : alias : isrgrootx1 | Subject DN : CN=ISRG Root X1",
    "{{timestamp}} INFO  [org.keycloak.services] (main) KC-SERVICES0009: Added user 'admin' to realm 'master'",
    "{{timestamp}} DEBUG [org.keycloak.services.DefaultKeycloakSessionFactory] (Shutdown thread) Closing ProviderFactory: org.keycloak.crypto.RsaKeyProviderFactory",
];

/// The oracle's Java-mechanism records are dropped from its side by shape; a ported `org.keycloak` record (one
/// keycloak-rs prints) is kept, so it still fails the scenario when it goes missing.
#[test]
fn java_mechanism_records_are_dropped_from_the_oracles_side_only() {
    let invocation = json!({ "args": ["start-dev"] });
    let ported = [
        "<DEBUG> Enable script engine cache: true",
        "<INFO> KC-SERVICES0009: Added user 'admin' to realm 'master'",
    ];
    assert_eq!(
        compared_of(&MECHANISM_LINES, &invocation, Side::Oracle),
        ported
    );
    // keycloak-rs's side is never filtered: a Java-mechanism record it printed would be an extra line.
    assert_eq!(
        compared_of(&MECHANISM_LINES, &invocation, Side::KeycloakRs).len(),
        MECHANISM_LINES.len()
    );
    // The ported records, as keycloak-rs prints them, equal the oracle's; one gone from keycloak-rs's side differs.
    let rs = |lines: &[&str]| compared_of(lines, &invocation, Side::KeycloakRs);
    assert_eq!(rs(&[MECHANISM_LINES[2], MECHANISM_LINES[4]]), ported);
    assert_ne!(rs(&[MECHANISM_LINES[4]]), ported);
    // And one gone from the oracle's side, or any other text of a dropped shape's category, is not dropped.
    let oracle = |lines: &[&str]| compared_of(lines, &invocation, Side::Oracle);
    assert_eq!(
        oracle(&[
            "{{timestamp}} DEBUG [org.keycloak.services.DefaultKeycloakSessionFactory] (main) KC-SERVICES9999: something else",
            "{{timestamp}} DEBUG [org.keycloak.quarkus.deployment.KeycloakProcessor] (main) a new record",
        ]),
        [
            "<DEBUG> KC-SERVICES9999: something else",
            "<DEBUG> a new record"
        ]
    );
}

/// `DatabasePropertyMappers` logs its four `No datasource option found` records once per Quarkus build class loader
/// and once at runtime; keycloak-rs prints the runtime set only.
#[test]
fn datasource_option_records_keep_the_runtime_set() {
    let record = |name: &str| {
        format!(
            "{{{{timestamp}}}} DEBUG [org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers] (main) No datasource option found for '{name}'"
        )
    };
    let set: Vec<String> = ["db-url-path", "db-pool-max-lifetime"].map(record).to_vec();
    let lines: Vec<&str> = set
        .iter()
        .chain(&set)
        .chain(&set)
        .map(String::as_str)
        .collect();
    let invocation = json!({ "args": ["start-dev"] });
    assert_eq!(
        compared_of(&lines, &invocation, Side::Oracle),
        [
            "<DEBUG> No datasource option found for 'db-url-path'",
            "<DEBUG> No datasource option found for 'db-pool-max-lifetime'"
        ]
    );
    assert_eq!(compared_of(&lines[..2], &invocation, Side::Oracle).len(), 2);
}

/// Exactly the last five `new`/`commit`/`end` triples of `JtaTransactionWrapper` before the started record are the
/// `PostMigrationEvent` listeners' jobs; with fewer the oracle's side keeps them all.
#[test]
fn post_migration_job_triples_are_dropped_five_at_a_time() {
    let triple = [
        "{{timestamp}} DEBUG [org.keycloak.transaction.JtaTransactionWrapper] (main) new JtaTransactionWrapper. Was existing transaction suspended: false Request Context: Non-HTTP task",
        "{{timestamp}} DEBUG [org.keycloak.transaction.JtaTransactionWrapper] (main) JtaTransactionWrapper  commit. Request Context: Non-HTTP task",
        "{{timestamp}} DEBUG [org.keycloak.transaction.JtaTransactionWrapper] (main) JtaTransactionWrapper end. Request Context: Non-HTTP task",
    ];
    let started = "{{timestamp}} INFO  [io.quarkus] (main) Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {{seconds}}s. Listening on: http://0.0.0.0:8080";
    let timer = "{{timestamp}} DEBUG [org.keycloak.timer.basic.BasicTimerProvider] (main) Starting task 'ClearExpiredRevokedTokens' with interval '900000'";
    let run = |jobs: usize| -> Vec<&str> {
        // The startup job's own triple, then the jobs with a timer record between two of them.
        let mut lines: Vec<&str> = triple.to_vec();
        for job in 0..jobs {
            lines.extend(triple);
            if job == 2 {
                lines.push(timer);
            }
        }
        lines.push(started);
        lines
    };
    let invocation = json!({ "args": ["start-dev"] });
    let oracle = |jobs| compared_of(&run(jobs), &invocation, Side::Oracle);
    let rs = compared_of(&run(0), &invocation, Side::KeycloakRs);
    assert_eq!(oracle(5).len(), 3 + 1 + 1);
    assert_eq!(oracle(5)[..3], rs[..3]);
    // Four jobs: the five are not all there, and what is dropped takes the startup job's triple with it.
    assert_eq!(oracle(4).len(), 3 + 3 * 4 + 1 + 1 - 15);
    assert_ne!(oracle(4), rs);
    // Six jobs: only the last five are the jobs.
    assert_eq!(oracle(6).len(), 3 + 3 + 1 + 1);
}

/// Each [`JAVA_MECHANISM_RECORDS`] entry is a valid shape that the divergences row names.
#[test]
fn java_mechanism_records_are_each_a_divergence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let divergences = std::fs::read_to_string(root.join("docs/divergences.md")).unwrap();
    let row = divergences
        .lines()
        .find(|l| l.contains("Records upstream's distribution tests read by their envelope"))
        .expect("the divergences row");
    for entry in JAVA_MECHANISM_RECORDS {
        Regex::new(&format!("^(?s:{})$", entry.text)).unwrap();
        assert!(
            entry.category.starts_with("org.keycloak."),
            "{}",
            entry.category
        );
        assert!(
            row.contains(entry.row),
            "docs/divergences.md lacks `{}` ({})",
            entry.row,
            entry.category
        );
    }
    assert!(
        row.contains("JAVA_MECHANISM_RECORDS"),
        "the row names the drop list"
    );
}

/// Every invocation step's `headers` is a JSON object (`common::step_headers` panics on any other shape).
#[test]
fn every_step_headers_is_an_object() {
    let malformed: Vec<String> = scenario_files()
        .into_iter()
        .flat_map(|(name, path)| {
            common::malformed_step_headers(&load(&path))
                .into_iter()
                .map(move |m| format!("{name}: {m}"))
        })
        .collect();
    assert!(malformed.is_empty(), "{}", malformed.join("\n"));
}

/// Every scenario's `asserts` name an upstream test line that exists, and hold on the oracle's golden.
#[test]
fn asserts_hold_on_the_goldens() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut failures = Vec::new();
    for (name, path) in scenario_files() {
        let scenario = load(&path);
        let invocations = scenario["invocations"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for assert in invocations
            .iter()
            .flat_map(|i| i["asserts"].as_array().cloned().unwrap_or_default())
        {
            let test = assert["test"].as_str().expect("an assert names its test");
            if let Some(target) = assert["ported_by"].as_str() {
                assert_eq!(ported_by_unknown(target), None, "{name}: {test}");
            }
            let (file, line) = test.rsplit_once(':').unwrap();
            let source = std::fs::read_to_string(root.join("upstream/keycloak").join(file))
                .unwrap_or_else(|e| panic!("{name}: {file}: {e}"));
            assert!(
                source.lines().count() >= line.parse::<usize>().unwrap(),
                "{name}: {test}"
            );
        }
        let Ok(text) = std::fs::read_to_string(golden_path(&name)) else {
            continue;
        };
        let mut golden: Value = serde_json::from_str(&text).unwrap();
        renormalise(&mut golden);
        for (i, result) in golden["results"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            for f in assert_failures(result, &invocations[i], Side::Oracle) {
                failures.push(format!("{name} invocation {i}: {f}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn asserts_read_substrings_and_json_keys() {
    let result = json!({
        "stdout": ["{{timestamp}} INFO  [io.quarkus] (main) Listening on: http://0.0.0.0:8080", "{\"timestamp\":\"t\",\"message\":\"m\",\"level\":\"INFO\"}"],
        "stderr": [],
        "read_files": { "data/log/keycloak.log": null },
    });
    let test =
        "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/LoggingDistTest.java:201";
    let invocation = json!({ "asserts": [
        { "test": test, "contains": "INFO  [io.quarkus]" },
        { "test": test, "absent": "DEBUG [org.keycloak" },
        { "test": test, "json_keys": ["timestamp", "message", "level"] },
        { "test": test, "in": "data/log/keycloak.log", "absent": "INFO" },
    ]});
    assert_eq!(
        assert_failures(&result, &invocation, Side::KeycloakRs),
        Vec::<String>::new()
    );
    let invocation = json!({ "asserts": [
        { "test": test, "in": "stderr", "contains": "INFO  [io.quarkus]" },
        { "test": test, "absent": "Listening on:" },
        { "test": test, "json_keys": ["loggerName"] },
        { "test": test, "in": "data/log/keycloak.log", "contains": "INFO" },
        { "test": test, "in": "stderr", "json_keys": ["level"] },
    ]});
    assert_eq!(
        assert_failures(&result, &invocation, Side::KeycloakRs).len(),
        5
    );
}

#[test]
fn asserts_read_syslog_payloads_without_their_header() {
    let ecs = "{\"@timestamp\":\"t\",\"log.level\":\"INFO\",\"message\":\"m\",\"ecs.version\":\"1.12.2\"}";
    let result = json!({
        "stdout": [],
        "stderr": [],
        "syslog": [
            format!("{{{{octets}}}} <14>1 {{{{timestamp}}}} {{{{hostname}}}} keycloak {{{{pid}}}} org.keycloak.services - \u{FEFF}{ecs}\n"),
            format!("<14>1 2026-11-11T10:00:00.123Z host keycloak 7 io.quarkus [meta x=\"\\]\\\"\"][b] {ecs}"),
            format!("<14>{{{{timestamp}}}} {{{{hostname}}}} keycloak[{{{{pid}}}}]: {ecs}\r\n"),
        ],
    });
    let test = "quarkus/runtime/src/main/java/org/keycloak/quarkus/runtime/configuration/mappers/LoggingPropertyMappers.java:222";
    let keys = json!(["@timestamp", "log.level", "message", "ecs.version"]);
    let invocation = json!({ "asserts": [
        { "test": test, "in": "syslog", "json_keys": keys },
        { "test": test, "in": "syslog", "contains": "\"message\":\"m\"" },
        { "test": test, "in": "syslog", "absent": "keycloak" },
    ]});
    assert_eq!(
        assert_failures(&result, &invocation, Side::KeycloakRs),
        Vec::<String>::new()
    );
    for record in result["syslog"].as_array().unwrap() {
        assert_eq!(syslog_payload(record.as_str().unwrap()), ecs);
    }
    // A record whose payload is no JSON fails the keys, and so does an invocation that captured no syslog.
    let pattern = json!({ "syslog": ["<14>1 {{timestamp}} {{hostname}} keycloak {{pid}} io.quarkus - INFO  [io.quarkus] m"] });
    let invocation = json!({ "asserts": [{ "test": test, "in": "syslog", "json_keys": keys }] });
    assert_eq!(
        assert_failures(&pattern, &invocation, Side::KeycloakRs).len(),
        1
    );
    assert_eq!(
        assert_failures(&json!({ "stdout": [] }), &invocation, Side::KeycloakRs).len(),
        1
    );
}

#[test]
fn ported_by_skips_on_keyclaw_only_when_the_port_exists() {
    let result = json!({ "stdout": [], "stderr": [], "read_files": {} });
    let test =
        "quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/LoggingDistTest.java:113";
    let with = |target: &str| json!({ "asserts": [{ "test": test, "contains": "absent text", "ported_by": target }] });
    let known = "tests/upstream/logging.rs::log_level_settings_applied_when_json_enabled_migration_target_debug_113";
    // The assert fails on the oracle's side, is skipped on keyclaw's.
    assert_eq!(
        assert_failures(&result, &with(known), Side::Oracle).len(),
        1
    );
    assert!(assert_failures(&result, &with(known), Side::KeycloakRs).is_empty());
    for unknown in [
        "tests/upstream/logging.rs::no_such_test",
        "tests/upstream/no_such_file.rs::x",
        "no-separator",
    ] {
        let failures = assert_failures(&result, &with(unknown), Side::KeycloakRs);
        assert_eq!(failures.len(), 1, "{unknown}: {failures:?}");
        assert!(failures[0].contains("ported_by"), "{failures:?}");
    }
}

#[test]
fn bean_wrapper_layers_collapse_to_the_cause() {
    let plain = [
        "ERROR: Failed to start server in (development) mode",
        "ERROR: Error creating synthetic bean [A]: jakarta.enterprise.inject.CreationException: Error creating synthetic bean [B]: java.lang.NullPointerException: ip",
        "ERROR: Error creating synthetic bean [B]: java.lang.NullPointerException: ip",
        "ERROR: ip",
    ];
    let extended = [
        plain[0],
        "ERROR: Unable to find datasource '<default>' for persistence unit 'keycloak-default': Error creating synthetic bean [C]: jakarta.enterprise.inject.CreationException: Error creating synthetic bean [A]: x: Error creating synthetic bean [B]: java.lang.NullPointerException: ip",
        "ERROR: Error creating synthetic bean [C]: jakarta.enterprise.inject.CreationException: Error creating synthetic bean [B]: java.lang.NullPointerException: ip",
        plain[1],
        plain[2],
        plain[3],
    ];
    let lines = |l: &[&str]| l.iter().map(|l| json!(l)).collect::<Vec<_>>();
    assert_eq!(
        collapse_bean_wrappers(&lines(&plain)),
        collapse_bean_wrappers(&lines(&extended))
    );
    assert_eq!(collapse_bean_wrappers(&lines(&plain)).len(), 3);
    // A different cause, or a lost root-cause line, is still a difference.
    let other = [plain[0], &plain[2].replace("ip", "other"), "ERROR: ip"];
    assert_ne!(
        collapse_bean_wrappers(&lines(&plain)),
        collapse_bean_wrappers(&lines(&other))
    );
    assert_ne!(
        collapse_bean_wrappers(&lines(&plain)),
        collapse_bean_wrappers(&lines(&plain[..3]))
    );
}

#[test]
fn library_categories_match_themselves_and_their_descendants() {
    assert!(is_library("org.hibernate"));
    assert!(is_library("org.hibernate.orm.jdbc.error"));
    assert!(!is_library("org.hibernatex"));
    assert!(!is_library("io.quarkus"));
    assert!(!is_library("org.keycloak.services"));
    // Abbreviated by `%c{1.}`.
    assert!(is_library("o.h.o.j.batch"));
    assert!(is_library("o.i.CONTAINER"));
    assert!(!is_library("o.k.services"));
    assert!(!is_library("i.quarkus"));
    assert!(!is_library(
        "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider"
    ));
}

#[test]
fn files_values_are_strings_base64_or_fixtures() {
    assert_eq!(file_bytes("a", &json!("é\n")), "é\n".as_bytes());
    assert_eq!(
        file_bytes("a", &json!({ "base64": "AP8K" })),
        [0x00, 0xff, 0x0a]
    );
    let jar = file_bytes(
        "providers/x.jar",
        &json!({ "fixture": "providers/keycloak-test-framework-remote-providers-26.5.3.jar" }),
    );
    assert_eq!(jar.len(), 15_398);
    assert!(jar.starts_with(b"PK\x03\x04"));
}

#[test]
fn captured_values_fill_later_steps() {
    let mut vars = Vars::new();
    let token_step =
        json!({ "capture": { "token": "\"access_token\":\"([^\"]+)\"", "none": "nomatch(x)" } });
    capture(
        &token_step,
        &json!({ "status": 200, "body": "{\"access_token\":\"abc.def\",\"expires_in\":60}" }),
        &mut vars,
    );
    assert_eq!(vars.len(), 1);
    let step = json!({
        "method": "POST",
        "path": "/admin/{{token}}",
        "headers": { "Authorization": "Bearer {{token}}" },
        "body": "t={{token}} n={{none}}",
        "capture": { "x": "{{token}}" },
    });
    let filled = substitute(&step, &vars);
    assert_eq!(filled["path"], "/admin/abc.def");
    assert_eq!(filled["headers"]["Authorization"], "Bearer abc.def");
    assert_eq!(filled["body"], "t=abc.def n={{none}}");
    assert_eq!(filled["capture"]["x"], "{{token}}");
}

#[test]
fn syslog_streams_split_into_frames_and_headers_normalise() {
    let stream = b"5 <14>a99 <14>b\nc\n<13>d";
    assert_eq!(
        syslog_frames(stream),
        ["{{octets}} <14>a", "99 <14>b\n", "c\n", "<13>d"]
    );
    assert_eq!(
        normalise_syslog_header(
            "{{octets}} <14>1 2026-10-09T10:00:00.123+00:00 host-1 keycloak 42 io.quarkus - x"
        ),
        "{{octets}} <14>1 {{timestamp}} {{hostname}} keycloak {{pid}} io.quarkus - x"
    );
    assert_eq!(
        normalise_syslog_header("<14>1 2026-10-09T10:00:00.123456Z h kc 7 - - x"),
        "<14>1 {{timestamp}} {{hostname}} kc {{pid}} - - x"
    );
    assert_eq!(
        normalise_syslog_header("<14>Oct  9 10:00:00 h kcapp[42]: x"),
        "<14>{{timestamp}} {{hostname}} kcapp[{{pid}}]: x"
    );
}

#[tokio::test]
async fn ssl_tcp_captures_records_of_trusted_handshakes_only() {
    use rustls::pki_types::pem::PemObject;
    use tokio::io::AsyncWriteExt;
    let invocation = json!({ "syslog": "ssl-tcp", "syslog_certificate": "https/untrusted.pem" });
    let capture = SyslogCapture::start(&invocation, "127.0.0.1")
        .await
        .unwrap();
    let pem = file_bytes("t", &json!({ "fixture": "https/untrusted.pem" }));
    let trust = keyclaw::outgoing::Trust {
        certificates: rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .unwrap(),
        any_hostname: true,
        policy: Default::default(),
    };
    let connector = tokio_rustls::TlsConnector::from(trust.client_config().unwrap());
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", capture.port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(b"5 <14>a<13>b\n").await.unwrap();
    tls.shutdown().await.unwrap();
    // Clear text to a TLS listener is a failed handshake.
    let mut plain = tokio::net::TcpStream::connect(("127.0.0.1", capture.port))
        .await
        .unwrap();
    plain.write_all(b"5 <14>c").await.unwrap();
    drop(plain);
    assert_eq!(capture.finish().await, ["{{octets}} <14>a", "<13>b\n"]);
}

/// Lines of a `read_json` file as normalise stores them.
#[cfg(test)]
fn json_lines(text: &str) -> Vec<Value> {
    text.split('\n').map(|l| json!(l)).collect()
}

#[test]
fn json_files_must_be_in_jackson_default_pretty_printer_layout() {
    let jackson = "{\n  \"realm\" : \"master\",\n  \"users\" : [ {\n    \"username\" : \"admin\",\n    \"realmRoles\" : [ \"b\", \"a\" ],\n    \"attributes\" : { },\n    \"groups\" : [ ]\n  } ],\n  <masked>,\n  \"n\" : 1.0\n}";
    assert_eq!(json_layout_failure(&json_lines(jackson)), None);
    // The same content in other whitespace is a difference: indentation, the space before `:`, array layout, a
    // final line end, empty containers.
    for other in [
        jackson.replace("\n  \"realm\"", "\n    \"realm\""),
        jackson.replace("\"realm\" : ", "\"realm\": "),
        jackson.replace("[ \"b\", \"a\" ]", "[\"b\",\"a\"]"),
        format!("{jackson}\n"),
        jackson.replace("{ }", "{}"),
        jackson.replace("[ ]", "[]"),
    ] {
        let why = json_layout_failure(&json_lines(&other));
        assert!(
            why.as_deref()
                .is_some_and(|w| w.contains("Jackson DefaultPrettyPrinter")),
            "{other:?}: {why:?}"
        );
    }
    assert_eq!(
        json_layout_failure(&json_lines("{\n  \"a\" : \n")).as_deref(),
        Some("is not one JSON document")
    );
    // The failure names the first line that differs.
    assert_eq!(
        json_layout_failure(&json_lines("{\n  \"a\" : 1,\n   \"b\" : 2\n}")).as_deref(),
        Some(
            "is not in Jackson DefaultPrettyPrinter layout at line 3: \"   \\\"b\\\" : 2\", Jackson writes \"  \\\"b\\\" : 2\""
        )
    );
    // Strings keep their lexemes: an escape is not rewritten.
    assert_eq!(
        json_layout_failure(&json_lines("{\n  \"a\" : \"x\\u001Fy \\\" , : [ ]\"\n}")),
        None
    );
}

#[test]
fn json_files_compare_canonically_under_the_scenarios_set_rules() {
    let invocation = json!({ "read_json": ["data/all.json"] });
    let realm = |roles: &str, flows: &str, value: &str| {
        format!(
            "{{\n  \"realm\" : \"master\",\n  \"roles\" : {{\n    \"realm\" : [ {roles} ]\n  }},\n  \"authenticationFlows\" : [ {flows} ],\n  \"value\" : {value}\n}}"
        )
    };
    let (ba, ab) = (
        r#"{ "name" : "b" }, { "name" : "a" }"#,
        r#"{ "name" : "a" }, { "name" : "b" }"#,
    );
    let compared = |text: String, context: &str| {
        let mut r = json!({ "read_files": { "data/all.json": json_lines(&text) } });
        r = compared_result(&r, &json!({}), &invocation, Side::Oracle);
        compared_json(&mut r, &invocation, context);
        r["read_files"]["data/all.json"].clone()
    };
    let export = "export_import_master";
    let oracle = compared(format!("[ {} ]", realm(ba, r#""y", "x""#, "1")), export);
    // Member order and a declared set's element order are not compared...
    let members = realm(ab, r#""y", "x""#, "1")
        .replace(",\n  \"value\" : 1", "")
        .replacen("{\n", "{\n  \"value\" : 1,\n", 1);
    assert_ne!(members, realm(ab, r#""y", "x""#, "1"));
    assert_eq!(compared(format!("[ {members} ]"), export), oracle);
    // ...an undeclared array's order, a changed value, a missing or an extra element are.
    assert_ne!(
        compared(format!("[ {} ]", realm(ba, r#""x", "y""#, "1")), export),
        oracle
    );
    assert_ne!(
        compared(format!("[ {} ]", realm(ba, r#""y", "x""#, "2")), export),
        oracle
    );
    assert_ne!(
        compared(
            format!("[ {} ]", realm(r#"{ "name" : "b" }"#, r#""y", "x""#, "1")),
            export
        ),
        oracle
    );
    assert_ne!(
        compared(
            format!(
                "[ {} ]",
                realm(&format!("{ba}, {{ \"name\" : \"a\" }}"), r#""y", "x""#, "1")
            ),
            export
        ),
        oracle
    );
    // The declared sets apply only in the export scenarios.
    assert_ne!(
        compared(format!("[ {} ]", realm(ba, r#""y", "x""#, "1")), "other"),
        compared(format!("[ {} ]", realm(ab, r#""y", "x""#, "1")), "other")
    );
    // A realm file (an object at the root) compares the same way, and a masked value stands for itself.
    assert_eq!(
        compared(realm(ba, "", "<masked>"), export),
        compared(realm(ab, "", "<masked>"), export)
    );
    assert_ne!(
        compared(realm(ba, "", "<masked>"), export),
        compared(realm(ab, "", "1"), export)
    );
    // The compared form is printed back in Jackson layout, one line per member.
    let printed = "{\n  \"authenticationFlows\" : [ ],\n  \"realm\" : \"master\",\n  \"roles\" : {\n    \"realm\" : [ {\n      \"name\" : \"a\"\n    }, {\n      \"name\" : \"b\"\n    } ]\n  },\n  \"value\" : 1\n}";
    assert_eq!(
        compared(realm(ba, "", "1"), export),
        json!(json_lines(printed))
    );
}

#[test]
fn statement_records_compare_as_the_presence_of_the_category() {
    let oracle = [
        "{{timestamp}} DEBUG [org.keycloak.services.resources.KeycloakApplication] (main) bootstrap",
        "{{timestamp}} DEBUG [org.hibernate.SQL] (main) select re1_0.ID from REALM re1_0 where re1_0.NAME=?",
        "{{timestamp}} DEBUG [org.hibernate.SQL] (main) select rc1_0.REALM_ID from REALM_REQUIRED_CREDENTIAL rc1_0 where rc1_0.REALM_ID=?",
        "{{timestamp}} DEBUG [org.keycloak.transaction.JtaTransactionWrapper] (main) JtaTransactionWrapper  commit. Request context: Non-HTTP task",
        "{{timestamp}} DEBUG [org.hibernate.SQL] (executor-thread-1) select count(ue1_0.ID) from USER_ENTITY ue1_0",
    ];
    let keyclaw = [
        "{{timestamp}} DEBUG [org.keycloak.services.resources.KeycloakApplication] (main) bootstrap",
        "{{timestamp}} DEBUG [org.hibernate.SQL] (main) SELECT ID FROM REALM WHERE NAME = ?",
        "{{timestamp}} DEBUG [org.keycloak.transaction.JtaTransactionWrapper] (main) JtaTransactionWrapper  commit. Request context: Non-HTTP task",
    ];
    let invocation = json!({ "args": ["start-dev"] });
    let seen = compared_of(&oracle, &invocation, Side::Oracle);
    // The statements' text, number and later placement are how the store loads, not contract: one record stands for them.
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert_eq!(seen, compared_of(&keyclaw, &invocation, Side::KeycloakRs));
    // No statement record at all differs.
    assert_ne!(
        seen,
        compared_of(&[keyclaw[0], keyclaw[2]], &invocation, Side::KeycloakRs)
    );
    // So does one at another level, or before the bootstrap record.
    let trace = keyclaw[1].replace(" DEBUG ", " TRACE ");
    assert_ne!(
        seen,
        compared_of(
            &[keyclaw[0], &trace, keyclaw[2]],
            &invocation,
            Side::KeycloakRs
        )
    );
    assert_ne!(
        seen,
        compared_of(
            &[keyclaw[1], keyclaw[0], keyclaw[2]],
            &invocation,
            Side::KeycloakRs
        )
    );
}

#[test]
fn event_line_details_compare_as_a_set_and_the_client_address_is_a_placeholder() {
    let a = "<INFO> type=LOGIN, realmId=r, realmName=m, clientId=c, userId=u, ipAddress={{client-ip}}, auth_method=openid-connect, scope=email profile, code_id=AAAAAAAAAAAAAAAAAAAAAAAA, username=admin, authSessionParentId=p, authSessionTabId=t";
    let b = "<INFO> type=LOGIN, realmId=r, realmName=m, clientId=c, userId=u, ipAddress={{client-ip}}, username=admin, code_id=BBBBBBBBBBBBBBBBBBBBBBBB, scope=profile email, auth_method=openid-connect, authSessionParentId=p, authSessionTabId=t";
    assert_eq!(event_details_as_set(a), event_details_as_set(b));
    // A different value, a missing detail, a moved fixed field and a different address are still differences.
    for other in [
        b.replace("username=admin", "username=other"),
        b.replace(", username=admin", ""),
        b.replace("clientId=c, userId=u", "userId=u, clientId=c"),
        b.replace("{{client-ip}}", "10.0.0.9"),
        b.replace("BBBBBBBBBBBBBBBBBBBBBBBB", "short"),
    ] {
        assert_ne!(
            event_details_as_set(a),
            event_details_as_set(&other),
            "{other}"
        );
    }
    assert_eq!(
        client_ip_placeholder(r#"x ipAddress="172.17.0.1", y"#, "172.17.0.1"),
        r#"x ipAddress="{{client-ip}}", y"#
    );
    assert_eq!(
        client_ip_placeholder("ipAddress=127.0.0.1", "127.0.0.1"),
        "ipAddress={{client-ip}}"
    );
    assert_eq!(
        client_ip_placeholder("ipAddress=10.0.0.9, a", "127.0.0.1"),
        "ipAddress=10.0.0.9, a"
    );
    assert_eq!(
        client_ip_placeholder("ipAddress=127.0.0.19, a", "127.0.0.1"),
        "ipAddress=127.0.0.19, a"
    );
}

/// `write_file` and `sleep_ms` are actions, not requests; an HTTP step is neither.
#[test]
fn write_file_and_sleep_ms_steps_are_actions() {
    assert_eq!(
        step_action(&json!({"write_file": {"path": "conf/tls.crt", "content": "broken"}})),
        Some(StepAction::WriteFile(
            "conf/tls.crt".to_owned(),
            b"broken".to_vec()
        ))
    );
    assert_eq!(
        step_action(&json!({"write_file": {"path": "conf/a.bin", "content": {"base64": "AAE="}}})),
        Some(StepAction::WriteFile("conf/a.bin".to_owned(), vec![0, 1]))
    );
    assert_eq!(
        step_action(&json!({"sleep_ms": 35000})),
        Some(StepAction::Sleep(Duration::from_millis(35000)))
    );
    assert_eq!(
        step_action(&json!({"method": "GET", "path": "/health"})),
        None
    );
    for bad in [
        json!({"write_file": {"path": "conf/x", "content": "x"}, "path": "/"}),
        json!({"sleep_ms": 10, "method": "GET"}),
        json!({"sleep_ms": "10"}),
        json!({"write_file": {"path": "../x", "content": "x"}}),
        json!({"write_file": {"content": "x"}}),
    ] {
        assert!(
            std::panic::catch_unwind(|| step_action(&bad)).is_err(),
            "{bad} must be refused"
        );
    }
}

/// on keyclaw a `write_file` lands in its home, replacing what is there, and `sleep_ms` waits.
#[tokio::test]
async fn write_file_lands_in_the_keyclaw_home_and_sleep_ms_waits() {
    let home =
        std::env::temp_dir().join(format!("keycloak-rs-proc-1057-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("conf")).unwrap();
    std::fs::write(home.join("conf/tls.crt"), "good").unwrap();
    let write =
        step_action(&json!({"write_file": {"path": "conf/tls.crt", "content": "bad"}})).unwrap();
    apply_in_home(&home, &write).await;
    assert_eq!(
        std::fs::read_to_string(home.join("conf/tls.crt")).unwrap(),
        "bad"
    );
    let nested =
        step_action(&json!({"write_file": {"path": "data/new/f.txt", "content": "n"}})).unwrap();
    apply_in_home(&home, &nested).await;
    assert_eq!(
        std::fs::read_to_string(home.join("data/new/f.txt")).unwrap(),
        "n"
    );
    let started = Instant::now();
    apply_in_home(&home, &step_action(&json!({"sleep_ms": 150})).unwrap()).await;
    assert!(started.elapsed() >= Duration::from_millis(150));
    let _ = std::fs::remove_dir_all(&home);
}

/// the oracle's per-event-loop copies of one record compare as one; a different cause, level or text
/// stays, and other repeated records are untouched.
#[test]
fn per_event_loop_records_compare_as_a_set() {
    let reload = "<ERROR> Unable to reload the TLS certificate, keeping the current one.: java.lang.RuntimeException: x";
    let other = "<ERROR> Unable to reload the TLS certificate, keeping the current one.: java.lang.RuntimeException: y";
    let mut lines = lines_of(&[
        "<INFO> a", reload, reload, "<INFO> b", reload, other, other, "<INFO> b",
    ]);
    collapse_per_event_loop(&mut lines);
    assert_eq!(
        lines,
        lines_of(&["<INFO> a", reload, "<INFO> b", other, "<INFO> b"])
    );
    let warn = reload.replace("<ERROR>", "<WARN>");
    let mut lines = lines_of(&[&warn, &warn]);
    collapse_per_event_loop(&mut lines);
    assert_eq!(lines.len(), 2, "only the listed records are sets");
}

/// The capture of a child's state never fails: for a live child it names the pid's state (Linux) or
/// degrades to a note, and for a pid that is gone it still returns text.
#[test]
fn child_state_describes_a_live_child_and_survives_a_gone_one() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .spawn()
        .expect("sleep");
    let state = child_state(child.id());
    let _ = child.kill();
    let _ = child.wait();
    if Path::new("/proc/self").is_dir() {
        assert!(state.contains("thread "), "{state}");
        assert!(state.contains("fds ["), "{state}");
    } else {
        assert!(!state.is_empty());
    }
    assert!(!child_state(u32::MAX - 1).is_empty());
}
