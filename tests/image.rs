//! Image checks: keyclaw's image against the oracle image, as surfaces that `docker run`, compose
//! files, Helm charts and `FROM` Dockerfiles see: image metadata, the filesystem (operating system and `/opt/keycloak`)
//! and a derived image that runs `kc.sh build` and then `start --optimized`.
//!
//! - `make image-test` builds the image and runs these tests (`KEYCLOAK_RS_IMAGE` names it, `KEYCLOAK_RS_ORACLE_IMAGE`
//!   may name the oracle). Without `KEYCLOAK_RS_IMAGE` every test returns at once, so plain `cargo test` needs no
//!   image.
//! - Containers and derived images are named `keycloak-rs-image-*-<pid>` and removed afterwards.

// Only the HTTP client of the shared helpers is used here.
#[allow(dead_code)]
mod common;

use regex::Regex;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";

/// How long a derived server may take to print its started line on the Docker host's own platform.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(240);
/// The same on a foreign platform (`make image-test PLATFORM=linux/amd64` on Apple silicon): the oracle's JVM runs under
/// QEMU user-mode emulation there and missed 240 s on a loaded host, so it gets 600 s.
const FOREIGN_STARTUP_TIMEOUT: Duration = Duration::from_secs(600);

/// How long a derived image's `docker build` may run before the test gives up on it.
const BUILD_TIMEOUT: Duration = Duration::from_secs(1200);
/// How long the `docker build` client may take to exit once the image is tagged. BuildKit's client has been seen to tag
/// the image and then never return, so after this grace the test kills its own client and goes on with
/// the tagged image.
const BUILD_EXIT_GRACE: Duration = Duration::from_secs(30);

/// Oracle paths that keyclaw's image does not carry; each is a row in `docs/divergences.md` or a decision in an ADR.
/// Paths under `/opt/keycloak` are written `./x`, the others absolute; a symlink's path includes its target
/// (`<path><target>`, as `FILESYSTEM_SCRIPT` prints it).
const MISSING_PATHS: &[(&str, &str)] = &[
    (
        r"^\./lib/(quarkus-run\.jar|app/.+|lib/(boot|deployment|main)/.+|quarkus/.+)$",
        "the JVM application",
    ),
    (
        r"^\./bin/(client(/.*)?|kcadm\.bat|kcreg\.bat)$",
        "the client JARs and the Windows scripts that run them: kcadm.sh and kcreg.sh are Rust binaries",
    ),
    (
        r"(/jvm|jvm-|openjdk|javazi|/java-[a-z]|/alt-java|/keytool|/jcmd|/rmiregistry|^/usr/bin/java|javapackages|^/var/lib/alternatives/(java|jre)|^/usr/share/(java|javadoc|maven-metadata)$|^/usr/lib/java$|^/etc/(\.java|java|jvm)|^/etc/alternatives/(java|jre)|^/etc/pki/(java|ca-trust/extracted/java)|^/usr/share/man/man1/java\.1\.gz)",
        "the JDK and what hangs off it: the image has no JDK or JRE",
    ),
];

/// Image labels both images must carry with the same value, on every platform: the interface labels and those the
/// oracle inherits from its ubi9-micro base (`architecture` and `build-date` differ per platform, so each platform's
/// variants are compared, see `config`). The others (`org.opencontainers.image.revision`, `.created`, `.source`,
/// `.title`, `.url`) are build provenance and name the build, not the interface.
const COMPARED_LABELS: &[&str] = &[
    "name",
    "version",
    "description",
    "summary",
    "maintainer",
    "vendor",
    "url",
    "release",
    "vcs-ref",
    "vcs-type",
    "architecture",
    "build-date",
    "cpe",
    "distribution-scope",
    "io.buildah.version",
    "io.openshift.expose-services",
    "com.redhat.build-host",
    "com.redhat.component",
    "com.redhat.license_terms",
    "io.k8s.display-name",
    "io.k8s.description",
    "io.openshift.tags",
    "org.opencontainers.image.description",
    "org.opencontainers.image.documentation",
    "org.opencontainers.image.licenses",
    "org.opencontainers.image.version",
];

/// Lists the filesystem a derived Dockerfile sees (run as root, so that `/etc/shadow` hashes too): every path outside
/// the kernel mounts and Docker's per-container files with its type, mode, owner and link target, and the SHA-256 of
/// every regular file except the Rust binaries standing at `kc.sh`, `kcadm.sh` and `kcreg.sh` and the RPM database
/// (ours lacks the JDK's packages).
const FILESYSTEM_SCRIPT: &str = r#"
set -e
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /.dockerenv -o -path /etc/hostname \
    -o -path /etc/hosts -o -path /etc/resolv.conf -o -path /opt/keycloak \) -prune \
    -o -printf '%M %u:%g %p%l\n' | sort -k3
cd /opt/keycloak
find . -printf '%M %u:%g %p%l\n' | sort -k3
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /.dockerenv -o -path /etc/hostname \
    -o -path /etc/hosts -o -path /etc/resolv.conf -o -path /opt/keycloak/bin/kc.sh -o -path /opt/keycloak/bin/kcadm.sh \
    -o -path /opt/keycloak/bin/kcreg.sh -o -path /var/lib/rpm/rpmdb.sqlite\* \) -prune \
    -o -type f -print0 | sort -z | xargs -0 sha256sum
"#;

fn images() -> Option<(String, String)> {
    let ours = std::env::var("KEYCLOAK_RS_IMAGE").ok()?;
    let oracle =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.to_owned());
    Some((ours, oracle))
}

/// `os/arch` with Docker's arch names (`amd64`, `arm64`), so that `aarch64`/`x86_64` spellings compare equal.
fn normalized_platform(platform: &str) -> String {
    let mut parts: Vec<&str> = platform.trim().split('/').collect();
    if let Some(arch) = parts.get_mut(1) {
        *arch = match *arch {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
    }
    parts.truncate(2);
    parts.join("/")
}

/// Whether the images run as a platform other than the Docker host's (`DOCKER_DEFAULT_PLATFORM`, set by
/// `make image-test PLATFORM=…`), i.e. emulated.
fn foreign_platform() -> bool {
    let wanted = std::env::var("DOCKER_DEFAULT_PLATFORM").unwrap_or_default();
    if wanted.is_empty() {
        return false;
    }
    let host = docker_ok(&["version", "-f", "{{.Server.Os}}/{{.Server.Arch}}"]);
    normalized_platform(&wanted) != normalized_platform(&host)
}

fn startup_timeout() -> Duration {
    if foreign_platform() {
        FOREIGN_STARTUP_TIMEOUT
    } else {
        STARTUP_TIMEOUT
    }
}

#[test]
fn platforms_compare_by_docker_arch_names() {
    assert_eq!(normalized_platform("linux/aarch64\n"), "linux/arm64");
    assert_eq!(normalized_platform("linux/x86_64"), "linux/amd64");
    assert_eq!(normalized_platform("linux/arm64/v8"), "linux/arm64");
    assert_ne!(
        normalized_platform("linux/amd64"),
        normalized_platform("linux/arm64")
    );
}

/// Builds `context` with `--build-arg BASE=<base>` as `tag`, bounded: the client's output goes to files (no pipe to
/// fill), and the wait ends when the client exits, when the tag has existed for `BUILD_EXIT_GRACE` (the client is then
/// killed, see there), or at `BUILD_TIMEOUT` (killed, and an error). Returns the client's stderr on failure.
async fn build_bounded(base: &str, tag: &str, context: &Path) -> Result<(), String> {
    docker(&["rmi", "-f", tag]);
    let log = |stream: &str| std::env::temp_dir().join(format!("{tag}.{stream}"));
    let mut child = Command::new("docker")
        .args([
            "build",
            "-q",
            "--build-arg",
            &format!("BASE={base}"),
            "-t",
            tag,
        ])
        .arg(context)
        .stdout(std::fs::File::create(log("stdout")).expect("build stdout file"))
        .stderr(std::fs::File::create(log("stderr")).expect("build stderr file"))
        .spawn()
        .expect("docker build");
    let started = Instant::now();
    let mut tagged_at: Option<Instant> = None;
    let outcome = loop {
        if let Some(status) = child.try_wait().expect("docker build status") {
            break if status.success() {
                Ok(())
            } else {
                Err(format!("docker build exited with {status}"))
            };
        }
        if tagged_at.is_none()
            && docker(&["image", "inspect", "-f", "{{.Id}}", tag])
                .status
                .success()
        {
            tagged_at = Some(Instant::now());
        }
        if tagged_at.is_some_and(|at| at.elapsed() > BUILD_EXIT_GRACE) {
            eprintln!(
                "{tag}: docker build tagged the image but did not exit within {BUILD_EXIT_GRACE:?}; killing the client"
            );
            let _ = child.kill();
            let _ = child.wait();
            break Ok(());
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            break Err(format!(
                "docker build did not finish within {BUILD_TIMEOUT:?}"
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let stderr = std::fs::read_to_string(log("stderr")).unwrap_or_default();
    let _ = std::fs::remove_file(log("stdout"));
    let _ = std::fs::remove_file(log("stderr"));
    outcome.map_err(|e| format!("{e}\n{stderr}"))
}

fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker").args(args).output().expect("docker")
}

fn docker_ok(args: &[&str]) -> String {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {}: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The image's `.Config` for the platform `DOCKER_DEFAULT_PLATFORM` names (`make image-test PLATFORM=...`); without
/// it, the Docker host's own platform. `docker image inspect --platform` is newer than the hosted runners' docker, so
/// the tag is inspected as it resolves and, when that is another platform, the wanted variant is pulled first (as
/// `docker run --platform` would) and the tag inspected again.
fn config(image: &str) -> Value {
    let platform = std::env::var("DOCKER_DEFAULT_PLATFORM").unwrap_or_default();
    let inspect = |format: &str| docker(&["image", "inspect", "-f", format, image]);
    if !platform.is_empty() {
        let have = inspect("{{.Os}}/{{.Architecture}}");
        let matches = have.status.success()
            && normalized_platform(&String::from_utf8_lossy(&have.stdout))
                == normalized_platform(&platform);
        if !matches {
            docker(&["pull", "-q", "--platform", &platform, image]);
        }
    }
    serde_json::from_str(&docker_ok(&[
        "image",
        "inspect",
        "-f",
        "{{json .Config}}",
        image,
    ]))
    .expect("image config")
}

#[test]
fn image_config_matches_the_oracle() {
    let Some((ours, oracle)) = images() else {
        return;
    };
    let (ours, oracle) = (config(&ours), config(&oracle));
    let mut failures = Vec::new();
    for field in [
        "User",
        "ExposedPorts",
        "Env",
        "Entrypoint",
        "Cmd",
        "WorkingDir",
        "Volumes",
        "StopSignal",
        "Healthcheck",
        "Shell",
        "OnBuild",
    ] {
        if ours[field] != oracle[field] {
            failures.push(format!(
                "{field}: oracle {} / keyclaw {}",
                oracle[field], ours[field]
            ));
        }
    }
    for label in COMPARED_LABELS {
        let (want, got) = (&oracle["Labels"][label], &ours["Labels"][label]);
        if want != got {
            failures.push(format!("label {label}: oracle {want} / keyclaw {got}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// What a process started with the image's defaults sees of itself.
const USER_SCRIPT: &str = r#"id; echo "HOME=$HOME"; pwd; umask; ulimit -n; locale"#;

#[test]
fn default_user_matches_the_oracle() {
    let Some((ours, oracle)) = images() else {
        return;
    };
    let run = |image: &str| {
        docker_ok(&[
            "run",
            "--rm",
            "--entrypoint",
            "/bin/bash",
            image,
            "-c",
            USER_SCRIPT,
        ])
    };
    assert_eq!(run(&oracle), run(&ours));
}

fn filesystem(image: &str) -> Vec<String> {
    docker_ok(&[
        "run",
        "--rm",
        "--user",
        "0",
        "--entrypoint",
        "/bin/bash",
        image,
        "-c",
        FILESYSTEM_SCRIPT,
    ])
    .lines()
    .map(str::to_owned)
    .collect()
}

#[test]
fn filesystem_matches_the_oracle() {
    let Some((ours, oracle)) = images() else {
        return;
    };
    let missing: Vec<Regex> = MISSING_PATHS
        .iter()
        .map(|(p, _)| Regex::new(p).unwrap())
        .collect();
    let path_of = |line: &str| -> String {
        // `<mode> <owner> <path>` from the listings, `<sha>  <path>` from sha256sum; /opt/keycloak paths as `./x`.
        let path = line
            .split_whitespace()
            .nth(2)
            .unwrap_or_else(|| line.split_whitespace().nth(1).unwrap_or(""));
        path.strip_prefix("/opt/keycloak")
            .map_or_else(|| path.to_owned(), |p| format!(".{p}"))
    };
    let expected: Vec<String> = filesystem(&oracle)
        .into_iter()
        .filter(|l| !missing.iter().any(|re| re.is_match(&path_of(l))))
        .collect();
    let actual = filesystem(&ours);
    let only_oracle: Vec<&String> = expected.iter().filter(|l| !actual.contains(l)).collect();
    let only_ours: Vec<&String> = actual.iter().filter(|l| !expected.contains(l)).collect();
    assert!(
        only_oracle.is_empty() && only_ours.is_empty(),
        "only in the oracle image:\n  {}\nonly in keyclaw's image:\n  {}",
        only_oracle
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  "),
        only_ours
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn every_missing_path_pattern_compiles() {
    for (p, _) in MISSING_PATHS {
        Regex::new(p).unwrap();
    }
}

/// The derived image's server invocation and the requests sent once it started. `status_only` steps compare the status
/// line alone (the oracle's metrics body carries random node names and live values); `health` steps compare the
/// status line, header names, overall status and the set of check names, since the oracle lists its checks in no
/// fixed order, with the checks of `LATER_CHECKS` dropped on both sides.
const DERIVED_ARGS: &[&str] = &[
    "start",
    "--optimized",
    "--http-enabled=true",
    "--hostname-strict=false",
];

fn derived_steps() -> Vec<Value> {
    vec![
        json!({ "port": "management", "method": "GET", "path": "/health/live" }),
        json!({ "port": "management", "method": "GET", "path": "/health/ready", "health": true }),
        json!({ "port": "management", "method": "GET", "path": "/metrics", "status_only": true }),
        json!({ "port": "http", "method": "GET", "path": "/realms/master/no-such-path", "status_only": true }),
    ]
}

/// Health checks whose behaviour belongs to later tickets, dropped from both sides; each is a row in
/// `docs/divergences.md` until its ticket lands and removes it from this list.
const LATER_CHECKS: &[(&str, &str)] = &[("Keycloak cluster health check", "Infinispan (M7)")];

fn health_summary(answer: &Value) -> Value {
    let body: Value =
        serde_json::from_str(answer["body"].as_str().unwrap_or("")).unwrap_or(Value::Null);
    let mut checks: Vec<&str> = body["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["name"].as_str())
        .filter(|n| !LATER_CHECKS.iter().any(|(later, _)| later == n))
        .collect();
    checks.sort_unstable();
    let header_names: Vec<&Value> = answer["headers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| &h[0])
        .collect();
    json!({
        "status": answer["status"],
        "reason": answer["reason"],
        "header_names": header_names,
        "health": body["status"],
        "checks": checks,
    })
}

/// Lines compared from the derived server's output: the launcher's own lines (no timestamp) and Quarkus's startup and
/// shutdown lines. Lines of subsystems (persistence, caching) are the process scenarios' business, where
/// `LATER_TICKETS` in tests/process.rs accounts for them.
fn compared_lines(text: &str) -> Vec<String> {
    let stamped = Regex::new(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} ").unwrap();
    let fixed = [
        (
            Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}").unwrap(),
            "{{timestamp}}",
        ),
        (
            Regex::new(r"(started|stopped) in \d+\.\d+s").unwrap(),
            "$1 in {{seconds}}s",
        ),
        (
            Regex::new(r"\((main|Shutdown thread)\) Keycloak stopped in").unwrap(),
            "({{shutdown-thread}}) Keycloak stopped in",
        ),
    ];
    text.lines()
        .filter(|l| !stamped.is_match(l) || l.contains(" [io.quarkus] "))
        .map(|l| {
            let mut l = l.to_owned();
            for (re, with) in &fixed {
                l = re.replace_all(&l, *with).into_owned();
            }
            l
        })
        .collect()
}

/// Builds `tests/image/derived` from `base`, runs it with `DERIVED_ARGS` until it started, sends the steps, stops it
/// with `docker stop` and returns what it printed, its exit code and the answers.
async fn run_derived(base: &str, side: &str) -> Value {
    let tag = format!("keycloak-rs-image-derived-{side}-{}", std::process::id());
    let context = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/image/derived");
    if let Err(stderr) = build_bounded(base, &tag, &context).await {
        docker(&["rmi", "-f", &tag]);
        return json!({ "build": "failed", "stderr": stderr });
    }
    let mut run = vec![
        "run",
        "-d",
        "--name",
        &tag,
        "-p",
        "127.0.0.1::8080",
        "-p",
        "127.0.0.1::9000",
        &tag,
    ];
    run.extend_from_slice(DERIVED_ARGS);
    docker_ok(&run);
    let deadline = Instant::now() + startup_timeout();
    let mut steps = Vec::new();
    loop {
        let logs = docker(&["logs", &tag]);
        let started = String::from_utf8_lossy(&logs.stdout).contains(" started in ");
        let running = docker_ok(&["inspect", "-f", "{{.State.Running}}", &tag]).trim() == "true";
        if started && running {
            let port = |p: &str| -> u16 {
                docker_ok(&["port", &tag, &format!("{p}/tcp")])
                    .lines()
                    .next()
                    .and_then(|l| l.rsplit(':').next())
                    .and_then(|p| p.trim().parse().ok())
                    .expect("mapped port")
            };
            let (http, management) = (port("8080"), port("9000"));
            for step in derived_steps() {
                let target = if step["port"] == "management" {
                    management
                } else {
                    http
                };
                let mut answer = common::send(target, &step).await;
                if step["status_only"] == true {
                    answer = json!({ "status": answer["status"], "reason": answer["reason"] });
                } else if step["health"] == true {
                    answer = health_summary(&answer);
                }
                steps.push(answer);
            }
            break;
        }
        if !running || Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    docker(&["stop", &tag]);
    let exit: Option<i64> = docker_ok(&["wait", &tag]).trim().parse().ok();
    let logs = docker(&["logs", &tag]);
    docker(&["rm", "-f", &tag]);
    docker(&["rmi", "-f", &tag]);
    json!({
        "exit": exit,
        "stdout": compared_lines(&String::from_utf8_lossy(&logs.stdout)),
        "stderr": compared_lines(&String::from_utf8_lossy(&logs.stderr)),
        "steps": steps,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn derived_image_builds_and_starts_optimized_as_with_the_oracle() {
    let Some((ours, oracle)) = images() else {
        return;
    };
    let (want, got) = tokio::join!(run_derived(&oracle, "oracle"), run_derived(&ours, "rs"));
    let mut failures = Vec::new();
    for field in ["build", "exit", "stdout", "stderr", "steps"] {
        if want[field] != got[field] {
            failures.push(format!(
                "{field}:\n  oracle:      {}\n  keyclaw: {}",
                serde_json::to_string_pretty(&want[field]).unwrap(),
                serde_json::to_string_pretty(&got[field]).unwrap()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Runs a command in the image as its default user with `KC_OPTS` set (and `JAVA_HOME`, pointing nowhere, when
/// `java_home`: the oracle's script would fail on it), as an operator's JVM settings would be, and returns (exit code,
/// stdout, stderr).
fn run_cli(image: &str, java_home: bool, args: &[&str]) -> (i32, String, String) {
    let mut full = vec!["run", "--rm", "-e", "KC_OPTS=-Xmx64m"];
    if java_home {
        full.extend(["-e", "JAVA_HOME=/nonexistent"]);
    }
    full.push("--entrypoint");
    full.extend_from_slice(args);
    let out = docker_run_raw(image, &full);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn docker_run_raw(image: &str, head: &[&str]) -> std::process::Output {
    // `head` ends with `--entrypoint`, `<program>`, `<args>...`: the image goes before the arguments.
    let (flags, program_and_args) =
        head.split_at(head.iter().position(|a| *a == "--entrypoint").unwrap() + 1);
    let mut args: Vec<&str> = flags.to_vec();
    args.push(program_and_args[0]);
    args.push(image);
    args.extend_from_slice(&program_and_args[1..]);
    docker(&args)
}

/// The admin and registration CLIs print what the oracle's JARs print, with no JVM on the way: help texts
/// and nothing-to-do errors, exit code and both streams, on both images; `KC_OPTS` and `JAVA_HOME` do nothing.
#[test]
fn kcadm_and_kcreg_answer_as_the_oracle_does() {
    let Some((ours, oracle)) = images() else {
        return;
    };
    let invocations: &[&[&str]] = &[
        &["/opt/keycloak/bin/kcadm.sh", "--help"],
        &["/opt/keycloak/bin/kcadm.sh", "help"],
        &["/opt/keycloak/bin/kcadm.sh", "help", "create"],
        &[
            "/opt/keycloak/bin/kcadm.sh",
            "config",
            "credentials",
            "--help",
        ],
        &["/opt/keycloak/bin/kcadm.sh", "get", "--help"],
        &["/opt/keycloak/bin/kcadm.sh", "nosuchcommand"],
        &["/opt/keycloak/bin/kcadm.sh", "get", "realms", "--no-config"],
        &["/opt/keycloak/bin/kcreg.sh", "--help"],
        &["/opt/keycloak/bin/kcreg.sh", "help", "update"],
        &["/opt/keycloak/bin/kcreg.sh", "create", "--help"],
        &[
            "/opt/keycloak/bin/kcreg.sh",
            "config",
            "initial-token",
            "--help",
        ],
        &["/opt/keycloak/bin/kcreg.sh", "nosuchcommand"],
    ];
    let mut failures = Vec::new();
    for args in invocations {
        let want = run_cli(&oracle, false, args);
        let got = run_cli(&ours, true, args);
        assert!(
            !got.1.is_empty() || !got.2.is_empty(),
            "{args:?}: no output at all from keyclaw's image"
        );
        if want != got {
            failures.push(format!("{args:?}\n  oracle: {want:?}\n  keyclaw: {got:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The image has no JDK or JRE (user 2026-10-17): no `java` or `keytool` on any `PATH` directory or under
/// `/usr/lib/jvm`, no file or link named after the JDK, and no JDK package in the RPM database.
#[test]
fn image_has_no_jdk_or_jre() {
    let Some((ours, _)) = images() else {
        return;
    };
    let out = docker_ok(&[
        "run",
        "--rm",
        "--user",
        "0",
        "--entrypoint",
        "/bin/bash",
        &ours,
        "-c",
        r#"
find / -xdev \( -path /proc -o -path /sys \) -prune -o \
    \( -name java -o -name keytool -o -name 'java-*' -o -name 'jre*' -o -name 'jvm*' -o -name '*openjdk*' \) -print
for d in $(echo "$PATH" | tr : ' '); do ls "$d/java" "$d/keytool" "$d/jcmd" 2>/dev/null; done
[ -e /usr/lib/jvm ] && echo /usr/lib/jvm
grep -c -a -i -E 'openjdk|javapackages|tzdata-java' /var/lib/rpm/rpmdb.sqlite || true
"#,
    ]);
    assert_eq!(
        out.trim(),
        "0",
        "JDK files or packages found (a count of 0 is the only output expected):\n{out}"
    );
}
