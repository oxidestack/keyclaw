//! The measurement: under default logging a token request does not build its `jboss-logging` event line.
//!
//! Every realm lists `jboss-logging`, whose success lines log at DEBUG on `org.keycloak.events`, which the default
//! root level (INFO) drops; `crate::logging::enabled` is asked before the line is built. This binary counts heap
//! allocations (a counting global allocator) around password-grant token requests (one `LOGIN` event each) against
//! an in-process server (`start-dev`, `dev-mem`, ephemeral ports). Allocation counts move by a few dozen between
//! processes (random ids, hash seeds), so each process compares itself: its requests alternate between master
//! listing `jboss-logging` (`on`) and master listing no listener (`off`), and it reports the difference of the
//! medians, i.e. what the listener costs a token request. The counter is process-wide (the server answers on its own
//! runtime's threads, so a thread-local count would miss the request), so whatever else the process allocates
//! meanwhile lands in a sample too: before each request the child waits for the allocator to go quiet, which drops
//! what would otherwise get in (the User-Agent parser compiling on a blocking thread during the measured
//! requests put 15k-60k allocations into 10 of 15 samples on GitRiver and the medians said -905). What still gets in
//! is a few allocations of jitter in single samples, in both directions (ci-w148 had one `off` sample at
//! 5714 against a spread of 5714..5728 and `on` at 5721..5726, so fewest-minus-fewest said 7 against a bound of 5
//! while the medians agreed at 5722). A later run found the larger, deterministic bias: per-request allocations
//! climb by ~16 per request over the run (5352 .. 5800 in 15 samples, unloaded as well as on CI), so with `on` always
//! measured just before `off` the medians differed by ~-14 whatever the listener did; the pair order alternates. A single sample, however low, must not decide: the statistic is the median,
//! which tolerates seven outliers of 15 on either side, while the listener's cost is in every `on` sample and moves
//! the median by the whole cost. The logger is set
//! up once per process, so the two logging setups run as two children of this binary:
//!
//! - `default`: default logging; the listener must cost (almost) nothing, the line is not built;
//! - `debug`: `--log-level=info,org.keycloak.events:debug`; the line is built and printed, which must show.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call is forwarded to `System`; the counter is a side effect only.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const MODE: &str = "KEYCLOAK_RS_ALLOC_EVENT_LINE_MODE";
// Both even: the first measured iteration runs `on` first, and measured iterations come in (on-first, off-first) pairs.
const WARMUP: usize = 4;
const MEASURED: usize = 16;
const TOKEN_PATH: &str = "/realms/master/protocol/openid-connect/token";
const TOKEN_BODY: &str = "grant_type=password&client_id=admin-cli&username=admin&password=admin";

#[test]
fn token_request_builds_no_event_line_under_default_logging() {
    if let Ok(mode) = std::env::var(MODE) {
        child(&mode);
        return;
    }
    let default = measure("default");
    let debug = measure("debug");
    println!(
        "allocations jboss-logging adds to a token request (median of {} pair means of on - off, {MEASURED} iterations): \
         default logging {default}, org.keycloak.events:debug {debug}",
        MEASURED / 2
    );
    // Measured 2026-10-13 (debug build, medians): default -1..0, debug 58..62. Building the line alone (its `String`
    // growing field by field, sanitized detail keys, the authentication session ids) is ~32 allocations of those: a
    // build that made the line before asking `logging::enabled` measured default 32, debug 93. Minima (
    // 2026-11-11): default 1, debug 71. Medians: ci-w148 default 0, debug 72.
    assert!(
        debug >= 20,
        "building and logging the event line should cost allocations: {debug}"
    );
    assert!(
        default.abs() <= 5,
        "under default logging jboss-logging should cost a token request no allocations: {default}"
    );
}

/// Runs this test in a child process in `mode` and returns the allocations it reports `jboss-logging` adding to a
/// token request.
fn measure(mode: &str) -> i64 {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "token_request_builds_no_event_line_under_default_logging",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(MODE, mode)
        .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
        .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{mode} child failed: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    // One LOGIN line per request with the listener on, and only with `org.keycloak.events` at DEBUG; the one token
    // request for the admin token is made with the listener on.
    let lines = stdout
        .lines()
        .filter(|l| l.contains("type=\"LOGIN\""))
        .count();
    let expected = if mode == "debug" {
        1 + WARMUP + MEASURED
    } else {
        0
    };
    assert_eq!(
        lines, expected,
        "{mode}: LOGIN event lines printed\n{stdout}"
    );
    println!(
        "{}",
        stdout
            .lines()
            .filter(|l| l.contains("sorted") || l.contains("request order"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("LISTENER_ALLOCATIONS="))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("{mode} child reported no count:\n{stdout}"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn child(mode: &str) {
    let home = std::env::temp_dir().join(format!(
        "keycloak-rs-alloc-event-line-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port();
    let mut args = vec![
        format!("-Dkc.home.dir={}", home.display()),
        "start-dev".to_owned(),
        "--db=dev-mem".to_owned(),
        format!("--http-port={port}"),
        format!("--http-management-port={}", free_port()),
    ];
    if mode == "debug" {
        args.push("--log-level=info,org.keycloak.events:debug".to_owned());
    }
    std::thread::spawn(move || keyclaw::cli::launcher::kc_sh(args));
    let started = Instant::now();
    while request(port, "GET", "/realms/master", &[], "").0 != 200 {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "server did not start"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let token = access_token(&request(port, "POST", TOKEN_PATH, &[], TOKEN_BODY).1);
    let auth = format!("Bearer {token}");
    let listeners = |list: &str| {
        let (status, body) = request(
            port,
            "PUT",
            "/admin/realms/master/events/config",
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            &format!(r#"{{"eventsListeners":[{list}]}}"#),
        );
        assert_eq!(status, 204, "events config update: {body}");
    };
    let mut on = Vec::with_capacity(MEASURED);
    let mut off = Vec::with_capacity(MEASURED);
    for i in 0..WARMUP + MEASURED {
        // Every request allocates a little more than the one before (the sorted series below climb by ~16 per
        // request: state the server accumulates per login), so the second setup of a pair would always measure
        // higher. Reversing the order on odd iterations (on,off,off,on,...) puts both setups at the same mean
        // position, which cancels a linear climb out of the medians.
        let mut pair = [(r#""jboss-logging""#, &mut on), ("", &mut off)];
        if i % 2 == 1 {
            pair.reverse();
        }
        for (list, counts) in pair {
            listeners(list);
            quiet();
            let before = ALLOCATIONS.load(Ordering::SeqCst);
            let (status, body) = request(port, "POST", TOKEN_PATH, &[], TOKEN_BODY);
            let after = ALLOCATIONS.load(Ordering::SeqCst);
            assert_eq!(status, 200, "token request: {body}");
            if i >= WARMUP {
                counts.push(after - before);
            }
        }
    }
    println!("{mode} on: allocations per token request, in request order (sorted below): {on:?}");
    println!("{mode} off: allocations per token request, in request order (sorted below): {off:?}");
    // Iteration k's on - off carries the climb with the sign of its order (on first: -c, off first: +c), so the mean
    // of an (on-first, off-first) pair of iterations is the listener's cost with the climb gone, and the median of
    // those means keeps the outlier resistance that single samples lack.
    let mut means: Vec<u64> = (0..MEASURED / 2)
        .map(|k| {
            let d = |j: usize| on[j] as i64 - off[j] as i64;
            // Shifted so the values stay unsigned for `median`.
            ((d(2 * k) + d(2 * k + 1)) / 2 + 1_000_000) as u64
        })
        .collect();
    means.sort_unstable();
    println!(
        "{mode} pair means of on - off, sorted: {:?}",
        means
            .iter()
            .map(|m| *m as i64 - 1_000_000)
            .collect::<Vec<_>>()
    );
    println!("LISTENER_ALLOCATIONS={}", median(&means) - 1_000_000);
    let _ = std::fs::remove_dir_all(&home);
    // The server thread never returns; the process ends with the test's success.
    std::process::exit(0);
}

/// The median of sorted samples (the mean of the two middle ones for an even count, rounded towards zero).
fn median(sorted: &[u64]) -> i64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2] as i64
    } else {
        ((sorted[n / 2 - 1] + sorted[n / 2]) / 2) as i64
    }
}

/// Waits (at most two seconds) until nothing in the process has allocated for `QUIET`: the server's work for the
/// previous request, and anything it runs in the background, has settled.
fn quiet() {
    const QUIET: Duration = Duration::from_millis(30);
    let started = Instant::now();
    let mut seen = ALLOCATIONS.load(Ordering::SeqCst);
    while started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(QUIET);
        let now = ALLOCATIONS.load(Ordering::SeqCst);
        if now == seen {
            return;
        }
        seen = now;
    }
}

fn access_token(body: &str) -> String {
    let start = body.find("\"access_token\":\"").expect("access token") + 16;
    body[start..start + body[start..].find('"').unwrap()].to_owned()
}

/// One HTTP/1.1 request on its own connection (`Connection: close`), read to the end.
fn request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return (0, String::new());
    };
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if method == "POST" && headers.is_empty() {
        head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
    }
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    head.push_str(body);
    if stream.write_all(head.as_bytes()).is_err() {
        return (0, String::new());
    }
    let mut answer = Vec::with_capacity(1 << 16);
    let _ = stream.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, answer)
}
