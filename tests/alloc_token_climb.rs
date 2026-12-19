//! The probe: how a password-grant token request's allocation count moves with the number of earlier
//! requests. Prints the chronological series for one variant (`KEYCLOAK_RS_CLIMB_VARIANT`):
//! `plain` (login after login), `put` (an events-config PUT between logins), `logout` (every session is removed
//! through the admin API after its login), `trace` (backtraces of the allocations of requests 3, 13, 23, 33 grouped by
//! call path: CAT = by h2-rs phase, IDX = by h2-rs frames). `KEYCLOAK_RS_CLIMB_VARIANTS=plain,trace` picks variants.
//! Finding: the climb is `estimate_memory` in h2-rs's page split check (crates/h2-rs/src/mvstore/store.rs), bounded
//! by `keys_per_page` (48): a sawtooth that drops at every leaf split, not O(prior logins).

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
        if ARMED.load(Ordering::Relaxed) {
            trace_alloc();
        }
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

static ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TRACES: std::sync::Mutex<Vec<std::backtrace::Backtrace>> = std::sync::Mutex::new(Vec::new());
thread_local! { static IN_TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

fn trace_alloc() {
    if IN_TRACE.try_with(|c| c.replace(true)).unwrap_or(true) {
        return;
    }
    let bt = std::backtrace::Backtrace::force_capture();
    if let Ok(mut t) = TRACES.lock() {
        t.push(bt);
    }
    let _ = IN_TRACE.try_with(|c| c.set(false));
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const VARIANT: &str = "KEYCLOAK_RS_CLIMB_VARIANT";
const N: usize = 160;
const TOKEN_PATH: &str = "/realms/master/protocol/openid-connect/token";
const TOKEN_BODY: &str = "grant_type=password&client_id=admin-cli&username=admin&password=admin";

#[test]
#[ignore = "probe: prints series, asserts nothing; run with --ignored --nocapture"]
fn token_request_allocation_series() {
    if let Ok(v) = std::env::var(VARIANT) {
        child(&v);
        return;
    }
    for v in std::env::var("KEYCLOAK_RS_CLIMB_VARIANTS")
        .unwrap_or("plain,put,logout".into())
        .split(',')
    {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "token_request_allocation_series",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(VARIANT, v)
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{v}: {s}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        for l in s.lines().filter(|l| {
            l.starts_with("SERIES")
                || l.starts_with("TRACE")
                || l.starts_with("CAT")
                || l.starts_with("IDX")
        }) {
            println!("{l}");
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn child(variant: &str) {
    let home = std::env::temp_dir().join(format!("keycloak-rs-climb-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port();
    let args = vec![
        format!("-Dkc.home.dir={}", home.display()),
        "start-dev".to_owned(),
        "--db=dev-mem".to_owned(),
        format!("--http-port={port}"),
        format!("--http-management-port={}", free_port()),
    ];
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
    let mut series = Vec::new();
    for i in 0..N {
        let trace = variant == "trace" && (i % 10 == 3);
        if variant == "put" {
            let (st, _) = request(
                port,
                "PUT",
                "/admin/realms/master/events/config",
                &[
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                r#"{"eventsListeners":["jboss-logging"]}"#,
            );
            assert_eq!(st, 204);
        }
        quiet();
        if trace {
            TRACES.lock().unwrap().clear();
            ARMED.store(true, Ordering::SeqCst);
        }
        let before = ALLOCATIONS.load(Ordering::SeqCst);
        let (status, body) = request(port, "POST", TOKEN_PATH, &[], TOKEN_BODY);
        let after = ALLOCATIONS.load(Ordering::SeqCst);
        if trace {
            ARMED.store(false, Ordering::SeqCst);
            let traces = std::mem::take(&mut *TRACES.lock().unwrap());
            let mut by: std::collections::BTreeMap<String, usize> = Default::default();
            let mut dumped = false;
            let mut cat: std::collections::BTreeMap<String, usize> = Default::default();
            for t in &traces {
                let text = format!("{t}");
                if !dumped
                    && i != 3
                    && text.contains("with_capacity_in")
                    && text.contains("::set")
                    && text.contains("update_one")
                {
                    dumped = true;
                }
                let mut sig = String::new();
                for l in text.lines() {
                    for f in [
                        "put_if_absent",
                        "primary_add",
                        "secondary",
                        "index_add",
                        "add_row",
                        "DataType as core::clone::Clone",
                        "update_one",
                        "Update",
                        "delete",
                        "remove",
                    ] {
                        if l.contains(f) && !sig.contains(f) {
                            sig.push_str(f);
                            sig.push(',');
                        }
                    }
                }
                *cat.entry(sig).or_default() += 1;
                if text.contains("index_add") && !text.contains("DataType as core::clone::Clone") {
                    let frames: Vec<&str> = text
                        .lines()
                        .filter(|l| l.contains(" at ./crates/h2-rs"))
                        .map(str::trim)
                        .take(7)
                        .collect();
                    println!("IDX {i} {}", frames.join(" < "));
                }
                let frames: Vec<&str> = text
                    .lines()
                    .filter(|l| l.contains("keyclaw::") || l.contains("h2database::"))
                    .map(str::trim)
                    .take(12)
                    .collect();
                *by.entry(frames.join(" <- ")).or_default() += 1;
            }
            println!("CAT {i} {cat:?}");
            for (k, v) in by {
                println!("TRACE {i} {v} {k}");
            }
        }
        assert_eq!(status, 200, "{body}");
        series.push(after - before);
        if variant == "logout" {
            let (st, _) = request(
                port,
                "POST",
                "/admin/realms/master/logout-all",
                &[
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                "",
            );
            println!("logout-all status {st}");
        }
    }
    println!("SERIES {variant}: {series:?}");
    let _ = std::fs::remove_dir_all(&home);
    std::process::exit(0);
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
