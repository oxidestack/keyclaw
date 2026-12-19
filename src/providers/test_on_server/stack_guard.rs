//! Guards the debug-build stack use of the dispatchers (after 1329 and 1342).
//!
//! In a debug build every awaited future gets its own stack slot per call site, so a dispatcher `body` that awaits its
//! arms in place has a poll frame that grows with every arm and every store future (`run_on_server::body` 793 KB,
//! `test_on_server::body` 643 KB before they were boxed), and a Tokio worker's 1.5-2 MiB stack overflows once the
//! store futures grow. Each test here polls one dispatcher with a per-module stack budget left (no store is
//! installed, so the arm fails at its first read: its frames are on the stack by then) and aborts the test binary with
//! "has overflowed its stack" when the dispatcher's own frames need more. Linux only: the stack is found through
//! `/proc/self/maps`.

use std::future::Future;

/// Stack left to a dispatcher plus the arm it starts, per module, a few percent above what the boxed code needs and
/// below what the unboxed code needed (x86_64 stand: with the budgets below the old consent,
/// auth-session and concurrency dispatchers overflowed and the boxed ones pass; `session_model`'s deepest arm,
/// `test_create_sessions`, has a 102 KB frame of its own, hence its larger figure). A real worker has 1.5-2 MiB.
const CONSENT: usize = 96 * 1024;
const AUTH_SESSION: usize = 128 * 1024;
const CONCURRENCY: usize = 96 * 1024;
const SESSION: usize = 128 * 1024;
const RUN: usize = 128 * 1024;

/// The lowest usable address of the calling thread's stack.
fn stack_bottom() -> usize {
    let local = 0u8;
    let here = std::hint::black_box(&local) as *const u8 as usize;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    maps.lines()
        .filter_map(|l| {
            let (start, end) = l.split(' ').next()?.split_once('-')?;
            Some((
                usize::from_str_radix(start, 16).ok()?,
                usize::from_str_radix(end, 16).ok()?,
            ))
        })
        .find(|&(start, end)| start <= here && here < end)
        .unwrap()
        .0
}

/// Calls `f` once at most `left` bytes above `bottom`, spending the excess in frames of 4 KiB (a thread's stack is
/// not the size asked for).
#[inline(never)]
fn with_stack_left(bottom: usize, left: usize, f: &mut dyn FnMut()) {
    let pad = [0u8; 4096];
    let here = std::hint::black_box(&pad) as *const [u8; 4096] as usize;
    if here - bottom > left {
        with_stack_left(bottom, left, f);
    } else {
        f();
    }
}

/// Runs the future `make` builds with `left` bytes of stack, panics of the arm (no store) allowed.
fn on_small_stack<F: Future>(
    name: &'static str,
    left: usize,
    make: impl Fn() -> F + Send + 'static,
) {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(4 * left)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            with_stack_left(stack_bottom(), left, &mut || {
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    runtime.block_on(make())
                }));
                drop(ran);
            });
        })
        .unwrap()
        .join()
        .unwrap();
}

mod linux {
    use super::{AUTH_SESSION, CONCURRENCY, CONSENT, RUN, SESSION, on_small_stack};
    use crate::providers::test_on_server::{
        Test, auth_session_model, concurrency_model, consent_model, run, session_model,
    };

    #[test]
    fn consent_model_dispatches_on_a_small_stack() {
        for b in [
            consent_model::Body::Basic,
            consent_model::Body::DeleteClientStorage,
        ] {
            on_small_stack("consent-model-small-stack", CONSENT, move || {
                consent_model::body(consent_model::Variant::Local, b)
            });
        }
    }

    #[test]
    fn auth_session_model_dispatches_on_a_small_stack() {
        on_small_stack("auth-session-small-stack", AUTH_SESSION, || {
            auth_session_model::body(auth_session_model::Body::LoginSessionsCrud)
        });
    }

    #[test]
    fn concurrency_model_dispatches_on_a_small_stack() {
        on_small_stack("concurrency-small-stack", CONCURRENCY, || {
            concurrency_model::body(concurrency_model::Concurrent::PersistClient)
        });
    }

    #[test]
    fn session_model_dispatches_on_a_small_stack() {
        on_small_stack("session-model-small-stack", SESSION, || {
            session_model::body(session_model::Body::CreateSessions)
        });
    }

    #[test]
    fn test_on_server_runs_on_a_small_stack() {
        on_small_stack("test-on-server-small-stack", RUN, || {
            run(Test::Consent(
                consent_model::Variant::Local,
                consent_model::Body::Basic,
            ))
        });
    }
}
