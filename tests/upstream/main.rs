//! Rust ports of upstream tests that cannot run unmodified against keycloak-rs (seam 5 of the testing workflow,
//! "Log categories and libraries keycloak-rs does not have"). One module per upstream class; each test is named after the
//! upstream assert it ports and the skip list entry of that test (`upstream-tests/**/skips/not-applicable/`) cites it.

#[path = "../common/keyclaw_home.rs"]
mod keyclaw_home;
#[path = "../common/port_guard.rs"]
mod port_guard;
mod logging;

mod tracing;
