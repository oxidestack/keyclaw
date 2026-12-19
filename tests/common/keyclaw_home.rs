//! Putting the keyclaw binary into a server home and starting it: what every harness that
//! copy-then-execs `bin/kc.sh` shares.

#![allow(dead_code)] // not every harness uses every helper

use std::path::Path;
use std::time::{Duration, Instant};

/// Puts the keyclaw binary at `kc_sh` without opening it for writing. A copy is open for writing while it is written,
/// and on Linux a fork by another test thread in that window holds the write descriptor until its exec, so exec of the
/// copy fails with ETXTBSY; a temp name plus rename would not help, as the descriptor is on the inode. A hard link has
/// no writer. keyclaw finds its home through `current_exe`, which keeps the link's path. A copy remains the fallback
/// when the temp dir is on another filesystem; [`spawn_retrying`] covers its window.
pub fn install_keyclaw(kc_sh: &Path) {
    let exe = env!("CARGO_BIN_EXE_keyclaw");
    if std::fs::hard_link(exe, kc_sh).is_err() {
        std::fs::copy(exe, kc_sh).unwrap();
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn busy(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ExecutableFileBusy
}

/// Spawns `command`, retrying while exec reports ETXTBSY (a copied binary still held open for writing by another
/// test thread's not-yet-exec'd fork). The window closes when that child execs, so a short wait ends it.
pub fn spawn_retrying(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    let deadline = deadline();
    loop {
        match command.spawn() {
            Err(e) if busy(&e) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// [`spawn_retrying`] for a `std` command whose output is wanted.
pub fn output_retrying(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Output> {
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    spawn_retrying(command)?.wait_with_output()
}

/// [`spawn_retrying`] for a tokio command.
pub fn spawn_retrying_tokio(
    command: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    let deadline = deadline();
    loop {
        match command.spawn() {
            Err(e) if busy(&e) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}
