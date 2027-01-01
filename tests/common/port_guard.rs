//! A harness-started keyclaw's port must lead to keyclaw.
//!
//! keyclaw binds `[::]:<port>` with `SO_REUSEADDR`, as the JVM does. macOS then lets another process bind
//! `127.0.0.1:<same port>` beside it (`ssh -L`, a Docker VM's port forwarder: both set `SO_REUSEADDR`), and a connection
//! to `127.0.0.1:<port>` goes to the more specific listener. A whole scenario got an OpenSSH banner from "keyclaw's"
//! port that way (`SSH-2.0-OpenSSH_9.6p1 ... Invalid SSH identification string`: 33 differences, the shard-2/3 run of
//! CI). Linux refuses the second bind, so there the listing never shows a stranger. [`foreign_listeners`]
//! names any listener on the ports that is not the server, so the harness restarts the server on other ports, or
//! fails with the culprit named instead of a behaviour difference. A harness that cannot restart chooses the ports
//! itself, before the start, among those nobody holds ([`bind_ports`]).

#![allow(dead_code)] // each test binary uses part of this

/// The pids listening on TCP `port` on this host (`lsof`); `None` where `lsof` is not installed.
pub fn listeners(port: u16) -> Option<Vec<u32>> {
    let out = std::process::Command::new("lsof")
        .args(["-nP", "-Fp", &format!("-iTCP:{port}"), "-sTCP:LISTEN"])
        .output()
        .ok()?;
    // lsof exits 1 when nothing matches: an empty list, not a failure.
    let text = String::from_utf8_lossy(&out.stdout);
    let mut pids: Vec<u32> = text
        .lines()
        .filter_map(|l| l.strip_prefix('p')?.parse().ok())
        .collect();
    pids.sort_unstable();
    pids.dedup();
    Some(pids)
}

/// A description of every listener on `ports` that is not process `server`, empty when the ports are the server's alone.
pub fn foreign_listeners(server: u32, ports: &[u16]) -> Vec<String> {
    foreign_among(server, ports, &listeners)
}

/// [`foreign_listeners`] over a given listing of the pids on a port (the unit test filters out what its neighbours'
/// forks hold).
fn foreign_among(
    server: u32,
    ports: &[u16],
    list: &dyn Fn(u16) -> Option<Vec<u32>>,
) -> Vec<String> {
    let mut found = Vec::new();
    for &port in ports {
        for pid in list(port).unwrap_or_default() {
            if pid != server {
                let command = std::process::Command::new("ps")
                    .args(["-o", "command=", "-p", &pid.to_string()])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .unwrap_or_default();
                found.push(format!("port {port}: pid {pid} `{command}`"));
            }
        }
    }
    found
}

/// How many times a harness starts keyclaw before it gives up on finding ports no stranger listens on.
pub const ATTEMPTS: usize = 5;

/// Where [`bind_ports`] chooses from: below the kernel's ephemeral ranges (Linux from 32768, macOS from 49152), so no
/// port-0 bind and no forwarder that takes any free port lands on a chosen one.
const CHOSEN: std::ops::Range<u16> = 20000..28000;

/// An endless run over [`CHOSEN`] from a start that differs between processes; no port comes twice within a process
/// until the range is used up, so parallel tests do not choose each other's.
fn candidates() -> impl Iterator<Item = u16> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    static START: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let len = u32::from(CHOSEN.end - CHOSEN.start);
    let start = *START.get_or_init(|| {
        let time = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        (std::process::id().wrapping_mul(7919) ^ time.subsec_nanos()) % len
    });
    std::iter::repeat_with(move || {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        CHOSEN.start + ((start + next % len) % len) as u16
    })
}

/// Who holds `port`, `None` when it is free: a listener `lsof` names (on any address), or one that accepts a loopback
/// connection although `lsof` does not show it (another user's, or no `lsof` here).
fn holder(port: u16) -> Option<String> {
    let named = foreign_listeners(0, &[port]);
    if !named.is_empty() {
        return Some(named.join("; "));
    }
    let loopbacks: [std::net::IpAddr; 2] = [
        std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::Ipv6Addr::LOCALHOST.into(),
    ];
    loopbacks
        .into_iter()
        .any(|ip| std::net::TcpStream::connect((ip, port)).is_ok())
        .then(|| format!("port {port}: a listener `lsof` does not name"))
}

/// The first `count` of `candidates` nobody holds, [`ATTEMPTS`] tries for each; the failure is the last holder.
fn pick(count: usize, candidates: &mut dyn Iterator<Item = u16>) -> Result<Vec<u16>, String> {
    let mut chosen = Vec::with_capacity(count);
    let mut held = String::from("no candidate left");
    while chosen.len() < count {
        let mut found = false;
        for port in candidates.take(ATTEMPTS) {
            match holder(port) {
                None => {
                    chosen.push(port);
                    found = true;
                    break;
                }
                Some(by) => {
                    eprintln!("harness: {by}; choosing another port");
                    held = by;
                }
            }
        }
        if !found {
            return Err(held);
        }
    }
    Ok(chosen)
}

/// The `KEYCLOAK_RS_BIND_PORTS` of a server that must not start twice (its database or data directory keeps what a
/// start wrote): ports chosen before the start, each free when chosen. Port 0 would let the kernel hand the server a
/// port another process already listens on, which only [`check`] sees, after the start. A port taken between the choice
/// and the server's bind fails that bind, and so the test.
pub fn bind_ports() -> String {
    let ports = pick(3, &mut candidates())
        .unwrap_or_else(|held| panic!("harness error: no free port in {ATTEMPTS} tries: {held}"));
    format!("8080:{},9000:{},8443:{}", ports[0], ports[1], ports[2])
}

/// The ports keyclaw reports in its ports file (`http=54321,management=54322`): the roles it bound, nothing else.
pub fn bound_ports(ports_file: &std::path::Path) -> Vec<u16> {
    std::fs::read_to_string(ports_file)
        .unwrap_or_default()
        .split(',')
        .filter_map(|pair| pair.split_once('=')?.1.trim().parse().ok())
        .filter(|port| *port != 0)
        .collect()
}

/// Lists the strangers on the ports `ports_file` names. When there are some, kills and reaps `child` (a restart, or
/// the culprit in the failure, must not leave a server running) and returns the description.
pub fn check(child: &mut std::process::Child, ports_file: &std::path::Path) -> Result<(), String> {
    let strangers = foreign_listeners(child.id(), &bound_ports(ports_file));
    if strangers.is_empty() {
        return Ok(());
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(strangers.join("; "))
}

/// The panic for a harness whose server state outlives a restart (a database, a data directory): it cannot start
/// again on other ports, so the failure names the culprit instead of a behaviour difference.
pub fn fail(what: &str, culprit: &str) -> ! {
    panic!("harness error: another process listens on the port keyclaw bound for {what}: {culprit}")
}

/// Copies `home` without its `bin` (the server binary, hard-linked or large) to `<home>.snapshot`.
pub fn snapshot(home: &std::path::Path) -> std::path::PathBuf {
    let mut name = home.as_os_str().to_owned();
    name.push(".snapshot");
    let snap = std::path::PathBuf::from(name);
    let _ = std::fs::remove_dir_all(&snap);
    copy_tree(home, &snap, true);
    snap
}

/// Puts `home` back as [`snapshot`] found it (its `bin` stays).
pub fn restore(home: &std::path::Path, snap: &std::path::Path) {
    for entry in std::fs::read_dir(home).unwrap().flatten() {
        if entry.file_name() != "bin" {
            let path = entry.path();
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(path);
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    copy_tree(snap, home, false);
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path, skip_bin: bool) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        if skip_bin && entry.file_name() == "bin" {
            continue;
        }
        let target = to.join(entry.file_name());
        match entry.file_type() {
            Ok(t) if t.is_dir() => copy_tree(&entry.path(), &target, false),
            Ok(t) if t.is_symlink() => {
                if let Ok(link) = std::fs::read_link(entry.path()) {
                    let _ = std::os::unix::fs::symlink(link, target);
                }
            }
            _ => {
                let _ = std::fs::copy(entry.path(), target);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_ports_reads_the_roles_the_server_bound() {
        let file = std::env::temp_dir().join(format!(
            "pg-ports-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&file, "http=1234,management=5678").unwrap();
        assert_eq!(bound_ports(&file), vec![1234, 5678]);
        let _ = std::fs::remove_file(&file);
        assert!(bound_ports(&file).is_empty());
    }

    /// The parent of `pid` (`ps`), `None` when it is gone.
    fn parent(pid: u32) -> Option<u32> {
        let out = std::process::Command::new("ps")
            .args(["-o", "ppid=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }

    /// The listing of `port` without the children of this process. Another test of the same binary that spawns a
    /// process holds every socket of this one, as a forked child, until its `exec` closes them: `lsof` then names the
    /// child's pid beside ours (the CI `postgres` job saw `[19216, 19254]`). A child is not a stranger here: the
    /// stranger this test plants is another process, `me + 1`, which no fork of ours can be.
    fn without_our_forks(port: u16, me: u32) -> Option<Vec<u32>> {
        let mut pids = listeners(port)?;
        // A pid `ps` no longer knows exited between the two commands, so it is not a listener either.
        pids.retain(|pid| *pid == me || matches!(parent(*pid), Some(p) if p != me));
        Some(pids)
    }

    const HOLDS: [&str; 4] = ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0", "[::]:0"];

    #[test]
    fn a_held_port_is_passed_over() {
        for address in HOLDS {
            let held = std::net::TcpListener::bind(address).unwrap();
            let port = held.local_addr().unwrap().port();
            let chosen = pick(1, &mut [port].into_iter().chain(candidates())).unwrap();
            assert_ne!(
                chosen,
                [port],
                "held on {address}: {:?}",
                foreign_listeners(0, &[port])
            );
        }
    }

    #[test]
    fn the_last_failure_names_the_port_and_its_holder() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let mut tries = 0;
        let mut same = std::iter::repeat_with(|| {
            tries += 1;
            port
        });
        let failure = pick(1, &mut same).unwrap_err();
        assert_eq!(tries, ATTEMPTS);
        assert!(failure.contains(&format!("port {port}: ")), "{failure}");
        if listeners(port).is_some() {
            let holder = format!("pid {} ", std::process::id());
            assert!(failure.contains(&holder), "{failure}");
        }
    }

    #[test]
    fn a_listener_that_is_not_the_server_is_named() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let me = std::process::id();
        if listeners(port).is_none() {
            return; // no lsof here
        }
        let ours = |p: u16| without_our_forks(p, me);
        assert_eq!(ours(port), Some(vec![me]));
        assert!(foreign_among(me, &[port], &ours).is_empty());
        let named = foreign_among(me + 1, &[port], &ours);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(named[0].contains(&format!("port {port}: pid {me}")));
        drop(held);
        assert!(foreign_among(me, &[port], &ours).is_empty());
    }
}
