//! Freezing a harness-started server with SIGSTOP so that it demonstrably answers nothing.
//!
//! `kill -STOP` only queues the signal. A Linux group stop completes thread by thread, each when it next returns to
//! user mode, so on a loaded host a worker that has not been scheduled yet still serves a request that arrives after
//! `kill` returned: a stopped keyclaw answered a step with its own 404 in CI (pipeline 01a20eaf, `test-oracle-2of3`),
//! and a stand-alone multi-threaded server answered 6 of 200 requests that way with 24 busy loops on 2 CPUs. [`freeze`]
//! therefore waits until every thread of the process is stopped before it returns.

#![allow(dead_code)] // only the oracle harness freezes a server

use std::time::{Duration, Instant};

/// How long the process may take to stop everywhere before the harness gives up (a starved host, not a stop).
const BUDGET: Duration = Duration::from_secs(60);

fn signal(sig: &str, pid: u32) {
    let status = std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .expect("kill");
    assert!(status.success(), "kill {sig} {pid}");
}

/// The states (`R`, `S`, `T`, ...) of the process's threads: `/proc/<pid>/task/*/stat` on Linux, else the process's
/// own state from `ps` (macOS suspends the whole task at once).
fn thread_states(pid: u32) -> Option<Vec<char>> {
    if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        let mut states = Vec::new();
        for task in tasks.flatten() {
            // A thread that exited between the listing and the read has no file: it is not running either.
            let Ok(stat) = std::fs::read_to_string(task.path().join("stat")) else {
                continue;
            };
            // `pid (comm) S ...`: the command may hold spaces and parentheses, so cut after the last one.
            states.push(stat.rsplit_once(')')?.1.trim_start().chars().next()?);
        }
        return Some(states);
    }
    let out = std::process::Command::new("ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.trim().chars().next().map(|c| vec![c])
}

fn all_stopped(states: &[char]) -> bool {
    !states.is_empty() && states.iter().all(|s| matches!(s, 'T' | 't'))
}

/// SIGSTOPs `pid` and returns once every thread of it is stopped.
pub fn freeze(pid: u32) {
    signal("-STOP", pid);
    let deadline = Instant::now() + BUDGET;
    loop {
        match thread_states(pid) {
            Some(states) if all_stopped(&states) => return,
            states if Instant::now() > deadline => {
                panic!(
                    "process {pid} did not stop within {BUDGET:?} of SIGSTOP; thread states {states:?}"
                )
            }
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// SIGCONT for a process [`freeze`] stopped.
pub fn thaw(pid: u32) {
    signal("-CONT", pid);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_frozen_process_has_every_thread_stopped_and_answers_nothing() {
        // A child with eight accept threads: `python3 -c` where there is one, else the test skips.
        let Ok(mut child) = std::process::Command::new("python3")
            .args([
                "-c",
                "import socket,threading\n\
                 s=socket.socket();s.bind(('127.0.0.1',0));s.listen(64)\n\
                 print(s.getsockname()[1],flush=True)\n\
                 def w():\n\
                 \twhile True:\n\
                 \t\tc,_=s.accept();c.recv(10);c.sendall(b'alive');c.close()\n\
                 [threading.Thread(target=w,daemon=True).start() for _ in range(8)]\n\
                 threading.Event().wait()",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        let mut line = String::new();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        let port: u16 = line.trim().parse().unwrap();
        let pid = child.id();
        for _ in 0..20 {
            freeze(pid);
            assert!(all_stopped(&thread_states(pid).unwrap()));
            let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            conn.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            conn.write_all(b"x").unwrap();
            let mut buf = [0u8; 8];
            assert!(conn.read(&mut buf).is_err(), "a frozen process answered");
            thaw(pid);
            let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            conn.write_all(b"x").unwrap();
            assert_eq!(conn.read(&mut buf).unwrap(), 5, "a thawed process answers");
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
