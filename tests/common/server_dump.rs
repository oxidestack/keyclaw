//! What a harness-started keyclaw was doing when a scenario step got no answer: whether the process is
//! alive or how it exited, its thread stacks, its last stdout and stderr lines and whether its listeners
//! still answer a probe. The report is text for a failure message; nothing here
//! changes a timeout or a comparison, and every tool it tries is optional.

#![allow(dead_code)] // each test binary uses part of this

use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// How many stderr lines are kept, and how many lines of one tool's output a report carries.
const STDERR_LINES: usize = 40;
const SECTION_LINES: usize = 400;
/// Budget of one stack tool and of the probe.
const TOOL_BUDGET: Duration = Duration::from_secs(20);
const PROBE_BUDGET: Duration = Duration::from_secs(3);

/// The last lines a server wrote to stderr; [`tee`] fills it while forwarding every line to the harness's own stderr.
#[derive(Clone, Default)]
pub struct StderrTail(Arc<Mutex<VecDeque<String>>>);

impl StderrTail {
    /// Forwards `stderr` to this process's stderr line by line and remembers the last lines.
    pub fn tee(stderr: tokio::process::ChildStderr) -> Self {
        Self::tee_reader(stderr, true)
    }

    /// The same for a server's stdout, kept (not forwarded) so a report can say what the server last logged there.
    pub fn keep(stdout: impl tokio::io::AsyncRead + Unpin + Send + 'static) -> Self {
        Self::tee_reader(stdout, false)
    }

    fn tee_reader(
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        forward: bool,
    ) -> Self {
        let tail = Self::default();
        let keep = tail.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if forward {
                    eprintln!("{line}");
                }
                keep.push(line);
            }
        });
        tail
    }

    /// Remembers one line, dropping the oldest past [`STDERR_LINES`].
    pub fn push(&self, line: String) {
        let mut lines = self.0.lock().unwrap();
        if lines.len() == STDERR_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
}

/// What a report needs to know about the server: its pid (`None` once tokio has reaped it), the ports to probe, and
/// the tails of its two output streams.
pub struct Subject<'a> {
    pub pid: Option<u32>,
    pub http_port: u16,
    /// `None` when keyclaw bound no management interface (plain `start-dev` has none: health, metrics and the OpenAPI
    /// document switch it on), so a refused connection there says nothing about the process.
    pub management_port: Option<u16>,
    pub stdout: &'a StderrTail,
    pub stderr: &'a StderrTail,
}

fn tail_text(tail: &StderrTail) -> String {
    let lines = tail.lines();
    if lines.is_empty() {
        "  (nothing written)".to_owned()
    } else {
        lines
            .iter()
            .map(|l| format!("  | {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Process state from `/proc/<pid>/stat`: the state letter and, for a zombie, the wait status field (`exit_code`,
/// field 52), which says how the process ended before anything reaped it. `None` where there is no `/proc` entry.
fn proc_state(pid: u32) -> Option<(char, Option<i32>)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(") ")?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let state = fields.first()?.chars().next()?;
    // `rest` starts at field 3, so field 52 is index 49.
    Some((state, fields.get(49).and_then(|f| f.parse().ok())))
}

/// A wait status as words: `exited with code 1`, `killed by signal 9 (core dumped)`.
fn describe_wait_status(status: i32) -> String {
    let signal = status & 0x7f;
    if signal == 0 {
        format!("exited with code {}", (status >> 8) & 0xff)
    } else if signal == 0x7f {
        format!("stopped (wait status {status:#x})")
    } else {
        let core = if status & 0x80 != 0 {
            " (core dumped)"
        } else {
            ""
        };
        format!("killed by signal {signal}{core}")
    }
}

/// Whether the keyclaw process is alive, and how it ended if it did not survive: the one fact a refused probe cannot
/// give.
fn process_line(pid: Option<u32>) -> String {
    let Some(pid) = pid else {
        return "exited (the harness already reaped it; its status is not kept)".to_owned();
    };
    match proc_state(pid) {
        Some(('Z', Some(status))) => format!(
            "EXITED, not yet reaped: {} (wait status {status:#x}, pid {pid})",
            describe_wait_status(status)
        ),
        Some(('Z', None)) => format!("EXITED, not yet reaped (pid {pid}; no status in /proc)"),
        Some((state, _)) => format!("alive (pid {pid}, main thread state {state})"),
        None => ps_state(pid),
    }
}

/// Without `/proc` (macOS): `ps` knows whether the pid is still there and whether it is a zombie.
fn ps_state(pid: u32) -> String {
    match std::process::Command::new("ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
    {
        Ok(out) if out.status.success() => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if state.starts_with('Z') {
                format!("EXITED, not yet reaped (pid {pid}; status unavailable without /proc)")
            } else {
                format!("alive (pid {pid}, ps state {state})")
            }
        }
        Ok(_) => format!("GONE: no process {pid} (exited and reaped; status unavailable)"),
        Err(e) => format!("unknown (pid {pid}; ps not usable: {e})"),
    }
}

/// The report for the server in `subject`.
pub async fn report(subject: Subject<'_>) -> String {
    let process = process_line(subject.pid);
    let stacks = match subject.pid {
        Some(pid) => stacks(pid).await,
        None => "  (the server has exited: no process to inspect)".to_owned(),
    };
    let http = probe(subject.http_port, "/health/live", "the main port").await;
    let management = match subject.management_port {
        Some(port) => probe(port, "/health/live", "the management port").await,
        None => "not probed: this server bound no management interface".to_owned(),
    };
    format!(
        "keyclaw process: {process}\nserver stacks:\n{stacks}\nserver stdout (last {STDERR_LINES} lines):\n{}\nserver stderr (last {STDERR_LINES} lines):\n{}\nliveness probe: {http}\nliveness probe (management): {management}",
        tail_text(subject.stdout),
        tail_text(subject.stderr),
    )
}

/// Runs `program args`, bounded; its stdout, the first [`SECTION_LINES`] lines, or why it gave nothing.
async fn tool(program: &str, args: &[&str]) -> Result<String, String> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{program} not usable ({e})"))?;
    match tokio::time::timeout(TOOL_BUDGET, child.wait_with_output()).await {
        Err(_) => Err(format!(
            "{program} gave nothing within {} s",
            TOOL_BUDGET.as_secs()
        )),
        Ok(Err(e)) => Err(format!("{program} failed ({e})")),
        Ok(Ok(out)) if !out.status.success() => Err(format!(
            "{program} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout);
            // `sample` ends with the table of loaded images, which names no thread: cut it, keep the call graph.
            let text = text.split("Binary Images:").next().unwrap_or("");
            let mut lines: Vec<&str> = text.lines().collect();
            lines.truncate(SECTION_LINES);
            Ok(lines.join("\n"))
        }
    }
}

fn indented(text: &str) -> String {
    text.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Thread stacks by what the host has: `sample` (macOS), `eu-stack` or `gdb` (Linux); on Linux also each thread's
/// state and kernel wait channel from `/proc`, which needs no tool. A host with none says so and the report goes on.
async fn stacks(pid: u32) -> String {
    let pid = pid.to_string();
    let mut sections = Vec::new();
    let mut missing = Vec::new();
    let candidates: [(&str, Vec<&str>); 3] = [
        ("sample", vec![&pid, "1"]),
        ("eu-stack", vec!["-p", &pid]),
        (
            "gdb",
            vec!["-batch", "-ex", "thread apply all bt", "-p", &pid],
        ),
    ];
    for (program, args) in candidates {
        match tool(program, &args).await {
            Ok(text) => {
                sections.push(format!("{program}:\n{}", indented(&text)));
                break;
            }
            Err(why) => missing.push(why),
        }
    }
    if let Some(threads) = proc_threads(&pid) {
        sections.push(format!(
            "/proc threads (tid state wchan comm):\n{}",
            indented(&threads)
        ));
    }
    if sections.is_empty() {
        format!("  no stack tool answered: {}", missing.join("; "))
    } else {
        indented(&sections.join("\n"))
    }
}

/// `tid state wchan comm` of every thread of `pid`, or `None` where there is no `/proc`.
fn proc_threads(pid: &str) -> Option<String> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    let mut rows: Vec<String> = dir
        .flatten()
        .map(|task| {
            let path = task.path();
            let read = |f: &str| {
                std::fs::read_to_string(path.join(f))
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default()
            };
            let stat = read("stat");
            let state = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .unwrap_or("?")
                .to_owned();
            format!(
                "{} {state} {} {}",
                task.file_name().to_string_lossy(),
                read("wchan"),
                read("comm")
            )
        })
        .collect();
    rows.sort();
    Some(rows.join("\n"))
}

/// A cheap request on one listener: whether anything answers it now, and what.
async fn probe(port: u16, path: &str, which: &str) -> String {
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let ask = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect failed ({e})"))?;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("write failed ({e})"))?;
        let mut head = vec![0u8; 256];
        let n = stream
            .read(&mut head)
            .await
            .map_err(|e| format!("read failed ({e})"))?;
        let text = String::from_utf8_lossy(&head[..n]);
        Ok::<_, String>(text.lines().next().unwrap_or("").to_owned())
    };
    match tokio::time::timeout(PROBE_BUDGET, ask).await {
        Ok(Ok(line)) if line.is_empty() => "closed without an answer".to_owned(),
        Ok(Ok(line)) => {
            format!("answered `{line}` (GET {path} on {which} {port})")
        }
        Ok(Err(why)) => format!("no answer: {why}"),
        Err(_) => format!(
            "no answer within {} s (GET {path} on {which} {port})",
            PROBE_BUDGET.as_secs()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_status_is_named() {
        assert_eq!(describe_wait_status(0), "exited with code 0");
        assert_eq!(describe_wait_status(1 << 8), "exited with code 1");
        assert_eq!(describe_wait_status(9), "killed by signal 9");
        assert_eq!(
            describe_wait_status(11 | 0x80),
            "killed by signal 11 (core dumped)"
        );
    }

    #[test]
    fn a_missing_process_is_reported_as_gone() {
        let line = process_line(Some(u32::MAX - 1));
        assert!(
            line.starts_with("GONE") || line.starts_with("unknown"),
            "{line}"
        );
        assert!(process_line(None).starts_with("exited"));
        assert!(process_line(Some(std::process::id())).starts_with("alive"));
    }
}
