//! What `bin/kc.sh` does before and around the JVM: `-D` arguments become system properties, `--debug` is consumed,
//! the JVM-option environment variables print their notices, and exit status 10 (re-augmented) relaunches the server
//! with `-Dkc.config.built=true`. With a JDWP agent in the JVM options (`--debug`, `KC_DEBUG`, or one already in
//! `JAVA_OPTS`), every launch prints the agent's `Listening for transport dt_socket at address:` line, the line
//! upstream's distribution tests count per JVM (the log-semantics rule's `CLIResult` exception); no debugger listens.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{Invocation, exit};

/// Runs `kc.sh <args>` and returns the script's exit status.
pub fn kc_sh(args: Vec<String>) -> i32 {
    let mut system_properties = BTreeMap::new();
    system_properties.insert("kc.home.dir".to_owned(), home_dir());
    let mut config_args = Vec::new();
    let mut debug_mode = env_or("KC_DEBUG", "DEBUG").is_some_and(|v| v == "true");
    let mut debug_address =
        env_or("KC_DEBUG_PORT", "DEBUG_PORT").unwrap_or_else(|| "8787".to_owned());
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--debug" => {
                debug_mode = true;
                if it
                    .peek()
                    .is_some_and(|next| next.starts_with(|c: char| c.is_ascii_digit() || c == '['))
                {
                    debug_address = it.next().unwrap_or_default();
                }
            }
            "--" => {
                // Everything after `--` is dropped by the script.
                break;
            }
            _ => match arg.strip_prefix("-D") {
                Some(prop) => {
                    let (k, v) = prop.split_once('=').unwrap_or((prop, ""));
                    system_properties.insert(k.to_owned(), v.to_owned());
                }
                None => config_args.push(arg),
            },
        }
    }
    jvm_option_notices();
    let jdwp_line = jdwp_listening_line(debug_mode, &debug_address);
    let launch = |invocation| {
        if let Some(line) = &jdwp_line {
            println!("{line}");
        }
        super::run(invocation)
    };
    let status = launch(Invocation {
        args: config_args.clone(),
        system_properties: system_properties.clone(),
    });
    if status == exit::REAUGMENTED {
        system_properties.insert("kc.config.built".to_owned(), "true".to_owned());
        return launch(Invocation {
            args: config_args,
            system_properties,
        });
    }
    status
}

/// `-Dkc.home.dir='<bin>/..'`: the directory holding the script, textually followed by `/..`.
fn home_dir() -> String {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .unwrap_or_else(|_| PathBuf::from("/opt/keycloak/bin/kc.sh"));
    let bin = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    format!("{}/..", bin.display())
}

/// `${KC_X:-${X:-}}`: the first of two variables that is set and not empty.
fn env_or(name: &str, fallback: &str) -> Option<String> {
    [name, fallback]
        .into_iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

/// The JVM options `kc.sh` assembles that a user can put a `-agentlib:jdwp` into: `JAVA_OPTS` (or its default, which
/// holds none), `JAVA_ADD_OPENS`, `JAVA_LOCALE` and `JAVA_OPTS_APPEND`.
fn user_jvm_options() -> String {
    [
        "JAVA_OPTS",
        "JAVA_ADD_OPENS",
        "JAVA_LOCALE",
        "JAVA_OPTS_APPEND",
    ]
    .into_iter()
    .filter_map(|n| std::env::var(n).ok())
    .collect::<Vec<_>>()
    .join(" ")
}

/// The line the JVM's JDWP agent prints when it starts listening, if the JVM options hold one: `kc.sh` adds
/// `-agentlib:jdwp=transport=dt_socket,address=<address>,server=y,...` in debug mode unless the options already
/// have a jdwp agent, in which case it says so and that agent applies.
fn jdwp_listening_line(debug_mode: bool, debug_address: &str) -> Option<String> {
    let options = user_jvm_options();
    let existing = options
        .split_whitespace()
        .find_map(|o| o.strip_prefix("-agentlib:jdwp="));
    let agent = match existing {
        Some(agent) => {
            if debug_mode {
                println!("Debug already enabled in JAVA_OPTS, ignoring --debug argument");
            }
            agent.to_owned()
        }
        None if debug_mode => format!("transport=dt_socket,address={debug_address},server=y"),
        None => return None,
    };
    let option = |key: &str| {
        agent
            .split(',')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
    };
    if option("transport") != Some("dt_socket") || option("server") != Some("y") {
        return None;
    }
    Some(format!(
        "Listening for transport dt_socket at address: {}",
        option("address").unwrap_or_default()
    ))
}

fn set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// Appends `phase` and the time to the file named by `KEYCLOAK_RS_SHUTDOWN_TRACE`, if set: the shutdown phases of
/// a process (runtime, log flush, store close, output drain, exit) in the order they start, so a process that does
/// not end names the phase it is stuck in. Nothing is written, and nothing costs, without the variable.
pub fn trace_phase(phase: &str) {
    use std::io::Write;
    let Some(path) = std::env::var_os("KEYCLOAK_RS_SHUTDOWN_TRACE") else {
        return;
    };
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{at:.3} {phase}");
    }
}

/// How long [`await_output_read`] waits at most for a pipe's reader.
const OUTPUT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Flushes stdout and stderr and, where either is a pipe with a reader, waits until that reader has taken every byte
/// keyclaw wrote, at most [`OUTPUT_READ_TIMEOUT`]. Upstream's distribution tests read a server's output
/// only while its process is alive (`RawKeycloakDistribution.readOutput`,
/// `quarkus/tests/junit5/src/main/java/org/keycloak/it/utils/RawKeycloakDistribution.java:518-544`), which the JVM
/// always is when the first read comes; keyclaw prints its help in milliseconds and would exit with the whole output
/// still in the pipe. A pipe nobody reads any more (its read end closed) ends the wait at once. The unread count is the
/// pipe's own on Linux; elsewhere (macOS reports 0 on the write end) there is no wait.
pub fn await_output_read() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let deadline = Instant::now() + OUTPUT_READ_TIMEOUT;
        pipe::await_read(std::io::stdout().as_fd(), deadline);
        pipe::await_read(std::io::stderr().as_fd(), deadline);
    }
}

#[cfg(unix)]
mod pipe {
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::FileTypeExt;
    use std::time::{Duration, Instant};

    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    /// Waits until the pipe `fd` writes into holds no unread byte, its reader is gone, or `deadline` passed; returns
    /// whether the pipe was drained (`true` too when `fd` is no pipe).
    pub(super) fn await_read(fd: BorrowedFd<'_>, deadline: Instant) -> bool {
        if !is_fifo(fd) {
            return true;
        }
        loop {
            match rustix::io::ioctl_fionread(fd) {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
            if !has_reader(fd) || Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn is_fifo(fd: BorrowedFd<'_>) -> bool {
        fd.try_clone_to_owned()
            .map(std::fs::File::from)
            .and_then(|f| f.metadata())
            .is_ok_and(|m| m.file_type().is_fifo())
    }

    /// A pipe's write end polls `POLLERR` once no read end is open (Linux `pipe_poll`).
    fn has_reader(fd: BorrowedFd<'_>) -> bool {
        let mut fds = [PollFd::from_borrowed_fd(fd, PollFlags::empty())];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match poll(&mut fds, Some(&zero)) {
            Ok(_) => !fds[0]
                .revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL),
            Err(_) => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        use std::time::{Duration, Instant};

        use super::await_read;

        #[test]
        fn a_file_is_no_pipe_to_wait_for() {
            let path = std::env::temp_dir().join(format!("keyclaw-1100-{}", std::process::id()));
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(b"help\n").unwrap();
            let start = Instant::now();
            let drained = await_read(file.as_fd(), start + Duration::from_secs(5));
            let _ = std::fs::remove_file(&path);
            assert!(drained);
            assert!(start.elapsed() < Duration::from_secs(1));
        }

        #[test]
        fn a_pipe_whose_reader_left_ends_the_wait() {
            let (reader, mut writer) = std::io::pipe().unwrap();
            writer.write_all(b"help\n").unwrap();
            drop(reader);
            let start = Instant::now();
            let drained = await_read(writer.as_fd(), start + Duration::from_secs(5));
            assert!(start.elapsed() < Duration::from_secs(1));
            // macOS reports no unread byte on the write end, so only Linux tells the two apart.
            assert_eq!(drained, !cfg!(target_os = "linux"));
        }

        #[test]
        fn a_late_reader_gets_everything_before_the_wait_ends() {
            let (mut reader, mut writer) = std::io::pipe().unwrap();
            let text = "line\n".repeat(2000);
            writer.write_all(text.as_bytes()).unwrap();
            let late = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                let mut got = vec![0; text.len()];
                reader.read_exact(&mut got).unwrap();
                (got.len(), reader)
            });
            let start = Instant::now();
            assert!(await_read(writer.as_fd(), start + Duration::from_secs(5)));
            let returned = Instant::now();
            let (n, _reader) = late.join().unwrap();
            assert_eq!(n, 10_000);
            if cfg!(target_os = "linux") {
                // The wait ended only once the late reader had started taking the bytes.
                assert!(returned.duration_since(start) >= Duration::from_millis(250));
            }
        }

        #[test]
        fn a_reader_that_never_reads_is_waited_for_until_the_deadline() {
            let (_reader, mut writer) = std::io::pipe().unwrap();
            writer.write_all(b"help\n").unwrap();
            let start = Instant::now();
            let drained = await_read(writer.as_fd(), start + Duration::from_millis(200));
            assert_eq!(drained, !cfg!(target_os = "linux"));
            if cfg!(target_os = "linux") {
                assert!(start.elapsed() >= Duration::from_millis(200));
            }
        }
    }
}

/// The notices `kc.sh` echoes when the user overrides its JVM defaults.
fn jvm_option_notices() {
    if !set("JAVA_OPTS") {
        if set("JAVA_OPTS_KC_HEAP") {
            println!("JAVA_OPTS_KC_HEAP already set in environment; overriding default settings");
        }
    } else {
        println!("JAVA_OPTS already set in environment; overriding default settings");
    }
    if set("JAVA_ADD_OPENS") {
        println!("JAVA_ADD_OPENS already set in environment; overriding default settings");
    }
    if set("JAVA_LOCALE") {
        println!("JAVA_LOCALE already set in environment; overriding default settings");
    }
    if set("JAVA_OPTS_APPEND") {
        println!("Appending additional Java properties to JAVA_OPTS");
    }
}
