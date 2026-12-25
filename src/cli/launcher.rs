//! What `bin/kc.sh` does before and around the JVM: `-D` arguments become system properties, the JVM-option
//! environment variables print their notices, and exit status 10 (re-augmented) relaunches the server with
//! `-Dkc.config.built=true`. The JVM-only debugging settings (`--debug`, `KC_DEBUG*`/`DEBUG*`, `PRINT_ENV`) have
//! nothing to act on, as keyclaw runs no JVM: each one warns that it is ignored and the launch goes on. No JDWP
//! agent line is printed.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{Invocation, exit};

/// Runs `kc.sh <args>` and returns the script's exit status.
pub fn kc_sh(args: Vec<String>) -> i32 {
    let mut system_properties = BTreeMap::new();
    system_properties.insert("kc.home.dir".to_owned(), home_dir());
    let mut config_args = Vec::new();
    let mut debug_argument = false;
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--debug" => {
                debug_argument = true;
                // `--debug [<address>]`: an address (digit or `[`) is part of the argument.
                if it
                    .peek()
                    .is_some_and(|next| next.starts_with(|c: char| c.is_ascii_digit() || c == '['))
                {
                    it.next();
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
    for warning in ignored_jvm_settings(debug_argument, |name| std::env::var(name).ok()) {
        println!("{}{warning}", super::ansi::warning_prefix());
    }
    let status = super::run(Invocation {
        args: config_args.clone(),
        system_properties: system_properties.clone(),
    });
    if status == exit::REAUGMENTED {
        system_properties.insert("kc.config.built".to_owned(), "true".to_owned());
        return super::run(Invocation {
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

/// The JVM-only debugging settings of `kc.sh` that are present, one warning text each (without the `WARNING: `
/// prefix): `--debug [<address>]`, `KC_DEBUG`/`DEBUG` set to `true`, the `*_PORT` and `*_SUSPEND` variables of either
/// spelling, and `PRINT_ENV=true`. They configure or print the JVM's JDWP agent and `JAVA_OPTS`; keyclaw has neither,
/// so they have no effect. `env` reads one environment variable.
fn ignored_jvm_settings(debug_argument: bool, env: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let value = |name: &str| env(name).filter(|v| !v.is_empty());
    let mut warnings = Vec::new();
    if debug_argument {
        warnings.push(ignored("The '--debug' argument", "no JVM debugger"));
    }
    for name in ["KC_DEBUG", "DEBUG"] {
        if value(name).is_some_and(|v| v == "true") {
            warnings.push(ignored(&format!("{name}=true"), "no JVM debugger"));
        }
    }
    for name in [
        "KC_DEBUG_PORT",
        "DEBUG_PORT",
        "KC_DEBUG_SUSPEND",
        "DEBUG_SUSPEND",
    ] {
        if value(name).is_some() {
            warnings.push(ignored(name, "no JVM debugger"));
        }
    }
    if value("PRINT_ENV").is_some_and(|v| v == "true") {
        warnings.push(ignored("PRINT_ENV=true", "no JAVA_OPTS to print"));
    }
    warnings
}

fn ignored(setting: &str, reason: &str) -> String {
    format!("{setting} is ignored: keyclaw runs no JVM, so there is {reason}.")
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

#[cfg(test)]
mod tests {
    use super::ignored_jvm_settings;

    fn warnings(debug_argument: bool, env: &[(&str, &str)]) -> Vec<String> {
        ignored_jvm_settings(debug_argument, |name| {
            env.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn nothing_set_warns_of_nothing() {
        assert!(warnings(false, &[]).is_empty());
        // A `DEBUG` that is not `true` did nothing in `kc.sh` either.
        assert!(warnings(false, &[("DEBUG", "1"), ("KC_DEBUG", "false")]).is_empty());
        assert!(warnings(false, &[("PRINT_ENV", "false"), ("KC_DEBUG_PORT", "")]).is_empty());
    }

    #[test]
    fn the_debug_argument_warns_once_and_names_itself() {
        assert_eq!(
            warnings(true, &[]),
            [
                "The '--debug' argument is ignored: keyclaw runs no JVM, so there is no JVM debugger."
            ]
        );
    }

    #[test]
    fn each_debug_variable_warns_under_its_own_name() {
        let got = warnings(
            false,
            &[
                ("KC_DEBUG", "true"),
                ("DEBUG", "true"),
                ("KC_DEBUG_PORT", "7001"),
                ("DEBUG_SUSPEND", "y"),
            ],
        );
        assert_eq!(got.len(), 4);
        assert!(got[0].starts_with("KC_DEBUG=true is ignored"));
        assert!(got[1].starts_with("DEBUG=true is ignored"));
        assert!(got[2].starts_with("KC_DEBUG_PORT is ignored"));
        assert!(got[3].starts_with("DEBUG_SUSPEND is ignored"));
    }

    #[test]
    fn print_env_warns_only_when_true() {
        assert_eq!(
            warnings(false, &[("PRINT_ENV", "true")]),
            ["PRINT_ENV=true is ignored: keyclaw runs no JVM, so there is no JAVA_OPTS to print."]
        );
        assert!(warnings(false, &[("PRINT_ENV", "yes")]).is_empty());
    }
}
