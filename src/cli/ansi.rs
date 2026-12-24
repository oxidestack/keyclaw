//! Terminal colours of the `kc.sh` front, as the oracle writes them.
//!
//! Two switches decide, and they differ. Keycloak's own output (`Picocli.info`/`warn` prefixes, the development
//! banner, the "previous optimized build" notice) follows `QuarkusConsole.hasColorSupport()`: colours when the JVM
//! has a console, which on JDK 21 means stdin and stdout are both terminals. picocli's own output (an error
//! message through `ColorScheme.errorText`) follows `Ansi.AUTO`: `NO_COLOR` set (any value) switches colours off,
//! else `CLICOLOR_FORCE` set to anything but `0` switches them on without a terminal, else `CLICOLOR=0` switches
//! them off, else the console decides. Sequences are those of picocli's `Style` codes, closed in the order it writes.

use std::io::IsTerminal;
use std::sync::OnceLock;

const RESET: &str = "\x1b[0m";

/// The JVM's `System.console() != null` on JDK 21: stdin and stdout are both terminals.
fn console() -> bool {
    static CONSOLE: OnceLock<bool> = OnceLock::new();
    *CONSOLE.get_or_init(|| std::io::stdin().is_terminal() && std::io::stdout().is_terminal())
}

/// `Picocli.colorMode`: Keycloak's own output.
pub fn keycloak_colours() -> bool {
    console()
}

/// picocli's `Ansi.AUTO`, from the environment variables as set.
fn picocli_decision(
    console: bool,
    no_color: bool,
    clicolor_force: Option<&str>,
    clicolor: Option<&str>,
) -> bool {
    if no_color {
        return false;
    }
    if clicolor_force.is_some_and(|v| v != "0") {
        return true;
    }
    if clicolor == Some("0") {
        return false;
    }
    console
}

/// picocli's own output (`ColorScheme.errorText`).
pub fn picocli_colours() -> bool {
    picocli_decision(
        console(),
        std::env::var_os("NO_COLOR").is_some(),
        std::env::var("CLICOLOR_FORCE").ok().as_deref(),
        std::env::var("CLICOLOR").ok().as_deref(),
    )
}

/// `ColorScheme.errorText`: bold red.
pub fn error_text(text: &str) -> String {
    if picocli_colours() {
        format!("\x1b[31m\x1b[1m{text}\x1b[21m\x1b[39m{RESET}")
    } else {
        text.to_owned()
    }
}

/// `@|bold,red ...|@` through `Picocli.getColorMode().string(..)`.
pub fn bold_red(text: &str) -> String {
    if keycloak_colours() {
        format!("\x1b[1m\x1b[31m{text}\x1b[39m\x1b[21m{RESET}")
    } else {
        text.to_owned()
    }
}

/// `Picocli.warn`'s prefix: bold yellow.
pub fn warning_prefix() -> String {
    if keycloak_colours() {
        format!("\x1b[33m\x1b[1mWARNING: \x1b[21m\x1b[39m{RESET}")
    } else {
        "WARNING: ".to_owned()
    }
}

/// `Picocli.info`'s prefix: bold green.
pub fn info_prefix() -> String {
    if keycloak_colours() {
        format!("\x1b[32m\x1b[1mINFO: \x1b[21m\x1b[39m{RESET}")
    } else {
        "INFO: ".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::picocli_decision as d;

    #[test]
    fn picocli_follows_the_oracles_precedence() {
        // Measured on quay.io/keycloak/keycloak:26.5.3 (docker run, with and without -t).
        assert!(d(true, false, None, None));
        assert!(!d(false, false, None, None));
        assert!(!d(false, false, Some("0"), None));
        assert!(d(false, false, Some(""), None));
        assert!(d(false, false, Some("yes"), None));
        assert!(!d(true, true, None, None), "NO_COLOR (even empty) wins");
        assert!(!d(false, true, Some("1"), None));
        assert!(!d(true, false, None, Some("0")));
        assert!(
            d(true, false, Some("1"), Some("0")),
            "force beats CLICOLOR=0"
        );
        assert!(d(true, false, None, Some("off")));
        assert!(
            !d(false, false, None, Some("1")),
            "CLICOLOR=1 needs a terminal"
        );
    }
}
