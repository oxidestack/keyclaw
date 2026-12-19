//! Help texts picocli prints outside the six commands `crate::commands` runs: the root help's platform-specific
//! commands (`Picocli.removePlatformSpecificCommands`), the `bootstrap-admin` and `update-compatibility` command
//! families' `--help` / `--help-all`, and the build-time options an optimized command leaves out of its help
//! (`Picocli.getIncludeOptions`). The texts under `help/` are the 26.5.3 oracle's output with the default
//! configuration; upstream's `HelpCommandDistTest` approves the same texts.

use std::borrow::Cow;

use super::{ROOT_HELP, UsageError, exit, help_option_names, print_out, suggestions_from};
use crate::config;

const BOOTSTRAP_ADMIN: &str = include_str!("help/bootstrapadminhelp.txt");
pub(crate) const BOOTSTRAP_ADMIN_USER: &str = include_str!("help/bootstrapadminuserhelp.txt");
pub(crate) const BOOTSTRAP_ADMIN_USER_ALL: &str =
    include_str!("help/bootstrapadminuserhelpall.txt");
pub(crate) const BOOTSTRAP_ADMIN_SERVICE: &str = include_str!("help/bootstrapadminservicehelp.txt");
pub(crate) const BOOTSTRAP_ADMIN_SERVICE_ALL: &str =
    include_str!("help/bootstrapadminservicehelpall.txt");
pub(crate) const UPDATE_COMPATIBILITY: &str = include_str!("help/updatecompatibilityhelp.txt");
const UPDATE_COMPATIBILITY_CHECK: &str = include_str!("help/updatecompatibilitycheckhelp.txt");
pub(crate) const UPDATE_COMPATIBILITY_CHECK_ALL: &str =
    include_str!("help/updatecompatibilitycheckhelpall.txt");
const UPDATE_COMPATIBILITY_METADATA: &str =
    include_str!("help/updatecompatibilitymetadatahelp.txt");
pub(crate) const UPDATE_COMPATIBILITY_METADATA_ALL: &str =
    include_str!("help/updatecompatibilitymetadatahelpall.txt");

/// The `tools` lines `Picocli.removePlatformSpecificCommands` drops in `UNIX` command mode.
const WINDOWS_SERVICE: &str = "    windows-service       Manage Keycloak as a Windows service.\n      install             Install Keycloak as a Windows service.\n      uninstall           Uninstall Keycloak Windows service.\n";
const COMPLETION: &str =
    "    completion            Generate bash/zsh completion script for kc.sh.\n";

/// The root help. `KEYCLOAK_COMMAND_MODE` (`ALL`, `WIN`, `UNIX`; "not an official option, just a way for integration
/// tests to produce the same output regardless of OS", `Picocli.getCommandMode`) keeps `tools windows-service` in it
/// unless it is `UNIX`, the mode of every platform keyclaw runs on. Upstream fails with Java's
/// `IllegalArgumentException` on any other value; keyclaw reads such a value as `UNIX`.
pub fn root_help() -> Cow<'static, str> {
    let mode = std::env::var("KEYCLOAK_COMMAND_MODE").unwrap_or_default();
    if matches!(mode.as_str(), "ALL" | "WIN") {
        Cow::Owned(ROOT_HELP.replacen(COMPLETION, &format!("{COMPLETION}{WINDOWS_SERVICE}"), 1))
    } else {
        Cow::Borrowed(ROOT_HELP)
    }
}

/// One command of a family: its name and its `--help` and `--help-all` texts.
struct Sub {
    name: &'static str,
    help: &'static str,
    help_all: &'static str,
}

/// A command with subcommands and no `--help-all` of its own.
struct Family {
    name: &'static str,
    help: &'static str,
    subs: &'static [Sub],
}

const FAMILIES: &[Family] = &[
    Family {
        name: "bootstrap-admin",
        help: BOOTSTRAP_ADMIN,
        subs: &[
            Sub {
                name: "user",
                help: BOOTSTRAP_ADMIN_USER,
                help_all: BOOTSTRAP_ADMIN_USER_ALL,
            },
            Sub {
                name: "service",
                help: BOOTSTRAP_ADMIN_SERVICE,
                help_all: BOOTSTRAP_ADMIN_SERVICE_ALL,
            },
        ],
    },
    Family {
        name: "update-compatibility",
        help: UPDATE_COMPATIBILITY,
        subs: &[
            Sub {
                name: "check",
                help: UPDATE_COMPATIBILITY_CHECK,
                help_all: UPDATE_COMPATIBILITY_CHECK_ALL,
            },
            Sub {
                name: "metadata",
                help: UPDATE_COMPATIBILITY_METADATA,
                help_all: UPDATE_COMPATIBILITY_METADATA_ALL,
            },
        ],
    },
];

/// The help of `bootstrap-admin [user|service]` and `update-compatibility [check|metadata]`: picocli prints the help
/// of the first command on the line that asks for it, and the family command itself has no `--help-all`. Returns the
/// exit code when the line is a help request (or that `--help-all`), `None` for every other line.
///
/// The subcommands' `--help` is the oracle's with the default configuration: it does not yet hide or show the
/// options the configuration enables (`Available only when ...`), as `start --help` does; the commands themselves
/// come with.
pub fn family_help(command: &str, args: &[String]) -> Option<i32> {
    let family = FAMILIES.iter().find(|f| f.name == command)?;
    let mut sub: Option<&Sub> = None;
    let (mut help, mut help_all, mut optimized, mut unknown_help_all) =
        (false, false, false, false);
    for arg in args {
        match (sub, arg.as_str()) {
            (None, "-h" | "--help") => {
                print_out(family.help);
                return Some(exit::OK);
            }
            (None, "--help-all") => unknown_help_all = true,
            (None, name) => {
                if let Some(s) = family.subs.iter().find(|s| s.name == name) {
                    sub = Some(s);
                }
            }
            (Some(_), "-h" | "--help") => help = true,
            (Some(_), "--help-all") => help_all = true,
            (Some(_), "--optimized") => optimized = true,
            _ => {}
        }
    }
    match sub {
        Some(s) if help || help_all => {
            let text = if help_all { s.help_all } else { s.help };
            if optimized {
                print_out(&without_build_time(text));
            } else {
                print_out(text);
            }
            Some(exit::OK)
        }
        None if unknown_help_all => {
            let mut e = UsageError::new(
                "Unknown option: '--help-all'",
                format!("kc.sh {}", family.name),
            );
            e.suggestions = suggestions_from("--help-all", &help_option_names(family.help));
            Some(e.print())
        }
        _ => None,
    }
}

/// An optimized command's help (`--optimized`): picocli adds no build-time options to it, so their entries go, and so
/// do the sections left empty.
pub fn without_build_time(text: &str) -> String {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let build_time = |entry: &str| {
        let head = entry.lines().next().unwrap_or_default();
        help_option_names(head)
            .into_iter()
            .max_by_key(String::len)
            .and_then(|name| config::mapper_by_cli_key(&name))
            .is_some_and(|m| m.def.build_time)
    };
    let mut out: Vec<String> = Vec::new();
    for paragraph in body.split("\n\n") {
        if !paragraph.starts_with('-') {
            out.push(paragraph.to_owned());
            continue;
        }
        let mut entries: Vec<String> = Vec::new();
        for line in paragraph.split('\n') {
            match entries.last_mut() {
                Some(entry) if !line.starts_with('-') => {
                    entry.push('\n');
                    entry.push_str(line);
                }
                _ => entries.push(line.to_owned()),
            }
        }
        let kept: Vec<String> = entries.into_iter().filter(|e| !build_time(e)).collect();
        if kept.is_empty() {
            out.pop(); // the section's heading
        } else {
            out.push(kept.join("\n"));
        }
    }
    let mut joined = out.join("\n\n");
    if body.len() < text.len() {
        joined.push('\n');
    }
    joined
}
