//! `kc.sh tools` (`ToolsCommand`): its one subcommand on the platforms keyclaw runs on, `completion`
//! (`picocli.AutoComplete.GenerateCompletion`), which prints the bash/zsh completion script picocli 4.7.7 generates for
//! Keycloak's command tree. `windows-service` is the Windows-only subcommand `Picocli.removePlatformSpecificCommands`
//! drops in `UNIX` command mode, so it is an unknown option here, as on the oracle (Windows is not
//! supported). The texts under `help/` are the 26.5.3 oracle's output: the completion script is generated
//! from the CLI model, which is contract, and `ToolsCommandDistTest` reads it.

use super::{UsageError, exit, help_option_names, print_out, suggestions, suggestions_from};

const TOOLS_HELP: &str = include_str!("help/toolshelp.txt");
const COMPLETION_HELP: &str = include_str!("help/toolscompletionhelp.txt");
const COMPLETION_SCRIPT: &str = include_str!("help/toolscompletion.txt");
/// `GenerateCompletion`'s `versionProvider`: picocli's own version.
const COMPLETION_VERSION: &str = "generate-completion 4.7.7\n";

const FAMILY: &str = "tools";
const SUBCOMMANDS: &[&str] = &["completion"];

/// What a `tools` line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    ToolsHelp,
    CompletionHelp,
    CompletionVersion,
    Completion,
}

/// Runs `kc.sh tools <args>` and returns the exit code.
pub fn run(args: &[String]) -> i32 {
    match parse(args) {
        Ok(Request::ToolsHelp) => print_out(TOOLS_HELP),
        Ok(Request::CompletionHelp) => print_out(COMPLETION_HELP),
        Ok(Request::CompletionVersion) => print_out(COMPLETION_VERSION),
        Ok(Request::Completion) => print_out(COMPLETION_SCRIPT),
        Err(e) => return e.print(),
    }
    exit::OK
}

/// picocli on `tools`: its own options (`-h`, `-v`) until the subcommand, then `completion`, which takes any further
/// argument without complaint (oracle: `tools completion foo --bogus` prints the script). The usage help of the first
/// command that asks for it wins, `completion`'s `--help` over its `--version`.
fn parse(args: &[String]) -> Result<Request, UsageError> {
    let hint = format!("kc.sh {FAMILY}");
    let mut tools_help = false;
    let mut rest = args.iter();
    let completion = loop {
        let Some(arg) = rest.next() else {
            break None;
        };
        match arg.as_str() {
            "-h" | "--help" => tools_help = true,
            "-v" | "--verbose" => {}
            "completion" => break Some(rest.as_slice()),
            other => {
                let name = other.split('=').next().unwrap_or(other);
                let mut e = UsageError::new(format!("Unknown option: '{name}'"), hint);
                e.suggestions = if other.starts_with('-') {
                    suggestions_from(name, &help_option_names(TOOLS_HELP))
                } else {
                    suggestions(other, "", SUBCOMMANDS)
                        .map(|s| s.replace("kc.sh ", &format!("{FAMILY} ")))
                };
                return Err(e);
            }
        }
    };
    if tools_help {
        return Ok(Request::ToolsHelp);
    }
    let Some(completion) = completion else {
        return Err(UsageError::new("Missing required subcommand", hint));
    };
    let has = |names: &[&str]| completion.iter().any(|a| names.contains(&a.as_str()));
    Ok(if has(&["-h", "--help"]) {
        Request::CompletionHelp
    } else if has(&["-V", "--version"]) {
        Request::CompletionVersion
    } else {
        Request::Completion
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    fn error(a: &[&str]) -> (String, Option<String>) {
        let e = parse(&args(a)).unwrap_err();
        (e.message, e.suggestions)
    }

    #[test]
    fn completion_ignores_what_follows_it() {
        assert_eq!(parse(&args(&["completion"])).unwrap(), Request::Completion);
        assert_eq!(
            parse(&args(&["-v", "completion", "foo", "--bogus", "--help-all"])).unwrap(),
            Request::Completion
        );
        assert_eq!(
            parse(&args(&["completion", "-V", "--help"])).unwrap(),
            Request::CompletionHelp
        );
        assert_eq!(
            parse(&args(&["completion", "--version"])).unwrap(),
            Request::CompletionVersion
        );
        assert_eq!(
            parse(&args(&["-h", "completion"])).unwrap(),
            Request::ToolsHelp
        );
    }

    #[test]
    fn windows_service_is_unknown() {
        assert_eq!(
            error(&["windows-service", "install"]),
            ("Unknown option: 'windows-service'".to_owned(), None)
        );
    }

    #[test]
    fn usage_errors() {
        assert_eq!(
            error(&["--verbose"]),
            ("Missing required subcommand".to_owned(), None)
        );
        assert_eq!(
            error(&["complet"]),
            (
                "Unknown option: 'complet'".to_owned(),
                Some("Did you mean: tools completion?".to_owned())
            )
        );
        assert_eq!(
            error(&["--help-all"]),
            (
                "Unknown option: '--help-all'".to_owned(),
                Some("Possible solutions: --help".to_owned())
            )
        );
        assert_eq!(
            error(&["--bogus=1"]),
            ("Unknown option: '--bogus'".to_owned(), None)
        );
    }

    #[test]
    fn the_script_is_picocli_s() {
        assert!(COMPLETION_SCRIPT.contains("Define a completion specification"));
    }
}
