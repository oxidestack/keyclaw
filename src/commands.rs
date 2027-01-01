//! Keycloak's subcommands `start`, `start-dev`, `build`, `show-config`, `export` and `import`: their option parsing
//! (picocli with Keycloak's unrecognised-argument handling), config validation (`Picocli.validateConfig`), the
//! auto-build (re-augmentation) flow and its persisted build options. `export` and `import` start the server in the
//! `nonserver` profile, run the export/import engine (`crate::exportimport`) and stop. The
//! `update-compatibility` subcommands `check` and `metadata` (`AbstractUpdatesCommand`) auto-build like `start`, then
//! run `crate::cli::update_compatibility`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::cli::{Invocation, RootOptions, UsageError, exit, print_out};
use crate::config::{self, Config, Kind, MASK, Source};

const START_HELP: &str = include_str!("cli/help/starthelp.txt");
const START_HELP_ALL: &str = include_str!("cli/help/starthelpall.txt");
const START_DEV_HELP: &str = include_str!("cli/help/startdevhelp.txt");
const START_DEV_HELP_ALL: &str = include_str!("cli/help/startdevhelpall.txt");
const BUILD_HELP: &str = include_str!("cli/help/buildhelp.txt");
const BUILD_HELP_ALL: &str = include_str!("cli/help/buildhelpall.txt");
const SHOW_CONFIG_HELP: &str = include_str!("cli/help/showhelp.txt");
const EXPORT_HELP: &str = include_str!("cli/help/exporthelp.txt");
const EXPORT_HELP_ALL: &str = include_str!("cli/help/exporthelpall.txt");
const IMPORT_HELP: &str = include_str!("cli/help/importhelp.txt");
const IMPORT_HELP_ALL: &str = include_str!("cli/help/importhelpall.txt");

/// `Environment.NON_SERVER_MODE`: the profile of `export` and `import` once their auto-build is done.
const NON_SERVER: &str = "nonserver";

/// Where keyclaw keeps what `kc.sh build` persists (Keycloak keeps it inside `lib/quarkus/generated-bytecode.jar`).
const PERSISTED_FILE: &str = "lib/quarkus/keycloak-persisted.properties";

const KC_OPTIMIZED: &str = "kc.optimized";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Start,
    StartDev,
    Build,
    ShowConfig,
    Export,
    Import,
    /// `bootstrap-admin user`.
    BootstrapUser,
    /// `bootstrap-admin service`.
    BootstrapService,
    /// `update-compatibility check`.
    UpdateCheck,
    /// `update-compatibility metadata`.
    UpdateMetadata,
}

impl Command {
    fn name(self) -> &'static str {
        match self {
            Command::Start => "start",
            Command::StartDev => "start-dev",
            Command::Build => "build",
            Command::ShowConfig => "show-config",
            Command::Export => "export",
            Command::Import => "import",
            Command::BootstrapUser => "bootstrap-admin user",
            Command::BootstrapService => "bootstrap-admin service",
            Command::UpdateCheck => "update-compatibility check",
            Command::UpdateMetadata => "update-compatibility metadata",
        }
    }

    /// `AbstractUpdatesCommand`.
    fn updates(self) -> bool {
        matches!(self, Command::UpdateCheck | Command::UpdateMetadata)
    }

    fn auto_build(self) -> bool {
        matches!(
            self,
            Command::Start
                | Command::StartDev
                | Command::Export
                | Command::Import
                | Command::BootstrapUser
                | Command::BootstrapService
                | Command::UpdateCheck
                | Command::UpdateMetadata
        )
    }

    /// `AbstractNonServerCommand`.
    fn non_server(self) -> bool {
        matches!(
            self,
            Command::Export | Command::Import | Command::BootstrapUser | Command::BootstrapService
        )
    }

    /// `BootstrapAdminUser` and `BootstrapAdminService`.
    fn bootstrap_admin(self) -> bool {
        matches!(self, Command::BootstrapUser | Command::BootstrapService)
    }

    /// `AbstractCommand.isHiddenCategory` (with `AbstractNonServerCommand`'s and the command's own overrides): run-time
    /// options of these categories given on the CLI are "typically not relevant for this command".
    fn hidden_category(self, category: &str) -> bool {
        match self {
            Command::Export | Command::Import => {
                let own = if self == Command::Export {
                    "EXPORT"
                } else {
                    "IMPORT"
                };
                category != own
                    && matches!(
                        category,
                        "IMPORT"
                            | "EXPORT"
                            | "HTTP"
                            | "HTTP_ACCESS_LOG"
                            | "PROXY"
                            | "HOSTNAME_V1"
                            | "HOSTNAME_V2"
                            | "METRICS"
                            | "SECURITY"
                            | "CACHE"
                            | "HEALTH"
                            | "MANAGEMENT"
                    )
            }
            // `BootstrapAdminUser.isHiddenCategory`: `AbstractNonServerCommand`'s set, `AbstractCommand`'s two and the
            // bootstrap admin options themselves.
            Command::BootstrapUser | Command::BootstrapService => matches!(
                category,
                "IMPORT"
                    | "EXPORT"
                    | "BOOTSTRAP_ADMIN"
                    | "HTTP"
                    | "HTTP_ACCESS_LOG"
                    | "PROXY"
                    | "HOSTNAME_V1"
                    | "HOSTNAME_V2"
                    | "METRICS"
                    | "SECURITY"
                    | "CACHE"
                    | "HEALTH"
                    | "MANAGEMENT"
            ),
            _ => matches!(category, "IMPORT" | "EXPORT"),
        }
    }

    fn serving(self) -> bool {
        matches!(self, Command::Start | Command::StartDev)
    }
}

/// A parsed subcommand line.
#[derive(Debug, Default)]
pub struct Parsed {
    pub optimized: bool,
    pub import_realm: bool,
    pub help: bool,
    pub help_all: bool,
    pub verbose: bool,
    pub filter: Option<String>,
    /// `kc.` keys from the CLI, in order, duplicates kept.
    pub cli: Vec<(String, String)>,
    /// CLI keys (`--http-port`) given more than once.
    pub duplicated: BTreeSet<String>,
    /// `update-compatibility`'s `--file`.
    pub file: Option<String>,
    /// `bootstrap-admin`'s own options.
    pub admin: AdminArgs,
}

/// The options of `bootstrap-admin` and of its `user` and `service` subcommands (`BootstrapAdmin`,
/// `BootstrapAdminUser`, `BootstrapAdminService`).
#[derive(Debug, Default, Clone)]
pub struct AdminArgs {
    pub no_prompt: bool,
    pub username: Option<String>,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
    pub client_id: Option<String>,
    pub client_id_env: Option<String>,
    pub client_secret_env: Option<String>,
}

/// picocli on `bootstrap-admin`: the inherited `--no-prompt` anywhere, the subcommand (`user` or `service`) first, and
/// the subcommand's own options (`--username[:env]`, `--password:env`; `--client-id[:env]`, `--client-secret:env`),
/// which take their value joined with `=` or as the next argument. What is left goes to the generic option parser.
fn bootstrap_admin_line(args: &[String]) -> Result<(Command, AdminArgs, Vec<String>), UsageError> {
    let mut sub: Option<Command> = None;
    let mut admin = AdminArgs::default();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if arg.starts_with('-') => (k, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        if key == "--no-prompt" && inline.is_none() {
            admin.no_prompt = true;
            i += 1;
            continue;
        }
        let Some(command) = sub else {
            match arg.as_str() {
                "user" => sub = Some(Command::BootstrapUser),
                "service" => sub = Some(Command::BootstrapService),
                _ => {
                    return Err(UsageError::new(
                        format!("Unknown option: '{key}'"),
                        "kc.sh bootstrap-admin",
                    ));
                }
            }
            i += 1;
            continue;
        };
        let (label, slot) = match (command, key) {
            (Command::BootstrapUser, "--username") => ("username", &mut admin.username),
            (Command::BootstrapUser, "--username:env") => ("USERNAME", &mut admin.username_env),
            (Command::BootstrapUser, "--password:env") => ("PASSWORD", &mut admin.password_env),
            (Command::BootstrapService, "--client-id") => ("id", &mut admin.client_id),
            (Command::BootstrapService, "--client-id:env") => ("ID", &mut admin.client_id_env),
            (Command::BootstrapService, "--client-secret:env") => {
                ("SECRET", &mut admin.client_secret_env)
            }
            _ => {
                rest.push(arg.clone());
                i += 1;
                continue;
            }
        };
        let value = match inline {
            Some(v) => v,
            None if i + 1 < args.len() => {
                i += 1;
                args[i].clone()
            }
            None => {
                return Err(UsageError::new(
                    format!("Option '{key}' ({label}) expects a single value."),
                    format!("kc.sh {}", command.name()),
                ));
            }
        };
        *slot = Some(value);
        i += 1;
    }
    let Some(command) = sub else {
        return Err(UsageError::new(
            "Missing required subcommand",
            "kc.sh bootstrap-admin",
        ));
    };
    // The mutually exclusive `ArgGroup`s of the name and of the client id.
    let exclusive = match command {
        Command::BootstrapUser if admin.username.is_some() && admin.username_env.is_some() => {
            Some("--username=username, --username:env=USERNAME")
        }
        Command::BootstrapService if admin.client_id.is_some() && admin.client_id_env.is_some() => {
            Some("--client-id=id, --client-id:env=ID")
        }
        _ => None,
    };
    if let Some(options) = exclusive {
        return Err(UsageError::new(
            format!("Error: {options} are mutually exclusive (specify only one)"),
            format!("kc.sh {}", command.name()),
        ));
    }
    Ok((command, admin, rest))
}

/// `IoUtils.readFromConsole`: without a console (stdin or stdout not a terminal) the default, or a `RuntimeException`
/// that `ExecutionExceptionHandler` prints; with one, the prompt `Enter <kind> [<default>]:` and a line read from it
/// (echo off for a password, through `stty`).
fn console_line(kind: &str, default: Option<&str>, password: bool) -> Result<String, Failure> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return default.map(str::to_owned).ok_or_else(|| {
            Failure::Execution(vec![
                "ERROR: Failed to run 'bootstrap-admin' command.".into(),
                format!("ERROR: Console is not active, but {kind} is required"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        });
    }
    let prompt = match default {
        Some(d) => format!("Enter {kind} [{d}]:"),
        None => format!("Enter {kind}:"),
    };
    let stty = |arg: &str| {
        let _ = std::process::Command::new("stty")
            .arg(arg)
            .stdin(std::process::Stdio::inherit())
            .status();
    };
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    if password {
        stty("-echo");
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if password {
        stty("echo");
        println!();
    }
    match read {
        Ok(n) if n > 0 => {
            let line = line.trim_end_matches(['\n', '\r']).to_owned();
            Ok(if line.is_empty() {
                default.map(str::to_owned).unwrap_or(line)
            } else {
                line
            })
        }
        _ => Err(Failure::Usage(format!("No {kind} provided"))),
    }
}

pub fn run(name: &str, args: Vec<String>, root: RootOptions, invocation: &Invocation) -> i32 {
    let mut args = args;
    let mut admin = AdminArgs::default();
    let command = match name {
        "bootstrap-admin" => match bootstrap_admin_line(&args) {
            Ok((command, parsed, rest)) => {
                admin = parsed;
                args = rest;
                command
            }
            Err(e) => return e.print(),
        },
        "start" => Command::Start,
        "start-dev" => Command::StartDev,
        "build" => Command::Build,
        "show-config" => Command::ShowConfig,
        "export" => Command::Export,
        "import" => Command::Import,
        "update-compatibility" => match update_subcommand(&args) {
            Ok(command) => {
                return run(command.name(), args[1..].to_vec(), root, invocation);
            }
            Err(e) => return e.print(),
        },
        "update-compatibility check" => Command::UpdateCheck,
        "update-compatibility metadata" => Command::UpdateMetadata,
        other => {
            eprintln!("ERROR: The '{other}' command is not available in keyclaw yet.");
            return exit::FAILURE;
        }
    };
    let mut parsed = match parse(command, &args) {
        Ok(p) => p,
        Err(mut e) => {
            if let Some(arg) = e.unmatched.clone() {
                let mut probe = Run::new(
                    command,
                    Parsed::default(),
                    RootOptions::default(),
                    invocation,
                );
                probe.config.profile = probe.initial_profile();
                e.suggestions = crate::cli::suggestions_from(&arg, &probe.visible_options());
            }
            return e.print();
        }
    };
    parsed.admin = admin;
    if parsed.help || parsed.help_all {
        let all = parsed.help_all || command == Command::ShowConfig;
        // An optimized command's help leaves the build-time options out.
        let text = if parsed.optimized {
            crate::cli::help::without_build_time(help_text(command, true))
        } else {
            help_text(command, true).to_owned()
        };
        let mut probe = Run::new(command, parsed, root, invocation);
        probe.config.profile = probe.initial_profile();
        // The feature profile is configured before picocli prints the help.
        if let Err(e) = crate::realm::features::configure(&probe.config) {
            eprintln!("ERROR: {e}");
            return exit::USAGE;
        }
        if all {
            print_out(&text);
        } else {
            print_out(&help_for(&text, &probe.config));
        }
        return exit::OK;
    }
    let mut run = Run::new(command, parsed, root, invocation);
    match run.execute() {
        Ok(code) => code,
        Err(Failure::Cli(e)) => e.print(),
        Err(Failure::Usage(message)) => {
            eprintln!("{}", crate::cli::ansi::error_text(&message));
            exit::USAGE
        }
        Err(Failure::Execution(lines)) => {
            for l in lines {
                eprintln!("{l}");
            }
            exit::FAILURE
        }
    }
}

/// picocli on `update-compatibility`: the first argument names the subcommand; anything else is unmatched, with the
/// subcommands most similar to it as suggestions.
fn update_subcommand(args: &[String]) -> Result<Command, UsageError> {
    const FAMILY: &str = "update-compatibility";
    let hint = format!("kc.sh {FAMILY}");
    let Some(first) = args.first() else {
        return Err(UsageError::new("Missing required subcommand", hint));
    };
    match first.as_str() {
        "check" => Ok(Command::UpdateCheck),
        "metadata" => Ok(Command::UpdateMetadata),
        other => {
            let name = other.split('=').next().unwrap_or(other);
            let mut e = UsageError::new(format!("Unknown option: '{name}'"), hint);
            if !other.starts_with('-') {
                e.suggestions = crate::cli::suggestions(other, "", &["check", "metadata"])
                    .map(|s| s.replace("kc.sh ", &format!("{FAMILY} ")));
            }
            Err(e)
        }
    }
}

fn help_text(command: Command, all: bool) -> &'static str {
    match (command, all) {
        (Command::Start, false) => START_HELP,
        (Command::Start, true) => START_HELP_ALL,
        (Command::StartDev, false) => START_DEV_HELP,
        (Command::StartDev, true) => START_DEV_HELP_ALL,
        (Command::Build, false) => BUILD_HELP,
        (Command::Build, true) => BUILD_HELP_ALL,
        (Command::ShowConfig, _) => SHOW_CONFIG_HELP,
        (Command::Export, false) => EXPORT_HELP,
        (Command::Export, true) => EXPORT_HELP_ALL,
        (Command::Import, false) => IMPORT_HELP,
        (Command::Import, true) => IMPORT_HELP_ALL,
        (Command::BootstrapUser, false) => crate::cli::help::BOOTSTRAP_ADMIN_USER,
        (Command::BootstrapUser, true) => crate::cli::help::BOOTSTRAP_ADMIN_USER_ALL,
        (Command::BootstrapService, false) => crate::cli::help::BOOTSTRAP_ADMIN_SERVICE,
        (Command::BootstrapService, true) => crate::cli::help::BOOTSTRAP_ADMIN_SERVICE_ALL,
        (Command::UpdateCheck, _) => crate::cli::help::UPDATE_COMPATIBILITY_CHECK_ALL,
        (Command::UpdateMetadata, _) => crate::cli::help::UPDATE_COMPATIBILITY_METADATA_ALL,
    }
}

/// `--help` as `Help.isVisible` renders it: the command's `--help-all` text without the options whose mapper the
/// configuration disables (`Available only when ...`), and without the sections left empty.
fn help_for(all: &str, config: &Config) -> String {
    let visible = |entry: &str| {
        let head = entry.lines().next().unwrap_or_default();
        crate::cli::help_option_names(head)
            .into_iter()
            .max_by_key(String::len)
            .and_then(|name| config::mapper_by_cli_key(&name))
            .is_none_or(|m| config::is_enabled(m.def, config))
    };
    let mut out: Vec<String> = Vec::new();
    for paragraph in all.split("\n\n") {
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
        let kept: Vec<String> = entries.into_iter().filter(|e| visible(e)).collect();
        if kept.is_empty() {
            out.pop(); // the section's heading
        } else {
            out.push(kept.join("\n"));
        }
    }
    out.join("\n\n")
}

/// `Picocli.parseArgs` then picocli itself: `--key value` is joined into `--key=value` when the key is an option (or
/// an SPI option); options without a mapper are unknown; an option without its value is a missing parameter.
pub fn parse(command: Command, args: &[String]) -> Result<Parsed, UsageError> {
    let hint = format!("kc.sh {}", command.name());
    let mut parsed = Parsed::default();
    let mut normalized: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') {
            normalized.push(arg.clone());
            i += 1;
            continue;
        }
        let (key, value) = match arg.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (arg.clone(), None),
        };
        if command.updates() && key == crate::cli::update_compatibility::FILE_OPTION {
            let value = match value {
                Some(v) => v,
                None if i + 1 < args.len() => {
                    i += 1;
                    args[i].clone()
                }
                None => {
                    return Err(UsageError::new(
                        format!("Option '{key}' (FILE) expects a single value."),
                        hint,
                    ));
                }
            };
            parsed.file = Some(value);
            i += 1;
            continue;
        }
        let value = match value {
            Some(v) => Some(v),
            None if i + 1 < args.len()
                && (config::mapper_by_cli_key(&key).is_some() || key.starts_with("--spi")) =>
            {
                i += 1;
                Some(args[i].clone())
            }
            None => None,
        };
        match value {
            Some(v) => {
                if !seen.insert(key.clone()) {
                    parsed.duplicated.insert(key.clone());
                }
                if let Some(spi) = key.strip_prefix("--").filter(|k| k.starts_with("spi")) {
                    parsed.cli.push((format!("kc.{spi}"), v));
                } else {
                    normalized.push(format!("{key}={v}"));
                }
            }
            None if key.starts_with("--spi") => {
                let mut e =
                    UsageError::new(format!("ERROR: spi argument {key} requires a value."), hint);
                e.hint = false;
                return Err(e);
            }
            None => normalized.push(arg.clone()),
        }
        i += 1;
    }
    let mut unrecognized: Vec<String> = Vec::new();
    for arg in normalized {
        match arg.as_str() {
            "-h" | "--help" => parsed.help = true,
            "--help-all" if command != Command::ShowConfig => parsed.help_all = true,
            "-v" | "--verbose" => parsed.verbose = true,
            "--optimized"
                if command == Command::Start || command.non_server() || command.updates() =>
            {
                parsed.optimized = true
            }
            "--import-realm" if matches!(command, Command::Start | Command::StartDev) => {
                parsed.import_realm = true
            }
            _ if command == Command::ShowConfig
                && !arg.starts_with('-')
                && parsed.filter.is_none() =>
            {
                parsed.filter = Some(arg)
            }
            _ => match arg.split_once('=') {
                Some((key, value)) if config::mapper_by_cli_key(key).is_some() => {
                    parsed
                        .cli
                        .push((format!("kc.{}", &key[2..]), value.to_owned()));
                }
                None if config::mapper_by_cli_key(&arg).is_some() => {
                    let m = config::mapper_by_cli_key(&arg).unwrap();
                    let def = m.def;
                    let expects = if def.kind == Kind::List {
                        "one or more comma separated values without whitespace"
                    } else {
                        "a single value"
                    };
                    let mut message =
                        format!("Option '{arg}' ({}) expects {expects}.", def.param_label);
                    if !def.expected.is_empty() {
                        message.push_str(&format!(
                            " Expected values are{}: {}",
                            if def.case_insensitive() {
                                " (case insensitive)"
                            } else {
                                ""
                            },
                            def.expected.join(", ")
                        ));
                    }
                    return Err(UsageError::new(message, hint));
                }
                _ => unrecognized.push(arg),
            },
        }
    }
    // A help request wins over unmatched arguments.
    if let Some(first) = unrecognized
        .first()
        .filter(|_| !parsed.help && !parsed.help_all)
    {
        let cli_key = first.split('=').next().unwrap_or(first);
        let message = if cli_key.split_whitespace().count() > 1 {
            format!(
                "Option: '{cli_key}' is not expected to contain whitespace, please remove any unnecessary quoting/escaping"
            )
        } else {
            format!("Unknown option: '{cli_key}'")
        };
        let mut e = UsageError::new(message, hint);
        e.unmatched = Some(cli_key.to_owned());
        return Err(e);
    }
    Ok(parsed)
}

pub enum Failure {
    /// A picocli parameter error.
    Cli(UsageError),
    /// A `PropertyException`: the message on stderr, exit 2.
    Usage(String),
    /// An execution error: `ERROR:` lines on stderr, exit 1.
    Execution(Vec<String>),
}

/// One command run: the parsed line, the configuration, and the output state.
pub struct Run<'a> {
    pub command: Command,
    pub parsed: Parsed,
    pub root: RootOptions,
    pub invocation: &'a Invocation,
    pub config: Config,
    /// Why the `config-keystore` store cannot be used: the oracle's uncaught-exception lines ([`config::keystore::load`]).
    keystore_error: Option<Vec<String>>,
    began: Instant,
}

impl<'a> Run<'a> {
    fn new(
        command: Command,
        parsed: Parsed,
        root: RootOptions,
        invocation: &'a Invocation,
    ) -> Self {
        let process_env: BTreeMap<String, String> = std::env::vars().collect();
        let mut system_properties = invocation.system_properties.clone();
        if let Some(file) = &root.config_file {
            system_properties.insert("kc.config.file".into(), file.clone());
        }
        let mut cli = BTreeMap::new();
        for (k, v) in &parsed.cli {
            cli.insert(k.clone(), v.clone());
        }
        let mut config = Config {
            cli,
            env: config::env_source(&process_env),
            file: None,
            persisted: BTreeMap::new(),
            use_persisted: true,
            keystore: BTreeMap::new(),
            profile: String::new(),
            system_properties,
            process_env,
        };
        config.file = config_file(&config);
        config.persisted = read_persisted(&config.home());
        let keystore_error = match config::keystore::load(&config) {
            Ok(entries) => {
                config.keystore = entries;
                None
            }
            Err(lines) => Some(lines),
        };
        Run {
            command,
            parsed,
            root,
            invocation,
            config,
            keystore_error,
            began: Instant::now(),
        }
    }

    fn rebuilt(&self) -> bool {
        self.config
            .system_properties
            .get("kc.config.built")
            .is_some_and(|v| v == "true")
    }

    fn explicit_profile(&self) -> Option<String> {
        self.config
            .system_properties
            .get("kc.profile")
            .cloned()
            .or_else(|| self.config.process_env.get("KC_PROFILE").cloned())
            .or_else(|| self.root.profile.clone())
    }

    fn initial_profile(&self) -> String {
        let default_profile = match self.command {
            Command::StartDev => "dev".to_owned(),
            Command::ShowConfig => self
                .config
                .persisted
                .get("kc.profile")
                .cloned()
                .unwrap_or_else(|| "prod".into()),
            Command::Export
            | Command::Import
            | Command::BootstrapUser
            | Command::BootstrapService => NON_SERVER.to_owned(),
            _ => "prod".to_owned(),
        };
        self.explicit_profile().unwrap_or(default_profile)
    }

    /// The command's visible option names in picocli's order: its `--help-all` options whose mappers are enabled.
    fn visible_options(&self) -> Vec<String> {
        crate::cli::picocli_option_order(help_text(self.command, true))
            .into_iter()
            .filter(|n| {
                config::mapper_by_cli_key(n).is_none_or(|m| config::is_enabled(m.def, &self.config))
            })
            .collect()
    }

    /// A CLI option whose mapper is disabled in this configuration is unmatched: `Disabled option`.
    fn check_disabled(&self) -> Result<(), Failure> {
        // `ExportPropertyMappers`: `--users-per-file` maps to the dir exporter only.
        if self.command == Command::Export
            && self.exporter("export") == Some("singleFile")
            && self
                .parsed
                .cli
                .iter()
                .any(|(k, _)| k == "kc.users-per-file")
        {
            let cli = "--users-per-file";
            let mut e = UsageError::new(
                format!("Disabled option: '{cli}'"),
                format!("kc.sh {}", self.command.name()),
            );
            let visible: Vec<String> = self
                .visible_options()
                .into_iter()
                .filter(|o| o != cli)
                .collect();
            e.suggestions = crate::cli::suggestions_from(cli, &visible);
            e.footer = Some(
                "Specify '--help-all' to obtain information on all options and their availability."
                    .into(),
            );
            return Err(Failure::Cli(e));
        }
        for (key, _) in &self.parsed.cli {
            let Some(option) = key.strip_prefix("kc.") else {
                continue;
            };
            let Some(m) = config::mapper(option) else {
                continue;
            };
            if let Some((when, enabled)) = config::enabled_when(&m.def.key) {
                if !enabled(&self.config) {
                    let cli = format!("--{option}");
                    let mut e = UsageError::new(
                        format!("Disabled option: '{cli}'. Available only when {when}"),
                        format!("kc.sh {}", self.command.name()),
                    );
                    e.suggestions = crate::cli::suggestions_from(&cli, &self.visible_options());
                    e.footer = Some("Specify '--help-all' to obtain information on all options and their availability.".into());
                    return Err(Failure::Cli(e));
                }
            }
        }
        Ok(())
    }

    fn execute(&mut self) -> Result<i32, Failure> {
        let rebuild_check = self.command.auto_build() && !self.parsed.optimized && !self.rebuilt();
        self.config.profile = self.initial_profile();
        // `AbstractCommand.getInitProfile`: a rebuild check of a non-server command builds the default (prod) profile.
        if self.command.non_server() && rebuild_check {
            self.config.profile = self.explicit_profile().unwrap_or_else(|| "prod".to_owned());
        }
        // `Picocli.initConfig` builds the configuration, key store source included, before anything else fails.
        if let Some(lines) = self.keystore_error.clone() {
            return Err(Failure::Execution(lines));
        }
        // `PropertyMappers.sanitizeDisabledMappers`: the feature profile first (`ProfileException`). A
        // rebuild check resolves it without the persisted build options (`PersistedConfigSource.runWithDisabled`): a
        // persisted `features-disabled=token-exchange` does not clash with `--features=token-exchange` on the line
        // that rebuilds (`update_compatibility_feature_disabled`, `features_dist_sequence`).
        let mut profile_config = self.config.clone();
        if rebuild_check {
            profile_config.use_persisted = false;
        }
        crate::realm::features::configure(&profile_config)
            .map_err(|e| Failure::Usage(format!("ERROR: {e}")))?;
        self.check_disabled()?;
        match self.command {
            Command::ShowConfig => {
                self.show_config();
                Ok(exit::OK)
            }
            Command::Build => {
                self.build(false)?;
                Ok(exit::OK)
            }
            Command::Start | Command::StartDev => {
                if rebuild_check && self.requires_reaugmentation() {
                    self.reaugment()?;
                    return Ok(exit::REAUGMENTED);
                }
                if self.command == Command::Start && self.config.profile == "dev" {
                    return Err(Failure::Usage(
                        dev_profile_not_allowed("start").trim_end().to_owned(),
                    ));
                }
                self.validate(!self.parsed.optimized, true)?;
                if self.config.profile == "dev" {
                    println!(
                        "{}",
                        crate::cli::ansi::bold_red(
                            "Running the server in development mode. DO NOT use this configuration in production."
                        )
                    );
                }
                self.start()
            }
            Command::Export | Command::Import => {
                if rebuild_check && self.requires_reaugmentation() {
                    self.reaugment()?;
                    return Ok(exit::REAUGMENTED);
                }
                self.config.profile = self.initial_profile();
                self.validate(!self.parsed.optimized, true)?;
                self.export_import()
            }
            Command::BootstrapUser | Command::BootstrapService => {
                if rebuild_check && self.requires_reaugmentation() {
                    self.reaugment()?;
                    return Ok(exit::REAUGMENTED);
                }
                self.config.profile = self.initial_profile();
                self.bootstrap_admin_command()
            }
            Command::UpdateCheck | Command::UpdateMetadata => {
                if rebuild_check && self.requires_reaugmentation() {
                    self.reaugment()?;
                    return Ok(exit::REAUGMENTED);
                }
                self.update_compatibility()
            }
        }
    }

    /// `AbstractUpdatesCommand.callCommand` after the auto-build: the feature gate, the preview warning,
    /// `validateConfig` with the file argument, then the action.
    fn update_compatibility(&mut self) -> Result<i32, Failure> {
        use crate::cli::update_compatibility as uc;
        let profile = crate::realm::features::configure(&self.config)
            .map_err(|e| Failure::Usage(format!("ERROR: {e}")))?;
        if let Some(line) = uc::feature_disabled(&profile) {
            eprintln!("{line}");
            return Ok(uc::FEATURE_DISABLED);
        }
        if let Some(line) = uc::preview_warning(&profile) {
            eprintln!("{line}");
        }
        self.validate(!self.parsed.optimized, true)?;
        let file = self.parsed.file.clone();
        let outcome = if self.command == Command::UpdateCheck {
            uc::validate_check_file(file.as_deref())
                .and_then(|file| uc::check(&self.config, &profile, &file))
        } else {
            uc::validate_metadata_file(file.as_deref())
                .and_then(|file| uc::metadata(&self.config, &profile, file.as_deref()))
        };
        outcome.map_err(Failure::Usage)
    }

    fn is_dev(&self) -> bool {
        self.config.profile == "dev"
    }

    /// Every `kc.` property name the sources advertise.
    fn property_names(&self) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        names.extend(self.config.cli.keys().cloned());
        names.extend(self.config.env.keys().cloned());
        if let Some((_, map)) = &self.config.file {
            names.extend(map.keys().cloned());
        }
        names.extend(
            self.config
                .system_properties
                .keys()
                .filter(|k| k.strip_prefix("kc.").and_then(config::mapper).is_some())
                .cloned(),
        );
        if self.config.use_persisted {
            names.extend(
                self.config
                    .persisted
                    .keys()
                    .filter(|k| k.starts_with("kc."))
                    .cloned(),
            );
        }
        for key in [
            "kc.db",
            "kc.http-enabled",
            "kc.hostname-strict",
            "kc.cache",
            "kc.log-console-output",
            "kc.log-file",
        ] {
            if self
                .config
                .raw(key)
                .is_some_and(|r| r.source == Source::Classpath)
            {
                names.insert(key.to_owned());
            }
        }
        names
    }

    /// `Picocli.getNonPersistedBuildTimeOptions`: build-time options and build-time SPI keys from config sources
    /// (not defaults), plus the profile, plus `kc.optimized` for an explicit build.
    fn build_time_options(&self, explicit_build: bool) -> BTreeMap<String, String> {
        let mut config = self.config.clone();
        config.use_persisted = false;
        let mut out = BTreeMap::new();
        for name in self.property_names() {
            let Some(option) = name.strip_prefix("kc.") else {
                continue;
            };
            let build = match config::mapper(option) {
                Some(m) => m.def.build_time,
                None => config::is_spi_build_time(option),
            };
            if !build {
                continue;
            }
            if let Some(r) = config.raw(&name).filter(|r| r.source != Source::Default) {
                let value = config.expand(&r.value, &name, 0).unwrap_or(r.value);
                out.insert(name, value);
            }
        }
        if explicit_build {
            out.insert(KC_OPTIMIZED.into(), "true".into());
        }
        out.insert("kc.profile".into(), self.config.profile.clone());
        out.insert("quarkus.profile".into(), self.config.profile.clone());
        out
    }

    fn requires_reaugmentation(&self) -> bool {
        let persisted = &self.config.persisted;
        if persisted.is_empty() {
            return true;
        }
        let mut current = self.build_time_options(false);
        match persisted.get(KC_OPTIMIZED) {
            Some(v) => {
                current.insert(KC_OPTIMIZED.into(), v.clone());
            }
            None => {
                current.remove(KC_OPTIMIZED);
            }
        }
        *persisted != current
    }

    fn reaugment(&mut self) -> Result<(), Failure> {
        if !self.is_dev() {
            println!("Changes detected in configuration. Updating the server image.");
            if self
                .config
                .persisted
                .get(KC_OPTIMIZED)
                .is_some_and(|v| v == "true")
            {
                let changes = self.changed_build_options();
                if !changes.is_empty() {
                    println!(
                        "{}",
                        crate::cli::ansi::bold_red(&format!(
                            "The previous optimized build will be overridden with the following build options:{changes}\nTo avoid that, run the 'build' command again and then start the optimized server instance using the '--optimized' flag."
                        ))
                    );
                }
            }
        }
        self.build(true)?;
        if !self.is_dev() {
            print!(
                "Next time you run the server, just run:\n\n\tkc.sh {} --optimized\n\n",
                self.sanitized_runtime_cli_options().join(" ")
            );
        }
        Ok(())
    }

    fn changed_build_options(&self) -> String {
        let current = self.build_time_options(false);
        let persisted = &self.config.persisted;
        let mut out = String::new();
        let ignored = |k: &str| {
            !k.starts_with("kc.")
                || k == KC_OPTIMIZED
                || k == "kc.profile"
                || k == "quarkus.profile"
        };
        let mut line = |k: &str, old: Option<&String>, new: Option<&String>| {
            if ignored(k) {
                return;
            }
            let key = &k[3..];
            out.push_str(&format!(
                "\n\t- {key}={} > {key}={}",
                old.map_or("<unset>", String::as_str),
                new.map_or("<unset>", String::as_str)
            ));
        };
        for (k, v) in &current {
            if persisted.get(k) != Some(v) {
                line(k, persisted.get(k), Some(v));
            }
        }
        for (k, v) in persisted {
            if !current.contains_key(k) {
                line(k, Some(v), None);
            }
        }
        out
    }

    /// The command line for "Next time you run the server": every argument but build-time options, secrets masked.
    fn sanitized_runtime_cli_options(&self) -> Vec<String> {
        let args = &self.invocation.args;
        let mut out = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if !arg.starts_with('-') {
                out.push(arg.clone());
                i += 1;
                continue;
            }
            let (key, value) = match arg.split_once('=') {
                Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
                None => (arg.clone(), None),
            };
            // `update-compatibility`'s `--file` is the command's own option, not the `file` mapper's.
            let mapper = config::mapper_by_cli_key(&key).filter(|_| {
                !(self.command.updates() && key == crate::cli::update_compatibility::FILE_OPTION)
            });
            let value = match value {
                Some(v) => Some(v),
                None if i + 1 < args.len()
                    && (mapper.is_some()
                        || key == "-cf"
                        || key == "-pf"
                        || key.starts_with("--spi")) =>
                {
                    i += 1;
                    Some(args[i].clone())
                }
                None => None,
            };
            match value {
                None => out.push(arg.clone()),
                Some(v) => {
                    if mapper.is_none_or(|m| !m.def.build_time) {
                        let masked = mapper.is_some_and(|_| config::is_masked(&key[2..]));
                        out.push(format!("{key}={}", if masked { MASK } else { &v }));
                    }
                }
            }
            i += 1;
        }
        out
    }

    /// `Build.runCommand`.
    fn build(&mut self, auto: bool) -> Result<(), Failure> {
        if self.is_dev() {
            if matches!(self.command, Command::Start | Command::Build) {
                let name = self.command.name();
                return Err(Failure::Execution(vec![
                    format!("ERROR: Failed to run '{name}' command."),
                    format!("ERROR: {}", dev_profile_not_allowed(name)),
                    "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
                ]));
            }
        } else if self
            .config
            .raw("kc.db")
            .is_none_or(|r| r.source == Source::Default)
        {
            warn(
                "Usage of the default value for the db option in the production profile is deprecated. Please explicitly set the db instead.",
            );
        }
        self.config.use_persisted = false;
        let validated = self.validate(true, auto);
        self.config.use_persisted = true;
        validated?;
        println!(
            "Updating the configuration and installing your custom providers, if any. Please wait."
        );
        // `PropertyMappers.sanitizeDisabledMappers` outside a rebuild check: a command that does not start the server
        // logs `Profile.logUnsupportedFeatures` through the deferred logger, which the augmentation's logging prints
        // after the progress line (`features_build_preview`). An auto-build is a rebuild check: silent.
        if !auto {
            if let Ok(profile) = crate::realm::features::configure(&self.config) {
                let mut building = self.config.clone();
                building.use_persisted = false;
                for (level, message) in crate::realm::features::unsupported_features(&profile) {
                    crate::logging::build_time(
                        &building,
                        crate::logging::console_listed(&self.config),
                        &crate::realm::features::unsupported_features_record(level, &message),
                    );
                }
            }
        }
        // `quarkus.log.syslog.max-length` is converted by the augmentation whether or not syslog is on: a value the
        // `MemorySizeConverter` rejects (the disabled option's env/conf value skipped validation) fails the build
        // (SRCFG00039).
        if let Some(raw) = self.config.raw("kc.log-syslog-max-length") {
            let v = raw.value.trim();
            if !crate::config::memory_size_valid(v) {
                let name = self.command.name();
                return Err(Failure::Execution(vec![
                    format!("ERROR: Failed to run '{name}' command."),
                    "ERROR: Configuration validation failed:".into(),
                    format!("\tjava.lang.IllegalArgumentException: SRCFG00039: The config property quarkus.log.syslog.max-length with the config value \"{}\" threw an Exception whilst being converted value {v} not in correct format (regular expression): [0-9]+[BbKkMmGgTtPpEeZzYy]?", raw.value),
                    "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
                ]));
            }
        }
        // `KeycloakProcessor.checkJdbcDriver` and `checkMultipleDatasourcesUseXA`: build steps that fail the
        // augmentation with a `ConfigurationException` (26.5.3).
        let mut augmenting = self.config.clone();
        augmenting.use_persisted = false;
        if let Some(failure) =
            missing_jdbc_driver(&augmenting).or_else(|| non_xa_datasources(&augmenting))
        {
            let name = self.command.name();
            let error = format!(
                "\t[error]: Build step org.keycloak.quarkus.deployment.KeycloakProcessor#{} threw an exception: io.quarkus.runtime.configuration.ConfigurationException: {}",
                failure.step, failure.text
            );
            return Err(Failure::Execution(vec![
                format!("ERROR: Failed to run '{name}' command."),
                "ERROR: io.quarkus.builder.BuildException: Build failure: Build failed due to errors".into(),
                error.clone(),
                "ERROR: Build failure: Build failed due to errors".into(),
                error,
                format!("ERROR: {}", failure.text),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ]));
        }
        // augmentation discovers the providers; a JAR keyclaw does not know fails it.
        crate::providers::check(&self.config.home()).map_err(|message| {
            let name = self.command.name();
            let mut lines = vec![format!("ERROR: Failed to run '{name}' command.")];
            lines.extend(message.lines().map(|l| format!("ERROR: {l}")));
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        let props = self.build_time_options(!auto);
        write_persisted(&self.config.home(), &props);
        // The augmentation logs with the default format: the (empty) MDC map with MDC logging, else trace fields
        // when tracing is on. It follows the options being built, not the previous build's persisted ones: a plain
        // start-dev after a log-mdc-enabled one prints the plain line.
        // It goes to the console handler alone (with `log` not listing `console` that one says nothing) and to the
        // console handlers `conf/quarkus.properties` declares.
        let mut building = self.config.clone();
        building.use_persisted = false;
        // `KeycloakProcessor.loadFactories`' `spiMayChange` for the recognised JARs' internal-SPI factories.
        for message in crate::providers::spi_may_change(&self.config.home()) {
            crate::logging::build_time(
                &building,
                crate::logging::console_listed(&self.config),
                &crate::logging::Record {
                    level: crate::logging::Level::Warn,
                    category: "org.keycloak.services",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "build-7",
                    thread_id: 1,
                    message: &message,
                },
            );
        }
        // `KeycloakProcessor.checkMultipleDatasourcesUseXA` names the datasources when there is more than one (`tests/process/startup_validation_non_xa`).
        let names = datasources(&building);
        if names.len() > 1 {
            crate::logging::build_time(
                &building,
                crate::logging::console_listed(&self.config),
                &crate::logging::Record {
                    level: crate::logging::Level::Info,
                    category: "org.keycloak.quarkus.deployment.KeycloakProcessor",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "build-7",
                    thread_id: 1,
                    message: &format!("Multiple datasources are specified: {}", names.join(", ")),
                },
            );
        }
        crate::logging::build_time(
            &building,
            crate::logging::console_listed(&self.config),
            &crate::logging::Record {
                level: crate::logging::Level::Info,
                category: "io.quarkus.deployment.QuarkusAugmentor",
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message: &format!(
                    "Quarkus augmentation completed in {}ms",
                    self.began.elapsed().as_millis()
                ),
            },
        );
        if !self.is_dev() {
            println!(
                "Server configuration updated and persisted. Run the following command to review the configuration:\n"
            );
            println!("\tkc.sh show-config\n");
        }
        Ok(())
    }

    /// `Picocli.validateConfig`.
    fn validate(&mut self, include_build: bool, include_runtime: bool) -> Result<(), Failure> {
        if self.parsed.optimized && self.config.persisted.is_empty() {
            return Err(Failure::Usage(
                "The '--optimized' flag was used for first ever server start. Please don't use this flag for the first startup or use 'kc.sh build' to build the server first.".into(),
            ));
        }
        if !self.parsed.duplicated.is_empty() {
            let names: Vec<&str> = self.parsed.duplicated.iter().map(String::as_str).collect();
            warn(&format!(
                "Duplicated options present in CLI: {}",
                names.join(", ")
            ));
        }
        if !include_build {
            self.validate_build_time()?;
        }
        let mut ignored_runtime: Vec<String> = Vec::new();
        let mut ambiguous_spi: Vec<String> = Vec::new();
        let mut deprecated: Vec<String> = Vec::new();
        let mut unnecessary: Vec<String> = Vec::new();
        // `secondClassOptions`: a user-modifiable value under a key that maps onto a first-class option.
        let mut second_class: Vec<(String, String)> = Vec::new();
        let names = self.property_names();
        for name in &names {
            let Some(option) = name.strip_prefix("kc.") else {
                continue;
            };
            if let Some((def, when)) = config::second_class(option)
                && self.second_class_enabled(def, when)
                && self.user_value(name).is_some()
            {
                second_class.push((name.clone(), format!("kc.{}", def.key)));
            }
            // `checkRuntimeSpiOptions` reads the key through its mapper: while the first-class option has a value or a
            // default, the mapped value is not the user's (`PropertyMapper.transformValue` drops its source).
            let mapped = config::second_class(option).is_some_and(|(def, when)| {
                self.second_class_enabled(def, when)
                    && self.config.raw(&format!("kc.{}", def.key)).is_some()
            });
            if option.starts_with("spi-") {
                if !include_runtime
                    && !config::is_spi_build_time(option)
                    && !mapped
                    && self.user_value(name).is_some()
                {
                    ignored_runtime.push(name.clone());
                }
                let legacy = config::is_spi_build_time(option) && !option.contains("--");
                if legacy {
                    ambiguous_spi.push(name.clone());
                }
            }
        }
        // Mappers in registration order: wildcards first (they are validated from the property names), then the rest.
        let mut keys: Vec<(String, config::Mapper)> = Vec::new();
        for name in &names {
            if let Some(option) = name.strip_prefix("kc.") {
                if let Some(m) =
                    config::mapper(option).filter(|m| m.def.wildcard_prefix().is_some())
                {
                    keys.push((option.to_owned(), m));
                }
            }
        }
        // The rest in `PropertyMappers.getMappers()` order: the lists below are printed in it.
        let mut exact: Vec<&config::OptionDef> = config::options()
            .iter()
            .filter(|def| def.wildcard_prefix().is_none())
            .collect();
        exact.sort_by_key(|def| config::mapper_rank(&def.key));
        for def in exact {
            keys.push((def.key.clone(), config::Mapper { def }));
        }
        let mut disabled_build: Vec<String> = Vec::new();
        let mut disabled_run: Vec<String> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for (key, m) in keys {
            if m.def.build_time && !include_build {
                continue;
            }
            let ignore_runtime = !m.def.build_time && !include_runtime;
            let disabled = !config::is_enabled(m.def, &self.config);
            // A disabled wildcard mapper is not found for its property names (`Picocli.validateConfig`'s TODO), and a
            // disabled run-time mapper of a build takes no part (`getDisabledRuntimeMappers` only with run time).
            if disabled && (m.def.wildcard_prefix().is_some() || ignore_runtime) {
                continue;
            }
            let Some(raw) = self.config.raw(&format!("kc.{key}")) else {
                // `handleRequired`.
                if !ignore_runtime && let Some(when) = config::required_when(&key, &self.config) {
                    missing.push(format!("\t- {key}: Required when {when}."));
                }
                continue;
            };
            if !raw.source.is_user() {
                continue;
            }
            if disabled {
                // `handleDisabled`: CLI values were refused as `Disabled option` already.
                if raw.source != Source::Cli {
                    let when = config::enabled_when(&m.def.key).map_or(String::new(), |(w, _)| {
                        format!(": Available only when {w}.")
                    });
                    let line = format!("\t- {key}{when}");
                    if m.def.build_time {
                        disabled_build.push(line);
                    } else {
                        disabled_run.push(line);
                    }
                }
                continue;
            }
            if ignore_runtime {
                ignored_runtime.push(format!("kc.{key}"));
                continue;
            }
            // A value whose expression cannot be expanded counts as unset, as on the oracle.
            let Ok(value) = self.config.expand(&raw.value, &format!("kc.{key}"), 0) else {
                continue;
            };
            let mut checked = config::validate_value(&m, &key, &value, &raw.source, &self.config);
            // `ProxyPropertyMappers`: the proxy options that depend on `proxy-headers`.
            let proxy_headers = self
                .config
                .value("proxy-headers")
                .filter(|v| !v.trim().is_empty());
            if key == "proxy-trusted-addresses" && proxy_headers.is_none() {
                let enabled = "proxy-trusted-addresses available only when proxy-headers is set";
                checked = Err(match checked {
                    Ok(()) => enabled.to_owned(),
                    Err(e) => format!("{e}.\n{enabled}"),
                });
            }
            // `BootstrapAdminPropertyMappers`: the username and the client id validate only with their password or
            // secret set (`addValidateEnabled`).
            for (option, needed, condition) in [
                (
                    "bootstrap-admin-username",
                    "bootstrap-admin-password",
                    "bootstrap admin password is set",
                ),
                (
                    "bootstrap-admin-client-id",
                    "bootstrap-admin-client-secret",
                    "bootstrap admin client secret is set",
                ),
            ] {
                if key == option && self.config.value(needed).is_none_or(|v| v.is_empty()) {
                    let enabled = format!("{option} available only when {condition}");
                    checked = Err(match checked {
                        Ok(()) => enabled,
                        Err(e) => format!("{e}.\n{enabled}"),
                    });
                }
            }
            if key == "proxy-protocol-enabled"
                && value.eq_ignore_ascii_case("true")
                && proxy_headers.is_some()
            {
                checked = Err(
                    "proxy protocol cannot be enabled when using the `proxy-headers` option".into(),
                );
            }
            // `ExportPropertyMappers.validateUsersUsage`.
            if key == "users" && checked.is_ok() {
                let set = |k: &str| self.config.value(k).is_some_and(|v| !v.trim().is_empty());
                if set("file") && !set("dir") && value != "same_file" {
                    checked = Err("Property '--users' can be used only when exporting to a directory, or value set to 'same_file' when exporting to a file.".into());
                }
            }
            checked.map_err(|e| match e.strip_prefix(config::ILLEGAL_ARGUMENT) {
                Some(message) => {
                    let name = self.command.name();
                    Failure::Execution(vec![
                        format!("ERROR: Failed to run '{name}' command."),
                        format!("ERROR: {message}"),
                        "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
                    ])
                }
                None => Failure::Usage(e),
            })?;
            if let Some(line) = config::deprecation(&key, &value) {
                deprecated.push(line);
            }
            if !m.def.build_time
                && raw.source == Source::Cli
                // `--dir` and `--file` have a mapper in both the export and the import category.
                && !(self.command.non_server() && matches!(key.as_str(), "dir" | "file"))
                && self.command.hidden_category(&m.def.category)
            {
                unnecessary.push(format!("--{key}"));
            }
        }
        // `ExportPropertyMappers.validateConfig` / `ImportPropertyMappers.validateConfig`.
        if let Some(kind) = match self.command {
            Command::Export => Some("export"),
            Command::Import => Some("import"),
            _ => None,
        } && self.exporter(kind).is_none()
            && !self
                .config
                .system_properties
                .contains_key("keycloak.migration.provider")
        {
            return Err(Failure::Usage(
                "Must specify either --dir or --file options.".into(),
            ));
        }
        if self.command.serving() {
            self.validate_hostname();
            self.validate_http()?;
        }
        if !missing.is_empty() {
            return Err(Failure::Usage(format!(
                "The following options are required: \n{}",
                missing.join("\n")
            )));
        }
        if !ignored_runtime.is_empty() {
            info(&format!(
                "The following run time options were found, but will be ignored during build time: {}\n",
                ignored_runtime.join(", ")
            ));
        }
        // `outputDisabledProperties`: build-time ones, else run-time ones.
        let (disabled, build) = if disabled_build.is_empty() {
            (disabled_run, false)
        } else {
            (disabled_build, true)
        };
        if !disabled.is_empty() {
            let (used, ignored) = if build {
                ("build", "run")
            } else {
                ("run", "build")
            };
            warn(&format!(
                "The following used {used} time options are UNAVAILABLE and will be ignored during {ignored} time:\n {}",
                disabled.join("\n")
            ));
        }
        if !deprecated.is_empty() {
            warn(&format!(
                "The following used options or option values are DEPRECATED and will be removed or their behaviour changed in a future release:\n{}\nConsult the Release Notes for details.",
                deprecated.join("\n")
            ));
        }
        if !ambiguous_spi.is_empty() {
            warn(&format!(
                "The following SPI options are using the legacy format and are not being treated as build time options. Please use the new format with the appropriate -- separators to resolve this ambiguity: {}",
                ambiguous_spi.join("\n")
            ));
        }
        for (key, first_class) in &second_class {
            warn(&format!(
                "Please use the first-class option `{first_class}` instead of `{key}`"
            ));
        }
        if !unnecessary.is_empty() {
            info(&format!(
                "The following options were specified, but are typically not relevant for this command: {}",
                unnecessary.join("\n")
            ));
        }
        Ok(())
    }

    /// `ExportPropertyMappers.transformExporter` / `ImportPropertyMappers.transformImporter`: `kc.spi-<kind>--exporter`
    /// (`--importer`) when set, else `singleFile` for `--file` or `dir` for `--dir`, exactly one of them.
    fn exporter(&self, kind: &str) -> Option<&'static str> {
        let role = if kind == "export" {
            "exporter"
        } else {
            "importer"
        };
        if let Some(v) = self.config.value(&format!("spi-{kind}--{role}")) {
            return match v.as_str() {
                "singleFile" => Some("singleFile"),
                "dir" => Some("dir"),
                _ => Some("other"),
            };
        }
        let file = self.config.value("file").is_some();
        let dir = self.config.value("dir").is_some();
        match (file, dir) {
            (true, false) => Some("singleFile"),
            (false, true) => Some("dir"),
            _ => None,
        }
    }

    /// Whether the mapper behind a second-class key is registered (`sanitizeDisabledMappers` removes disabled ones).
    fn second_class_enabled(&self, def: &config::OptionDef, when: config::SecondClassWhen) -> bool {
        use config::SecondClassWhen;
        let command = |kind: &str| self.command.name() == kind;
        let single_file = |kind: &str| self.exporter(kind) == Some("singleFile");
        config::is_enabled(def, &self.config)
            && match when {
                SecondClassWhen::Always => true,
                SecondClassWhen::Command(kind) => command(kind),
                SecondClassWhen::SingleFile(kind) => single_file(kind),
                SecondClassWhen::Dir(kind) => !single_file(kind),
            }
    }

    fn user_value(&self, key: &str) -> Option<config::Resolved> {
        self.config.raw(key).filter(|r| r.source.is_user())
    }

    /// With `--optimized`: a build-time option whose current value differs from the persisted one is an error.
    fn validate_build_time(&self) -> Result<(), Failure> {
        let current = self.build_time_options(false);
        let mut differing = Vec::new();
        for (k, v) in &current {
            if k == KC_OPTIMIZED
                || k == "kc.profile"
                || k == "quarkus.profile"
                || k.starts_with("quarkus.")
            {
                continue;
            }
            if self.config.persisted.get(k) != Some(v) && self.user_value(k).is_some() {
                differing.push(k.clone());
            }
        }
        if differing.is_empty() {
            Ok(())
        } else {
            Err(Failure::Usage(format!(
                "The following build time options have values that differ from what is persisted - the new values will NOT be used until another build is run: {}\n",
                differing.join(", ")
            )))
        }
    }

    fn https_enabled(&self) -> bool {
        self.config.value("https-certificate-file").is_some()
            || self.config.value("https-key-store-file").is_some()
            || Path::new(&format!("{}/conf/server.keystore", self.config.home())).exists()
    }

    /// `HostnameV2PropertyMappers.validateConfig`: the warnings for likely misconfiguration. `new URL(host)` takes a
    /// query or fragment, so the URL branch here splits on the scheme rather than using `hostname::parse_url`.
    fn validate_hostname(&self) {
        const CONTEXT: &str = "the server is running in an insecure context. Secure contexts are required for full functionality, including cross-origin cookies.";
        let prod = self.config.profile == "prod";
        let https = self.https_enabled();
        let host = self.config.value("hostname");
        let proxy = self.config.value("proxy-headers");
        if let Some(host) = &host {
            if let Some((scheme, rest)) = host.split_once("://").filter(|(s, _)| is_url_scheme(s)) {
                let url_host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
                let path = rest.find('/').map(|i| &rest[i..]).unwrap_or("");
                let path = path.split(['?', '#']).next().unwrap_or("");
                if !scheme.eq_ignore_ascii_case("https") {
                    if prod && !is_local(url_host) {
                        warn(&format!(
                            "Likely misconfiguration detected. `hostname` is configured to use HTTP instead of HTTPS, {CONTEXT}"
                        ));
                    }
                    if prod && https {
                        warn(
                            "Likely misconfiguration detected. HTTPS is enabled on the server, but `hostname` specifies HTTP.",
                        );
                    }
                } else if proxy.is_none() && !https {
                    warn(
                        "Likely misconfiguration detected. When using an edge proxy, you must use `proxy-headers`.",
                    );
                }
                let relative = self.config.value("http-relative-path");
                if proxy.is_none()
                    && !path.is_empty()
                    && normalize_path(path) != normalize_path(relative.as_deref().unwrap_or(""))
                {
                    warn(
                        "Likely misconfiguration detected. When using a `hostname` that includes a path that does not match the `http-relative-path` you must use `proxy-headers`",
                    );
                }
                return;
            }
        }
        if https || proxy.is_some() || !prod {
            return;
        }
        let tail = format!(
            "{CONTEXT} Also if you are using a proxy, requests from the proxy to the server will fail CORS checks with 403s because the wrong origin will be determined. Make sure `proxy-headers` are configured properly."
        );
        match &host {
            None => warn(&format!(
                "With HTTPS not enabled, `proxy-headers` unset, and `hostname-strict=false`, {tail}"
            )),
            Some(h) if !is_local(h) => warn(&format!(
                "Likely misconfiguration detected. With HTTPS not enabled, `proxy-headers` unset, and a non-URL `hostname`, {tail}"
            )),
            Some(_) => {}
        }
    }

    /// `HttpPropertyMappers.validateConfig`: serving needs HTTP enabled or key material.
    fn validate_http(&self) -> Result<(), Failure> {
        let enabled = self.is_dev() || self.config.flag("http-enabled");
        if !enabled && !self.https_enabled() {
            let mut message = "Key material not provided to setup HTTPS. Please configure your keys/certificates, or if HTTPS access is not needed see the `http-enabled` option.".to_owned();
            if !self.is_dev() {
                message.push_str(" If you meant to start the server in development mode, see the `start-dev` command.");
            }
            return Err(Failure::Usage(message));
        }
        Ok(())
    }

    /// SmallRye's conversion of the runtime Quarkus properties when the application starts, before Keycloak's
    /// bootstrap: `https-certificates-reload-period` maps to `quarkus.http.ssl.certificate.reload-period` and, unless
    /// its own option is set, to `quarkus.management.ssl.certificate.reload-period`; Quarkus' `DurationConverter`
    /// rejects what `java.time.Duration` cannot parse (26.5.3, `tests/process/startup_validation_reload_period`,
    /// `HttpDistTest#testHttpCertificateReloadPeriod`). `-1` is no value
    /// (`HttpPropertyMappers.transformNegativeReloadPeriod`).
    fn runtime_conversion_failures(&self) -> Vec<String> {
        let explicit = |option: &str| {
            self.config
                .get(option)
                .ok()
                .flatten()
                .filter(|r| r.source != Source::Default)
                .map(|r| r.value)
        };
        let http = self.config.value("https-certificates-reload-period");
        let management =
            explicit("https-management-certificates-reload-period").or_else(|| http.clone());
        [
            ("quarkus.management.ssl.certificate.reload-period", management),
            ("quarkus.http.ssl.certificate.reload-period", http),
        ]
        .into_iter()
        .filter_map(|(property, value)| {
            let value = value.filter(|v| v != "-1")?;
            config::parse_duration(&value).is_none().then(|| {
                format!(
                    "\tjava.lang.IllegalArgumentException: SRCFG00039: The config property {property} with the config value \"{value}\" threw an Exception whilst being converted java.time.format.DateTimeParseException: Text cannot be parsed to a Duration"
                )
            })
        })
        .collect()
    }

    fn start(&mut self) -> Result<i32, Failure> {
        let conversion = self.runtime_conversion_failures();
        if !conversion.is_empty() {
            let mode = if self.is_dev() {
                "development"
            } else {
                "production"
            };
            let mut lines = vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Configuration validation failed:".into(),
            ];
            lines.extend(conversion);
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            return Err(Failure::Execution(lines));
        }
        let hostname = self.hostname_settings().map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            Failure::Execution(vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        })?;
        let runtime = BoundedRuntime::new();
        // Creating the main router's `AccessLogHandler` fails the start with the exception's message alone, on plain
        // stderr (oracle: no `Failed to start quarkus` line).
        let settings = crate::server::Settings::from_config(&self.config).map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            Failure::Execution(vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        })?;
        // The runtime configuration's mappers, set up once logging is.
        config::log_datasource_mappers();
        crate::hostname::install(hostname);
        // an HTTP/1.0 request without `Host` that needs its base URI is the admin error handler's 500.
        let _ = crate::http1::MISSING_HOST_ANSWER
            .set(|| crate::admin::uncaught(crate::http1::NO_AUTHORITY));
        // `KeycloakRecorder.configureTruststore`: a trust store file that cannot be merged fails startup.
        crate::outgoing::install(&self.config).map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            let mut lines = vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
            ];
            lines.extend(message.lines().map(|l| format!("ERROR: {l}")));
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        // a provider JAR keyclaw does not know stops the start, named with what it declares.
        crate::providers::install(&self.config.home()).map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            let mut lines = vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
            ];
            lines.extend(message.lines().map(|l| format!("ERROR: {l}")));
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        crate::providers::server_options::install(&self.config);
        crate::x509_lookup::install(&self.config);
        // `JBossLoggingEventListenerProviderFactory.init`: `Logger.Level.valueOf(level.toUpperCase())` throws for a
        // name that is no level, and the start fails (26.5.3, `tests/process/startup_validation_spi_runtime_value`,
        // `StartCommandDistTest#testRuntimeValuesAreNotCaptured`).
        for property in ["success-level", "error-level"] {
            let Some(value) = crate::providers::server_options::scope_get(
                &self.config,
                "events-listener",
                "jboss-logging",
                property,
            ) else {
                continue;
            };
            let upper = value.to_uppercase();
            if !matches!(
                upper.as_str(),
                "FATAL" | "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE"
            ) {
                let mode = if self.is_dev() {
                    "development"
                } else {
                    "production"
                };
                return Err(Failure::Execution(vec![
                    format!("ERROR: Failed to start server in ({mode}) mode"),
                    "ERROR: Failed to start quarkus".into(),
                    format!("ERROR: No enum constant org.jboss.logging.Logger.Level.{upper}"),
                    "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
                ]));
            }
        }
        crate::logging::event_listener::init();
        // `SamlProtocolFactory.init`: `spi-login-protocol--saml--known-protocols` (scheme=port pairs for Destination checks).
        crate::saml::init(&self.config);
        // `FilesPlainTextVaultProviderFactory.init` / `FilesKeystoreVaultProviderFactory.init`: a `--vault-dir` or
        // `--vault-file` that names nothing fails the start.
        crate::realm::keys::vault_startup_failure(&self.config).map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            Failure::Execution(vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        })?;
        // `EmailEventListenerProviderFactory.init`: an unknown `include-events` / `exclude-events` name fails the
        // start.
        crate::email::event::init().map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            Failure::Execution(vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        })?;
        // `Argon2PasswordHashProviderFactory.init`: an integer option that is no `int` fails the start.
        crate::credential::init().map_err(|message| {
            let mode = if self.is_dev() { "development" } else { "production" };
            Failure::Execution(vec![
                format!("ERROR: Failed to start server in ({mode}) mode"),
                "ERROR: Failed to start quarkus".into(),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into(),
            ])
        })?;
        // The OpenTelemetry bean's creation: the OTLP exporter's endpoint and OpenTelemetry's duration parser reject
        // forms the option validators accept.
        crate::tracing_provider::startup_failure(&self.config).map_err(|body| {
            let mode = if self.is_dev() { "development" } else { "production" };
            let mut lines = vec![format!("ERROR: Failed to start server in ({mode}) mode")];
            lines.extend(body);
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        // `--import-realm`: `ImportRealmMixin` points `keycloak.migration.dir` at `data/import` when it exists, and
        // `KeycloakApplication.bootstrap` imports from it (strategy `IGNORE_EXISTING`) before the server starts; its
        // providers are constructed inside the bootstrap, before the master realm.
        let import_ctx = crate::exportimport::Context {
            thread: "main",
            action_set: true,
        };
        if self.parsed.import_realm {
            let dir = format!("{}/data/import", self.config.home());
            if Path::new(&dir).exists() {
                crate::exportimport::defer_startup_import(Box::new(move || {
                    crate::exportimport::startup_providers(&dir, None, import_ctx)
                }));
            }
        }
        // Whatever ends the start from here, a node that joined the cluster leaves it.
        let _leaving = LeaveCluster(&runtime);
        if let Err(code) = runtime.block_on(crate::storage::bootstrap(&self.config)) {
            return Ok(code);
        }
        if let Some(constructed) = crate::exportimport::take_startup_import() {
            let outcome = constructed.and_then(|providers| {
                runtime.block_on(async {
                    for mut p in providers {
                        p.run(import_ctx).await?;
                    }
                    crate::exportimport::temporary_admin_after_import(&self.config).await
                })
            });
            // The new install's boot transaction committed or rolled back (`KeycloakApplication.bootstrap`).
            let outcome = runtime.block_on(crate::exportimport::end_new_install(outcome));
            if let Err(f) = outcome {
                let mode = if self.is_dev() {
                    "development"
                } else {
                    "production"
                };
                let mut lines = vec![format!("ERROR: Failed to start server in ({mode}) mode")];
                lines.extend(f.messages.iter().map(|m| format!("ERROR: {m}")));
                lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
                for line in lines {
                    crate::logging::log(&crate::logging::Record {
                        level: crate::logging::Level::Error,
                        category: "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
                        logger_class: "org.jboss.logging.Logger",
                        thread: "main",
                        thread_id: 1,
                        message: &line,
                    });
                }
                return Ok(exit::FAILURE);
            }
        }
        let mut settings = settings;
        match crate::tls::load(&self.config, self.is_dev()) {
            Ok((main, management)) => {
                settings.tls = main;
                settings.management_tls = management;
            }
            Err(lines) => {
                let mode = if self.is_dev() {
                    "development"
                } else {
                    "production"
                };
                let mut all = vec![format!("ERROR: Failed to start server in ({mode}) mode")];
                all.extend(lines);
                all.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
                for line in all {
                    crate::logging::log(&crate::logging::Record {
                        level: crate::logging::Level::Error,
                        category: "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
                        logger_class: "org.jboss.logging.Logger",
                        thread: "main",
                        thread_id: 1,
                        message: &line,
                    });
                }
                return Ok(1);
            }
        }
        match runtime.block_on(crate::server::run(settings, self.began)) {
            Ok(code) => Ok(code),
            Err(e) => Err(Failure::Execution(vec![format!("ERROR: {e}")])),
        }
    }

    /// `export` / `import`: the server started in the `nonserver` profile (no listeners), the export or import run by
    /// `KeycloakApplication`'s bootstrap, then the started line and an immediate stop. An exception out of the engine
    /// is `ExecutionExceptionHandler`'s report, exit 1.
    fn export_import(&mut self) -> Result<i32, Failure> {
        use crate::exportimport as ei;
        let runtime = BoundedRuntime::new();
        // The `nonserver` profile has no HTTP router, so no `AccessLogHandler` that could fail.
        let settings = crate::server::Settings::from_config(&self.config)
            .map_err(|message| Failure::Execution(vec![format!("ERROR: {message}")]))?;
        // The runtime configuration's mappers, set up once logging is.
        config::log_datasource_mappers();
        // the provider-JAR rule step 3, as at start.
        crate::providers::install(&self.config.home()).map_err(|message| {
            let mut lines: Vec<String> = message.lines().map(|l| format!("ERROR: {l}")).collect();
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        let value = |k: &str| self.config.value(k).filter(|v| !v.is_empty());
        let ctx = ei::Context {
            thread: "main",
            action_set: true,
        };
        let outcome: Result<(), ei::Failure> = if self.command == Command::Export {
            let users = ei::UsersStrategy::parse(
                &value("users").unwrap_or_else(|| "different_files".into()),
            )
            .map_err(|m| ei::Failure {
                class: "java.lang.IllegalArgumentException",
                messages: vec![m],
            });
            let per_file = value("users-per-file")
                .unwrap_or_else(|| "50".into())
                .trim()
                .parse::<i64>()
                .map_err(|_| ei::Failure {
                    class: "java.lang.NumberFormatException",
                    messages: vec!["For input string".into()],
                });
            let export = match (self.exporter("export"), users, per_file) {
                (_, Err(f), _) | (_, _, Err(f)) => Err(f),
                (Some("singleFile"), _, _) => Ok(ei::Export::SingleFile {
                    file: value("file").unwrap_or_default(),
                    realm: value("realm"),
                }),
                (_, Ok(users), Ok(users_per_file)) => Ok(ei::Export::Dir {
                    dir: value("dir"),
                    realm: value("realm"),
                    users,
                    users_per_file,
                }),
            };
            let export = export.and_then(|e| match e {
                ei::Export::Dir { users_per_file, .. } if users_per_file < 1 => Err(ei::Failure {
                    class: "java.lang.IllegalArgumentException",
                    messages: vec!["usersPerFile must be greater than 0".into()],
                }),
                e => Ok(e),
            });
            // `KeycloakApplication.bootstrap`: `new ExportImportManager(session)` creates the export provider, whose
            // factory parses and checks its options, inside the boot transaction before the master realm is created;
            // a failure there leaves no master realm (and no KC-SERVICES0050).
            if let Err(f) = &export {
                let f = f.clone();
                ei::defer_startup_import(Box::new(move || Err(f)));
            }
            if let Err(code) = runtime.block_on(crate::storage::bootstrap(&self.config)) {
                return Ok(code);
            }
            let _ = ei::take_startup_import();
            match export {
                Ok(export) => runtime.block_on(ei::export(&export, ctx)),
                Err(f) => Err(f),
            }
        } else {
            let strategy = if value("override").is_none_or(|v| v.eq_ignore_ascii_case("true")) {
                ei::Strategy::OverwriteExisting
            } else {
                ei::Strategy::IgnoreExisting
            };
            let import = if self.exporter("import") == Some("singleFile") {
                ei::Import::SingleFile {
                    file: value("file").unwrap_or_default(),
                    strategy,
                }
            } else {
                ei::Import::Dir {
                    dir: value("dir"),
                    realm: None,
                    strategy,
                }
            };
            // `KeycloakApplication.bootstrap` on a new install: the `ExportImportManager` is constructed and asked
            // whether the import brings the admin realm (which reads a single file) before the master realm is created
            ei::defer_startup_import(Box::new(move || {
                let mut prepared = ei::prepare(&import, ctx)?;
                prepared.master_included()?;
                Ok(vec![prepared])
            }));
            if let Err(code) = runtime.block_on(crate::storage::bootstrap(&self.config)) {
                return Ok(code);
            }
            match ei::take_startup_import() {
                Some(Ok(providers)) => runtime.block_on(async {
                    let outcome = async {
                        for mut p in providers {
                            p.run(ctx).await?;
                        }
                        ei::temporary_admin_after_import(&self.config).await
                    }
                    .await;
                    ei::end_new_install(outcome).await
                }),
                Some(Err(f)) => Err(f),
                None => Ok(()),
            }
        };
        if let Err(f) = outcome {
            let mut lines = vec![format!(
                "ERROR: Failed to start server in ({}) mode",
                self.config.profile
            )];
            lines.extend(f.messages.iter().map(|m| format!("ERROR: {m}")));
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            for line in lines {
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Error,
                    category: "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "main",
                    thread_id: 1,
                    message: &line,
                });
            }
            return Ok(exit::FAILURE);
        }
        let secs = self.began.elapsed().as_secs_f64();
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!(
                "Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {secs:.3}s. Listening on: "
            ),
        );
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!("Profile {} activated. ", self.config.profile),
        );
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!("Installed features: {}", settings.installed_features()),
        );
        let stopping = Instant::now();
        // The JVM's shutdown hook logs it, on a thread whose MDC is empty.
        crate::logging::info(
            "io.quarkus",
            "Shutdown thread",
            &format!(
                "Keycloak stopped in {:.3}s",
                stopping.elapsed().as_secs_f64()
            ),
        );
        Ok(exit::OK)
    }

    /// `BootstrapAdminUser.doBeforeRun` / `BootstrapAdminService.doBeforeRun`: the name, then the secret, from an
    /// option, an environment variable or the console. A missing variable and a mismatch are `PropertyException`s
    /// (exit 2); no console is a `RuntimeException` (`IoUtils.readFromConsole`, exit 1).
    fn bootstrap_admin_input(&self) -> Result<(String, String), Failure> {
        let a = &self.parsed.admin;
        let user = self.command == Command::BootstrapUser;
        let (name_opt, name_env, secret_env, name_kind, secret_kind) = if user {
            (
                &a.username,
                &a.username_env,
                &a.password_env,
                "username",
                "password",
            )
        } else {
            (
                &a.client_id,
                &a.client_id_env,
                &a.client_secret_env,
                "client id",
                "client secret",
            )
        };
        let default = "temp-admin";
        let from_env = |var: &str| {
            std::env::var(var)
                .map_err(|_| Failure::Usage(format!("Environment variable {var} not found")))
        };
        let name = if name_opt.is_some() || name_env.is_some() {
            match name_env {
                Some(var) => from_env(var)?,
                None => name_opt.clone().unwrap_or_default(),
            }
        } else if !a.no_prompt {
            console_line(name_kind, Some(default), false)?
        } else {
            String::new()
        };
        let secret = match secret_env {
            Some(var) => from_env(var)?,
            None if a.no_prompt => {
                return Err(Failure::Usage(format!("No {secret_kind} provided")));
            }
            None => {
                let secret = console_line(secret_kind, None, true)?;
                let again = console_line(&format!("{secret_kind} again"), None, true)?;
                let plural = if user { "Passwords" } else { "Client secrets" };
                if secret != again {
                    return Err(Failure::Usage(format!("{plural} do not match")));
                }
                if secret.trim().is_empty() {
                    let what = if user { "Password" } else { "Client secret" };
                    return Err(Failure::Usage(format!("{what} must not be blank")));
                }
                secret
            }
        };
        Ok((name, secret))
    }

    /// `kc.sh bootstrap-admin user|service` once the auto-build is done: `doBeforeRun`, `validateConfig`, the server in
    /// the `nonserver` profile (master realm created on a new database), `onStart` (`createTemporaryMasterRealmAdminUser`
    /// or `...AdminService`), and stop.
    fn bootstrap_admin_command(&mut self) -> Result<i32, Failure> {
        use crate::realm::seed::{BootstrapAdmin, BootstrapClient};
        let (name, secret) = self.bootstrap_admin_input()?;
        self.validate(!self.parsed.optimized, true)?;
        let runtime = BoundedRuntime::new();
        let settings = crate::server::Settings::from_config(&self.config)
            .map_err(|message| Failure::Execution(vec![format!("ERROR: {message}")]))?;
        config::log_datasource_mappers();
        crate::providers::install(&self.config.home()).map_err(|message| {
            let mut lines: Vec<String> = message.lines().map(|l| format!("ERROR: {l}")).collect();
            lines.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
            Failure::Execution(lines)
        })?;
        if let Err(code) = runtime.block_on(crate::storage::bootstrap(&self.config)) {
            return Ok(code);
        }
        let secs = self.began.elapsed().as_secs_f64();
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!(
                "Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {secs:.3}s. Listening on: "
            ),
        );
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!("Profile {} activated. ", self.config.profile),
        );
        crate::logging::info(
            "io.quarkus",
            "main",
            &format!("Installed features: {}", settings.installed_features()),
        );
        // `ApplianceBootstrap`: a blank name is `temp-admin`; a taken one is logged and still exit 0.
        let name = if name.trim().is_empty() {
            "temp-admin".to_owned()
        } else {
            name
        };
        let outcome = runtime.block_on(async {
            if self.command == Command::BootstrapUser {
                crate::realm::temp_admin::create_user(&BootstrapAdmin {
                    username: name,
                    password: secret,
                })
                .await
            } else {
                crate::realm::temp_admin::create_service(&BootstrapClient {
                    client_id: name,
                    secret,
                })
                .await
            }
        });
        if let Err(message) = outcome {
            let lines = [
                format!("ERROR: Failed to start server in ({}) mode", self.config.profile),
                format!("ERROR: {message}"),
                "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".to_owned(),
            ];
            for line in lines {
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Error,
                    category: "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "main",
                    thread_id: 1,
                    message: &line,
                });
            }
            return Ok(exit::FAILURE);
        }
        let stopping = Instant::now();
        crate::logging::info(
            "io.quarkus",
            "Shutdown thread",
            &format!(
                "Keycloak stopped in {:.3}s",
                stopping.elapsed().as_secs_f64()
            ),
        );
        Ok(exit::OK)
    }

    /// `HostnameV2ProviderFactory.init`: strict mode (`true` by default in production, `false` in the dev profile)
    /// needs a hostname, then the hostname options are validated; the error is the factory's message. The factory's
    /// `If hostname is specified` line is logged by `start` once logging is set up.
    fn hostname_settings(&self) -> Result<crate::hostname::Settings, String> {
        let strict = self
            .config
            .value("hostname-strict")
            .map_or(!self.is_dev(), |v| v.trim().eq_ignore_ascii_case("true"));
        let hostname = self.config.mapped_value("hostname");
        if strict && hostname.is_none() {
            return Err(
                "hostname is not configured; either configure hostname, or set hostname-strict to false".into(),
            );
        }
        crate::hostname::Settings::from_config(&self.config)
    }

    /// `show-config [filter]`.
    fn show_config(&self) {
        let mode = match self.config.profile.as_str() {
            "dev" => "development",
            "prod" => "production",
            "test" => "test",
            other => other,
        };
        println!("Current Mode: {mode}");
        println!("Current Configuration:");
        for (key, value, source) in crate::show_config::lines(self) {
            println!("\t{key} =  {value} ({source})");
        }
        if self
            .parsed
            .filter
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("all"))
        {
            println!("Quarkus Configuration:");
            for (key, value, source) in crate::show_config::quarkus_lines(self) {
                println!("\t{key} =  {value} ({source})");
            }
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn names(&self) -> BTreeSet<String> {
        self.property_names()
    }
}

/// How long a command's runtime waits at its end for tasks that do not stop on their own.
const RUNTIME_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The command's tokio runtime. Dropping a plain `Runtime` waits without limit for every blocking-pool thread and for
/// the task a worker is polling; the JVM's shutdown hook does not wait for stray threads, and a process that has logged
/// `Keycloak stopped` and then waits for one never ends on a loaded host (`export_import_master`
/// invocation 6 in pipeline 01a1f598: still running 120 s after the line). The drop gives them
/// [`RUNTIME_STOP_TIMEOUT`] and then abandons them; the process ends right after.
struct BoundedRuntime(Option<tokio::runtime::Runtime>);

impl BoundedRuntime {
    fn new() -> Self {
        Self(Some(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime"),
        ))
    }
}

impl std::ops::Deref for BoundedRuntime {
    type Target = tokio::runtime::Runtime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("the runtime lives until drop")
    }
}

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            crate::cli::launcher::trace_phase("runtime-stop");
            runtime.shutdown_timeout(RUNTIME_STOP_TIMEOUT);
            crate::cli::launcher::trace_phase("runtime-stopped");
        }
    }
}

/// Closes the node's cluster channel when the command returns; [`crate::server::run`] has done it on an ordinary stop.
struct LeaveCluster<'a>(&'a BoundedRuntime);

impl Drop for LeaveCluster<'_> {
    fn drop(&mut self) {
        self.0.block_on(crate::caches::channel::stop());
    }
}

fn is_url_scheme(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
}

/// `SecureContextResolver.isLocal`.
fn is_local(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "::1" || h.starts_with("127.")
}

fn normalize_path(path: &str) -> String {
    let mut p = path.to_owned();
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    if p.ends_with('/') {
        p.pop();
    }
    p
}

/// A build step's `ConfigurationException`: the step's method name and the exception's message.
struct BuildStepFailure {
    step: &'static str,
    text: String,
}

/// The driver classes of `Database.java` that the 26.5.3 distribution does not ship: Oracle's, which the operator
/// installs as a JAR in `providers/`.
const UNSHIPPED_DRIVERS: [&str; 2] = [
    "oracle.jdbc.driver.OracleDriver",
    "oracle.jdbc.xa.client.OracleXADataSource",
];

/// `KeycloakProcessor.checkJdbcDriver`: `Class.forName` on `quarkus.datasource.jdbc.driver`. keyclaw has no class
/// path; the drivers the distribution ships are always found, Oracle's only when a JAR in `providers/` holds the
/// class. A `db-driver` the operator sets is a JVM-only option and is not looked up.
fn missing_jdbc_driver(config: &Config) -> Option<BuildStepFailure> {
    if config.value("db-driver").is_some() {
        return None;
    }
    let driver = crate::providers::server_options::db_driver(config)?;
    if !UNSHIPPED_DRIVERS.contains(&driver.as_str()) || provider_class_exists(config, &driver) {
        return None;
    }
    Some(BuildStepFailure {
        step: "checkJdbcDriver",
        text: format!("Unable to find the JDBC driver ({driver}). You need to install it."),
    })
}

/// Whether a JAR in `providers/` holds the class (its entry in the zip's central directory).
fn provider_class_exists(config: &Config, class: &str) -> bool {
    let entry = format!("{}.class", class.replace('.', "/"));
    let Ok(dir) = std::fs::read_dir(Path::new(&config.home()).join("providers")) else {
        return false;
    };
    dir.flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "jar"))
        .filter_map(|e| std::fs::File::open(e.path()).ok())
        .filter_map(|f| zip::ZipArchive::new(f).ok())
        .any(|archive| archive.index_for_name(&entry).is_some())
}

/// The datasources the augmentation configures (`DataSourcesBuildTimeConfig.dataSources().keySet()`): each named one
/// whose `-<datasource>` options something sets (CLI, environment, configuration file), by name, `<default>` as "default".
fn datasources(config: &Config) -> Vec<String> {
    let mut keys: BTreeSet<&String> = config.cli.keys().chain(config.env.keys()).collect();
    if let Some((_, file)) = &config.file {
        keys.extend(file.keys());
    }
    let named: BTreeSet<String> = keys
        .into_iter()
        .filter_map(|key| {
            let option = key.strip_prefix("kc.")?;
            let mapper = config::mapper(option)?;
            if !mapper.def.key.ends_with("-<datasource>") {
                return None;
            }
            let prefix = mapper.def.wildcard_prefix()?;
            option.strip_prefix(prefix).map(str::to_owned)
        })
        .collect();
    // Sorted by name, `<default>` as "default": the order the oracle prints (`DatasourcesDistTest`).
    let mut names: Vec<String> = ["<default>".to_owned()].into_iter().chain(named).collect();
    names.sort_by(|a, b| {
        let key = |n: &str| {
            if n == "<default>" {
                "default".to_owned()
            } else {
                n.to_owned()
            }
        };
        key(a).cmp(&key(b))
    });
    names
}

/// `KeycloakProcessor.checkMultipleDatasourcesUseXA`: with more than one datasource whose transactions are not XA,
/// the build fails unless `quarkus.transaction-manager.unsafe-multiple-last-resources` is set to something other
/// than `fail`. A named datasource exists when one of its `-<datasource>` options is set; it is XA unless
/// `transaction-xa-enabled-<name>` is false (its default is true), the default datasource unless
/// `transaction-xa-enabled` is true; a disabled one (`db-enabled-<name>=false`) does not count. Datasources
/// are listed by name, `<default>` as "default" (see `datasources`; 26.5.3, `QuarkusPropertiesAutoBuildDistTest#nonXADatasourceFailsToStart`).
fn non_xa_datasources(config: &Config) -> Option<BuildStepFailure> {
    let unsafe_mode = config
        .system_properties
        .get("quarkus.transaction-manager.unsafe-multiple-last-resources")
        .or_else(|| {
            config
                .process_env
                .get("QUARKUS_TRANSACTION_MANAGER_UNSAFE_MULTIPLE_LAST_RESOURCES")
        });
    if unsafe_mode.is_some_and(|m| !m.trim().eq_ignore_ascii_case("fail")) {
        return None;
    }
    let non_xa: Vec<String> = datasources(config)
        .into_iter()
        .filter(|name| match name.as_str() {
            "<default>" => !config.flag("transaction-xa-enabled"),
            name => {
                config
                    .value(&format!("db-enabled-{name}"))
                    .is_none_or(|v| !v.eq_ignore_ascii_case("false"))
                    && !config.flag(&format!("transaction-xa-enabled-{name}"))
            }
        })
        .collect();
    (non_xa.len() > 1).then(|| BuildStepFailure {
        step: "checkMultipleDatasourcesUseXA",
        text: format!(
            "Multiple datasources are configured but more than 1 ({}) is using non-XA transactions. All the datasources except one must must be XA to be able to use Last Resource Commit Optimization (LRCO). Please update your configuration by setting --transaction-xa-enabled=true and/or --transaction-xa-enabled-<your-datasource-name>=true.",
            non_xa.join(", ")
        ),
    })
}

fn dev_profile_not_allowed(cmd: &str) -> String {
    format!(
        "You can not '{cmd}' the server in development mode. Please re-build the server first, using 'kc.sh build' for the default production mode.\n"
    )
}

pub fn warn(text: &str) {
    println!("{}{text}", crate::cli::ansi::warning_prefix());
}

pub fn info(text: &str) {
    println!("{}{text}", crate::cli::ansi::info_prefix());
}

/// `kc.config.file` system property, else `KC_CONFIG_FILE`, else `conf/keycloak.conf` under the home if it exists.
fn config_file(config: &Config) -> Option<(String, BTreeMap<String, String>)> {
    let path = config
        .system_properties
        .get("kc.config.file")
        .cloned()
        .or_else(|| config.process_env.get("KC_CONFIG_FILE").cloned())
        .map(PathBuf::from)
        .or_else(|| {
            let p = PathBuf::from(format!("{}/conf/keycloak.conf", config.home()));
            p.exists().then_some(p)
        })?;
    let text = std::fs::read_to_string(&path).ok()?;
    let name = path.file_name()?.to_string_lossy().into_owned();
    // Each key is prefixed with `kc.` on load.
    let map = config::properties::parse(&text)
        .into_iter()
        .map(|(k, v)| (format!("kc.{k}"), v))
        .collect();
    Some((name, map))
}

fn read_persisted(home: &str) -> BTreeMap<String, String> {
    std::fs::read_to_string(format!("{home}/{PERSISTED_FILE}"))
        .map(|t| config::properties::parse(&t))
        .unwrap_or_default()
}

fn write_persisted(home: &str, props: &BTreeMap<String, String>) {
    let path = PathBuf::from(format!("{home}/{PERSISTED_FILE}"));
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut text = String::new();
    for (k, v) in props {
        text.push_str(&escape_property(k, true));
        text.push('=');
        text.push_str(&escape_property(v, false));
        text.push('\n');
    }
    let _ = std::fs::write(path, text);
}

fn escape_property(s: &str, key: bool) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '=' | ':' | '#' | '!' if key => {
                out.push('\\');
                out.push(c);
            }
            ' ' if key || i == 0 => out.push_str("\\ "),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the default configuration, the enabled options of `--help-all` are exactly the options `--help` shows.
    #[test]
    fn enabled_options_match_the_default_help() {
        for (command, profile) in [
            (Command::Start, "prod"),
            (Command::StartDev, "dev"),
            (Command::Build, "prod"),
        ] {
            let config = Config {
                profile: profile.into(),
                use_persisted: true,
                ..Config::default()
            };
            let mut visible: Vec<String> = crate::cli::help_option_names(help_text(command, true))
                .into_iter()
                .filter(|n| {
                    config::mapper_by_cli_key(n).is_none_or(|m| config::is_enabled(m.def, &config))
                })
                .filter(|n| n != "--help-all")
                .collect();
            let mut shown: Vec<String> = crate::cli::help_option_names(help_text(command, false))
                .into_iter()
                .filter(|n| n != "--help-all")
                .collect();
            visible.sort();
            shown.sort();
            assert_eq!(visible, shown, "{command:?}");
        }
    }

    /// The default configuration of each command renders its verbatim `--help` from its `--help-all`.
    #[test]
    fn help_under_the_default_configuration_is_verbatim() {
        for (command, profile) in [
            (Command::Start, "prod"),
            (Command::StartDev, "dev"),
            (Command::Build, "prod"),
            (Command::Export, NON_SERVER),
            (Command::Import, NON_SERVER),
        ] {
            let config = Config {
                profile: profile.into(),
                use_persisted: true,
                ..Config::default()
            };
            assert_eq!(
                help_for(help_text(command, true), &config),
                help_text(command, false),
                "{command:?}"
            );
        }
    }
}
