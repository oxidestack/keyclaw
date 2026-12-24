//! The `kc.sh` command line: the launcher script's own handling (`launcher`), then Keycloak's picocli front
//! (`Main` and its subcommands), with the same texts and exit codes.

pub mod ansi;
pub mod help;
pub mod launcher;
pub mod tools;
pub mod update_compatibility;

use std::collections::BTreeMap;
use std::io::Write;

pub const ROOT_HELP: &str = include_str!("help/root.txt");

/// Exit codes `kc.sh` returns.
pub mod exit {
    pub const OK: i32 = 0;
    pub const FAILURE: i32 = 1;
    pub const USAGE: i32 = 2;
    /// Re-augmentation happened; the launcher relaunches with `-Dkc.config.built=true`.
    pub const REAUGMENTED: i32 = 10;
}

/// What one JVM run of Keycloak sees: its CLI arguments (after the launcher took the `-D` ones) and its system
/// properties.
pub struct Invocation {
    pub args: Vec<String>,
    pub system_properties: BTreeMap<String, String>,
}

/// A command-line usage error: picocli prints the message and a hint naming the command's help, then exits with 2.
#[derive(Debug)]
pub struct UsageError {
    pub message: String,
    /// The command path in the hint, e.g. `kc.sh start`.
    pub command: String,
    /// picocli's `Possible solutions:` / `Did you mean:` line.
    pub suggestions: Option<String>,
    /// Whether the `Try '... --help'` line follows.
    pub hint: bool,
    /// A line after the hint.
    pub footer: Option<String>,
    /// The unmatched argument, for computing suggestions against the configured options.
    pub unmatched: Option<String>,
}

impl UsageError {
    pub fn new(message: impl Into<String>, command: impl Into<String>) -> Self {
        UsageError {
            message: message.into(),
            command: command.into(),
            suggestions: None,
            hint: true,
            footer: None,
            unmatched: None,
        }
    }

    pub fn print(&self) -> i32 {
        eprintln!("{}", ansi::error_text(&self.message));
        if let Some(s) = &self.suggestions {
            eprintln!("{s}");
        }
        if self.hint {
            eprintln!(
                "Try '{} --help' for more information on the available options.",
                self.command
            );
        }
        if let Some(f) = &self.footer {
            eprintln!("{f}");
        }
        exit::USAGE
    }
}

const SUBCOMMANDS: &[&str] = &[
    "build",
    "start",
    "start-dev",
    "export",
    "import",
    "show-config",
    "tools",
    "bootstrap-admin",
    "update-compatibility",
];

/// Root options picocli parses before the subcommand.
#[derive(Default)]
pub struct RootOptions {
    pub config_file: Option<String>,
    pub verbose: bool,
    pub profile: Option<String>,
}

/// Runs one JVM's worth of Keycloak and returns its exit code.
pub fn run(invocation: Invocation) -> i32 {
    let args = &invocation.args;
    if args.is_empty() {
        print_out(&help::root_help());
        return exit::OK;
    }
    let mut root = RootOptions::default();
    let mut i = 0;
    let command = loop {
        let Some(arg) = args.get(i) else {
            return UsageError::new("Missing required subcommand", "kc.sh").print();
        };
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with('-') => (n, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        match name {
            "-h" | "--help" => {
                print_out(&help::root_help());
                return exit::OK;
            }
            "-V" | "--version" => {
                print_out(&version());
                return exit::OK;
            }
            "-v" | "--verbose" => root.verbose = true,
            "-cf" | "--config-file" | "-pf" | "--profile" => {
                let config = matches!(name, "-cf" | "--config-file");
                let value = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(v) => v.clone(),
                            None if config => {
                                return UsageError::new(
                                    "Option '-cf, --config-file' (file) expects a single value.",
                                    "kc.sh",
                                )
                                .print();
                            }
                            None => {
                                return UsageError::new(
                                    "Option '-pf, --profile' (profile) expects a single value.",
                                    "kc.sh",
                                )
                                .print();
                            }
                        }
                    }
                };
                if config {
                    root.config_file = Some(value);
                } else {
                    root.profile = Some(value);
                }
            }
            _ if SUBCOMMANDS.contains(&arg.as_str()) => break arg.clone(),
            _ => {
                let mut e = UsageError::new(format!("Unknown option: '{arg}'"), "kc.sh");
                e.suggestions = suggestions(arg, ROOT_HELP, SUBCOMMANDS);
                return e.print();
            }
        }
        i += 1;
    };
    if let Some(file) = &root.config_file {
        if !std::path::Path::new(file).is_file() {
            return UsageError::new(
                "File specified via '--config-file' or '-cf' option does not exist.",
                "kc.sh",
            )
            .print();
        }
    }
    let rest = args[i + 1..].to_vec();
    if command == "tools" {
        return tools::run(&rest);
    }
    if let Some(code) = help::family_help(&command, &rest) {
        return code;
    }
    crate::commands::run(&command, rest, root, &invocation)
}

pub fn print_out(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// `Keycloak 26.5.3`, then the JVM and OS lines Keycloak's version provider prints from system properties.
fn version() -> String {
    format!(
        "Keycloak 26.5.3\nJVM: 21.0.10 (Red Hat, Inc. OpenJDK 64-Bit Server VM 21.0.10+7-LTS)\nOS: {} {} {}\n",
        os_name(),
        os_version(),
        os_arch()
    )
}

/// Java's `os.name`.
fn os_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Mac OS X",
        other => other,
    }
}

/// Java's `os.version`: the kernel release.
fn os_version() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .or_else(|| {
            std::process::Command::new("uname")
                .arg("-r")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Java's `os.arch`.
fn os_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        other => other,
    }
}

/// The visible option names of a command, in the order its help lists them.
pub fn help_option_names(help: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in help.lines() {
        if !line.starts_with('-') {
            continue;
        }
        let head = line.split("  ").next().unwrap_or(line);
        for part in head.split(", ") {
            let name = part.split([' ', '=']).next().unwrap_or(part);
            if name.starts_with('-') {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// A command's visible option names in picocli's own order (the help sorts them; picocli's model does not): the
/// command's flags as the help lists them, then the mapped options by category, run time first, declaration order.
pub fn picocli_option_order(help: &str) -> Vec<String> {
    let names = help_option_names(help);
    let (mut flags, mut mapped): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for n in names {
        let is_flag = matches!(
            n.as_str(),
            "-h" | "--help"
                | "--help-all"
                | "--optimized"
                | "--import-realm"
                | "-v"
                | "--verbose"
                | "-cf"
                | "--config-file"
                | "-V"
                | "--version"
        );
        if is_flag || crate::config::mapper_by_cli_key(&n).is_none() {
            flags.push(n);
        } else {
            mapped.push(n);
        }
    }
    mapped.sort_by_key(|n| crate::config::mapper_by_cli_key(n).map(|m| m.def.picocli_rank()));
    flags.extend(mapped);
    flags
}

/// picocli's `Possible solutions:` for an unmatched option: the visible names sharing its first two characters.
pub fn suggestions_from(arg: &str, visible: &[String]) -> Option<String> {
    let prefix: String = arg.trim_start_matches('-').chars().take(2).collect();
    let found: Vec<&str> = visible
        .iter()
        .filter(|n| n.trim_start_matches('-').starts_with(&prefix))
        .map(String::as_str)
        .collect();
    (!found.is_empty()).then(|| format!("Possible solutions: {}", found.join(", ")))
}

/// picocli's suggestions for an unmatched argument: options sharing its first two characters, or the three
/// subcommands most similar by bigram cosine similarity.
pub fn suggestions(arg: &str, help: &str, subcommands: &[&str]) -> Option<String> {
    if arg.starts_with('-') {
        return suggestions_from(arg, &picocli_option_order(help));
    }
    if subcommands.is_empty() {
        return None;
    }
    let similar = most_similar(arg, subcommands);
    let top: Vec<String> = similar
        .into_iter()
        .take(3)
        .map(|s| format!("kc.sh {s}"))
        .collect();
    (!top.is_empty()).then(|| format!("Did you mean: {}?", top.join(" or ")))
}

/// picocli's `CosineSimilarity.mostSimilar`: candidates scored on bigram counts, kept in a map keyed by score (a
/// later candidate with an equal score replaces the earlier one), highest first.
fn most_similar(pattern: &str, candidates: &[&str]) -> Vec<String> {
    fn grams(s: &str) -> std::collections::HashMap<String, f64> {
        let chars: Vec<char> = s.chars().collect();
        let mut m = std::collections::HashMap::new();
        for w in chars.windows(2) {
            *m.entry(w.iter().collect::<String>()).or_insert(0.0) += 1.0;
        }
        m
    }
    fn dot(
        a: &std::collections::HashMap<String, f64>,
        b: &std::collections::HashMap<String, f64>,
    ) -> f64 {
        a.iter()
            .map(|(k, v)| v * b.get(k).copied().unwrap_or(0.0))
            .sum()
    }
    let p = grams(&pattern.to_lowercase());
    let mut sorted: Vec<(f64, String)> = Vec::new();
    for c in candidates {
        let g = grams(&c.to_lowercase());
        let score = dot(&p, &g) / (dot(&p, &p) * dot(&g, &g)).sqrt();
        if score > 0.0 {
            match sorted.iter_mut().find(|(s, _)| *s == score) {
                Some(slot) => slot.1 = (*c).to_owned(),
                None => sorted.push((score, (*c).to_owned())),
            }
        }
    }
    sorted.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    sorted.into_iter().map(|(_, c)| c).collect()
}
