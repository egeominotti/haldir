//! Commands that lead to other machines, and how such a command is recognised.

use crate::tarpit::PassiveOnlySanitizer;

use super::parser::err_output;
use super::{ShellOutput, VirtualFs};

const CREDENTIAL_HARVEST_PATHS: &[&str] = &[
    ".env",
    "database.yml",
    // The names that the planted key file can have, see `ShellHost::new`.
    "deploy_prod.key",
    "id_deploy",
    "_ed25519",
    ".pem",
    "id_rsa",
    ".ssh/config",
    ".ssh/*",
    "/etc/hosts",
    "/etc/shadow",
];

const COMMAND_SEPARATORS: [char; 5] = [';', '|', '&', '\n', '\r'];
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh"];
/// Commands that run their (possibly quoted) arguments as another command line.
const COMMAND_RUNNERS: &[&str] = &["eval", "env", "nohup", "xargs", "timeout", "su"];

/// Classifies an incoming SSH shell command line into a lateral-movement or credential-harvest
/// telemetry tag when it invokes pivot tools or reads sensitive internal topology/key files.
pub fn detect_lateral_movement_command(cmdline: &str) -> Option<&'static str> {
    let mut found_harvest = false;
    for seg in split_commands(cmdline) {
        let Some(base) = word_basenames(seg).next() else {
            continue;
        };
        match base.as_str() {
            "ssh" | "scp" => return Some("ssh_pivot"),
            "psql" | "mysql" => return Some("db_pivot"),
            "redis-cli" => return Some("redis_pivot"),
            "nc" | "netcat" | "ncat" | "socat" => return Some("net_pivot"),
            "sudo" => return Some("sudo_enum"),
            _ => {}
        }
        let lower_seg = seg.to_ascii_lowercase();
        if CREDENTIAL_HARVEST_PATHS.iter().any(|p| lower_seg.contains(p)) {
            found_harvest = true;
        }
    }
    found_harvest.then_some("credential_harvest")
}

fn word_basenames(seg: &str) -> impl Iterator<Item = String> {
    seg.split_ascii_whitespace()
        .map(|t| t.trim_matches(|c: char| matches!(c, '\'' | '"' | '`')))
        .filter(|t| !t.is_empty())
        .map(|t| t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase())
}

/// Splits a command line at separators outside quotes. Quoted text is split as well where it is
/// run as a command (named after or piped into a shell, run by a wrapper, command substitution)
/// or where the quotes never close.
fn split_commands(cmdline: &str) -> Vec<&str> {
    let mut segments = Vec::new(); // With the separator that ended each one.
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in cmdline.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quote != Some('\'') {
            escaped = true;
        } else if let Some(open) = quote {
            quote = (ch != open).then_some(open);
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if COMMAND_SEPARATORS.contains(&ch) {
            segments.extend(cmdline.get(start..idx).map(|seg| (seg, ch)));
            start = idx.saturating_add(1);
        }
    }
    segments.extend(cmdline.get(start..).map(|seg| (seg, ';')));
    if quote.is_some() {
        return cmdline.split(COMMAND_SEPARATORS).collect();
    }
    let mut commands = Vec::with_capacity(segments.len());
    let mut feeds_shell = false;
    for (seg, separator) in segments.into_iter().rev() {
        let runs_shell = word_basenames(seg).any(|word| SHELLS.contains(&word.as_str()));
        // An empty part is the middle of `||`, which pipes nothing.
        let piped = separator == '|' && !seg.trim().is_empty();
        feeds_shell = runs_shell || (feeds_shell && piped);
        if feeds_shell
            || seg.contains("$(")
            || seg.contains('`')
            || word_basenames(seg).next().is_some_and(|cmd| COMMAND_RUNNERS.contains(&cmd.as_str()))
        {
            commands.extend(seg.rsplit(COMMAND_SEPARATORS));
        } else {
            commands.push(seg);
        }
    }
    commands.reverse();
    commands
}

/// Another machine that a command was given: how it was called, its address if it is known here, and
/// the login name that is known for it.
struct Target {
    shown: String,
    address: Option<String>,
    user: String,
}

impl VirtualFs {
    /// Reads the first argument that names a machine. One of the company refuses everybody, and
    /// all others are out of reach.
    fn target(&self, args: &[String]) -> Option<Target> {
        let c = &self.host.company;
        let mut unknown = None;
        for raw in args.iter().filter(|arg| !arg.starts_with('-') || arg.contains('=')) {
            let token = raw.split('=').next_back().unwrap_or(raw.as_str());
            let (user, host_part) = token.rsplit_once('@').unwrap_or(("", token));
            let user = user.rsplit(['/', ':']).next().unwrap_or(user);
            let host = host_part.split([':', '/']).next().unwrap_or(host_part).to_ascii_lowercase();
            let is_name = |text: &str, more: &str| {
                !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_alphanumeric() || more.as_bytes().contains(&b))
            };
            let given = Some(user.to_owned()).filter(|user| is_name(user, "._-"));
            let [a, b, net, _] = c.app.address.octets();
            let near = host.strip_prefix(&format!("{a}.{b}.{net}.")).is_some_and(|last| last.parse::<u8>().is_ok());
            let own = (&c.app, self.host.user.as_str());
            let known = self.host.others().into_iter().chain([own]).find(|(machine, _)| {
                host == machine.name || host == machine.address.to_string() || host == c.fqdn(machine)
            });
            match known {
                Some((machine, login)) => {
                    let user = given.unwrap_or_else(|| login.to_owned());
                    return Some(Target { shown: host, address: Some(machine.address.to_string()), user });
                }
                None if near => {
                    let user = given.unwrap_or_else(|| self.host.user.clone());
                    return Some(Target { shown: host.clone(), address: Some(host), user });
                }
                None if unknown.is_none() && is_name(&host, ".-") && host.contains(|c: char| c.is_ascii_alphabetic() || c == '.') => {
                    unknown = Some(Target { shown: host, address: None, user: given.unwrap_or_default() });
                }
                None => {}
            }
        }
        unknown
    }

    pub(super) fn cmd_ssh(&self, args: &[String]) -> ShellOutput {
        let stderr = if args.is_empty() {
            "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] destination [command [argument ...]]\n".to_owned()
        } else {
            refusal(self.target(args))
        };
        ShellOutput { stdout: String::new(), stderr, exit_code: 255 }
    }

    pub(super) fn cmd_scp(&self, args: &[String]) -> ShellOutput {
        // The file to copy is no machine, but `host:/file` is.
        let remote: Vec<String> = args.iter().filter(|arg| arg.contains(':')).cloned().collect();
        err_output(&format!("{}lost connection\n", refusal(self.target(&remote))))
    }

    pub(super) fn cmd_psql(&self, args: &[String]) -> ShellOutput {
        let c = &self.host.company;
        let ip = self.target(args).and_then(|target| target.address).unwrap_or_else(|| c.db.address.to_string());
        let user = extract_safe_user_flag(args, "-U").unwrap_or(&c.db_user);
        ShellOutput {
            exit_code: 2,
            ..err_output(&format!(
                "psql: error: connection to server at \"{ip}\", port 5432 failed: FATAL:  password authentication failed for user \"{user}\"\n"
            ))
        }
    }

    pub(super) fn cmd_mysql(&self, args: &[String]) -> ShellOutput {
        let user = extract_safe_user_flag(args, "-u").unwrap_or("root");
        let from = self.host.company.app.address;
        err_output(&format!("ERROR 1045 (28000): Access denied for user '{user}'@'{from}' (using password: YES)\n"))
    }

    pub(super) fn cmd_nc(&self, args: &[String]) -> ShellOutput {
        let port = args.iter().filter_map(|a| a.parse::<u16>().ok()).find(|&p| p > 0).unwrap_or(5432);
        err_output(&match self.target(args) {
            Some(Target { address: Some(ip), .. }) => format!("nc: connect to {ip} port {port} (tcp) failed: Connection refused\n"),
            Some(target) => format!("nc: connect to {} port {port} (tcp) failed: Connection timed out\n", harmless(&target.shown)),
            None => "nc: missing hostname and port\n".to_owned(),
        })
    }
}

/// What `ssh` says when it gets nowhere.
fn refusal(target: Option<Target>) -> String {
    match target {
        Some(Target { address: Some(ip), user, .. }) => format!("{}@{ip}: Permission denied (publickey).\n", harmless(&user)),
        Some(target) => format!("ssh: connect to host {} port 22: Connection timed out\n", harmless(&target.shown)),
        None => "ssh: Could not resolve hostname: Name or service not known\n".to_owned(),
    }
}

/// Text of the visitor that is repeated to him, unless the answer would be held back because of it.
fn harmless(text: &str) -> &str {
    if PassiveOnlySanitizer::sanitize(text, "").is_ok() { text } else { "gateway" }
}

fn extract_safe_user_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let candidate = if arg == flag {
            iter.next().map(String::as_str)
        } else {
            arg.strip_prefix(flag).filter(|s| !s.is_empty())
        };
        if let Some(u) = candidate
            && u.len() <= 32
            && u.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && PassiveOnlySanitizer::sanitize(u, "").is_ok()
        {
            return Some(u);
        }
    }
    None
}
