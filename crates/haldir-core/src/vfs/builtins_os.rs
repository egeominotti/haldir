use crate::tarpit::PassiveOnlySanitizer;

use super::builtins_sys::{cmd_hostname, passwordless_sudo};
use super::parser::{err_output, ok_output};
use super::{ShellOutput, VirtualFs};

const DECOY_HOSTS: &[(&str, &str, &str)] = &[
    ("prod-db-01", "10.240.0.12", "dbadmin"),
    ("prod-db-01.internal", "10.240.0.12", "dbadmin"),
    ("10.240.0.12", "10.240.0.12", "dbadmin"),
    ("vault-01", "10.240.0.15", "ops"),
    ("vault-01.internal", "10.240.0.15", "ops"),
    ("vault", "10.240.0.15", "ops"),
    ("10.240.0.15", "10.240.0.15", "ops"),
    ("k8s-ctrl-01", "10.240.0.21", "k8sadmin"),
    ("k8s-ctrl-01.internal", "10.240.0.21", "k8sadmin"),
    ("10.240.0.21", "10.240.0.21", "k8sadmin"),
    ("redis-prod-01", "10.240.0.30", "deploy"),
    ("redis-prod-01.internal", "10.240.0.30", "deploy"),
    ("10.240.0.30", "10.240.0.30", "deploy"),
    ("prod-app-01", "10.240.0.8", "deploy"),
    ("prod-app-01.internal", "10.240.0.8", "deploy"),
    ("10.240.0.8", "10.240.0.8", "deploy"),
];

const CREDENTIAL_HARVEST_PATHS: &[&str] = &[
    "database.yml",
    "deploy_prod.key",
    "id_ed25519",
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

impl VirtualFs {
    pub(super) fn dispatch_os_builtin(&self, cmd: &str, args: &[String]) -> ShellOutput {
        match cmd {
            "hostname" => cmd_hostname(args),
            "sudo" => cmd_sudo(args),
            "ss" => cmd_ss(),
            "netstat" => cmd_netstat(),
            "ip" => cmd_ip(args),
            "ssh" => cmd_ssh(args),
            "scp" => cmd_scp(args),
            "psql" => cmd_psql(args),
            "mysql" => cmd_mysql(args),
            "redis-cli" => err_output("NOAUTH Authentication required.\n"),
            "nc" => cmd_nc(args),
            _ => err_output("command not found\n"),
        }
    }
}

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

fn cmd_sudo(args: &[String]) -> ShellOutput {
    if args.iter().any(|a| matches!(a.as_str(), "-l" | "-ll" | "--list")) {
        ok_output(
            "User deploy may run the following commands on prod-app-01:\n    (root) NOPASSWD: /usr/bin/systemctl status app\n",
        )
    } else if let Some(status) = passwordless_sudo(args) {
        ok_output(status)
    } else {
        err_output(
            "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n",
        )
    }
}

fn cmd_ss() -> ShellOutput {
    ok_output(
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port  Process\n\
tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*          users:((\"sshd\",pid=612,fd=3))\n\
tcp   LISTEN 0      128    0.0.0.0:8080        0.0.0.0:*          users:((\"billing-svc\",pid=1088,fd=7))\n\
tcp   ESTAB  0      0      10.240.0.8:48912    10.240.0.12:5432   users:((\"billing-svc\",pid=1088,fd=11))\n\
tcp   ESTAB  0      0      10.240.0.8:51304    10.240.0.30:6379   users:((\"billing-svc\",pid=1088,fd=12))\n\
tcp   ESTAB  0      0      10.240.0.8:52410    10.240.0.15:8200   users:((\"billing-svc\",pid=1088,fd=13))\n",
    )
}

fn cmd_netstat() -> ShellOutput {
    ok_output(
        "Active Internet connections (servers and established)\n\
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n\
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      612/sshd\n\
tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      1088/billing-svc\n\
tcp        0      0 10.240.0.8:48912        10.240.0.12:5432        ESTABLISHED 1088/billing-svc\n\
tcp        0      0 10.240.0.8:51304        10.240.0.30:6379        ESTABLISHED 1088/billing-svc\n\
tcp        0      0 10.240.0.8:52410        10.240.0.15:8200        ESTABLISHED 1088/billing-svc\n",
    )
}

fn cmd_ip(args: &[String]) -> ShellOutput {
    let sub = args.iter().find(|a| !a.starts_with('-')).map(|s| s.to_ascii_lowercase());
    match sub.as_deref() {
        Some("r" | "ro" | "route") => ok_output(
            "default via 10.240.0.1 dev eth0 proto dhcp src 10.240.0.8 metric 100\n\
10.240.0.0/24 dev eth0 proto kernel scope link src 10.240.0.8\n",
        ),
        Some("n" | "neigh" | "neighbor") => {
            ok_output("10.240.0.1 dev eth0 lladdr 02:42:0a:f0:00:01 REACHABLE\n")
        }
        _ => ok_output(
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n\
\x20   inet 127.0.0.1/8 scope host lo\n\
\x20      valid_lft forever preferred_lft forever\n\
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n\
\x20   inet 10.240.0.8/24 brd 10.240.0.255 scope global dynamic eth0\n\
\x20      valid_lft 86114sec preferred_lft 86114sec\n",
        ),
    }
}

fn cmd_ssh(args: &[String]) -> ShellOutput {
    let stderr = if args.is_empty() {
        "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] destination [command [argument ...]]\n".to_owned()
    } else if let Some((ip, user)) = find_decoy_target(args) {
        format!("{user}@{ip}: Permission denied (publickey,keyboard-interactive).\n")
    } else {
        "ssh: connect to host: Connection timed out\n".to_owned()
    };
    ShellOutput { stdout: String::new(), stderr, exit_code: 255 }
}

fn cmd_scp(args: &[String]) -> ShellOutput {
    match find_decoy_target(args) {
        Some((ip, user)) => err_output(&format!(
            "{user}@{ip}: Permission denied (publickey,keyboard-interactive).\nlost connection\n"
        )),
        None => err_output("ssh: connect to host: Connection timed out\nlost connection\n"),
    }
}

fn cmd_psql(args: &[String]) -> ShellOutput {
    let ip = find_decoy_target(args).map_or("10.240.0.12".to_owned(), |(ip, _)| ip);
    let user = extract_safe_user_flag(args, "-U").unwrap_or("billing_ro");
    ShellOutput {
        stdout: String::new(),
        stderr: format!(
            "psql: error: connection to server at \"{ip}\", port 5432 failed: FATAL: password authentication failed for user \"{user}\"\n"
        ),
        exit_code: 2,
    }
}

fn cmd_mysql(args: &[String]) -> ShellOutput {
    let user = extract_safe_user_flag(args, "-u").unwrap_or("root");
    err_output(&format!(
        "ERROR 1045 (28000): Access denied for user '{user}'@'10.240.0.8' (using password: YES)\n"
    ))
}

fn cmd_nc(args: &[String]) -> ShellOutput {
    match find_decoy_target(args) {
        Some((ip, _)) => {
            let port = args.iter().filter_map(|a| a.parse::<u16>().ok()).find(|&p| p > 0).unwrap_or(5432);
            err_output(&format!("nc: connect to {ip} port {port} (tcp) failed: Connection refused\n"))
        }
        None => err_output("nc: connect to host (tcp) failed: Connection timed out\n"),
    }
}

fn find_decoy_target(args: &[String]) -> Option<(String, &'static str)> {
    for raw in args {
        let token = raw.split('=').next_back().unwrap_or(raw.as_str());
        let host_part = token.split('@').next_back().unwrap_or(token);
        let host = host_part.split(':').next().unwrap_or(host_part).to_ascii_lowercase();
        if let Some((_, ip, user)) = DECOY_HOSTS.iter().find(|&&(h, _, _)| h == host) {
            return Some(((*ip).to_owned(), *user));
        }
        if let Some(last) = host.strip_prefix("10.240.0.")
            && !last.is_empty()
            && last.len() <= 3
            && last.parse::<u8>().is_ok()
        {
            return Some((host, "deploy"));
        }
    }
    None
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
