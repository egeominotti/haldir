use super::parser::{err_output, ok_output};
use super::{ShellOutput, VirtualFs};

const HOST_NAME: &str = "prod-app-01";
pub(super) const KERNEL_RELEASE: &str = "6.8.0-49-generic";
pub(super) const KERNEL_VERSION: &str =
    "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024";

/// `uname` fields in output order: option letter, long option, value.
const UNAME_FIELDS: &[(char, &str, &str)] = &[
    ('s', "kernel-name", "Linux"),
    ('n', "nodename", HOST_NAME),
    ('r', "kernel-release", KERNEL_RELEASE),
    ('v', "kernel-version", KERNEL_VERSION),
    ('m', "machine", "x86_64"),
    ('p', "processor", "x86_64"),
    ('i', "hardware-platform", "x86_64"),
    ('o', "operating-system", "GNU/Linux"),
];

/// Matches the process in `ps`, `ss` and `netstat`.
const APP_SERVICE_STATUS: &str = "\u{25cf} app.service - Core Billing Service\n\
\x20    Loaded: loaded (/etc/systemd/system/app.service; enabled; preset: enabled)\n\
\x20    Active: active (running) since Thu 2024-12-19 08:12:09 UTC; 1h 34min ago\n\
\x20  Main PID: 1088 (billing-svc)\n\
\x20     Tasks: 9 (limit: 9486)\n\
\x20    Memory: 34.0M (peak: 41.2M)\n\
\x20       CPU: 4.213s\n\
\x20    CGroup: /system.slice/app.service\n\
\x20            \u{2514}\u{2500}1088 /srv/app/billing-svc --port 8080\n";

/// Output of `systemctl status app`, the command that `sudo -l` and the seeded README name, or
/// `None` for any other command line. The shell uses it where no LLM answers.
pub fn app_service_status(cmdline: &str) -> Option<&'static str> {
    let mut words = cmdline.split_whitespace();
    let is_systemctl = matches!(words.next(), Some("systemctl" | "/usr/bin/systemctl"));
    let is_status = is_systemctl && words.next() == Some("status") && words.next() == Some("app");
    (is_status && words.next().is_none()).then_some(APP_SERVICE_STATUS)
}

/// The command line that `sudo` runs without a password, if `args` is one.
pub(super) fn passwordless_sudo(args: &[String]) -> Option<&'static str> {
    let mut rest = args;
    while let [first, tail @ ..] = rest {
        rest = match (first.as_str(), tail) {
            ("-n" | "-S" | "-E" | "-H" | "-nS" | "-Sn" | "--non-interactive" | "--stdin", _) => {
                tail
            }
            ("-u" | "--user", [user, after @ ..]) if user == "root" => after,
            ("-uroot" | "--user=root" | "--", _) => tail,
            _ => break,
        };
    }
    app_service_status(&rest.join(" "))
}

fn usage_error(prog: &str, problem: &str) -> ShellOutput {
    err_output(&format!(
        "{prog}: {problem}\nTry '{prog} --help' for more information.\n"
    ))
}

impl VirtualFs {
    pub(super) fn cmd_uname(&self, args: &[String]) -> ShellOutput {
        let mut selected = String::new();
        for arg in args {
            if let Some(long) = arg.strip_prefix("--") {
                match UNAME_FIELDS.iter().find(|(_, name, _)| *name == long) {
                    Some((letter, ..)) => selected.push(*letter),
                    None if long == "all" => selected.push('a'),
                    None => return usage_error("uname", &format!("unrecognized option '{arg}'")),
                }
                continue;
            }
            let Some(letters) = arg.strip_prefix('-').filter(|letters| !letters.is_empty()) else {
                return usage_error("uname", &format!("extra operand '{arg}'"));
            };
            for letter in letters.chars() {
                if letter != 'a' && !UNAME_FIELDS.iter().any(|(known, ..)| *known == letter) {
                    return usage_error("uname", &format!("invalid option -- '{letter}'"));
                }
                selected.push(letter);
            }
        }
        if selected.is_empty() {
            selected.push('s');
        }
        let values: Vec<&str> = UNAME_FIELDS
            .iter()
            .filter(|(letter, ..)| selected.contains(*letter) || selected.contains('a'))
            .map(|(_, _, value)| *value)
            .collect();
        ok_output(&format!("{}\n", values.join(" ")))
    }
}

pub(super) fn cmd_hostname(args: &[String]) -> ShellOutput {
    ok_output(&match args.first().map(String::as_str) {
        None | Some("-s" | "--short") => format!("{HOST_NAME}\n"),
        Some("-f" | "--fqdn" | "--long") => format!("{HOST_NAME}.internal\n"),
        Some("-A" | "--all-fqdns") => format!("{HOST_NAME}.internal \n"),
        Some("-d" | "--domain") => "internal\n".to_owned(),
        Some("-i" | "--ip-address") => "10.240.0.8\n".to_owned(),
        Some("-I" | "--all-ip-addresses") => "10.240.0.8 \n".to_owned(),
        Some("-a" | "--alias" | "-y" | "--yp" | "--nis") => "\n".to_owned(),
        Some(option) if option.starts_with('-') => {
            let letter = option.trim_start_matches('-').chars().next().unwrap_or('-');
            return ShellOutput {
                exit_code: 255,
                ..err_output(&format!("hostname: invalid option -- '{letter}'\n"))
            };
        }
        Some(_) => return err_output("hostname: you must be root to change the host name\n"),
    })
}
