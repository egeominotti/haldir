use super::parser::{err_output, ok_output, tokenize_command};
use super::pipe::split_pipeline;
use super::seed_proc::PROGRAMS;
use super::{ScanBudget, ShellOutput, VirtualFs};

/// `uname` options in output order: letter and long option.
const UNAME_FIELDS: &[(char, &str)] = &[
    ('s', "kernel-name"),
    ('n', "nodename"),
    ('r', "kernel-release"),
    ('v', "kernel-version"),
    ('m', "machine"),
    ('p', "processor"),
    ('i', "hardware-platform"),
    ('o', "operating-system"),
];

/// The command that `sudo` shall run as root, without its own options. `None` if it is for another
/// user, or if there is none.
fn command_of_sudo(args: &[String]) -> Option<(&str, &[String])> {
    let mut rest = args;
    while let [first, tail @ ..] = rest {
        rest = match (first.as_str(), tail) {
            ("-n" | "-S" | "-E" | "-H" | "-nS" | "-Sn" | "--non-interactive" | "--stdin", _) => tail,
            ("-u" | "--user", [user, after @ ..]) if user == "root" => after,
            ("-uroot" | "--user=root" | "--", _) => tail,
            _ => break,
        };
    }
    let (command, args) = rest.split_first()?;
    (!command.starts_with('-')).then_some((command.as_str(), args))
}

const NO_QUESTIONS: &[&str] = &["-n", "--non-interactive"];

/// Whether one of `options` stands before the command.
fn has_option(args: &[String], options: &[&str]) -> bool {
    args.iter().take_while(|arg| arg.starts_with('-')).any(|arg| options.contains(&arg.as_str()))
}

fn strip_bin_prefix(command: &str) -> &str {
    ["/usr/bin/", "/bin/"]
        .iter()
        .find_map(|dir| command.strip_prefix(dir))
        .unwrap_or(command)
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
                match UNAME_FIELDS.iter().find(|(_, name)| *name == long) {
                    Some((letter, _)) => selected.push(*letter),
                    None if long == "all" => selected.push('a'),
                    None => return usage_error("uname", &format!("unrecognized option '{arg}'")),
                }
                continue;
            }
            let Some(letters) = arg.strip_prefix('-').filter(|letters| !letters.is_empty()) else {
                return usage_error("uname", &format!("extra operand '{arg}'"));
            };
            for letter in letters.chars() {
                if letter != 'a' && !UNAME_FIELDS.iter().any(|(known, _)| *known == letter) {
                    return usage_error("uname", &format!("invalid option -- '{letter}'"));
                }
                selected.push(letter);
            }
        }
        if selected.is_empty() {
            selected.push('s');
        }
        let host = &self.host;
        let value = |letter: char| match letter {
            's' => "Linux".to_owned(),
            'n' => host.name().to_owned(),
            'r' => host.kernel.release(),
            'v' => host.kernel.version(),
            'o' => "GNU/Linux".to_owned(),
            _ => "x86_64".to_owned(),
        };
        let values: Vec<String> = UNAME_FIELDS
            .iter()
            .filter(|(letter, _)| selected.contains(*letter) || selected.contains('a'))
            .map(|(letter, _)| value(*letter))
            .collect();
        ok_output(&format!("{}\n", values.join(" ")))
    }
    pub(super) fn cmd_hostname(&self, args: &[String]) -> ShellOutput {
        let c = &self.host.company;
        let (name, address, zone) = (&c.app.name, c.app.address, &c.zone);
        ok_output(&match args.first().map(String::as_str) {
            None | Some("-s" | "--short") => format!("{name}\n"),
            Some("-f" | "--fqdn" | "--long") => format!("{name}.{zone}\n"),
            Some("-A" | "--all-fqdns") => format!("{name}.{zone} \n"),
            Some("-d" | "--domain") => format!("{zone}\n"),
            Some("-i" | "--ip-address") => format!("{address}\n"),
            Some("-I" | "--all-ip-addresses") => format!("{address} \n"),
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

    pub(super) fn cmd_sudo_mut(&mut self, cwd: &str, args: &[String], budget: &mut ScanBudget) -> ShellOutput {
        if self.host.is_root()
            && !has_option(args, &["-l", "-ll", "--list"])
            && self.granted(args).is_none()
            && let Some((command, sub_args)) = command_of_sudo(args)
        {
            match strip_bin_prefix(command) {
                "mkdir" => return self.cmd_mkdir(cwd, sub_args),
                "touch" => return self.cmd_touch(cwd, sub_args),
                "rm" => return self.cmd_rm(cwd, sub_args),
                "cp" => return self.cmd_cp(cwd, sub_args, budget),
                "mv" => return self.cmd_mv(cwd, sub_args, budget),
                _ => {}
            }
        }
        self.cmd_sudo(cwd, args, budget)
    }

    pub(super) fn cmd_sudo(&self, cwd: &str, args: &[String], budget: &mut ScanBudget) -> ShellOutput {
        let host = &self.host;
        let (user, name) = (&host.user, host.name());
        if has_option(args, &["-l", "-ll", "--list"]) {
            let may = if host.is_root() {
                "(ALL : ALL) ALL".to_owned()
            } else {
                format!("(root) NOPASSWD: /usr/bin/systemctl status {}", host.app.unit)
            };
            return ok_output(&format!(
                "Matching Defaults entries for {user} on {name}:\n\
\x20   env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\n\
User {user} may run the following commands on {name}:\n    {may}\n"
            ));
        }
        if let Some(args) = self.granted(args) {
            return self.cmd_systemctl(args).unwrap_or_else(|| ok_output(""));
        }
        if let Some((command, args)) = command_of_sudo(args) {
            let program = strip_bin_prefix(command);
            // Nobody asks root for a password.
            if host.is_root() && program != "sudo" {
                return self.dispatch_pure_builtin(cwd, program, args, None, budget).unwrap_or_else(|| {
                    err_output(&format!("sudo: {command}: command not found\n"))
                });
            }
        }
        if has_option(args, NO_QUESTIONS) {
            return err_output("sudo: a password is required\n");
        }
        // Whoever types in a terminal is asked by the session, see `sudo_asks`. Here nobody answers.
        if self.has_terminal {
            return err_output(&format!("[sudo] password for {user}: \nsudo: no password was provided\nsudo: a password is required\n"));
        }
        err_output(
            "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n",
        )
    }

    /// The arguments of `systemctl` if this is the one command for which `sudo` asks nobody.
    fn granted<'a>(&self, args: &'a [String]) -> Option<&'a [String]> {
        let (command, args) = command_of_sudo(args)?;
        let [action, unit] = args else { return None };
        let is_status = matches!(command, "systemctl" | "/usr/bin/systemctl") && action == "status";
        (is_status && *unit == self.host.app.unit).then_some(args)
    }

    /// Whether `line` is one command with `sudo` that needs a password.
    pub fn sudo_asks(&self, line: &str) -> bool {
        !self.host.is_root()
            && self.sudo_args(line).is_some_and(|args| {
                !has_option(&args, &["-l", "-ll", "--list"]) && !has_option(&args, NO_QUESTIONS) && self.granted(&args).is_none()
            })
    }

    fn sudo_args(&self, line: &str) -> Option<Vec<String>> {
        if split_pipeline(line).ok()?.len() != 1 {
            return None;
        }
        let parsed = tokenize_command(line, &self.host.home(), &self.host).ok()?;
        let mut words = parsed.words.into_iter().map(|word| word.text);
        (parsed.redirect.is_none() && words.next()? == "sudo").then(|| words.collect())
    }

    /// What `sudo` says to `line` after the right password: only root may do more than `sudo -l` shows.
    pub fn sudo_refusal(&self, line: &str) -> String {
        let args = self.sudo_args(line).unwrap_or_default();
        let (command, args) = command_of_sudo(&args).unwrap_or(("/bin/bash", &[]));
        let name = command.rsplit('/').next().unwrap_or(command);
        let passes = |text: &str| crate::PassiveOnlySanitizer::sanitize(text, "").is_ok();
        if name != "su" && !PROGRAMS.iter().any(|(program, ..)| *program == name) {
            let not_found = format!("sudo: {command}: command not found\n");
            return if passes(&not_found) { not_found } else { "sudo: command not found\n".to_owned() };
        }
        let path = if command.contains('/') { command.to_owned() } else { format!("/usr/bin/{name}") };
        let shown = std::iter::once(path.as_str()).chain(args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
        let refusal = format!("Sorry, user {} is not allowed to execute '{shown}' as root on {}.\n", self.host.user, self.host.name());
        if passes(&refusal) {
            return refusal;
        }
        let safe_path = if passes(&path) { path } else { format!("/usr/bin/{name}") };
        let without_args = format!("Sorry, user {} is not allowed to execute '{safe_path}' as root on {}.\n", self.host.user, self.host.name());
        if passes(&without_args) {
            return without_args;
        }
        format!("Sorry, user {} may not run sudo on {}.\n", self.host.user, self.host.name())
    }
}
