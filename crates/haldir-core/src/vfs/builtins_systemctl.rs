//! `systemctl` for the app and for what every Ubuntu 24.04 runs, with the processes that `ps` shows.

use std::borrow::Cow;

use super::builtins_ps::SERVICES;
use super::host::{App, DAY, HOUR, ShellHost};
use super::parser::{err_output, ok_output};
use super::{ShellOutput, VirtualFs};
use crate::Moment;

/// Name, description, state of the unit file, its socket, pages of the manual, and the program in
/// [`SERVICES`].
type KnownUnit = (&'static str, &'static str, &'static str, &'static str, &'static [&'static str], &'static str);

/// Services of the system. Pages on the web are missing, because the sanitizer holds back a foreign
/// address.
pub(super) const UNITS: [KnownUnit; 12] = [
    ("ssh", "OpenBSD Secure Shell server", "disabled; preset: enabled", "ssh.socket", &["sshd(8)", "sshd_config(5)"], "sshd: "),
    ("cron", "Regular background program processing daemon", "enabled; preset: enabled", "", &["cron(8)"], "/usr/sbin/cron"),
    ("dbus", "D-Bus System Message Bus", "static", "dbus.socket", &["dbus-daemon(1)"], "@dbus-daemon"),
    ("getty@tty1", "Getty on tty1", "enabled; preset: enabled", "", &["agetty(8)", "systemd-getty-generator(8)"], "/sbin/agetty"),
    ("polkit", "Authorization Manager", "static", "", &["polkit(8)"], "/usr/lib/polkit-1/polkitd"),
    ("rsyslog", "System Logging Service", "enabled; preset: enabled", "syslog.socket", &["rsyslogd(8)", "rsyslog.conf(5)"], "/usr/sbin/rsyslogd"),
    ("systemd-journald", "Journal Service", "static", "systemd-journald.socket", &["systemd-journald.service(8)", "journald.conf(5)"], "/usr/lib/systemd/systemd-journald"),
    ("systemd-logind", "User Login Management", "static", "", &["sd-login(3)", "systemd-logind.service(8)", "logind.conf(5)", "org.freedesktop.login1(5)"], "/usr/lib/systemd/systemd-logind"),
    ("systemd-networkd", "Network Configuration", "enabled; preset: enabled", "systemd-networkd.socket", &["systemd-networkd.service(8)", "org.freedesktop.network1(5)"], "/usr/lib/systemd/systemd-networkd"),
    ("systemd-resolved", "Network Name Resolution", "enabled; preset: enabled", "", &["systemd-resolved.service(8)", "org.freedesktop.resolve1(5)"], "/usr/lib/systemd/systemd-resolved"),
    ("systemd-timesyncd", "Network Time Synchronization", "enabled; preset: enabled", "", &["systemd-timesyncd.service(8)"], "/usr/lib/systemd/systemd-timesyncd"),
    ("systemd-udevd", "Rule-based Manager for Device Events and Files", "static", "systemd-udevd-kernel.socket", &["systemd-udevd.service(8)", "udev(7)"], "/usr/lib/systemd/systemd-udevd"),
];

/// A running service.
struct Unit<'a> {
    name: Cow<'a, str>,
    title: Cow<'a, str>,
    /// Folder of the unit file, and whether it starts at the boot.
    file: (&'static str, &'static str),
    /// Which socket starts it, and its pages in the manual.
    about: String,
    pid: u64,
    program: &'a str,
    started: Moment,
    command: String,
    /// Tenths of MiB now and at most.
    memory: (u64, u64),
    tasks: u64,
    /// Seconds of CPU time.
    used: u64,
}

impl ShellHost {
    fn app_unit(&self, now: Moment) -> Unit<'_> {
        let App { unit, title, program, pid, started, .. } = &self.app;
        let resident = self.app_size().0 * 10 / 1_024;
        Unit {
            name: unit.into(), title: title.into(), file: ("/etc/systemd/system", "enabled; preset: enabled"), about: String::new(), pid: *pid,
            program, started: *started, command: self.app_command(),
            memory: (resident, resident + self.company.number("app peak", 20, 400)),
            tasks: self.company.number("app tasks", 5, 24), used: self.app_time(now),
        }
    }

    fn system_unit(&self, asked: &str, now: Moment) -> Option<Unit<'_>> {
        let asked = if asked == "sshd" { "ssh" } else { asked };
        let (name, title, file, socket, pages, program) = UNITS.iter().find(|unit| unit.0 == asked)?;
        let (_, after, _, resident, per_day, _, command) = SERVICES.iter().find(|service| service.6.starts_with(program))?;
        let mut about = String::new();
        if !socket.is_empty() {
            about = format!("TriggeredBy: \u{25cf} {socket}\n");
        }
        for (at, page) in pages.iter().enumerate() {
            about.push_str(if at == 0 { "       Docs: " } else { "             " });
            about.push_str(&format!("man:{page}\n"));
        }
        let program = command.split([' ', ':']).next().unwrap_or(command).trim_start_matches('@');
        let command = match *name {
            "ssh" => format!("\"{command}\""),
            _ => (*command).to_owned(),
        };
        let days = now.secs().saturating_sub(self.boot.secs()) / DAY + 1;
        Some(Unit {
            name: (*name).into(), title: (*title).into(), file: ("/usr/lib/systemd/system", file), about, pid: self.service_pid(program), command,
            program: program.rsplit('/').next().unwrap_or(program),
            started: self.boot.after(*after), memory: (resident * 4 / 1_024, resident * 7 / 1_024), tasks: 1, used: days * per_day,
        })
    }
}

impl VirtualFs {
    /// `systemd --user` of somebody who is logged in.
    fn user_manager(&self, asked: &str) -> Option<Unit<'static>> {
        let id: usize = asked.strip_prefix("user@")?.parse().ok()?;
        let session = self.present().find(|session| self.host.uid_of(&session.user) == Some(id))?;
        let (pid, started) = session.manager;
        Some(Unit {
            name: format!("user@{id}").into(), title: format!("User Manager for UID {id}").into(), file: ("/usr/lib/systemd/system", "static"),
            about: "       Docs: man:user@.service(5)\n".to_owned(), pid, program: "systemd", started,
            command: "/usr/lib/systemd/systemd --user".to_owned(), memory: (38, 52), tasks: 2, used: 0,
        })
    }

    /// What it does with one unit, above all `status` of the app, for which `sudo` asks no password.
    /// `None` for what it does not know.
    pub(super) fn cmd_systemctl(&self, args: &[String]) -> Option<ShellOutput> {
        let host = &self.host;
        let words: Vec<&str> = args.iter().map(String::as_str).filter(|arg| !matches!(*arg, "--no-pager" | "-l" | "--full")).collect();
        let (action, name) = match words.as_slice() {
            ["is-system-running"] => return Some(ok_output("running\n")),
            ["list-units", options @ ..] => return self.list_units(options),
            options if options.iter().all(|word| word.starts_with('-')) => return self.list_units(options),
            [action, name] => (action, name),
            _ => return None,
        };
        if name.contains(|c: char| !c.is_ascii_alphanumeric() && !"-_.@".contains(c)) {
            return None;
        }
        let asked = if name.contains('.') { (*name).to_owned() } else { format!("{name}.service") };
        let unit = match asked.strip_suffix(".service") {
            Some(name) if name == host.app.unit => Some(host.app_unit(self.now)),
            Some(name) => host.system_unit(name, self.now).or_else(|| self.user_manager(name)),
            None => None,
        };
        let other = self.units().into_iter().find(|(name, ..)| *name == asked);
        let answer = |exit_code, text: &str| Some(ShellOutput { exit_code, ..err_output(text) });
        match (*action, unit) {
            ("start" | "stop" | "restart" | "reload" | "enable" | "disable", _) if !host.is_root() => answer(1, &format!(
                "Failed to {action} {asked}: Interactive authentication required.\n\
See system logs and 'systemctl status {asked}' for details.\n"
            )),
            ("restart" | "reload", Some(_)) => Some(ok_output("")),
            ("is-active", unit) if unit.is_some() || other.is_some() => Some(ok_output("active\n")),
            ("is-active", _) => Some(ShellOutput { exit_code: 4, ..ok_output("inactive\n") }),
            ("is-enabled", Some(unit)) => {
                let state = unit.file.1.split(';').next().unwrap_or("enabled");
                Some(ShellOutput { exit_code: i32::from(state == "disabled"), ..ok_output(&format!("{state}\n")) })
            }
            ("status", Some(unit)) => Some(self.unit_status(&unit)),
            ("status", None) if let Some(unit) = other => Some(ok_output(&self.short_status(&unit))),
            ("status", None) => answer(4, &format!("Unit {asked} could not be found.\n")),
            _ => None,
        }
    }

    fn unit_status(&self, unit: &Unit<'_>) -> ShellOutput {
        let Unit { name, title, file: (folder, enabled), about, pid, program, started, command, memory, tasks, used } = unit;
        let ms = (tasks * 41 + pid * 7) % 1_000;
        let time = match used {
            0 => format!("{ms}ms"),
            1..60 => format!("{used}.{ms:03}s"),
            _ => format!("{}min {}.{ms:03}s", used / 60, used % 60),
        };
        let limit = self.host.memory_kib() / 855;
        // A unit with an `@` is made from a template, which has the file.
        let (source, slice) = match name.split_once('@') {
            Some(("user", id)) => ("user@".to_owned(), format!("user.slice/user-{id}.slice")),
            Some((kind, _)) => (format!("{kind}@"), format!("system.slice/system-{kind}.slice")),
            None => (name.to_string(), "system.slice".to_owned()),
        };
        ok_output(&format!(
            "\u{25cf} {name}.service - {title}\n\
\x20    Loaded: loaded ({folder}/{source}.service; {enabled})\n\
\x20    Active: active (running) since {}\n{about}\
\x20  Main PID: {pid} ({})\n\
\x20     Tasks: {tasks} (limit: {limit})\n\
\x20    Memory: {}.{}M (peak: {}.{}M)\n\
\x20       CPU: {time}\n\
\x20    CGroup: /{slice}/{name}.service\n\
\x20            \u{2514}\u{2500}{pid} {command}\n",
            since(*started, self.now),
            program.get(..15).unwrap_or(program),
            memory.0 / 10, memory.0 % 10, memory.1 / 10, memory.1 % 10,
        ))
    }
}

/// When something began, as `status` shows it.
pub(super) fn since(started: Moment, now: Moment) -> String {
    format!("{} {} UTC; {} ago", started.unix().get(..3).unwrap_or(""), started.sql(), ago(now.secs().saturating_sub(started.secs())))
}

/// As systemd says how long something is ago.
fn ago(secs: u64) -> String {
    const MONTH: u64 = 2_629_800;
    let s = |count: u64| if count == 1 { "" } else { "s" };
    let two = |unit: u64, name: &str| {
        let (count, days) = (secs / unit, secs % unit / DAY);
        format!("{count} {name}{} {days} day{}", s(count), s(days))
    };
    let (hours, minutes) = (secs / HOUR, secs / 60);
    match () {
        () if secs >= MONTH => two(MONTH, "month"),
        () if secs >= 7 * DAY => two(7 * DAY, "week"),
        () if secs >= 2 * DAY => format!("{} days", secs / DAY),
        () if hours >= 25 => format!("1 day {}h", hours - 24),
        () if hours >= 6 => format!("{hours}h"),
        () if hours >= 1 => format!("{hours}h {}min", minutes % 60),
        () if minutes >= 5 => format!("{minutes}min"),
        () if minutes >= 1 => format!("{minutes}min {}s", secs % 60),
        () => format!("{secs}s"),
    }
}
