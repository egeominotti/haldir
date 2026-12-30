//! `ps`, and what runs on the machine.

use std::fmt::Write as _;

use super::builtins_who::minute;
use super::host::{App, DAY, HOUR, ShellHost};
use super::parser::ok_output;
use super::{ShellOutput, VirtualFs};
use crate::Moment;

struct Process<'a> {
    user: &'a str,
    pid: u64,
    parent: u64,
    /// Of memory in KiB: virtual and resident.
    size: u64,
    resident: u64,
    terminal: String,
    state: &'static str,
    start: Moment,
    /// Seconds of CPU time.
    used: u64,
    command: String,
}

/// Threads of the kernel. There are more on a machine with more processors.
const THREADS: [(&str, &str); 14] = [
    ("kthreadd", "S"), ("pool_workqueue_release", "S"), ("kworker/R-rcu_g", "I<"), ("kworker/R-rcu_p", "I<"),
    ("kworker/R-slub_", "I<"), ("kworker/R-netns", "I<"), ("kworker/R-mm_pe", "I<"), ("rcu_tasks_kthread", "I"),
    ("ksoftirqd/0", "S"), ("rcu_preempt", "I"), ("migration/0", "S"), ("idle_inject/0", "S"), ("cpuhp/0", "S"),
    ("kdevtmpfs", "S"),
];

/// What systemd starts: user, seconds after the boot, sizes, CPU seconds a day, state, command.
pub(super) const SERVICES: [(&str, u64, u64, u64, u64, &str, &str); 12] = [
    ("root", 2, 66_832, 17_612, 4, "S<s", "/usr/lib/systemd/systemd-journald"),
    ("root", 3, 29_376, 7_680, 1, "Ss", "/usr/lib/systemd/systemd-udevd"),
    ("systemd+", 5, 21_584, 12_800, 2, "Ss", "/usr/lib/systemd/systemd-resolved"),
    ("systemd+", 5, 91_024, 7_680, 1, "Ssl", "/usr/lib/systemd/systemd-timesyncd"),
    ("systemd+", 6, 18_996, 9_344, 1, "Ss", "/usr/lib/systemd/systemd-networkd"),
    ("message+", 7, 9_756, 5_120, 1, "Ss", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
    ("root", 7, 4_236, 2_560, 1, "Ss", "/usr/sbin/cron -f -P"),
    ("root", 7, 18_128, 8_704, 1, "Ss", "/usr/lib/systemd/systemd-logind"),
    ("polkitd", 8, 308_164, 7_808, 1, "Ssl", "/usr/lib/polkit-1/polkitd --no-debug"),
    ("syslog", 8, 222_508, 5_888, 1, "Ssl", "/usr/sbin/rsyslogd -n -iNONE"),
    ("root", 9, 6_104, 1_920, 0, "Ss+", "/sbin/agetty -o -p -- \\u --noclear - linux"),
    ("root", 12, 12_020, 7_936, 1, "Ss", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
];

impl ShellHost {
    pub(super) fn sshd_pid(&self) -> u64 {
        self.service_pid("sshd")
    }

    /// Of the one in [`SERVICES`] whose command begins with `program`.
    pub(super) fn service_pid(&self, program: &str) -> u64 {
        let program = program.trim_start_matches('@');
        let at = SERVICES.iter().position(|service| service.6.trim_start_matches('@').starts_with(program));
        // sshd is the last of them.
        self.pid_at(self.boot) + 11 - 2 * (SERVICES.len() - 1 - at.unwrap_or(SERVICES.len() - 1)) as u64
    }

    /// Resident and virtual size of the app, in KiB.
    pub(super) fn app_size(&self) -> (u64, u64) {
        let resident = self.company.number("app memory", 24_000, 190_000);
        (resident, resident * 5 + self.company.number("app size", 40_000, 900_000))
    }

    /// CPU seconds of the app.
    pub(super) fn app_time(&self, now: Moment) -> u64 {
        now.secs().saturating_sub(self.app.started.secs()) * self.company.number("app load", 6, 40) / HOUR
    }

    pub(super) fn app_command(&self) -> String {
        let App { folder, program, port, .. } = &self.app;
        format!("{folder}/{program} --port {port}")
    }
}

impl VirtualFs {
    fn processes(&self, typed: &str) -> Vec<Process<'_>> {
        let host = &self.host;
        let up_days = self.now.secs().saturating_sub(host.boot.secs()) / DAY + 1;
        let mut all = Vec::with_capacity(40);
        let init = Process {
            user: "root", pid: 1, parent: 0, size: 22_712, resident: 13_440, terminal: "?".to_owned(), state: "Ss", start: host.boot,
            used: 2 + up_days * 3, command: "/sbin/init".to_owned(),
        };
        all.push(init);
        for (at, (name, state)) in THREADS.iter().enumerate() {
            let pid = at as u64 + 2 + if at > 6 { 7 } else { 0 };
            all.push(Process {
                user: "root", pid, parent: if pid == 2 { 0 } else { 2 }, size: 0, resident: 0, terminal: "?".to_owned(), state,
                start: host.boot, used: if *name == "rcu_preempt" { up_days * 7 } else { 0 }, command: format!("[{name}]"),
            });
        }
        let sshd = host.sshd_pid();
        for (user, after, size, resident, per_day, state, command) in &SERVICES {
            let terminal = if state.ends_with('+') { "tty1" } else { "?" };
            let resident = resident + 128 * host.company.number(command, 0, 9);
            all.push(Process {
                user, pid: host.service_pid(command), parent: 1, size: *size, resident, terminal: terminal.to_owned(), state,
                start: host.boot.after(*after),
                used: up_days * per_day, command: (*command).to_owned(),
            });
        }
        let (resident, size) = host.app_size();
        all.push(Process {
            user: host.owner(), pid: host.app.pid, parent: 1, size, resident, terminal: "?".to_owned(), state: "Ssl",
            start: host.app.started, used: host.app_time(self.now), command: host.app_command(),
        });

        let own = |user, pid, parent, sizes: (u64, u64), terminal: &str, state, start, command: String| Process {
            user, pid, parent, size: sizes.0, resident: sizes.1, terminal: terminal.to_owned(), state, start, used: 0, command,
        };
        for session in self.present() {
            let (user, monitor, start, terminal) = (session.user.as_str(), session.pid, session.start, session.terminal_name());
            let [half, shell] = session.pids();
            all.push(own("root", monitor, sshd, (14_732, 10_112), "?", "Ss", start, format!("sshd: {user} [priv]")));
            all.push(own(user, half, monitor, (14_992, 6_940), "?", "S", start, format!("sshd: {user}@{}", terminal.as_deref().unwrap_or("notty"))));
            if let Some(terminal) = terminal {
                // Another shell waits for its next line in the foreground.
                all.push(own(user, shell, half, (8_648, 5_504), &terminal, if session.is_own { "Ss" } else { "Ss+" }, start, "-bash".to_owned()));
            }
            let (manager, start) = session.manager;
            if all.iter().all(|process| process.pid != manager) {
                all.push(own(user, manager, 1, (20_148, 11_264), "?", "Ss", start, "/usr/lib/systemd/systemd --user".to_owned()));
                all.push(own(user, manager + 3, manager, (21_148, 3_520), "?", "S", start, "(sd-pam)".to_owned()));
            }
        }
        let (pid, parent) = self.next_pid();
        let state = if self.has_terminal { "R+" } else { "Rs" };
        all.push(own(&host.user, pid, parent, (12_308, 5_248), &self.own_terminal(), state, self.now, typed.to_owned()));
        all.sort_by_key(|process| process.pid);
        all
    }

    pub(super) fn cmd_ps(&self, args: &[String]) -> ShellOutput {
        let options: String = args.iter().map(|arg| arg.trim_start_matches('-')).collect();
        let has = |letter: char| options.contains(letter);
        let typed = std::iter::once("ps").chain(args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
        let all = self.processes(&typed);
        let now = self.now;
        let (full, by_user) = (has('f') && !has('x'), has('u') && !args.iter().any(|arg| arg == "-u"));
        let everything = has('e') || has('A') || has('a') || has('x');
        let own = self.own_terminal();
        let shown = all.iter().filter(|p| everything || (p.user == self.host.user && p.terminal == own));
        let mut out = String::with_capacity(4_096);
        out.push_str(match (by_user, full) {
            (true, _) => "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n",
            (_, true) => "UID          PID    PPID  C STIME TTY          TIME CMD\n",
            _ => "    PID TTY          TIME CMD\n",
        });
        let memory = self.host.memory_kib();
        for p in shown {
            let (user, start, used) = (column_name(p.user), start_column(p.start, now), p.used);
            let clock = format!("{:02}:{:02}:{:02}", used / HOUR, used / 60 % 60, used % 60);
            let _ = if by_user {
                let share = used * 1_000 / now.secs().saturating_sub(p.start.secs()).max(1);
                let memory = p.resident * 1_000 / memory;
                writeln!(
                    out, "{user:<8} {:>7} {:>2}.{} {:>2}.{} {:>6} {:>5} {:<8} {:<4} {start:>5} {:>3}:{:02} {}",
                    p.pid, share / 10, share % 10, memory / 10, memory % 10, p.size, p.resident, p.terminal, p.state,
                    used / 60, used % 60, p.command
                )
            } else if full {
                writeln!(out, "{user:<8} {:>7} {:>7}  0 {start:>5} {:<8} {clock} {}", p.pid, p.parent, p.terminal, p.command)
            } else {
                writeln!(out, "{:>7} {:<8} {clock} {}", p.pid, p.terminal, short_command(&p.command))
            };
        }
        ok_output(&out)
    }
}

/// `ps` cuts a name that does not fit and ends it with a plus sign.
fn column_name(user: &str) -> String {
    if user.len() <= 8 { user.to_owned() } else { format!("{}+", user.get(..7).unwrap_or(user)) }
}

/// The time today, or the day this year, or the year.
fn start_column(at: Moment, now: Moment) -> String {
    let (day, today) = (at.day(), now.day());
    if day == today {
        minute(at)
    } else if day.get(..4) == today.get(..4) {
        let unix = at.unix();
        format!("{}{}", unix.get(4..7).unwrap_or(""), day.get(8..).unwrap_or(""))
    } else {
        day.get(..4).unwrap_or("").to_owned()
    }
}

/// The name of a program without its folder and arguments, as the kernel knows it.
fn short_command(command: &str) -> &str {
    let program = command.trim_start_matches(['-', '[', '(', '@']).split([' ', ']', ')', ':']).next().unwrap_or(command);
    let name = program.rsplit('/').next().unwrap_or(program);
    name.get(..15).unwrap_or(name)
}
