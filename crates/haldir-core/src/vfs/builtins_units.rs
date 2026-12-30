//! `systemctl list-units`: the services, and what else systemd looks after on every Ubuntu.

use std::fmt::Write as _;

use super::builtins_systemctl::{UNITS, since};
use super::logins::Session;
use super::parser::ok_output;
use super::{ShellOutput, VirtualFs};

/// Units that run no process of their own: name, state, description.
const OTHERS: [(&str, &str, &str); 45] = [
    ("-.mount", "mounted", "Root Mount"),
    ("apparmor.service", "exited", "Load AppArmor profiles"),
    ("apt-daily-upgrade.timer", "waiting", "Daily apt upgrade and clean activities"),
    ("apt-daily.timer", "waiting", "Daily apt download activities"),
    ("basic.target", "active", "Basic System"),
    ("cryptsetup.target", "active", "Local Encrypted Volumes"),
    ("dbus.socket", "running", "D-Bus System Message Bus Socket"),
    ("dpkg-db-backup.timer", "waiting", "Daily dpkg database backup timer"),
    ("e2scrub_all.timer", "waiting", "Periodic ext4 Online Metadata Check for All Filesystems"),
    ("fstrim.timer", "waiting", "Discard unused filesystem blocks once a week"),
    ("getty.target", "active", "Login Prompts"),
    ("graphical.target", "active", "Graphical Interface"),
    ("init.scope", "running", "System and Service Manager"),
    ("keyboard-setup.service", "exited", "Set the console keyboard layout"),
    ("local-fs.target", "active", "Local File Systems"),
    ("logrotate.timer", "waiting", "Daily rotation of log files"),
    ("motd-news.timer", "waiting", "Message of the Day"),
    ("multi-user.target", "active", "Multi-User System"),
    ("network-online.target", "active", "Network is Online"),
    ("network.target", "active", "Network"),
    ("nss-lookup.target", "active", "Host and Network Name Lookups"),
    ("paths.target", "active", "Path Units"),
    ("remote-fs.target", "active", "Remote File Systems"),
    ("slices.target", "active", "Slice Units"),
    ("sockets.target", "active", "Socket Units"),
    ("ssh.socket", "running", "OpenBSD Secure Shell server socket"),
    ("swap.target", "active", "Swaps"),
    ("sysinit.target", "active", "System Initialization"),
    ("syslog.socket", "running", "Syslog Socket"),
    ("system.slice", "active", "System Slice"),
    ("systemd-journald.socket", "running", "Journal Socket"),
    ("systemd-modules-load.service", "exited", "Load Kernel Modules"),
    ("systemd-networkd.socket", "running", "Network Service Netlink Socket"),
    ("systemd-random-seed.service", "exited", "Load/Save OS Random Seed"),
    ("systemd-remount-fs.service", "exited", "Remount Root and Kernel File Systems"),
    ("systemd-sysctl.service", "exited", "Apply Kernel Variables"),
    ("systemd-tmpfiles-clean.timer", "waiting", "Daily Cleanup of Temporary Directories"),
    ("systemd-tmpfiles-setup.service", "exited", "Create System Files and Directories"),
    ("systemd-udevd-control.socket", "running", "udev Control Socket"),
    ("systemd-udevd-kernel.socket", "running", "udev Kernel Socket"),
    ("systemd-user-sessions.service", "exited", "Permit User Sessions"),
    ("time-set.target", "active", "System Time Set"),
    ("time-sync.target", "active", "System Time Synchronized"),
    ("timers.target", "active", "Timer Units"),
    ("user.slice", "active", "User and Session Slice"),
];

/// Name, state and description.
type Row = (String, &'static str, String);

/// The part behind the last dot.
fn kind(unit: &str) -> &str {
    unit.rsplit('.').next().unwrap_or(unit)
}

impl VirtualFs {
    /// All units, in the order of systemd: by kind and then by name.
    pub(super) fn units(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = OTHERS.iter().map(|(name, state, title)| ((*name).to_owned(), *state, (*title).to_owned())).collect();
        rows.extend(UNITS.iter().map(|unit| (format!("{}.service", unit.0), "running", unit.1.to_owned())));
        rows.push((format!("{}.service", self.host.app.unit), "running", self.host.app.title.clone()));
        for session in self.present() {
            let (id, user, number) = (self.host.uid_of(&session.user).unwrap_or(0), &session.user, session.number);
            rows.push((format!("session-{number}.scope"), "running", format!("Session {number} of User {user}")));
            rows.push((format!("user@{id}.service"), "running", format!("User Manager for UID {id}")));
            rows.push((format!("user-{id}.slice"), "active", format!("User Slice of UID {id}")));
            rows.push((format!("user-runtime-dir@{id}.service"), "exited", format!("User Runtime Directory /run/user/{id}")));
        }
        rows.sort_by(|a, b| (kind(&a.0), &a.0).cmp(&(kind(&b.0), &b.0)));
        rows.dedup();
        rows
    }

    /// `status` of a unit without a process that is worth a word.
    pub(super) fn short_status(&self, (name, state, title): &Row) -> String {
        let of_session = |session: &&Session| {
            let id = self.host.uid_of(&session.user).unwrap_or(0);
            *name == format!("session-{}.scope", session.number) || name.contains(&format!("-{id}.slice")) || name.contains(&format!("@{id}."))
        };
        let started = self.present().find(of_session).map_or(self.host.boot.after(4), |session| session.start);
        let file = match kind(name) {
            "scope" => format!("/run/systemd/transient/{name}; transient"),
            "mount" => "/etc/fstab; generated".to_owned(),
            "socket" | "timer" => format!("/usr/lib/systemd/system/{name}; enabled; preset: enabled"),
            _ => format!("/usr/lib/systemd/system/{name}; static"),
        };
        let state = if *state == "active" { "active".to_owned() } else { format!("active ({state})") };
        format!("\u{25cf} {name} - {title}\n     Loaded: loaded ({file})\n     Active: {state} since {}\n", since(started, self.now))
    }

    /// `None` for an option that it does not know.
    pub(super) fn list_units(&self, options: &[&str]) -> Option<ShellOutput> {
        let (mut kinds, mut states, mut has_legend) = (None, None, true);
        let mut rest = options.iter();
        while let Some(option) = rest.next() {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            let mut value = || if value.is_empty() { rest.next().copied() } else { Some(value) };
            match name {
                "-t" | "--type" => kinds = Some(value()?),
                "--state" => states = Some(value()?),
                "--failed" => states = Some("failed"),
                "--no-legend" => has_legend = false,
                "-a" | "--all" | "--plain" => {}
                _ => return None,
            }
        }
        let wants = |list: Option<&str>, value: &str| list.is_none_or(|list| list.split(',').any(|item| item == value));
        let is_active = |state: &str| wants(states, state) || wants(states, "active");
        let rows: Vec<Row> = self.units().into_iter().filter(|(name, state, _)| wants(kinds, kind(name)) && is_active(state)).collect();

        let width = |least: usize, of: fn(&Row) -> usize| rows.iter().map(of).max().unwrap_or(0).max(least);
        let (names, subs) = (width(4, |row| row.0.len()), width(3, |row| row.1.len()));
        let mut out = String::with_capacity(4_096);
        if has_legend {
            let _ = writeln!(out, "  {:<names$} LOAD   ACTIVE {:<subs$} DESCRIPTION", "UNIT", "SUB");
            if rows.is_empty() {
                out = "  UNIT LOAD ACTIVE SUB DESCRIPTION\n".to_owned();
            }
        }
        for (name, state, title) in &rows {
            let _ = writeln!(out, "  {name:<names$} loaded active {state:<subs$} {title}");
        }
        if has_legend {
            if !rows.is_empty() {
                out.push_str("\nLegend: LOAD   \u{2192} Reflects whether the unit definition was properly loaded.\n\
\x20       ACTIVE \u{2192} The high-level unit activation state, i.e. generalization of SUB.\n\
\x20       SUB    \u{2192} The low-level unit activation state, values depend on unit type.\n");
            }
            let more = " Pass --all to see loaded but inactive units, too.\nTo show all installed unit files use 'systemctl list-unit-files'.";
            let _ = writeln!(out, "\n{} loaded units listed.{}", rows.len(), if states.is_some() { "" } else { more });
        }
        Some(ok_output(&out))
    }
}
