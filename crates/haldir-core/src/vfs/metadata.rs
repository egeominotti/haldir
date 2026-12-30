use super::VirtualFs;
use super::overlay::{BaseEntry, EffectiveKind, read_file_in};
use super::path::{basename, join_child, parent_path};
use super::seed_proc::{PROGRAMS, program_date};
use crate::Moment;

/// Character devices and their major and minor numbers. They read as empty files.
pub(super) const DEVICES: &[(&str, &str)] = &[
    ("/dev/full", "1, 7"),
    ("/dev/null", "1, 3"),
    ("/dev/random", "1, 8"),
    ("/dev/tty", "5, 0"),
    ("/dev/urandom", "1, 9"),
    ("/dev/zero", "1, 5"),
];

/// World-writable directories. They belong to root, what is in them to the user.
const SHARED_DIRS: &[&str] = &["/tmp", "/dev/shm"];
const BINARY_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// What `ls` and `find` report about a file besides its name.
pub(super) struct Metadata<'a> {
    /// Permission bits, including set-user-ID, set-group-ID and sticky.
    pub(super) mode: u16,
    /// Owning user; the group has the same name.
    pub(super) owner: &'a str,
    pub(super) size: usize,
    /// Major and minor number if this is a device.
    pub(super) device: Option<&'static str>,
}

pub(super) fn device_numbers(path: &str) -> Option<&'static str> {
    DEVICES
        .iter()
        .find(|(device, _)| *device == path)
        .map(|(_, numbers)| *numbers)
}

fn program_at(path: &str) -> Option<&'static (&'static str, usize, u64)> {
    BINARY_DIRS.contains(&parent_path(path)).then(|| PROGRAMS.iter().find(|(name, ..)| *name == basename(path)))?
}

fn is_in(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl VirtualFs {
    pub(super) fn metadata(&self, path: &str, kind: EffectiveKind) -> Metadata<'_> {
        let is_dir = kind == EffectiveKind::Dir;
        let device = device_numbers(path);
        let in_proc = path == "/proc" || is_in(path, "/proc");
        let is_binary = !is_dir && BINARY_DIRS.contains(&parent_path(path));
        let program = program_at(path).filter(|_| !is_dir);
        let is_seeded = !self.overlay.entries.contains_key(path);
        let mode = match (is_dir, basename(path)) {
            (true, _) if SHARED_DIRS.contains(&path) => 0o1777,
            (true, _) if in_proc => 0o555,
            (true, ".ssh" | "root") => 0o700,
            (true, _) if parent_path(path) == "/home" => 0o750,
            (true, _) => 0o755,
            (false, _) if device.is_some() => 0o666,
            (false, _) if in_proc => 0o444,
            (false, "sudo") if is_binary => 0o4755,
            (false, _) if is_binary => 0o755,
            (false, name) if is_seeded && name == self.host.app.program => 0o755,
            (false, ".bash_history") => 0o600,
            (false, name) if basename(parent_path(path)) == ".ssh" && !name.ends_with(".pub") => {
                0o600
            }
            (false, _) => 0o644,
        };
        let size = if in_proc {
            0
        } else if is_dir {
            4096
        } else if let Some((_, size, _)) = program
            && is_seeded
        {
            // The seed holds only the ELF header; report the size of the whole program.
            *size
        } else if is_seeded && !is_dir && (is_binary || basename(path) == self.host.app.program) {
            self.host.company.number(path, 700_000, 24_000_000) as usize
        } else {
            read_file_in(&self.base, &self.overlay, path).map_or(0, str::len)
        };
        Metadata {
            mode,
            owner: self.owner_of(path),
            size,
            device,
        }
    }
    fn owner_of(&self, path: &str) -> &str {
        let host = &self.host;
        if let Some(home) = path.strip_prefix("/home/") {
            let name = home.split('/').next().unwrap_or(home);
            return host.accounts.iter().find(|user| *user == name).map_or("root", String::as_str);
        }
        if path == host.app.folder || is_in(path, &host.app.folder) {
            return host.owner();
        }
        if SHARED_DIRS.iter().any(|dir| is_in(path, dir)) { &host.user } else { "root" }
    }

    /// When a file or folder changed the last time. What the visitor changed carries the time of his
    /// login, because the time of each change is not stored.
    pub(super) fn changed(&self, path: &str) -> Moment {
        let host = &self.host;
        let entries = &self.overlay.entries;
        let below = join_child(path, "");
        let holds_change = entries.range(below.clone()..).take_while(|(key, _)| key.starts_with(&below)).any(|(key, _)| parent_path(key) == path);
        if entries.contains_key(path) || holds_change {
            return host.login;
        }
        let within = |dir: &str| path == dir || is_in(path, dir);
        let name = basename(path);
        let every = |days| host.last_time(path.trim_end_matches(".pub"), days);
        match name {
            _ if within("/proc") => self.now,
            _ if within("/dev") || within("/run") || within("/sys") => host.boot,
            "tmp" | "log" => host.last_time(path, 1).max(host.boot),
            "auth.log" => host.login,
            "hostname" | "home" | "media" | "mnt" | "srv" | "opt" => host.installed,
            ".bash_history" => host.earlier_sessions().first().map_or(host.installed, |session| session.start.after(session.minutes * 60)),
            "config" | "README.md" | "app" if within(&host.app.folder) => host.deployed,
            _ if name == host.app.program => host.deployed.before(94),
            _ if path == host.app.folder => host.deployed,
            // Updates come every few days, and nobody touches the settings for months.
            _ => match program_at(path) {
                Some((.., built)) => program_date(*built, host.last_time("update", 9)),
                None if ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/lib"].contains(&path) => host.last_time("update", 9),
                None => every(host.company.number(path, 25, 400)),
            },
        }
    }
    /// Units of `unit` seconds since the last change, for `find`.
    pub(super) fn age(&self, path: &str, unit: u64, round_up: bool) -> usize {
        let age = self.now.secs().saturating_sub(self.changed(path).secs());
        usize::try_from(if round_up { age.div_ceil(unit) } else { age / unit }).unwrap_or(usize::MAX)
    }

    /// The id of a user, also of one that nobody can log in as.
    pub(super) fn user_id(&self, name: &str) -> Option<usize> {
        let BaseEntry::File(passwd) = self.base.get("/etc/passwd")? else { return None };
        let line = passwd.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(":x:"))?;
        line.split(':').next()?.parse().ok()
    }
}
