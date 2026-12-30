use super::VirtualFs;
use super::overlay::{Change, EffectiveKind, OverlayEntry, read_file_in};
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
pub(super) const SHARED_DIRS: &[&str] = &["/tmp", "/dev/shm"];
const BINARY_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// What `ls` and `find` report about a file besides its name.
pub(super) struct Metadata<'a> {
    /// Permission bits, including set-user-ID, set-group-ID and sticky.
    pub(super) mode: u16,
    pub(super) owner: &'a str,
    pub(super) group: &'a str,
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
    is_binary(path).then(|| PROGRAMS.iter().find(|(name, ..)| *name == basename(path)))?
}

pub(super) fn is_binary(path: &str) -> bool {
    BINARY_DIRS.contains(&parent_path(path))
}

pub(super) fn is_in_proc(path: &str) -> bool {
    path == "/proc" || is_in(path, "/proc")
}

pub(super) fn is_in(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl VirtualFs {
    pub(super) fn metadata(&self, path: &str, kind: EffectiveKind) -> Metadata<'_> {
        let is_dir = kind == EffectiveKind::Dir;
        let (mode, owner, group) = self.permissions(path, kind);
        let is_binary = !is_dir && is_binary(path);
        let program = program_at(path).filter(|_| !is_dir);
        let is_seeded = !self.overlay.entries.contains_key(path);
        let size = if is_in_proc(path) {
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
            owner,
            group,
            size,
            device: device_numbers(path),
        }
    }

    /// When a file or folder changed the last time. A folder of the seed goes by what is new in it or
    /// gone; to write into a file that was there changes only the file.
    pub(super) fn changed(&self, path: &str) -> Moment {
        let host = &self.host;
        let entries = &self.overlay.entries;
        let below = join_child(path, "");
        if let Some(change) = entries.get(path) {
            return change.at.min(self.now);
        }
        let is_new = |key: &str, change: &Change| !matches!(change.entry, OverlayEntry::File(_)) || !self.base.contains_key(key);
        let inside = entries
            .range(below.clone()..)
            .take_while(|(key, _)| key.starts_with(&below))
            .filter(|(key, change)| parent_path(key) == path && is_new(key, change))
            .map(|(_, change)| change.at);
        if let Some(at) = inside.max() {
            return at.min(self.now);
        }
        let within = |dir: &str| path == dir || is_in(path, dir);
        let name = basename(path);
        let every = |days| host.last_time(path.trim_end_matches(".pub"), days);
        match name {
            _ if within("/proc") => self.now,
            _ if within("/dev") || within("/run") || within("/sys") => host.boot,
            "tmp" | "log" => host.last_time(path, 1).max(host.boot),
            "auth.log" => self.log_written,
            "hostname" | "home" | "media" | "mnt" | "srv" | "opt" => host.installed,
            ".bash_history" => self.sessions.iter().filter(|session| session.from != host.address).filter_map(|session| session.end).max().unwrap_or(host.installed),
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
}
