use super::VirtualFs;
use super::overlay::{EffectiveKind, read_file_in};
use super::path::{basename, parent_path};

/// Character devices and their major and minor numbers. They read as empty files.
pub(super) const DEVICES: &[(&str, &str)] = &[
    ("/dev/full", "1, 7"),
    ("/dev/null", "1, 3"),
    ("/dev/random", "1, 8"),
    ("/dev/tty", "5, 0"),
    ("/dev/urandom", "1, 9"),
    ("/dev/zero", "1, 5"),
];

/// Paths that belong to the service user, like everything below them.
const DEPLOY_TREES: &[&str] = &["/home/deploy", "/srv/app"];
/// World-writable directories. They belong to root, what is in them to the user.
const SHARED_DIRS: &[&str] = &["/tmp", "/dev/shm"];
const BINARY_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// What `ls` and `find` report about a file besides its name.
pub(super) struct Metadata {
    /// Permission bits, including set-user-ID, set-group-ID and sticky.
    pub(super) mode: u16,
    /// Owning user; the group has the same name.
    pub(super) owner: &'static str,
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

fn is_in(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl VirtualFs {
    pub(super) fn metadata(&self, path: &str, kind: EffectiveKind) -> Metadata {
        let is_dir = kind == EffectiveKind::Dir;
        let device = device_numbers(path);
        let in_proc = path == "/proc" || is_in(path, "/proc");
        let is_binary = !is_dir && BINARY_DIRS.contains(&parent_path(path));
        let owned_by_user = DEPLOY_TREES
            .iter()
            .any(|dir| path == *dir || is_in(path, dir))
            || SHARED_DIRS.iter().any(|dir| is_in(path, dir));
        let mode = match (is_dir, basename(path)) {
            (true, _) if SHARED_DIRS.contains(&path) => 0o1777,
            (true, _) if in_proc => 0o555,
            (true, ".ssh") => 0o700,
            (true, _) => 0o755,
            (false, _) if device.is_some() => 0o666,
            (false, _) if in_proc => 0o444,
            (false, "sudo") if is_binary => 0o4755,
            (false, _) if is_binary => 0o755,
            (false, name) if basename(parent_path(path)) == ".ssh" && !name.ends_with(".pub") => {
                0o600
            }
            (false, _) => 0o644,
        };
        let size = if in_proc {
            0
        } else if is_dir {
            4096
        } else if is_binary && !self.overlay.entries.contains_key(path) {
            // The seed holds only the ELF header; report the size of a whole program.
            14_336
                + basename(path)
                    .bytes()
                    .fold(0_usize, |sum, b| (sum * 31 + usize::from(b)) % 48_271)
                    * 8
        } else {
            read_file_in(&self.base, &self.overlay, path).map_or(0, str::len)
        };
        Metadata {
            mode,
            owner: if owned_by_user { "deploy" } else { "root" },
            size,
            device,
        }
    }
}
