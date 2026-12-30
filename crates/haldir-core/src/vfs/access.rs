//! Who may open what. Every program asks here, so that `cat` and `cd` agree with `ls -l`.

use super::VirtualFs;
use super::clock::LOGIN_LOG;
use super::metadata::{SHARED_DIRS, device_numbers, is_binary, is_in, is_in_proc};
use super::overlay::EffectiveKind;
use super::path::{basename, parent_path};
use super::tree::steps;
use super::types::PERMISSION_DENIED;

/// Bits of the permissions, as for `chmod`.
pub(super) const READ: u16 = 4;
pub(super) const ENTER: u16 = 1;

/// The sanitizer lets no text pass that names this path. `find /` and `echo /etc/*` leave it out, or
/// the visitor would get nothing at all. It has its place in `ls /etc`, and whoever asks for it is answered.
pub(super) const PASSWORDS: &str = "/etc/shadow";

/// The group of the login log. Who administers an Ubuntu is in it.
const LOG_READERS: &str = "adm";

impl VirtualFs {
    /// Permission bits, including set-user-ID, set-group-ID and sticky, with the owner and the group.
    pub(super) fn permissions(&self, path: &str, kind: EffectiveKind) -> (u16, &str, &str) {
        let is_dir = kind == EffectiveKind::Dir;
        let mode = match (is_dir, basename(path)) {
            _ if path == LOGIN_LOG => return (0o640, "syslog", LOG_READERS),
            _ if path == PASSWORDS => return (0o640, "root", "shadow"),
            (true, _) if SHARED_DIRS.contains(&path) => 0o1777,
            (true, _) if is_in_proc(path) => 0o555,
            (true, ".ssh" | "root") => 0o700,
            (true, _) if parent_path(path) == "/home" => 0o750,
            (true, _) => 0o755,
            (false, _) if device_numbers(path).is_some() => 0o666,
            (false, _) if is_in_proc(path) => 0o444,
            (false, "sudo") if is_binary(path) => 0o4755,
            (false, _) if is_binary(path) => 0o755,
            (false, name) if name == self.host.app.program && !self.overlay.entries.contains_key(path) => 0o755,
            (false, ".bash_history") => 0o600,
            (false, name) if basename(parent_path(path)) == ".ssh" && !name.ends_with(".pub") => 0o600,
            (false, _) => 0o644,
        };
        let owner = self.owner_of(path);
        (mode, owner, owner)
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

    /// Whether the visitor may do what `bits` say with `path`, if he gets there. What an earlier line
    /// has changed is open to him, because it is not stored who changed it.
    pub(super) fn may(&self, path: &str, kind: EffectiveKind, bits: u16) -> bool {
        if self.host.is_root() || self.overlay.entries.contains_key(path) {
            return true;
        }
        let (mode, owner, group) = self.permissions(path, kind);
        let shift = match () {
            () if owner == self.host.user => 6,
            () if group == LOG_READERS => 3,
            () => 0,
        };
        (mode >> shift) & bits == bits
    }

    /// Whether every folder above `path` lets the visitor through.
    pub(super) fn reaches(&self, path: &str) -> bool {
        let mut dir = parent_path(path);
        while !self.host.is_root() && dir != "/" {
            if !self.may(dir, EffectiveKind::Dir, ENTER) {
                return false;
            }
            dir = parent_path(dir);
        }
        true
    }

    /// Like `resolve`, for something that is read or listed.
    pub(super) fn open(&self, cwd: &str, raw: &str) -> Result<(String, EffectiveKind), &'static str> {
        let (path, kind) = self.resolve(cwd, raw)?;
        if self.may(&path, kind, READ) { Ok((path, kind)) } else { Err(PERMISSION_DENIED) }
    }

    /// The entries below `root`, like `steps`. Those in a folder that is closed to the visitor have no
    /// kind either, so that a command pays for them. Only the seed has such folders, so they are few.
    pub(super) fn visible<'a>(
        &'a self,
        root: &str,
    ) -> impl Iterator<Item = (&'a str, Option<EffectiveKind>)> + use<'a> {
        let mut closed: Vec<&'a str> = Vec::new();
        steps(&self.base, &self.overlay, root).map(move |(path, kind)| {
            if path == PASSWORDS || closed.iter().any(|dir| is_in(path, dir)) {
                return (path, None);
            }
            if kind == Some(EffectiveKind::Dir) && !self.may(path, EffectiveKind::Dir, READ) {
                closed.push(path);
            }
            (path, kind)
        })
    }
}
