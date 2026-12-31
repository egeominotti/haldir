//! `haldir update --restart-systemd`: restarts `haldir.service` and looks whether it stays up.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use crate::error::CliError;

const UNIT: &str = "haldir.service";
/// Seconds to watch the service. It pauses three seconds between two restarts of a crash loop, so
/// one look can find it active.
const LOOKS: usize = 5;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServiceExeMatch {
    SameCurrent,
    SameDeleted,
    Different(PathBuf),
}

/// What became of the requested restart.
#[derive(Debug, Default)]
pub(crate) struct ServiceRestart {
    pub(crate) restarted: bool,
    /// Why the service was not restarted.
    pub(crate) note: Option<String>,
}

impl ServiceRestart {
    fn skipped(why: String) -> Self {
        Self { restarted: false, note: Some(format!("{why}, not restarted")) }
    }
}

/// Restarts the service and fails unless it stays active: the proxies fail open, so a service that
/// is down must not look like a success. `way_back` ends the message in that case.
///
/// A service that somebody stopped stays stopped. One that has failed, or is in a crash loop, is
/// meant to run and may be what the update repairs, so it is restarted too. With `only_if_outdated`
/// a service that already runs the installed file is left alone. When `haldir.service` runs a
/// different binary than `target_bin`, it is never restarted.
pub(crate) fn restart_service(
    target_bin: &Path,
    only_if_outdated: bool,
    way_back: &str,
) -> Result<ServiceRestart, CliError> {
    let (active, state) = unit_state();
    if !active && !matches!(state.as_str(), "failed" | "activating") {
        let state = if state.is_empty() { "unknown" } else { state.as_str() };
        return Ok(ServiceRestart::skipped(format!("{UNIT} is not running ({state})")));
    }
    if let Some(proc_exe) = running_service_exe() {
        match compare_service_exe(target_bin, &proc_exe) {
            ServiceExeMatch::Different(other) => {
                let target = canonical_or_clean(target_bin);
                return Ok(ServiceRestart::skipped(format!(
                    "{UNIT} runs `{}` instead of `{}`",
                    other.display(),
                    target.display()
                )));
            }
            ServiceExeMatch::SameCurrent if active && only_if_outdated => {
                return Ok(ServiceRestart::skipped(format!("{UNIT} already runs the installed file")));
            }
            ServiceExeMatch::SameCurrent | ServiceExeMatch::SameDeleted => {}
        }
    }
    let restart = systemctl(&["restart", UNIT]).map_err(|err| CliError::io("systemctl", err))?;
    if !restart.status.success() {
        return Err(CliError::Config(format!(
            "failed to restart {UNIT} (re-run with sudo or restart manually): {}",
            String::from_utf8_lossy(&restart.stderr).trim()
        )));
    }
    for _ in 0..LOOKS {
        if !unit_state().0 {
            return Err(CliError::Config(format!(
                "{UNIT} was restarted but did not stay active; see journalctl -u haldir{way_back}"
            )));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(ServiceRestart { restarted: true, note: None })
}

/// Whether the service is active, and what systemd calls its state. Without systemd: neither.
fn unit_state() -> (bool, String) {
    systemctl(&["is-active", UNIT]).map_or((false, String::new()), |out| {
        (out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_owned())
    })
}

/// Compares `target_bin` against a Linux `/proc/$MAINPID/exe` symlink target (stripping ` (deleted)`).
pub(crate) fn compare_service_exe(target_bin: &Path, proc_exe: &Path) -> ServiceExeMatch {
    let raw = proc_exe.to_string_lossy();
    let (exe_path, deleted) = match raw.strip_suffix(" (deleted)") {
        Some(stripped) => (PathBuf::from(stripped), true),
        None => (proc_exe.to_path_buf(), false),
    };
    let target = canonical_or_clean(target_bin);
    let running = canonical_or_clean(&exe_path);
    if running != target {
        ServiceExeMatch::Different(running)
    } else if deleted {
        ServiceExeMatch::SameDeleted
    } else {
        ServiceExeMatch::SameCurrent
    }
}

fn canonical_or_clean(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

/// Reads `/proc/$MAINPID/exe` for `haldir.service` on Linux.
#[cfg(target_os = "linux")]
fn running_service_exe() -> Option<PathBuf> {
    let out = systemctl(&["show", "-p", "MainPID", "--value", UNIT]).ok()?;
    let pid = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()?;
    (pid > 1).then(|| std::fs::read_link(format!("/proc/{pid}/exe")).ok()).flatten()
}

#[cfg(not(target_os = "linux"))]
fn running_service_exe() -> Option<PathBuf> {
    None
}

fn systemctl(args: &[&str]) -> std::io::Result<Output> {
    Command::new("systemctl").args(args).output()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_service_exe_distinguishes_same_deleted_and_different_binaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("haldir");
        let other = dir.path().join("other-haldir");
        std::fs::write(&target, b"bin").expect("write target");
        std::fs::write(&other, b"bin").expect("write other");

        assert_eq!(compare_service_exe(&target, &target), ServiceExeMatch::SameCurrent);
        let deleted = PathBuf::from(format!("{} (deleted)", target.display()));
        assert_eq!(compare_service_exe(&target, &deleted), ServiceExeMatch::SameDeleted);
        assert!(matches!(compare_service_exe(&target, &other), ServiceExeMatch::Different(_)));
        let other_del = PathBuf::from(format!("{} (deleted)", other.display()));
        assert!(matches!(compare_service_exe(&target, &other_del), ServiceExeMatch::Different(_)));
    }
}
