//! The one place that decides which `haldir.toml` an operator command reads.

use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use haldir_core::HaldirConfig;

use crate::error::CliError;
use crate::ops_dispatch::load_config_file;

/// Default locations, in order of preference.
const CANDIDATES: [&str; 2] = ["haldir.toml", "/etc/haldir/haldir.toml"];

/// Finds the configuration without printing anything. An explicit path is returned as given, so a
/// missing one fails where it is read and is never replaced. `Ok(None)` means no default exists.
pub(crate) fn find_config(explicit: Option<&Path>) -> Result<Option<PathBuf>, CliError> {
    match explicit {
        Some(path) => Ok(Some(path.to_path_buf())),
        None => find_in(&CANDIDATES.map(Path::new)),
    }
}

/// [`find_config`], saying on stderr which file was picked when the operator did not name one.
pub(crate) fn find_config_announced(explicit: Option<&Path>) -> Result<Option<PathBuf>, CliError> {
    let found = find_config(explicit)?;
    if let (None, Some(path)) = (explicit, &found) {
        announce(path);
    }
    Ok(found)
}

/// [`find_config_announced`] for commands that cannot work without a configuration.
pub(crate) fn locate_config(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    find_config_announced(explicit)?.ok_or_else(|| CliError::Config(not_found_message()))
}

/// Locates and parses the configuration, returning its path for resolving relative paths.
pub fn load_located_config(explicit: Option<&Path>) -> Result<(PathBuf, HaldirConfig), CliError> {
    let path = locate_config(explicit)?;
    let cfg = load_config_file(&path)?;
    Ok((path, cfg))
}

/// stderr only: stdout may carry JSON.
pub(crate) fn announce(path: &Path) {
    let _ = writeln!(std::io::stderr(), "using configuration `{}`", path.display());
}

pub(crate) fn not_found_message() -> String {
    let [local, system] = CANDIDATES;
    format!("no haldir.toml found: looked for ./{local} and {system} (pass --config <path>)")
}

/// Returns the first candidate that is a file. A place that cannot be inspected is not the same as
/// an absent one: it is reported when no later candidate is found.
fn find_in(candidates: &[&Path]) -> Result<Option<PathBuf>, CliError> {
    let mut unreadable = None;
    for path in candidates {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => return Ok(Some(path.to_path_buf())),
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => { let _ = unreadable.get_or_insert_with(|| CliError::io(*path, err)); }
        }
    }
    unreadable.map_or(Ok(None), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn working_directory_wins_then_the_system_file_then_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (local, system) = (dir.path().join("haldir.toml"), dir.path().join("etc.toml"));
        let candidates = [local.as_path(), system.as_path()];
        assert_eq!(find_in(&candidates).expect("lookup"), None);
        std::fs::write(&system, "").expect("write");
        assert_eq!(find_in(&candidates).expect("lookup"), Some(system.clone()));
        std::fs::create_dir(&local).expect("mkdir");
        assert_eq!(find_in(&candidates).expect("a directory is no config"), Some(system.clone()));
        std::fs::remove_dir(&local).expect("rmdir");
        std::fs::write(&local, "").expect("write");
        assert_eq!(find_in(&candidates).expect("lookup"), Some(local));
    }

    #[test]
    fn a_place_that_cannot_be_inspected_is_reported_only_when_nothing_else_is_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("plain");
        std::fs::write(&file, "").expect("write");
        let blocked = file.join("haldir.toml");
        assert!(find_in(&[&blocked]).is_err());
        assert_eq!(find_in(&[&blocked, &file]).expect("lookup"), Some(file));
    }

    #[test]
    fn default_places_and_explicit_choice() {
        assert_eq!(CANDIDATES, ["haldir.toml", "/etc/haldir/haldir.toml"]);
        let missing = Path::new("does/not/exist.toml");
        assert_eq!(find_config(Some(missing)).expect("lookup"), Some(missing.to_path_buf()));
        assert!(not_found_message().contains("./haldir.toml"));
        assert!(not_found_message().contains("/etc/haldir/haldir.toml"));
    }
}
