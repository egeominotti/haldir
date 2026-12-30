//! Remembers when the operator last looked, to say what is new since then.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::attackers::Attacker;
use super::client::now_unix_ms;
use super::health::count;
use super::timefmt::format_span;
use super::window::WINDOW_MS;

const FILE: &str = "top-visits.json";
/// Daemons remembered, so that the file stays small.
const MAX_DAEMONS: usize = 64;

/// `$XDG_STATE_HOME/haldir`, otherwise `~/.local/state/haldir`.
pub(crate) fn default_dir() -> Option<PathBuf> {
    let absolute = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|dir| dir.is_absolute());
    let state = absolute("XDG_STATE_HOME").or_else(|| absolute("HOME").map(|home| home.join(".local/state")))?;
    Some(state.join("haldir"))
}

/// Time of the last visit to `daemon`. A missing or damaged file is a first visit.
pub fn last_visit(dir: &Path, daemon: &str) -> Option<u64> {
    read(&dir.join(FILE)).get(daemon).copied()
}

/// Saves the time of this visit, unless a later one is known. The file is replaced as a whole and readable only by its owner; a
/// link in its place is replaced, never followed.
pub fn save_visit(dir: &Path, daemon: &str, at_ms: u64) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(FILE);
    let mut visits = read(&path);
    let later = visits.get(daemon).is_some_and(|saved| (at_ms..=now_unix_ms()).contains(saved));
    if later {
        return Ok(());
    }
    visits.insert(daemon.to_owned(), at_ms);
    while visits.len() > MAX_DAEMONS {
        let Some(oldest) = visits.iter().min_by_key(|(_, at)| **at).map(|(name, _)| name.clone()) else { break };
        visits.remove(&oldest);
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&serde_json::to_vec(&visits)?)?;
    file.persist(&path).map_err(|err| err.error)?;
    Ok(())
}

fn read(path: &Path) -> BTreeMap<String, u64> {
    let own = fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() < 65_536);
    if !own {
        return BTreeMap::new();
    }
    fs::read(path).ok().and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default()
}

/// What happened between two looks at the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinceVisit {
    /// `None` for the first visit from this account.
    pub last_ms: Option<u64>,
    pub opened_ms: u64,
    /// Bans that ended since, once counted.
    pub ended: Option<u64>,
}

impl SinceVisit {
    /// Whether the attacker touched a trap after the last visit.
    pub fn is_new(&self, attacker: &Attacker) -> bool {
        self.last_ms.is_some_and(|last| attacker.last_ms > last)
    }

    pub fn text(&self, attackers: &[Attacker]) -> String {
        let Some(last) = self.last_ms else {
            return "Your first visit from this account: here are the last 24 hours".to_owned();
        };
        let new = match attackers.iter().filter(|attacker| self.is_new(attacker)).count() as u64 {
            0 => "no attackers".to_owned(),
            n => count(n, "attacker", "attackers"),
        };
        let ended = self.ended.filter(|ended| *ended > 0).map(|ended| format!("{} ended", count(ended, "ban", "bans")));
        let ended = |before: &str| ended.map(|ended| format!("{before}{ended}")).unwrap_or_default();
        let away = self.opened_ms.saturating_sub(last);
        if away > WINDOW_MS {
            // The list does not go back further, so it cannot answer for the whole time.
            return format!("Your last visit was {} ago. In the last 24 h: {new}{}", format_span(away), ended("; since then "));
        }
        format!("Since your last visit ({} ago): {new}{}", format_span(away), ended(", "))
    }
}
