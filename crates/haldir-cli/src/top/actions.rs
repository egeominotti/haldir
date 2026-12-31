use std::net::IpAddr;

use haldir_core::canonical_ip;
use haldir_storage::SqliteStore;

use super::attackers::{LetGo, Who};
use super::bans::{Banned, Hold};
use super::client::now_unix_ms;
use super::health::count;
use super::state::TuiState;
use super::story::Subject;

pub use super::live_bans::{poll_live_bans, poll_live_bans_with_secret};
pub use super::unban::{UnbanTarget, execute_live_unban};

/// Extracts an IPv4 or IPv6 address from actor/target strings such as
/// `"203.0.113.42"`, `"sess:203.0.113.42:85142c"`, `"203.0.113.42 (session:85142c)"`,
/// or `"sess:2001:db8::1:abcd12"`.
pub fn extract_ip_from_target(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Some(after_sess) = trimmed.strip_prefix("sess:")
        && let Some((ip_part, _fp)) = after_sess.rsplit_once(':')
        && let Ok(ip) = ip_part.trim().parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    if let Some(first_word) = trimmed.split_whitespace().next()
        && let Ok(ip) = first_word.parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    None
}

/// Gives the messages for the firewall and the services that were given up another try.
pub(crate) async fn execute_requeue_dead_letters(store: Option<&SqliteStore>) -> Result<String, String> {
    let Some(handle) = store else {
        return Err("No database is open, so nothing can be sent again".to_owned());
    };
    let sent = handle
        .requeue_dead_letter_outbox_async(now_unix_ms())
        .await
        .map_err(|e| format!("Not sent again: {e}"))?;
    Ok(format!("Haldir sends {} again", count(sent as u64, "message", "messages")))
}

impl TuiState {
    /// Whether the latest contact of `subject` was let through by the allowlist, so a covering
    /// network ban does not hold this address.
    pub(crate) fn is_subject_allowlisted(&self, subject: &Subject) -> bool {
        let Subject::Attacker(who, _) = subject else { return false };
        let story_let_in = self
            .story
            .as_ref()
            .filter(|open| open.subject == *subject)
            .and_then(|open| open.told.as_ref())
            .and_then(|told| told.as_ref().ok())
            .and_then(|story| story.last.as_ref())
            .is_some_and(|why| why.let_go == Some(LetGo::Allowlisted));
        story_let_in
            || self
                .known_attackers()
                .iter()
                .any(|a| a.who == *who && a.let_go == Some(LetGo::Allowlisted))
    }

    /// The one ban that a story is about and that `u` lifts: the address's own, otherwise the one of
    /// its network. Of several addresses, the first that is banned.
    pub(crate) fn held(&self, subject: &Subject) -> Option<(Banned, Hold)> {
        let now = self.clock_ms();
        match subject {
            Subject::Other(_) => None,
            Subject::Network(net) => self.ban_index.network(*net, now).map(|hold| (Banned::Network(*net), hold)),
            Subject::Attacker(who, others) => {
                let all = || std::iter::once(who).chain(others);
                let own = |who: &Who| self.ban_index.own(who, now).map(|hold| (Banned::Who(who.clone()), hold));
                if let Some(found) = all().find_map(own) {
                    return Some(found);
                }
                if self.is_subject_allowlisted(subject) {
                    return None;
                }
                let around = |who: &Who| match who {
                    Who::Address(ip) => self.ban_index.around(*ip, now),
                    Who::Pod(_) => None,
                };
                all().find_map(around).map(|(net, hold)| (Banned::Network(net), hold))
            }
        }
    }

    pub fn liftable(&self, subject: &Subject) -> Result<UnbanTarget, String> {
        match (self.held(subject), subject) {
            (Some((Banned::Who(Who::Address(ip)), _)), _) => Ok(UnbanTarget::Ip(ip)),
            (Some((Banned::Network(net), _)), _) => Ok(UnbanTarget::Cidr(net)),
            (Some(_), _) | (None, Subject::Other(_) | Subject::Attacker(Who::Pod(_), _)) => {
                Err("Only the bans of addresses and networks can be lifted here".to_owned())
            }
            (None, _) => Err(format!("{} is not banned", subject.name())),
        }
    }
}
