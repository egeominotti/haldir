use std::net::IpAddr;

use haldir_core::canonical_ip;
use haldir_storage::SqliteStore;

use super::attackers::Who;
use super::client::now_unix_ms;
use super::health::count;
use super::state::TuiState;
use super::story::Subject;

pub use super::live_bans::poll_live_bans;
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
    /// The one ban that `u` lifts: the address's own, otherwise the one of its network. Of several
    /// addresses, the first that is banned.
    pub fn liftable(&self, subject: &Subject) -> Result<UnbanTarget, String> {
        let now = self.clock_ms();
        match subject {
            Subject::Network(net) => Ok(UnbanTarget::Cidr(*net)),
            Subject::Other(_) | Subject::Attacker(Who::Pod(_), _) => {
                Err("Only the bans of addresses and networks can be lifted here".to_owned())
            }
            Subject::Attacker(who, others) => {
                let addresses = || {
                    std::iter::once(who).chain(others).filter_map(|who| match who {
                        Who::Address(ip) => Some((who, *ip)),
                        Who::Pod(_) => None,
                    })
                };
                let own = addresses().find(|(who, _)| self.ban_index.own(who, now).is_some());
                if let Some((_, ip)) = own {
                    return Ok(UnbanTarget::Ip(ip));
                }
                addresses()
                    .find_map(|(_, ip)| self.ban_index.around(ip, now))
                    .map(|(net, _)| UnbanTarget::Cidr(net))
                    .ok_or_else(|| format!("{who} is not banned"))
            }
        }
    }
}
