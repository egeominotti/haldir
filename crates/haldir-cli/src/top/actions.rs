use std::net::IpAddr;

use haldir_core::canonical_ip;
use haldir_storage::SqliteStore;
use ipnet::IpNet;

use super::client::now_unix_ms;
use super::filters::InspectTarget;
use super::state::TuiState;
use super::toast::ToastKind;

pub use super::live_bans::poll_live_bans;
pub use super::unban::{UnbanTarget, execute_live_unban};

/// Extracts an IPv4 or IPv6 address from TUI actor/target strings such as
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

/// Requeues all dead-letter enforcement outbox rows in SQLite WAL for immediate retry.
pub(crate) async fn execute_requeue_dead_letters(store: Option<&SqliteStore>) -> Result<String, String> {
    let Some(handle) = store else {
        return Err("No SQLite DB connected for requeue".to_owned());
    };
    let count = handle
        .requeue_dead_letter_outbox_async(now_unix_ms())
        .await
        .map_err(|e| format!("Requeue failed: {e}"))?;
    Ok(format!("Requeued {count} dead-letter row(s)"))
}

impl TuiState {
    pub fn selected_actor_ip(&self) -> Option<IpAddr> {
        match self.action_target()? {
            InspectTarget::Event(ev) => extract_ip_from_target(&ev.actor),
            InspectTarget::Ban(ban) => extract_ip_from_target(&ban.target),
        }
    }

    /// Address or network the current record would unban, if it has one.
    pub fn selected_unban_target(&self) -> Option<UnbanTarget> {
        if let Some(ip) = self.selected_actor_ip() {
            return Some(UnbanTarget::Ip(ip));
        }
        match self.action_target()? {
            InspectTarget::Ban(ban) => {
                ban.target.trim().parse::<IpNet>().ok().map(|net| UnbanTarget::Cidr(net.trunc()))
            }
            InspectTarget::Event(_) => None,
        }
    }

    pub fn request_unban_selected(&mut self) {
        if self.is_demo {
            self.set_toast(ToastKind::Refused, "Unban unavailable in --demo mode");
        } else if let Some(target) = self.selected_unban_target() {
            self.confirm_unban = Some(target);
        } else if self.action_target().is_some() {
            self.set_toast(ToastKind::Refused, "Only address and network bans can be lifted here");
        } else {
            self.set_toast(ToastKind::Refused, "Select an event or a ban first");
        }
    }

    pub fn request_requeue_dead_letters(&mut self) {
        if self.is_demo {
            self.set_toast(ToastKind::Refused, "Requeue unavailable in --demo mode");
        } else if self.store.as_ref().is_some_and(|s| s.counts.outbox_dead_letter > 0) {
            self.confirm_requeue = true;
        } else {
            self.set_toast(ToastKind::Refused, "No dead-letter outbox rows to requeue");
        }
    }
}
