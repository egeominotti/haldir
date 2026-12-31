//! Shadow mode bans nobody new, and leaves the bans in force as they are, in the kernel too. Who turns
//! it on in an emergency expects that everybody gets in, so Haldir says what it does and what would.

use haldir_core::HaldirConfig;
use haldir_enforce::BanTable;
use tracing::warn;

use crate::admin_auth::sign_admin_request;
use crate::doctor_cmd::DoctorCheck;
use crate::runtime_wiring::now_unix_ms;
use crate::top::client::http_get_up_to;
use crate::top::discovery::normalize_connect_host;
use crate::top::live_bans::{LIVE_BANS_TIMEOUT, MAX_LIVE_BANS_BYTES};

const WHAT_TO_DO: &str = "shadow_mode bans nobody new, but the bans in force go on until they end. Lift one with `haldir unban <address or network>`. To let everybody in now, set allowlist_cidrs = [\"0.0.0.0/0\", \"::/0\"] and reload; the bans that have not ended count again once you put the old allowlist back";

fn may_surprise(cfg: &HaldirConfig) -> bool {
    cfg.shadow_mode && !cfg.allowlist_cidrs.iter().any(|net| net.prefix_len() == 0)
}

/// After a start or a reload with `cfg`.
pub(crate) fn warn_of_bans_in_force(cfg: &HaldirConfig, ban_table: &BanTable) {
    let bans = if may_surprise(cfg) { ban_table.list_active(now_unix_ms()).len() } else { 0 };
    if bans > 0 {
        warn!(bans, "{WHAT_TO_DO}");
    }
}

/// The same for `haldir doctor`, if the daemon runs.
pub(crate) async fn check_bans_in_shadow_mode(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>) {
    if !may_surprise(cfg) {
        return;
    }
    let path = "/_haldir/admin/bans";
    let url = format!("http://{}{path}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let auth = sign_admin_request(Some(&cfg.canary.ingest_secret_env), "GET", path, b"");
    let headers = auth.as_pairs();
    let Ok(answer) = http_get_up_to(&url, "application/json", &headers, LIVE_BANS_TIMEOUT, MAX_LIVE_BANS_BYTES).await else { return };
    if !(200..300).contains(&answer.status) {
        let hint = match (answer.status, auth.unsigned_because) {
            (401 | 403, Some(why)) => format!(" ({why})"),
            _ => String::new(),
        };
        checks.push(DoctorCheck {
            name: "shadow",
            status: "warn",
            detail: format!("could not check live bans at `{url}` (HTTP {}{hint}): {WHAT_TO_DO}", answer.status),
        });
        return;
    }
    let listed = serde_json::from_str::<serde_json::Value>(&answer.body).unwrap_or_default();
    let bans = listed["bans"].as_array().map_or(0, Vec::len);
    if bans > 0 {
        checks.push(DoctorCheck { name: "shadow", status: "warn", detail: format!("{bans} bans: {WHAT_TO_DO}") });
    }
}
