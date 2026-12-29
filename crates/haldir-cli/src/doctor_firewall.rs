//! `haldir doctor` checks of the OS firewall backend.

use std::fs;
use std::path::{Path, PathBuf};

use haldir_core::{FirewallBackend, HaldirConfig};
use haldir_enforce::FirewallCommandEnforcer;

use crate::doctor_cmd::DoctorCheck;
use crate::doctor_perms::parse_systemd_service_user;

const SYSTEMD_UNIT: &str = "/etc/systemd/system/haldir.service";

/// What the `nftables` backend needs, for the startup error and `haldir doctor`.
pub(crate) const NFT_SETUP_HINT: &str = "This backend needs the `nft` program and CAP_NET_ADMIN. For the systemd service run the installer again with --systemd: it adds haldir.service.d/40-nftables.conf for this backend only. If you made a table `inet haldir` yourself, remove it first with `nft delete table inet haldir`";

/// The same for `pf`, whose rules Haldir does not write.
pub(crate) const PF_SETUP_HINT: &str = "This backend needs root, pf switched on, and in pf.conf `table <haldir_blocked> persist` and `block drop in quick from <haldir_blocked>`. A rule inside an anchor is not seen here";

pub(crate) async fn check_firewall(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>) {
    let mut add = |status, detail| checks.push(DoctorCheck { name: "firewall", status, detail });
    let e = &cfg.enforce;
    match e.firewall_backend {
        FirewallBackend::None => {}
        backend if e.firewall_dry_run => {
            add("ok", format!("{backend:?} dry run: commands are logged and nothing is blocked by the OS firewall"));
        }
        FirewallBackend::Pf => match FirewallCommandEnforcer::new(e.firewall_backend, Vec::new(), false).check_prepared().await {
            Ok(()) => add("ok", "pf: enabled, with a rule that blocks the table `haldir_blocked`".to_owned()),
            Err(err) => add("warn", format!("pf: cannot see that it blocks banned addresses (this check needs root): {err}. {PF_SETUP_HINT}")),
        },
        FirewallBackend::Nftables => {
            let nft = FirewallCommandEnforcer::new(e.firewall_backend, Vec::new(), false);
            match nft.check_prepared().await {
                Ok(()) => add("ok", "nftables: the table `inet haldir` with its drop rules is in place".to_owned()),
                Err(err) => add("warn", format!("nftables: cannot see the table `inet haldir`, which haldir creates when it starts (this check needs root): {err}. {NFT_SETUP_HINT}")),
            }
            if service_lacks_net_admin(Path::new(SYSTEMD_UNIT)) {
                add("warn", format!("nftables: {SYSTEMD_UNIT} does not give haldir CAP_NET_ADMIN, so it will not start. {NFT_SETUP_HINT}"));
            }
        }
    }
}

/// Returns `true` if the unit file exists, runs an ordinary user, and neither it nor a drop-in
/// passes `CAP_NET_ADMIN` on to that user.
fn service_lacks_net_admin(unit: &Path) -> bool {
    let Ok(text) = fs::read_to_string(unit) else { return false };
    if parse_systemd_service_user(&text).is_none_or(|user| user == "root") {
        return false;
    }
    let mut dir = PathBuf::from(unit).into_os_string();
    dir.push(".d");
    let dropins = fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path());
    let dropins = dropins.filter(|path| path.extension().is_some_and(|ext| ext == "conf"));
    let mut texts = std::iter::once(text).chain(dropins.filter_map(|path| fs::read_to_string(path).ok()));
    !texts.any(|text| {
        text.lines().any(|line| line.trim_start().starts_with("AmbientCapabilities=") && line.contains("CAP_NET_ADMIN"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_without_the_drop_in_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let unit = dir.path().join("haldir.service");
        assert!(!service_lacks_net_admin(&unit), "not installed as a service");
        fs::write(&unit, "[Service]\nUser=haldir\nCapabilityBoundingSet=\n").expect("unit");
        assert!(service_lacks_net_admin(&unit));

        let dropins = dir.path().join("haldir.service.d");
        fs::create_dir(&dropins).expect("dir");
        fs::write(dropins.join("30-peer.conf"), "[Service]\n# AmbientCapabilities=CAP_NET_ADMIN\n").expect("peer");
        fs::write(dropins.join("40-nftables.conf.bak"), "AmbientCapabilities=CAP_NET_ADMIN\n").expect("backup");
        assert!(service_lacks_net_admin(&unit), "neither a comment nor a backup counts");
        fs::write(dropins.join("40-nftables.conf"), "[Service]\nAmbientCapabilities=CAP_NET_ADMIN\n").expect("drop-in");
        assert!(!service_lacks_net_admin(&unit));

        fs::remove_dir_all(&dropins).expect("remove");
        fs::write(&unit, "[Service]\nUser=root\n").expect("unit");
        assert!(!service_lacks_net_admin(&unit), "root has it already");
    }
}
