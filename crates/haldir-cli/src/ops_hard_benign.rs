//! Zero-PII hard-benign export turning SQLite operator unbans into keyed `ip=<12-hex>` hashes.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use haldir_core::{HaldirConfig, derive_behavior_ip_hash};
use haldir_storage::SqliteStore;
use ipnet::IpNet;

use crate::error::CliError;
use crate::ops_cmd::resolve_daemon_sqlite_path;
use crate::secrets::{NODE_KEY_FILENAME, decode_hex_exact, sqlite_data_dir};

/// Reads operator unbans from SQLite WAL and returns deduplicated zero-PII `ip=<12-hex>` lines
/// keyed with this node's `haldir-node.key` so raw client IPs never leave the production server.
pub fn export_hard_benign_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    limit: usize,
) -> Result<Vec<String>, CliError> {
    let sqlite_path = resolve_daemon_sqlite_path(config_path, cfg);
    let data_dir = sqlite_data_dir(&sqlite_path);
    let node_key_path = data_dir.join(NODE_KEY_FILENAME);
    let raw_key = fs::read_to_string(&node_key_path).map_err(|err| CliError::io(&node_key_path, err))?;
    let node_secret = decode_hex_exact::<32>(&raw_key).ok_or_else(|| {
        CliError::Secret(format!(
            "invalid 64-hex node key in `{}`",
            node_key_path.display()
        ))
    })?;

    let store = SqliteStore::open(Path::new(&sqlite_path))?;
    let unbans = store.load_unbans(limit.clamp(1, 100_000))?;
    let mut hashes = BTreeSet::new();
    for (net, _unbanned_at_ms) in unbans {
        let ip_16 = match net {
            IpNet::V4(v4) if v4.prefix_len() == 32 => Some(v4.addr().to_ipv6_mapped().octets()),
            IpNet::V6(v6) if v6.prefix_len() >= 64 => Some(v6.addr().octets()),
            _ => None,
        };
        if let Some(octets) = ip_16 {
            hashes.insert(derive_behavior_ip_hash(&node_secret, &octets));
        }
    }
    Ok(hashes.into_iter().map(|h| format!("ip={h:012x}")).collect())
}
