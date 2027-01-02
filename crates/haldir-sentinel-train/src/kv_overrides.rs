//! Zero-PII hard-benign session/IP pseudonym overrides for closed-loop negative mining.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use haldir_sentinel_proto::behavior_kv::{BEHAVIOR_IP_HASH_MASK, BehaviorKvRecord};

use crate::error::TrainError;

/// Operator-supplied pseudonymous `sid` / `ip` overrides promoting false-positive sessions
/// directly into the clean benign training pool (`session_label = "hard_benign"`).
#[derive(Debug, Clone, Default)]
pub struct HardBenignOverrides {
    sids: HashSet<u64>,
    ips: HashSet<u64>,
}

impl HardBenignOverrides {
    /// Parses CLI `--hard-benign-sid`, `--hard-benign-ip`, and newline-delimited override files
    /// accepting `sid=<16-hex>`, `ip=<12-hex>`, or bare `<16-hex>` entries (`#` comments ignored).
    pub fn load(
        sids: &[String],
        ips: &[String],
        files: &[PathBuf],
    ) -> Result<Self, TrainError> {
        let mut out = Self::default();
        for raw in sids {
            out.insert_sid(raw)?;
        }
        for raw in ips {
            out.insert_ip(raw)?;
        }
        for path in files {
            let text = fs::read_to_string(path)?;
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("sid=") {
                    out.insert_sid(rest).map_err(|_| {
                        TrainError::InvalidArg(format!(
                            "invalid sid override at {}:{}: {trimmed}",
                            path.display(),
                            idx + 1
                        ))
                    })?;
                } else if let Some(rest) = trimmed.strip_prefix("ip=") {
                    out.insert_ip(rest).map_err(|_| {
                        TrainError::InvalidArg(format!(
                            "invalid ip override at {}:{}: {trimmed}",
                            path.display(),
                            idx + 1
                        ))
                    })?;
                } else {
                    out.insert_sid(trimmed).map_err(|_| {
                        TrainError::InvalidArg(format!(
                            "invalid hard-benign entry at {}:{}: expected sid=<hex> or ip=<hex>",
                            path.display(),
                            idx + 1
                        ))
                    })?;
                }
            }
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.sids.is_empty() && self.ips.is_empty()
    }

    pub fn matches(&self, sid: u64, turns: &[BehaviorKvRecord]) -> bool {
        if self.is_empty() {
            return false;
        }
        self.sids.contains(&sid)
            || turns
                .iter()
                .any(|r| self.ips.contains(&(r.ip_h & BEHAVIOR_IP_HASH_MASK)))
    }

    fn insert_sid(&mut self, raw: &str) -> Result<(), TrainError> {
        let trimmed = raw.trim().strip_prefix("sid=").unwrap_or(raw.trim());
        let val = u64::from_str_radix(trimmed, 16)
            .map_err(|_| TrainError::InvalidArg(format!("invalid hex sid `{raw}`")))?;
        self.sids.insert(val);
        Ok(())
    }

    fn insert_ip(&mut self, raw: &str) -> Result<(), TrainError> {
        let trimmed = raw.trim().strip_prefix("ip=").unwrap_or(raw.trim());
        let val = u64::from_str_radix(trimmed, 16)
            .map_err(|_| TrainError::InvalidArg(format!("invalid hex ip hash `{raw}`")))?;
        if val > BEHAVIOR_IP_HASH_MASK {
            return Err(TrainError::InvalidArg(format!(
                "ip hash `{raw}` exceeds 48-bit mask"
            )));
        }
        self.ips.insert(val);
        Ok(())
    }
}
