//! Pure Sans-IO tamper-evident BLAKE3 hash-chained audit decision ledger.
//!
//! Chains every [`AuditRecord`] with a domain-separated BLAKE3 digest so exported forensic
//! bundles can be replayed and verified offline against insertion, deletion, reordering,
//! or single-byte modification.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::enforcement::AuditRecord;

const LEDGER_EVENT_DOMAIN: &[u8] = b"haldir-audit-event-v1\0";
const LEDGER_CHAIN_DOMAIN: &[u8] = b"haldir-audit-chain-v1\0";

/// Hex-encoded 32-byte all-zero genesis anchor for an audit chain.
pub const LEDGER_GENESIS_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// One immutable hash-chained entry corresponding to a single [`AuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub event_hash: String,
    pub chain_hash: String,
}

/// Complete replayable BLAKE3 hash-chained audit ledger proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedger {
    pub version: u8,
    pub event_count: usize,
    pub genesis_hash: String,
    pub chain_tip_hash: String,
    pub entries: Vec<LedgerEntry>,
}

/// Verification failures returned by [`verify_audit_ledger`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LedgerVerifyError {
    #[error("unsupported ledger version {0}")]
    UnsupportedVersion(u8),
    #[error("ledger genesis hash mismatch")]
    GenesisMismatch,
    #[error("ledger event count mismatch: events={events}, ledger={ledger}")]
    CountMismatch { events: usize, ledger: usize },
    #[error("ledger prev_hash broken at seq {seq}")]
    ChainBroken { seq: u64 },
    #[error("ledger event_hash mismatch at seq {seq}")]
    EventHashMismatch { seq: u64 },
    #[error("ledger chain_hash mismatch at seq {seq}")]
    ChainHashMismatch { seq: u64 },
    #[error("ledger chain_tip_hash mismatch")]
    TipMismatch,
}

/// Builds a deterministic BLAKE3 hash-chained [`AuditLedger`] over `records`.
pub fn build_audit_ledger(records: &[AuditRecord]) -> AuditLedger {
    let mut prev = [0u8; 32];
    let mut entries = Vec::with_capacity(records.len());
    for (idx, ev) in records.iter().enumerate() {
        let seq = idx as u64;
        let ev_hash = hash_audit_event(ev);
        let chain = hash_chain_link(seq, &prev, &ev_hash);
        entries.push(LedgerEntry {
            seq,
            prev_hash: encode_hex_32(&prev),
            event_hash: encode_hex_32(&ev_hash),
            chain_hash: encode_hex_32(&chain),
        });
        prev = chain;
    }
    AuditLedger {
        version: 1,
        event_count: records.len(),
        genesis_hash: LEDGER_GENESIS_HEX.to_owned(),
        chain_tip_hash: encode_hex_32(&prev),
        entries,
    }
}

/// Replays and verifies every link of `ledger` against `records`, failing closed on any tamper.
pub fn verify_audit_ledger(
    records: &[AuditRecord],
    ledger: &AuditLedger,
) -> Result<(), LedgerVerifyError> {
    if ledger.version != 1 {
        return Err(LedgerVerifyError::UnsupportedVersion(ledger.version));
    }
    if ledger.genesis_hash != LEDGER_GENESIS_HEX {
        return Err(LedgerVerifyError::GenesisMismatch);
    }
    if ledger.event_count != records.len() || ledger.entries.len() != records.len() {
        return Err(LedgerVerifyError::CountMismatch {
            events: records.len(),
            ledger: ledger.entries.len(),
        });
    }
    let mut expected_prev = [0u8; 32];
    for (idx, (ev, entry)) in records.iter().zip(&ledger.entries).enumerate() {
        let seq = idx as u64;
        if entry.seq != seq || entry.prev_hash != encode_hex_32(&expected_prev) {
            return Err(LedgerVerifyError::ChainBroken { seq });
        }
        let ev_hash = hash_audit_event(ev);
        if entry.event_hash != encode_hex_32(&ev_hash) {
            return Err(LedgerVerifyError::EventHashMismatch { seq });
        }
        let chain = hash_chain_link(seq, &expected_prev, &ev_hash);
        if entry.chain_hash != encode_hex_32(&chain) {
            return Err(LedgerVerifyError::ChainHashMismatch { seq });
        }
        expected_prev = chain;
    }
    if ledger.chain_tip_hash != encode_hex_32(&expected_prev) {
        return Err(LedgerVerifyError::TipMismatch);
    }
    Ok(())
}

fn hash_audit_event(ev: &AuditRecord) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(LEDGER_EVENT_DOMAIN);
    if let Ok(bytes) = serde_json::to_vec(ev) {
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    *h.finalize().as_bytes()
}

fn hash_chain_link(seq: u64, prev: &[u8; 32], event_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(LEDGER_CHAIN_DOMAIN);
    h.update(&seq.to_le_bytes());
    h.update(prev);
    h.update(event_hash);
    *h.finalize().as_bytes()
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
