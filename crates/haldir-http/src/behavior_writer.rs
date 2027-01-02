//! Symlink-safe `0600` rotating compressed KV writer (`flate2` multi-member `.kv.gz` or `.kv`).

use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;

use flate2::Compression;
use flate2::write::GzEncoder;
use haldir_core::{
    BehaviorKvRecord, BehaviorSessionTracker, derive_behavior_ip_hash, derive_behavior_sid,
    encode_behavior_kv_into,
};
use tracing::warn;

use crate::behavior_log::BehaviorRawEvent;
use crate::behavior_open::{FileIdentity, backup_path, open_regular_file, rename_if_regular};

const MAX_FLUSH_RAW_BYTES: usize = 32 * 1024;
const MIN_FLUSH_RAW_BYTES: usize = 1_024;
const MAX_FLUSH_EVENTS: usize = 512;

/// Single-threaded rotating compressed behavioral KV writer owned by the `haldir-bkv` thread.
pub(crate) struct BehaviorLogWriter {
    path: PathBuf,
    file: File,
    file_id: Option<FileIdentity>,
    gzip: bool,
    current_bytes: u64,
    max_bytes: u64,
    max_backups: usize,
    batch_raw_limit: usize,
    node_secret: [u8; 32],
    tracker: BehaviorSessionTracker,
    pending: Vec<u8>,
    pending_count: usize,
    line_buf: String,
    warned_io: bool,
}

pub(crate) fn open_initial_behavior_writer(
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    node_secret: [u8; 32],
) -> io::Result<BehaviorLogWriter> {
    if max_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "behavior_kv_max_bytes must be > 0",
        ));
    }
    let opened = open_regular_file(&path, false)?;
    let gzip = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
    let batch_raw_limit =
        usize::try_from(max_bytes).unwrap_or(MAX_FLUSH_RAW_BYTES).clamp(MIN_FLUSH_RAW_BYTES, MAX_FLUSH_RAW_BYTES);
    Ok(BehaviorLogWriter {
        path,
        file: opened.file,
        file_id: opened.id,
        gzip,
        current_bytes: opened.len,
        max_bytes,
        max_backups,
        batch_raw_limit,
        node_secret,
        tracker: BehaviorSessionTracker::default(),
        pending: Vec::with_capacity(batch_raw_limit),
        pending_count: 0,
        line_buf: String::with_capacity(256),
        warned_io: false,
    })
}

impl BehaviorLogWriter {
    pub(crate) fn has_pending(&self) -> bool {
        self.pending_count > 0
    }

    pub(crate) fn batch_full(&self) -> bool {
        self.pending.len() >= self.batch_raw_limit || self.pending_count >= MAX_FLUSH_EVENTS
    }

    pub(crate) fn push_event(&mut self, ev: BehaviorRawEvent) {
        let sid = derive_behavior_sid(&self.node_secret, &ev.actor_ip, &ev.session_fp);
        let ip_h = derive_behavior_ip_hash(&self.node_secret, &ev.actor_ip);
        let (seq, dt_ms, prev_rx) = self.tracker.advance(sid, ev.ts_ms, ev.reaction);
        let rec = BehaviorKvRecord {
            ts_ms: ev.ts_ms,
            sid,
            ip_h,
            seq,
            dt_ms,
            prev_rx,
            surface: ev.surface,
            method: ev.method.to_owned(),
            path_hash: ev.path_hash,
            ua_hash: ev.ua_hash,
            static_features: ev.static_features,
            flags: ev.flags,
            ja4: ev.ja4,
            submission: ev.submission,
            reaction: ev.reaction,
            reason: ev.reason.into_owned(),
            bait_injected: ev.bait_injected,
            sink_stage: ev.sink_stage.map(str::to_owned),
            status_code: ev.status_code,
            shadow_mode: ev.shadow_mode,
            sentinel_conf_q16: ev.sentinel_conf_q16,
            sentinel_anom_q16: ev.sentinel_anom_q16,
        };
        self.line_buf.clear();
        encode_behavior_kv_into(&rec, &mut self.line_buf);
        self.line_buf.push('\n');
        self.pending.extend_from_slice(self.line_buf.as_bytes());
        self.pending_count = self.pending_count.saturating_add(1);
        metrics::counter!(
            "haldir_behavior_kv_events_total",
            "reaction" => ev.reaction.as_str()
        )
        .increment(1);
    }

    /// Compresses (when `.gz`) and appends the buffered batch as an atomic chunk, rotating first
    /// when adding it would exceed `max_bytes`.
    pub(crate) fn flush_pending(&mut self) {
        if self.pending.is_empty() {
            self.pending_count = 0;
            return;
        }
        let payload = if self.gzip {
            match compress_gzip_member(&self.pending) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.warn_once(&err);
                    self.pending.clear();
                    self.pending_count = 0;
                    return;
                }
            }
        } else {
            std::mem::take(&mut self.pending)
        };
        self.pending.clear();
        self.pending_count = 0;

        if let Err(err) = self.write_chunk(&payload) {
            self.warn_once(&err);
        } else {
            self.warned_io = false;
        }
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        if self.current_bytes > 0 && self.current_bytes.saturating_add(chunk.len() as u64) > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(chunk)?;
        self.file.flush()?;
        self.current_bytes = self.current_bytes.saturating_add(chunk.len() as u64);
        metrics::counter!("haldir_behavior_kv_bytes_written_total").increment(chunk.len() as u64);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.max_backups == 0 {
            self.file.set_len(0)?;
            self.current_bytes = 0;
            metrics::counter!("haldir_behavior_kv_rotations_total").increment(1);
            return Ok(());
        }
        for dst_idx in (2..=self.max_backups).rev() {
            let src = backup_path(&self.path, dst_idx.saturating_sub(1));
            let dst = backup_path(&self.path, dst_idx);
            let _ = rename_if_regular(&src, &dst)?;
        }
        let _ = rename_if_regular(&self.path, &backup_path(&self.path, 1))?;
        let opened = open_regular_file(&self.path, true)?;
        self.file = opened.file;
        self.file_id = opened.id;
        self.current_bytes = opened.len;
        metrics::counter!("haldir_behavior_kv_rotations_total").increment(1);
        Ok(())
    }

    fn warn_once(&mut self, err: &io::Error) {
        if !std::mem::replace(&mut self.warned_io, true) {
            warn!(path = %self.path.display(), error = %err, "behavior KV log write failed; dropping batch");
        }
    }
}

fn compress_gzip_member(raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 4 + 64), Compression::default());
    enc.write_all(raw)?;
    enc.finish()
}
