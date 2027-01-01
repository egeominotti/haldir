//! Action|Reaction + normalized behavioral embedding JSONL/JSONL.GZ dataset exporter.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES};
use haldir_sentinel_proto::behavior_kv::{BEHAVIOR_IP_HASH_MASK, BehaviorKvRecord, BehaviorReaction};
use haldir_sentinel_proto::features::Q8_ONE;
use serde_json::{Value, json};

use crate::error::TrainError;

enum Sink {
    Plain(BufWriter<File>),
    Gzip(GzEncoder<BufWriter<File>>),
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(buf),
            Self::Gzip(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Gzip(w) => w.flush(),
        }
    }
}

/// Atomic streaming exporter writing closed-loop Action|Reaction + embedding JSONL records.
pub(crate) struct EmbeddingWriter {
    tmp_path: PathBuf,
    final_path: PathBuf,
    sink: Sink,
}

impl EmbeddingWriter {
    pub(crate) fn create(path: &Path) -> Result<Self, TrainError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        let file = BufWriter::new(File::create(&tmp_path)?);
        let gzip = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
        let sink = if gzip {
            Sink::Gzip(GzEncoder::new(file, Compression::fast()))
        } else {
            Sink::Plain(file)
        };
        Ok(Self {
            tmp_path,
            final_path: path.to_path_buf(),
            sink,
        })
    }

    pub(crate) fn write_turn(
        &mut self,
        curr: &BehaviorKvRecord,
        next: Option<&BehaviorKvRecord>,
        step_q8: &[i16; EVENT_FEATURES],
        window_summary: &[f32; SUMMARY_FEATURES],
        session_label: &str,
    ) -> Result<(), TrainError> {
        let scale = f32::from(Q8_ONE);
        let step_emb: Vec<f32> = step_q8.iter().map(|&v| f32::from(v) / scale).collect();
        let win_emb: Vec<f32> = window_summary
            .iter()
            .map(|&v| if v.is_finite() { v } else { 0.0 })
            .collect();
        let ja4 = curr.ja4.as_ref().and_then(|b| std::str::from_utf8(b).ok());
        let next_obj = next.map(|n| {
            json!({
                "dt_ms": n.ts_ms.saturating_sub(curr.ts_ms),
                "surface": n.surface.as_str(),
                "method": n.method,
                "path_changed": n.path_hash != curr.path_hash,
                "ua_changed": n.ua_hash != curr.ua_hash,
                "submission": n.submission.as_str(),
                "next_rx": n.reaction.as_str(),
                "next_reason": n.reason,
            })
        });
        let row: Value = json!({
            "ts_ms": curr.ts_ms,
            "sid": format!("{:016x}", curr.sid),
            "ip_h": format!("{:012x}", curr.ip_h & BEHAVIOR_IP_HASH_MASK),
            "seq": curr.seq,
            "dt_ms": curr.dt_ms,
            "prev_rx": curr.prev_rx.map_or("none", BehaviorReaction::as_str),
            "session_label": session_label,
            "action": {
                "surface": curr.surface.as_str(),
                "method": curr.method,
                "path_hash": format!("{:08x}", curr.path_hash),
                "ua_hash": format!("{:08x}", curr.ua_hash),
                "ja4": ja4,
                "submission": curr.submission.as_str(),
                "flags": curr.flags,
            },
            "reaction": {
                "decision": curr.reaction.as_str(),
                "reason": curr.reason,
                "bait_injected": curr.bait_injected,
                "sink_stage": curr.sink_stage,
                "status_code": curr.status_code,
                "shadow_mode": curr.shadow_mode,
                "sentinel_conf": curr.sentinel_conf_q16.map(|v| f32::from(v) / 65_535.0),
                "sentinel_anom": curr.sentinel_anom_q16.map(|v| (v as f64) / 65_536.0),
            },
            "next_actor_reaction": next_obj,
            "step_embedding_32": step_emb,
            "window_embedding_16": win_emb,
        });
        serde_json::to_writer(&mut self.sink, &row)
            .map_err(|e| TrainError::DatasetFormat(e.to_string()))?;
        self.sink.write_all(b"\n")?;
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), TrainError> {
        let mut inner = match self.sink {
            Sink::Plain(w) => w,
            Sink::Gzip(enc) => enc.finish()?,
        };
        inner.flush()?;
        inner.get_ref().sync_all()?;
        fs::rename(&self.tmp_path, &self.final_path)?;
        Ok(())
    }
}
