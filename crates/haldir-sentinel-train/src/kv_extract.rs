//! Closed-loop streaming extractor turning Haldir `.kv`/`.kv.gz` behavioral logs into
//! `.hds` Sentinel training windows and Action|Reaction embedding datasets.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;

use flate2::read::MultiGzDecoder;
use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::behavior_kv::{
    BehaviorKvRecord, BehaviorReaction, BehaviorSurface, parse_behavior_kv_line,
};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::SentinelClass;

use crate::caddy_parse::classify_attack_window;
use crate::dataset::{DatasetSample, write_hds};
use crate::error::TrainError;
use crate::kv_export::EmbeddingWriter;
use crate::kv_overrides::HardBenignOverrides;

const MAX_ACTIVE_SESSIONS: usize = 65_536;
const MAX_TURNS_PER_SESSION: usize = 256;
const FULL_WINDOW_EMIT_STRIDE: u64 = 16;

/// Output and filtering options for [`extract_behavior_kv`].
#[derive(Debug, Clone, Default)]
pub struct KvExtractOptions {
    pub min_events: usize,
    pub max_windows: Option<usize>,
    pub out_benign: Option<PathBuf>,
    pub out_attacks: Option<PathBuf>,
    pub out_embeddings: Option<PathBuf>,
    pub hard_benign: HardBenignOverrides,
}

/// Extraction counters returned by [`extract_behavior_kv`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KvExtractStats {
    pub lines_read: usize,
    pub parse_errors: usize,
    pub sessions_seen: usize,
    pub benign_windows: usize,
    pub hard_benign_windows: usize,
    pub attack_windows: usize,
    pub embedding_rows: usize,
}

#[derive(Default)]
struct SessionTraj {
    turns: Vec<BehaviorKvRecord>,
    last_touch: u64,
}

struct ExtractAcc {
    opts: KvExtractOptions,
    benign: Vec<DatasetSample>,
    attacks: Vec<DatasetSample>,
    emb_writer: Option<EmbeddingWriter>,
    stats: KvExtractStats,
}

impl ExtractAcc {
    fn flush_session(&mut self, sid: u64, turns: &[BehaviorKvRecord]) -> Result<(), TrainError> {
        if turns.is_empty() {
            return Ok(());
        }
        self.stats.sessions_seen += 1;
        let mut full_ring = RingWindow::new();
        for rec in turns {
            if rec.surface != BehaviorSurface::Sentinel {
                full_ring.push(&rec.to_sentinel_event_frame());
            }
        }
        let is_hard_benign = self.opts.hard_benign.matches(sid, turns);
        let attack_class = if is_hard_benign { None } else { infer_attack_class(turns, &full_ring) };
        let clean_benign = is_hard_benign || (attack_class.is_none() && is_strictly_benign_session(turns));
        let label_str = if is_hard_benign {
            "hard_benign".to_owned()
        } else {
            match attack_class {
                Some(cls) => format!("attack:{}", cls.as_str()),
                None if clean_benign => "benign".to_owned(),
                None => "ambiguous".to_owned(),
            }
        };

        let mut ring = RingWindow::new();
        let mut seq_buf = [[0i16; EVENT_FEATURES]; WINDOW_LEN];
        let mut sum_buf = [0.0f32; SUMMARY_FEATURES];
        let mut last_emitted = 0u64;

        for (idx, rec) in turns.iter().enumerate() {
            if rec.surface != BehaviorSurface::Sentinel {
                ring.push(&rec.to_sentinel_event_frame());
            }
            let win_len = ring.materialize_into(&mut seq_buf, &mut sum_buf);
            if let Some(writer) = self.emb_writer.as_mut() {
                let row_idx = win_len.saturating_sub(1);
                let step_i16 = if win_len > 0 { seq_buf[row_idx] } else { [0i16; EVENT_FEATURES] };
                writer.write_turn(rec, turns.get(idx + 1), &step_i16, &sum_buf, &label_str)?;
                self.stats.embedding_rows += 1;
            }
            let total = ring.total_events();
            if total >= WINDOW_LEN as u64 && (total - last_emitted) >= FULL_WINDOW_EMIT_STRIDE {
                self.maybe_push_window(sid, &seq_buf, &sum_buf, win_len, attack_class, clean_benign, is_hard_benign);
                last_emitted = total;
            }
        }
        if ring.total_events() > last_emitted && ring.len() >= self.opts.min_events {
            let win_len = ring.materialize_into(&mut seq_buf, &mut sum_buf);
            self.maybe_push_window(sid, &seq_buf, &sum_buf, win_len, attack_class, clean_benign, is_hard_benign);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_push_window(
        &mut self, sid: u64, seq_buf: &[[i16; EVENT_FEATURES]; WINDOW_LEN],
        sum_buf: &[f32; SUMMARY_FEATURES], win_len: usize, attack_class: Option<SentinelClass>,
        clean_benign: bool, is_hard_benign: bool,
    ) {
        if win_len < self.opts.min_events || sum_buf.iter().any(|v| !v.is_finite()) { return; }
        let make = |label| DatasetSample { session_group_hash: sid, label, len: win_len as u8, events: *seq_buf, summary: *sum_buf };
        if let Some(cls) = attack_class {
            if self.opts.out_attacks.is_some() && self.opts.max_windows.is_none_or(|cap| self.attacks.len() < cap) {
                self.attacks.push(make(cls));
            }
        } else if clean_benign && self.opts.out_benign.is_some() && self.opts.max_windows.is_none_or(|cap| self.benign.len() < cap) {
            self.benign.push(make(SentinelClass::Benign));
            if is_hard_benign { self.stats.hard_benign_windows += 1; }
        }
    }
}

/// Streams plain `.kv`, `.kv.gz`, or `-` (stdin) behavioral logs into `.hds` datasets and/or
/// Action|Reaction embedding JSONL files. Give rotated logs oldest first.
pub fn extract_behavior_kv(
    inputs: &[String],
    opts: KvExtractOptions,
) -> Result<KvExtractStats, TrainError> {
    if inputs.is_empty() {
        return Err(TrainError::InvalidArg("at least one --log input is required".to_owned()));
    }
    if opts.out_benign.is_none() && opts.out_attacks.is_none() && opts.out_embeddings.is_none() {
        return Err(TrainError::InvalidArg(
            "at least one of --out-benign, --out-attacks, or --out-embeddings is required".to_owned(),
        ));
    }
    let opts = KvExtractOptions {
        min_events: opts.min_events.clamp(4, WINDOW_LEN),
        ..opts
    };
    let emb_writer = match opts.out_embeddings.as_deref() {
        Some(path) => Some(EmbeddingWriter::create(path)?),
        None => None,
    };
    let mut acc = ExtractAcc {
        opts,
        benign: Vec::new(),
        attacks: Vec::new(),
        emb_writer,
        stats: KvExtractStats::default(),
    };
    let mut sessions: HashMap<u64, SessionTraj> = HashMap::new();
    let mut lru: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut touch: u64 = 0;

    for src in inputs {
        if src == "-" {
            let stdin = io::stdin();
            stream_kv_reader(stdin.lock(), &mut sessions, &mut lru, &mut touch, &mut acc)?;
        } else {
            let mut reader = BufReader::new(File::open(src)?);
            if reader.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
                let dec = MultiGzDecoder::new(reader);
                stream_kv_reader(BufReader::new(dec), &mut sessions, &mut lru, &mut touch, &mut acc)?;
            } else {
                stream_kv_reader(reader, &mut sessions, &mut lru, &mut touch, &mut acc)?;
            }
        }
    }

    for (_, sid) in lru {
        if let Some(traj) = sessions.remove(&sid) {
            acc.flush_session(sid, &traj.turns)?;
        }
    }

    if let Some(path) = acc.opts.out_benign.as_deref() {
        write_hds(path, &acc.benign)?;
    }
    if let Some(path) = acc.opts.out_attacks.as_deref() {
        write_hds(path, &acc.attacks)?;
    }
    if let Some(writer) = acc.emb_writer {
        writer.finish()?;
    }
    acc.stats.benign_windows = acc.benign.len();
    acc.stats.attack_windows = acc.attacks.len();
    Ok(acc.stats)
}

fn stream_kv_reader<R: BufRead>(
    mut reader: R,
    sessions: &mut HashMap<u64, SessionTraj>,
    lru: &mut BTreeSet<(u64, u64)>,
    touch: &mut u64,
    acc: &mut ExtractAcc,
) -> Result<(), TrainError> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            acc.stats.lines_read += 1;
            acc.stats.parse_errors += 1;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        acc.stats.lines_read += 1;
        let Ok(rec) = parse_behavior_kv_line(trimmed) else {
            acc.stats.parse_errors += 1;
            continue;
        };
        let sid = rec.sid;
        if !sessions.contains_key(&sid)
            && sessions.len() >= MAX_ACTIVE_SESSIONS
            && let Some((_, ev_sid)) = lru.pop_first()
            && let Some(evicted) = sessions.remove(&ev_sid)
        {
            acc.flush_session(ev_sid, &evicted.turns)?;
        }
        let entry = sessions.entry(sid).or_default();
        if entry.turns.len() >= MAX_TURNS_PER_SESSION {
            let drained = std::mem::take(&mut entry.turns);
            acc.flush_session(sid, &drained)?;
        }
        lru.remove(&(entry.last_touch, sid));
        *touch = touch.saturating_add(1);
        entry.last_touch = *touch;
        lru.insert((*touch, sid));
        entry.turns.push(rec);
    }
    Ok(())
}

fn infer_attack_class(turns: &[BehaviorKvRecord], ring: &RingWindow) -> Option<SentinelClass> {
    let mut confirmed = false;
    let mut best: Option<SentinelClass> = None;
    for rec in turns {
        let is_high_conf_waf_detect = rec.reaction == BehaviorReaction::WafDetect
            && rec.reason != "waf:adaptive_rate_limit";
        if !rec.reaction.is_confirmed_attack() && !is_high_conf_waf_detect {
            continue;
        }
        confirmed = true;
        let r = rec.reason.as_str();
        if r.contains("semantic_canary") || r.starts_with("sink:") || r.contains("stealth_ai_agent") {
            return Some(SentinelClass::StealthAiAgent);
        }
        if r.contains("script_probe_flood")
            || r.contains("not_found_probe_flood")
            || r.contains("wp_users_decoy")
            || r.contains("evasive_scraper")
        {
            best = Some(SentinelClass::EvasiveScraper);
        } else if best.is_none()
            && (r.contains("webshell")
                || r.contains("secret_file_probe")
                || r.contains("login_brute_force")
                || r.contains("syntactic_")
                || r.contains("hard_canary")
                || r.contains("log4shell")
                || r.contains("slow_attack"))
        {
            best = Some(SentinelClass::SlowAttack);
        }
    }
    if !confirmed {
        return None;
    }
    Some(best.unwrap_or_else(|| classify_attack_window(ring)))
}

fn is_strictly_benign_session(turns: &[BehaviorKvRecord]) -> bool {
    turns.iter().all(|rec| rec.reaction.is_benign_allow())
}
