//! Streaming zero-PII Caddy JSON log extractor (plain `.log`/`.jsonl`, `.gz`, or `-` stdin).

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use haldir_sentinel_proto::arch::WINDOW_LEN;
use haldir_sentinel_proto::features::{
    RawRequestView, apply_response_status_flags, extract_static_features,
};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{SentinelClass, SentinelEventFrame};
use serde_json::Value;

use crate::caddy_parse::{
    classify_attack_window, collect_headers, hash_session, is_confirmed_attack_event,
    is_filtered_benign_event, parse_ts_ms, should_filter_decision_or_status, strip_port,
};
use crate::dataset::{DatasetSample, write_hds};
use crate::error::TrainError;

const MAX_ACTIVE_SESSIONS: usize = 65_536;
const FULL_WINDOW_EMIT_STRIDE: u64 = 16;

/// Extraction target mode for [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExtractMode {
    #[default]
    Benign,
    Attack,
}

/// Configuration for [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy)]
pub struct ExtractOptions {
    pub min_events: usize,
    pub max_windows: Option<usize>,
    pub mode: ExtractMode,
}

/// Summary counters returned by [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub lines_read: usize,
    pub parse_errors: usize,
    pub events_kept: usize,
    pub events_filtered: usize,
    pub windows_emitted: usize,
}

struct SessionBuf {
    ring: RingWindow,
    last_ts_ms: u64,
    last_emitted_total: u64,
}

impl SessionBuf {
    const fn new(ts_ms: u64) -> Self {
        Self {
            ring: RingWindow::new(),
            last_ts_ms: ts_ms,
            last_emitted_total: 0,
        }
    }
}

fn emit_sample(
    group_hash: u64,
    ring: &RingWindow,
    min_events: usize,
    mode: ExtractMode,
) -> Option<DatasetSample> {
    if ring.len() < min_events {
        return None;
    }
    let (events, summary, len) = ring.materialize();
    if len < min_events || summary.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let label = match mode {
        ExtractMode::Benign => SentinelClass::Benign,
        ExtractMode::Attack => classify_attack_window(ring),
    };
    Some(DatasetSample {
        session_group_hash: group_hash,
        label,
        len: len as u8,
        events,
        summary,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_line(
    line: &str,
    salt: &[u8; 32],
    opts: ExtractOptions,
    sessions: &mut HashMap<u64, SessionBuf>,
    lru: &mut BTreeSet<(u64, u64)>,
    out: &mut Vec<DatasetSample>,
    stats: &mut ExtractStats,
) {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
        stats.parse_errors += 1;
        return;
    };
    if opts.mode == ExtractMode::Benign && should_filter_decision_or_status(&obj) {
        stats.events_filtered += 1;
        return;
    }
    let status = obj
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(200);
    let Some(ts_ms) = obj.get("ts").and_then(parse_ts_ms) else {
        stats.parse_errors += 1;
        return;
    };
    let Some(Value::Object(req)) = obj.get("request") else {
        stats.parse_errors += 1;
        return;
    };
    let raw_ip = req
        .get("client_ip")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| req.get("remote_ip").and_then(Value::as_str))
        .unwrap_or("");
    let ip = strip_port(raw_ip);
    if ip.is_empty() {
        stats.events_filtered += 1;
        return;
    }
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");
    let uri = req.get("uri").and_then(Value::as_str).unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };
    let host = req.get("host").and_then(Value::as_str);
    let hdr_pairs = req
        .get("headers")
        .and_then(Value::as_object)
        .map(collect_headers)
        .unwrap_or_default();
    let hdr_refs: Vec<(&str, &str)> = hdr_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let ua = hdr_refs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.trim())
        .unwrap_or("");

    let extracted = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host,
        allowed_origin: host,
        headers: &hdr_refs,
    });
    let keep = match opts.mode {
        ExtractMode::Benign => !is_filtered_benign_event(&extracted.static_features, extracted.canonical_flags),
        ExtractMode::Attack => is_confirmed_attack_event(&obj, status, &extracted.static_features, extracted.canonical_flags),
    };
    if !keep {
        stats.events_filtered += 1;
        return;
    }

    let group_hash = hash_session(salt, ip, ua);
    if !sessions.contains_key(&group_hash)
        && sessions.len() >= MAX_ACTIVE_SESSIONS
        && let Some(&(ev_ts, ev_hash)) = lru.iter().next()
    {
        lru.remove(&(ev_ts, ev_hash));
        if let Some(evicted) = sessions.remove(&ev_hash)
            && evicted.ring.total_events() > evicted.last_emitted_total
            && opts.max_windows.is_none_or(|cap| out.len() < cap)
            && let Some(sample) = emit_sample(ev_hash, &evicted.ring, opts.min_events, opts.mode)
        {
            out.push(sample);
        }
    }

    let entry = sessions
        .entry(group_hash)
        .or_insert_with(|| SessionBuf::new(ts_ms));
    lru.remove(&(entry.last_ts_ms, group_hash));
    entry.last_ts_ms = ts_ms;
    lru.insert((ts_ms, group_hash));

    let mut frame = SentinelEventFrame {
        ts_ms,
        actor_ip: [0u8; 16],
        session_fp: [0u8; 16],
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
    };
    apply_response_status_flags(&mut frame, status);
    entry.ring.push(&frame);
    stats.events_kept += 1;

    let total = entry.ring.total_events();
    if total >= WINDOW_LEN as u64
        && (total - entry.last_emitted_total) >= FULL_WINDOW_EMIT_STRIDE
        && opts.max_windows.is_none_or(|cap| out.len() < cap)
        && let Some(sample) = emit_sample(group_hash, &entry.ring, opts.min_events, opts.mode)
    {
        entry.last_emitted_total = total;
        out.push(sample);
    }
}

fn stream_reader<R: BufRead>(
    mut reader: R,
    salt: &[u8; 32],
    opts: ExtractOptions,
    sessions: &mut HashMap<u64, SessionBuf>,
    lru: &mut BTreeSet<(u64, u64)>,
    out: &mut Vec<DatasetSample>,
    stats: &mut ExtractStats,
) -> Result<(), TrainError> {
    let mut line = String::new();
    while opts.max_windows.is_none_or(|cap| out.len() < cap) {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_read += 1;
        process_line(trimmed, salt, opts, sessions, lru, out, stats);
    }
    Ok(())
}

/// Streams plain, `.gz`, or `-` (stdin) Caddy JSON logs into a zero-PII `HDS1` dataset.
pub fn extract_caddy_logs(
    inputs: &[String],
    out_path: &Path,
    opts: ExtractOptions,
) -> Result<ExtractStats, TrainError> {
    if inputs.is_empty() {
        return Err(TrainError::InvalidArg("at least one --log input is required".to_owned()));
    }
    let opts = ExtractOptions {
        min_events: opts.min_events.clamp(4, WINDOW_LEN),
        ..opts
    };
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| TrainError::Rng(e.to_string()))?;

    let mut sessions: HashMap<u64, SessionBuf> = HashMap::new();
    let mut lru: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut samples: Vec<DatasetSample> = Vec::new();
    let mut stats = ExtractStats::default();

    for src in inputs {
        if src == "-" {
            let stdin = io::stdin();
            stream_reader(stdin.lock(), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        } else if src.ends_with(".gz") {
            let file = File::open(src)?;
            let dec = MultiGzDecoder::new(BufReader::new(file));
            stream_reader(BufReader::new(dec), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        } else {
            let file = File::open(src)?;
            stream_reader(BufReader::new(file), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        }
    }

    for (_, group_hash) in lru {
        if opts.max_windows.is_some_and(|cap| samples.len() >= cap) {
            break;
        }
        if let Some(buf) = sessions.remove(&group_hash)
            && buf.ring.total_events() > buf.last_emitted_total
            && let Some(sample) = emit_sample(group_hash, &buf.ring, opts.min_events, opts.mode)
        {
            samples.push(sample);
        }
    }

    stats.windows_emitted = samples.len();
    write_hds(out_path, &samples)?;
    Ok(stats)
}
