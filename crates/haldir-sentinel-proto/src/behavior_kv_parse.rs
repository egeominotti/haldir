//! Panic-free parser for compact Action|Reaction behavioral KV lines.

use std::fmt;

use crate::arch::STATIC_FEATURES;
use crate::behavior_kv::{
    BEHAVIOR_IP_HASH_MASK, BEHAVIOR_KV_VERSION, BehaviorKvRecord, BehaviorReaction,
    BehaviorSurface, MAX_BEHAVIOR_KV_LINE_BYTES, MAX_BEHAVIOR_METHOD_LEN, MAX_BEHAVIOR_REASON_LEN,
    MAX_BEHAVIOR_SINK_LEN, SinkSubmissionKind,
};

/// Errors produced when parsing a behavioral KV line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehaviorKvError {
    EmptyLine,
    LineTooLong,
    UnsupportedVersion,
    MalformedPair,
    MissingField(&'static str),
    InvalidValue(&'static str),
}

impl fmt::Display for BehaviorKvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLine => f.write_str("empty behavior kv line"),
            Self::LineTooLong => f.write_str("behavior kv line exceeds max byte length"),
            Self::UnsupportedVersion => f.write_str("unsupported behavior kv version"),
            Self::MalformedPair => f.write_str("malformed key=value pair"),
            Self::MissingField(k) => write!(f, "missing required behavior kv field `{k}`"),
            Self::InvalidValue(k) => write!(f, "invalid value for behavior kv field `{k}`"),
        }
    }
}

impl std::error::Error for BehaviorKvError {}

/// Parses one compact `k=v` behavioral line with zero panics; unknown future keys are skipped.
pub fn parse_behavior_kv_line(raw: &str) -> Result<BehaviorKvRecord, BehaviorKvError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BehaviorKvError::EmptyLine);
    }
    if trimmed.len() > MAX_BEHAVIOR_KV_LINE_BYTES {
        return Err(BehaviorKvError::LineTooLong);
    }

    let mut version: Option<u8> = None;
    let mut ts_ms: Option<u64> = None;
    let mut sid: Option<u64> = None;
    let mut ip_h: Option<u64> = None;
    let mut seq: Option<u32> = None;
    let mut dt_ms: Option<u64> = None;
    let mut prev_rx: Option<Option<BehaviorReaction>> = None;
    let mut surface: Option<BehaviorSurface> = None;
    let mut method: Option<String> = None;
    let mut path_hash: Option<u32> = None;
    let mut ua_hash: Option<u32> = None;
    let mut static_features: Option<[i16; STATIC_FEATURES]> = None;
    let mut flags: Option<u32> = None;
    let mut ja4: Option<[u8; 36]> = None;
    let mut submission = SinkSubmissionKind::None;
    let mut reaction: Option<BehaviorReaction> = None;
    let mut reason: Option<String> = None;
    let mut bait_injected: Option<bool> = None;
    let mut sink_stage: Option<String> = None;
    let mut status_code: Option<u16> = None;
    let mut shadow_mode: Option<bool> = None;
    let mut sentinel_conf_q16: Option<u16> = None;
    let mut sentinel_anom_q16: Option<u32> = None;

    for token in trimmed.split_ascii_whitespace() {
        let Some((k, v)) = token.split_once('=') else {
            return Err(BehaviorKvError::MalformedPair);
        };
        if k.is_empty() || v.is_empty() {
            return Err(BehaviorKvError::MalformedPair);
        }
        match k {
            "v" => {
                let parsed = v.parse::<u8>().map_err(|_| BehaviorKvError::InvalidValue("v"))?;
                if parsed != BEHAVIOR_KV_VERSION {
                    return Err(BehaviorKvError::UnsupportedVersion);
                }
                version = Some(parsed);
            }
            "ts" => ts_ms = Some(v.parse::<u64>().map_err(|_| BehaviorKvError::InvalidValue("ts"))?),
            "sid" => sid = Some(u64::from_str_radix(v, 16).map_err(|_| BehaviorKvError::InvalidValue("sid"))?),
            "ip" => {
                let raw_ip = u64::from_str_radix(v, 16).map_err(|_| BehaviorKvError::InvalidValue("ip"))?;
                if raw_ip > BEHAVIOR_IP_HASH_MASK {
                    return Err(BehaviorKvError::InvalidValue("ip"));
                }
                ip_h = Some(raw_ip);
            }
            "seq" => seq = Some(v.parse::<u32>().map_err(|_| BehaviorKvError::InvalidValue("seq"))?),
            "dt" => dt_ms = Some(v.parse::<u64>().map_err(|_| BehaviorKvError::InvalidValue("dt"))?),
            "prx" => {
                prev_rx = Some(if v == "none" {
                    None
                } else {
                    Some(BehaviorReaction::parse(v).ok_or(BehaviorKvError::InvalidValue("prx"))?)
                });
            }
            "sf" => surface = Some(BehaviorSurface::parse(v).ok_or(BehaviorKvError::InvalidValue("sf"))?),
            "m" => {
                if v.len() > MAX_BEHAVIOR_METHOD_LEN || !is_safe_token(v) {
                    return Err(BehaviorKvError::InvalidValue("m"));
                }
                method = Some(v.to_owned());
            }
            "ph" => path_hash = Some(u32::from_str_radix(v, 16).map_err(|_| BehaviorKvError::InvalidValue("ph"))?),
            "uh" => ua_hash = Some(u32::from_str_radix(v, 16).map_err(|_| BehaviorKvError::InvalidValue("uh"))?),
            "ja4" => {
                if v.len() != 36 || !is_safe_token(v) {
                    return Err(BehaviorKvError::InvalidValue("ja4"));
                }
                let arr: [u8; 36] = v
                    .as_bytes()
                    .try_into()
                    .map_err(|_| BehaviorKvError::InvalidValue("ja4"))?;
                ja4 = Some(arr);
            }
            "sub" => {
                submission = SinkSubmissionKind::parse(v).ok_or(BehaviorKvError::InvalidValue("sub"))?;
            }
            "fv" => static_features = Some(parse_fv(v)?),
            "fl" => flags = Some(v.parse::<u32>().map_err(|_| BehaviorKvError::InvalidValue("fl"))?),
            "rx" => reaction = Some(BehaviorReaction::parse(v).ok_or(BehaviorKvError::InvalidValue("rx"))?),
            "why" => {
                if v.len() > MAX_BEHAVIOR_REASON_LEN || !is_safe_token(v) {
                    return Err(BehaviorKvError::InvalidValue("why"));
                }
                reason = Some(v.to_owned());
            }
            "bait" => bait_injected = Some(parse_bit(v, "bait")?),
            "sink" => {
                if v.len() > MAX_BEHAVIOR_SINK_LEN || !is_safe_token(v) {
                    return Err(BehaviorKvError::InvalidValue("sink"));
                }
                sink_stage = Some(v.to_owned());
            }
            "sh" => shadow_mode = Some(parse_bit(v, "sh")?),
            "code" => status_code = Some(v.parse::<u16>().map_err(|_| BehaviorKvError::InvalidValue("code"))?),
            "sc" => sentinel_conf_q16 = Some(v.parse::<u16>().map_err(|_| BehaviorKvError::InvalidValue("sc"))?),
            "sa" => sentinel_anom_q16 = Some(v.parse::<u32>().map_err(|_| BehaviorKvError::InvalidValue("sa"))?),
            _ => {}
        }
    }

    let _ = version.ok_or(BehaviorKvError::MissingField("v"))?;
    Ok(BehaviorKvRecord {
        ts_ms: ts_ms.ok_or(BehaviorKvError::MissingField("ts"))?,
        sid: sid.ok_or(BehaviorKvError::MissingField("sid"))?,
        ip_h: ip_h.ok_or(BehaviorKvError::MissingField("ip"))?,
        seq: seq.ok_or(BehaviorKvError::MissingField("seq"))?,
        dt_ms: dt_ms.ok_or(BehaviorKvError::MissingField("dt"))?,
        prev_rx: prev_rx.ok_or(BehaviorKvError::MissingField("prx"))?,
        surface: surface.ok_or(BehaviorKvError::MissingField("sf"))?,
        method: method.ok_or(BehaviorKvError::MissingField("m"))?,
        path_hash: path_hash.ok_or(BehaviorKvError::MissingField("ph"))?,
        ua_hash: ua_hash.ok_or(BehaviorKvError::MissingField("uh"))?,
        static_features: static_features.ok_or(BehaviorKvError::MissingField("fv"))?,
        flags: flags.ok_or(BehaviorKvError::MissingField("fl"))?,
        ja4,
        submission,
        reaction: reaction.ok_or(BehaviorKvError::MissingField("rx"))?,
        reason: reason.ok_or(BehaviorKvError::MissingField("why"))?,
        bait_injected: bait_injected.ok_or(BehaviorKvError::MissingField("bait"))?,
        sink_stage,
        status_code,
        shadow_mode: shadow_mode.ok_or(BehaviorKvError::MissingField("sh"))?,
        sentinel_conf_q16,
        sentinel_anom_q16,
    })
}

fn parse_fv(raw: &str) -> Result<[i16; STATIC_FEATURES], BehaviorKvError> {
    let mut out = [0i16; STATIC_FEATURES];
    let mut count = 0usize;
    for part in raw.split(',') {
        let Some(slot) = out.get_mut(count) else {
            return Err(BehaviorKvError::InvalidValue("fv"));
        };
        *slot = part.parse::<i16>().map_err(|_| BehaviorKvError::InvalidValue("fv"))?;
        count += 1;
    }
    if count != STATIC_FEATURES {
        return Err(BehaviorKvError::InvalidValue("fv"));
    }
    Ok(out)
}

fn parse_bit(raw: &str, field: &'static str) -> Result<bool, BehaviorKvError> {
    match raw {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(BehaviorKvError::InvalidValue(field)),
    }
}

fn is_safe_token(raw: &str) -> bool {
    raw.bytes().all(|b| {
        matches!(
            b,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b':' | b'-'
        )
    })
}
