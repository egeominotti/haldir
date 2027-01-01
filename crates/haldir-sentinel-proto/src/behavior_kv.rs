//! Pure Sans-IO zero-PII Action|Reaction behavioral KV schema and keyed pseudonymization.

use crate::arch::STATIC_FEATURES;
use crate::wire::SentinelEventFrame;

pub use crate::behavior_kv_codec::{
    BehaviorSessionTracker, encode_behavior_kv_into, encode_behavior_kv_line, sanitize_kv_token,
};
pub use crate::behavior_kv_parse::{BehaviorKvError, parse_behavior_kv_line};

pub const BEHAVIOR_KV_VERSION: u8 = 1;
pub const MAX_BEHAVIOR_METHOD_LEN: usize = 12;
pub const MAX_BEHAVIOR_REASON_LEN: usize = 48;
pub const MAX_BEHAVIOR_SINK_LEN: usize = 32;
pub const MAX_BEHAVIOR_TRACKED_SESSIONS: usize = 8_192;
pub const MAX_BEHAVIOR_KV_LINE_BYTES: usize = 2_048;
pub const BEHAVIOR_IP_HASH_MASK: u64 = 0x0000_ffff_ffff_ffff;

const SID_KEY_CTX: &str = "haldir-behavior-kv-sid-v1";
const IP_KEY_CTX: &str = "haldir-behavior-kv-ip-v1";

/// HTTP / behavioral surface where an Action|Reaction turn occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BehaviorSurface {
    Check,
    Inline,
    Sink,
    Sentinel,
}

impl BehaviorSurface {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Inline => "inline",
            Self::Sink => "sink",
            Self::Sentinel => "sentinel",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "check" => Some(Self::Check),
            "inline" => Some(Self::Inline),
            "sink" => Some(Self::Sink),
            "sentinel" => Some(Self::Sentinel),
            _ => None,
        }
    }
}

/// Haldir's concrete reaction on an Action|Reaction turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BehaviorReaction {
    Allow,
    AllowBait,
    Tarpit,
    Block,
    ShadowTrap,
    WafDetect,
    WafTarpit,
    WafBlock,
    WpDecoy,
    SinkStep,
    SentinelShadow,
    SentinelTarpit,
    BadReq,
}

impl BehaviorReaction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowBait => "allow_bait",
            Self::Tarpit => "tarpit",
            Self::Block => "block",
            Self::ShadowTrap => "shadow_trap",
            Self::WafDetect => "waf_detect",
            Self::WafTarpit => "waf_tarpit",
            Self::WafBlock => "waf_block",
            Self::WpDecoy => "wp_decoy",
            Self::SinkStep => "sink_step",
            Self::SentinelShadow => "sentinel_shadow",
            Self::SentinelTarpit => "sentinel_tarpit",
            Self::BadReq => "bad_req",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "allow_bait" => Some(Self::AllowBait),
            "tarpit" => Some(Self::Tarpit),
            "block" => Some(Self::Block),
            "shadow_trap" => Some(Self::ShadowTrap),
            "waf_detect" => Some(Self::WafDetect),
            "waf_tarpit" => Some(Self::WafTarpit),
            "waf_block" => Some(Self::WafBlock),
            "wp_decoy" => Some(Self::WpDecoy),
            "sink_step" => Some(Self::SinkStep),
            "sentinel_shadow" => Some(Self::SentinelShadow),
            "sentinel_tarpit" => Some(Self::SentinelTarpit),
            "bad_req" => Some(Self::BadReq),
            _ => None,
        }
    }

    /// Returns `true` for clean pass-through requests (`allow` / `allow_bait`).
    pub const fn is_benign_allow(self) -> bool {
        matches!(self, Self::Allow | Self::AllowBait)
    }

    /// Returns `true` when this turn confirms an attack / deception / enforcement reaction.
    pub const fn is_confirmed_attack(self) -> bool {
        matches!(
            self,
            Self::Tarpit
                | Self::Block
                | Self::ShadowTrap
                | Self::WafTarpit
                | Self::WafBlock
                | Self::WpDecoy
                | Self::SinkStep
                | Self::SentinelTarpit
        )
    }
}

/// Interactive submission type observed when an attacker engages with the Goal-Sink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SinkSubmissionKind {
    #[default]
    None,
    Form,
    TokenOk,
    TokenBad,
    OverthinkOk,
}

impl SinkSubmissionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Form => "form",
            Self::TokenOk => "token_ok",
            Self::TokenBad => "token_bad",
            Self::OverthinkOk => "overthink_ok",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "none" => Some(Self::None),
            "form" => Some(Self::Form),
            "token_ok" => Some(Self::TokenOk),
            "token_bad" => Some(Self::TokenBad),
            "overthink_ok" => Some(Self::OverthinkOk),
            _ => None,
        }
    }
}

/// Single zero-PII Action|Reaction behavioral record in compact KV representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorKvRecord {
    pub ts_ms: u64,
    pub sid: u64,
    pub ip_h: u64,
    pub seq: u32,
    pub dt_ms: u64,
    pub prev_rx: Option<BehaviorReaction>,
    pub surface: BehaviorSurface,
    pub method: String,
    pub path_hash: u32,
    pub ua_hash: u32,
    pub static_features: [i16; STATIC_FEATURES],
    pub flags: u32,
    pub ja4: Option<[u8; 36]>,
    pub submission: SinkSubmissionKind,
    pub reaction: BehaviorReaction,
    pub reason: String,
    pub bait_injected: bool,
    pub sink_stage: Option<String>,
    pub status_code: Option<u16>,
    pub shadow_mode: bool,
    pub sentinel_conf_q16: Option<u16>,
    pub sentinel_anom_q16: Option<u32>,
}

impl BehaviorKvRecord {
    /// Losslessly reconstructs the exact [`SentinelEventFrame`] for closed-loop
    /// `RingWindow` feature/embedding materialization and `.hds` training.
    pub fn to_sentinel_event_frame(&self) -> SentinelEventFrame {
        SentinelEventFrame {
            ts_ms: self.ts_ms,
            actor_ip: [0u8; 16],
            session_fp: [0u8; 16],
            path_hash: self.path_hash,
            ua_hash: self.ua_hash,
            static_features: self.static_features,
            flags: self.flags,
        }
    }
}

/// Derives a keyed zero-PII 64-bit session pseudonym from `(actor_ip_16, session_fp)`.
pub fn derive_behavior_sid(
    node_secret: &[u8; 32],
    actor_ip_16: &[u8; 16],
    session_fp: &[u8; 16],
) -> u64 {
    let key = blake3::derive_key(SID_KEY_CTX, node_secret);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(actor_ip_16);
    hasher.update(session_fp);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Derives a keyed zero-PII 48-bit IP/prefix pseudonym (native IPv6 masked to `/64`).
pub fn derive_behavior_ip_hash(node_secret: &[u8; 32], actor_ip_16: &[u8; 16]) -> u64 {
    let mut masked = *actor_ip_16;
    let is_v4_mapped =
        masked[..10] == [0u8; 10] && masked[10] == 0xff && masked[11] == 0xff;
    if !is_v4_mapped {
        masked[8..16].fill(0);
    }
    let key = blake3::derive_key(IP_KEY_CTX, node_secret);
    let digest = blake3::keyed_hash(&key, &masked);
    let b = digest.as_bytes();
    let raw = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    raw & BEHAVIOR_IP_HASH_MASK
}

/// Deterministic session-consistent sampling predicate (`0..=10_000` basis points).
#[inline]
pub const fn behavior_sample_selected(sid: u64, allow_sample_bps: u16) -> bool {
    if allow_sample_bps >= 10_000 {
        true
    } else if allow_sample_bps == 0 {
        false
    } else {
        (sid % 10_000) < (allow_sample_bps as u64)
    }
}
