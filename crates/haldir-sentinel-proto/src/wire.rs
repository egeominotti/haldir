//! Fixed-size binary Unix Domain Socket wire frames and keyed BLAKE3 verdict MACs.

use subtle::ConstantTimeEq;

pub const WIRE_MAGIC: u16 = 0x4853;
pub const WIRE_VERSION: u8 = 1;
pub const FRAME_KIND_EVENT: u8 = 1;
pub const FRAME_KIND_VERDICT: u8 = 2;
pub const FRAME_KIND_HEARTBEAT: u8 = 3;
pub const EVENT_FRAME_LEN: usize = 112;
pub const VERDICT_FRAME_LEN: usize = 92;
pub const HEARTBEAT_FRAME_LEN: usize = 16;
pub const MAC_LEN: usize = 32;

const MAC_KEY_CONTEXT: &str = "haldir-sentinel-verdict-mac-v1";
const MAC_MSG_DOMAIN: &[u8] = b"haldir-sentinel-verdict-v1";
const VERDICT_SIGNED_PREFIX_LEN: usize = 60;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SentinelClass {
    Benign = 0,
    StealthAiAgent = 1,
    EvasiveScraper = 2,
    SlowAttack = 3,
}

impl SentinelClass {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Benign),
            1 => Some(Self::StealthAiAgent),
            2 => Some(Self::EvasiveScraper),
            3 => Some(Self::SlowAttack),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "benign_human",
            Self::StealthAiAgent => "stealth_ai_agent",
            Self::EvasiveScraper => "evasive_scraper",
            Self::SlowAttack => "slow_attack",
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerdictTrigger {
    Classifier = 1,
    AnomalyOnly = 2,
    Both = 3,
}

impl VerdictTrigger {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Classifier),
            2 => Some(Self::AnomalyOnly),
            3 => Some(Self::Both),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetScope {
    Session = 0,
    IpOrPrefix = 1,
}

impl TargetScope {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Session),
            1 => Some(Self::IpOrPrefix),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    InvalidLength,
    InvalidMagic,
    InvalidVersion,
    InvalidKind,
    NonZeroReserved,
    InvalidClass,
    InvalidTrigger,
    InvalidTargetScope,
}

fn read_bytes<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], WireError> {
    buf.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireError::InvalidLength)
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, WireError> {
    read_bytes::<2>(buf, off).map(u16::from_le_bytes)
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, WireError> {
    read_bytes::<4>(buf, off).map(u32::from_le_bytes)
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, WireError> {
    read_bytes::<8>(buf, off).map(u64::from_le_bytes)
}

fn validate_header(buf: &[u8], expected_len: usize, expected_kind: u8) -> Result<(), WireError> {
    if buf.len() != expected_len {
        return Err(WireError::InvalidLength);
    }
    if read_u16(buf, 0)? != WIRE_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    if *buf.get(2).ok_or(WireError::InvalidLength)? != WIRE_VERSION {
        return Err(WireError::InvalidVersion);
    }
    if *buf.get(3).ok_or(WireError::InvalidLength)? != expected_kind {
        return Err(WireError::InvalidKind);
    }
    Ok(())
}

/// Fixed 112-byte event frame (`haldir -> sentinel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentinelEventFrame {
    pub ts_ms: u64,
    pub actor_ip: [u8; 16],
    pub session_fp: [u8; 16],
    pub path_hash: u32,
    pub ua_hash: u32,
    pub static_features: [i16; 24],
    pub flags: u32,
}

impl SentinelEventFrame {
    pub fn encode(&self) -> [u8; EVENT_FRAME_LEN] {
        let mut out = [0u8; EVENT_FRAME_LEN];
        out[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
        out[2] = WIRE_VERSION;
        out[3] = FRAME_KIND_EVENT;
        out[4..12].copy_from_slice(&self.ts_ms.to_le_bytes());
        out[12..28].copy_from_slice(&self.actor_ip);
        out[28..44].copy_from_slice(&self.session_fp);
        out[44..48].copy_from_slice(&self.path_hash.to_le_bytes());
        out[48..52].copy_from_slice(&self.ua_hash.to_le_bytes());
        for (i, &val) in self.static_features.iter().enumerate() {
            out[52 + i * 2..54 + i * 2].copy_from_slice(&val.to_le_bytes());
        }
        out[100..104].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        validate_header(bytes, EVENT_FRAME_LEN, FRAME_KIND_EVENT)?;
        if read_u64(bytes, 104)? != 0 {
            return Err(WireError::NonZeroReserved);
        }
        let mut static_features = [0i16; 24];
        for (i, slot) in static_features.iter_mut().enumerate() {
            *slot = i16::from_le_bytes(read_bytes::<2>(bytes, 52 + i * 2)?);
        }
        Ok(Self {
            ts_ms: read_u64(bytes, 4)?,
            actor_ip: read_bytes::<16>(bytes, 12)?,
            session_fp: read_bytes::<16>(bytes, 28)?,
            path_hash: read_u32(bytes, 44)?,
            ua_hash: read_u32(bytes, 48)?,
            static_features,
            flags: read_u32(bytes, 100)?,
        })
    }
}

/// Fixed 92-byte verdict frame (`sentinel -> haldir`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentinelVerdictFrame {
    pub ts_ms: u64,
    pub actor_ip: [u8; 16],
    pub session_fp: [u8; 16],
    pub predicted_class: SentinelClass,
    pub confidence_q16: u16,
    pub anomaly_mse_q16: u32,
    pub window_events: u8,
    pub trigger_kind: VerdictTrigger,
    pub target_scope: TargetScope,
    pub model_id_prefix: [u8; 4],
    pub mac_blake3: [u8; MAC_LEN],
}

impl SentinelVerdictFrame {
    pub fn encode(&self) -> [u8; VERDICT_FRAME_LEN] {
        let mut out = [0u8; VERDICT_FRAME_LEN];
        out[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
        out[2] = WIRE_VERSION;
        out[3] = FRAME_KIND_VERDICT;
        out[4..12].copy_from_slice(&self.ts_ms.to_le_bytes());
        out[12..28].copy_from_slice(&self.actor_ip);
        out[28..44].copy_from_slice(&self.session_fp);
        out[44] = self.predicted_class.as_u8();
        out[45..47].copy_from_slice(&self.confidence_q16.to_le_bytes());
        out[47..51].copy_from_slice(&self.anomaly_mse_q16.to_le_bytes());
        out[51] = self.window_events;
        out[52] = self.trigger_kind.as_u8();
        out[53] = self.target_scope.as_u8();
        out[56..60].copy_from_slice(&self.model_id_prefix);
        out[60..92].copy_from_slice(&self.mac_blake3);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        validate_header(bytes, VERDICT_FRAME_LEN, FRAME_KIND_VERDICT)?;
        if read_u16(bytes, 54)? != 0 {
            return Err(WireError::NonZeroReserved);
        }
        Ok(Self {
            ts_ms: read_u64(bytes, 4)?,
            actor_ip: read_bytes::<16>(bytes, 12)?,
            session_fp: read_bytes::<16>(bytes, 28)?,
            predicted_class: SentinelClass::from_u8(*bytes.get(44).ok_or(WireError::InvalidLength)?)
                .ok_or(WireError::InvalidClass)?,
            confidence_q16: read_u16(bytes, 45)?,
            anomaly_mse_q16: read_u32(bytes, 47)?,
            window_events: *bytes.get(51).ok_or(WireError::InvalidLength)?,
            trigger_kind: VerdictTrigger::from_u8(*bytes.get(52).ok_or(WireError::InvalidLength)?)
                .ok_or(WireError::InvalidTrigger)?,
            target_scope: TargetScope::from_u8(*bytes.get(53).ok_or(WireError::InvalidLength)?)
                .ok_or(WireError::InvalidTargetScope)?,
            model_id_prefix: read_bytes::<4>(bytes, 56)?,
            mac_blake3: read_bytes::<MAC_LEN>(bytes, 60)?,
        })
    }
}

/// Fixed 16-byte bidirectional liveness heartbeat frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentinelHeartbeatFrame {
    pub ts_ms: u64,
}

impl SentinelHeartbeatFrame {
    pub fn encode(&self) -> [u8; HEARTBEAT_FRAME_LEN] {
        let mut out = [0u8; HEARTBEAT_FRAME_LEN];
        out[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
        out[2] = WIRE_VERSION;
        out[3] = FRAME_KIND_HEARTBEAT;
        out[4..12].copy_from_slice(&self.ts_ms.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        validate_header(bytes, HEARTBEAT_FRAME_LEN, FRAME_KIND_HEARTBEAT)?;
        if read_u32(bytes, 12)? != 0 {
            return Err(WireError::NonZeroReserved);
        }
        Ok(Self {
            ts_ms: read_u64(bytes, 4)?,
        })
    }
}

/// Computes the keyed BLAKE3 authentication tag over the verdict frame header and payload.
pub fn sign_verdict_mac(secret: &[u8], frame: &SentinelVerdictFrame) -> [u8; MAC_LEN] {
    let key = blake3::derive_key(MAC_KEY_CONTEXT, secret);
    let encoded = frame.encode();
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(MAC_MSG_DOMAIN);
    hasher.update(&encoded[..VERDICT_SIGNED_PREFIX_LEN]);
    *hasher.finalize().as_bytes()
}

/// Verifies `frame.mac_blake3` in constant time using [`subtle::ConstantTimeEq`].
pub fn verify_verdict_mac(secret: &[u8], frame: &SentinelVerdictFrame) -> bool {
    let expected = sign_verdict_mac(secret, frame);
    expected.ct_eq(&frame.mac_blake3).into()
}
