use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::actor::canonical_ip;

const SINK_KEY_CONTEXT: &str = "haldir-tarpit-sink-v1";
const SINK_ACTOR_DOMAIN: &[u8] = b"haldir-sink-actor-v1";
const SINK_MAC_DOMAIN: &[u8] = b"haldir-tarpit-sink-mac-v1\0";
const TOKEN_VERSION: u8 = 1;
const KIND_STEALTH: u8 = 1;
const KIND_TETRIS: u8 = 2;
const TETRIS_HEADER_BYTE: u8 = (TOKEN_VERSION << 4) | KIND_TETRIS;
const MAC_LEN: usize = 16;
const STEALTH_RAW_LEN: usize = 24;
const STEALTH_WIRE_LEN: usize = STEALTH_RAW_LEN + MAC_LEN; // 40 B -> 54 base64url chars
const TETRIS_RAW_LEN: usize = 36;
const TETRIS_WIRE_LEN: usize = TETRIS_RAW_LEN + MAC_LEN; // 52 B -> 70 base64url chars
const DECODE_SCRATCH_LEN: usize = 54; // base64::decode_slice bound for 70-char input
const STEALTH_TOKEN_B64_LEN: usize = 54;
const TETRIS_TOKEN_B64_LEN: usize = 70;
const MAX_STEALTH_STAGE: u8 = 3;
const TETRIS_TARGET_SCORE: u16 = 10_000;
const MAX_TETRIS_PIECE: u8 = 6;
const MAX_TETRIS_BAG_MASK: u8 = 0x7F;
const SCORE_MASK_14: u16 = 0x3FFF;
const PIECE_MASK_4: u16 = 0x000F;
const BAG_MASK_8: u16 = 0x00FF;
const PIECE_BAG_RESERVED_MASK: u16 = 0xF000;

/// Operating mode for Haldir's stateless Cognitive Goal-Sink tarpit (`http.tarpit_sink`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TarpitSinkMode {
    #[default]
    Off,
    Stealth,
    Tetris,
    Adaptive,
}

impl TarpitSinkMode {
    /// Returns the canonical snake_case identifier for this sink mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Stealth => "stealth",
            Self::Tetris => "tetris",
            Self::Adaptive => "adaptive",
        }
    }
}

/// Fetch-stable, IP-scoped 64-bit actor identifier bound into every `SinkToken` MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SinkActorId(pub [u8; 8]);

/// Stateless state carried for the Stealth Cognitive Sink (`stage` in `0..=3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StealthState {
    pub step: u16,
    pub stage: u8,
    pub puzzle_seed: u64,
    pub epoch: u16,
    pub last_input_hash: u64,
}

/// Stateless state carried for the 10x20 Impossible Tetris challenge.
/// Valid ranges: `score < 10_000`, `cur_piece <= 6`, `bag_mask <= 0x7F`, `phase <= 3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TetrisState {
    pub board: [u8; 25],
    pub score: u16,
    pub pieces_placed: u16,
    pub lines_cleared: u16,
    pub cur_piece: u8,
    pub bag_mask: u8,
    pub phase: u8,
    pub rng_step: u16,
}

/// Authenticated payload encoded inside a stateless `SinkToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SinkPayload {
    Stealth(StealthState),
    Tetris(TetrisState),
}

/// Derives a fetch-stable, IP-scoped 8-byte actor binding hash:
/// `BLAKE3("haldir-sink-actor-v1" || canonical_ip_bytes(16) || "\0" || ua_ascii_lower || "\0" || trusted_ja4)[0..8]`.
pub fn derive_sink_actor_id(ip: IpAddr, user_agent: Option<&str>, trusted_ja4: Option<&str>) -> SinkActorId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SINK_ACTOR_DOMAIN);
    hasher.update(&canonical_ip_bytes(ip));
    hasher.update(b"\0");
    if let Some(ua) = user_agent {
        update_ascii_lower(&mut hasher, ua);
    }
    hasher.update(b"\0");
    if let Some(ja4) = trusted_ja4 {
        hasher.update(ja4.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    if let Some(prefix) = digest.as_bytes().get(..8) {
        out.copy_from_slice(prefix);
    }
    SinkActorId(out)
}

pub(super) fn pack_stealth_wire(state: &StealthState, mac: [u8; MAC_LEN]) -> [u8; STEALTH_WIRE_LEN] {
    let mut wire = [0u8; STEALTH_WIRE_LEN];
    wire[0] = TOKEN_VERSION;
    wire[1] = KIND_STEALTH;
    wire[2..4].copy_from_slice(&state.step.to_le_bytes());
    wire[4] = state.stage;
    wire[5..13].copy_from_slice(&state.puzzle_seed.to_le_bytes());
    wire[13..15].copy_from_slice(&state.epoch.to_le_bytes());
    wire[15..23].copy_from_slice(&state.last_input_hash.to_le_bytes());
    wire[STEALTH_RAW_LEN..STEALTH_WIRE_LEN].copy_from_slice(&mac);
    wire
}

pub(super) fn pack_tetris_wire(state: &TetrisState, mac: [u8; MAC_LEN]) -> [u8; TETRIS_WIRE_LEN] {
    let mut wire = [0u8; TETRIS_WIRE_LEN];
    let score_phase = (state.score.min(TETRIS_TARGET_SCORE) & SCORE_MASK_14) | (u16::from(state.phase & 0x03) << 14);
    let piece_bag = u16::from(state.cur_piece.min(MAX_TETRIS_PIECE + 1)) | (u16::from(state.bag_mask) << 4);
    wire[0] = TETRIS_HEADER_BYTE;
    wire[1..26].copy_from_slice(&state.board);
    wire[26..28].copy_from_slice(&score_phase.to_le_bytes());
    wire[28..30].copy_from_slice(&state.pieces_placed.to_le_bytes());
    wire[30..32].copy_from_slice(&state.lines_cleared.to_le_bytes());
    wire[32..34].copy_from_slice(&piece_bag.to_le_bytes());
    wire[34..36].copy_from_slice(&state.rng_step.to_le_bytes());
    wire[TETRIS_RAW_LEN..TETRIS_WIRE_LEN].copy_from_slice(&mac);
    wire
}

/// Encodes and authenticates `payload` into a URL-safe unpadded base64 `SinkToken`.
/// - `Stealth`: 24 B payload + 16 B MAC = 40 B (54 base64url chars).
/// - `Tetris`: 36 B packed payload + 16 B MAC = 52 B (70 base64url chars).
pub fn encode_sink_token(node_secret: &[u8; 32], actor: SinkActorId, payload: &SinkPayload) -> String {
    match payload {
        SinkPayload::Stealth(state) => {
            let mut wire = pack_stealth_wire(state, [0u8; MAC_LEN]);
            let mac = compute_sink_mac(node_secret, TOKEN_VERSION, KIND_STEALTH, actor, &wire[..STEALTH_RAW_LEN]);
            wire[STEALTH_RAW_LEN..STEALTH_WIRE_LEN].copy_from_slice(&mac);
            URL_SAFE_NO_PAD.encode(wire)
        }
        SinkPayload::Tetris(state) => {
            let mut wire = pack_tetris_wire(state, [0u8; MAC_LEN]);
            let mac = compute_sink_mac(node_secret, TOKEN_VERSION, KIND_TETRIS, actor, &wire[..TETRIS_RAW_LEN]);
            wire[TETRIS_RAW_LEN..TETRIS_WIRE_LEN].copy_from_slice(&mac);
            URL_SAFE_NO_PAD.encode(wire)
        }
    }
}

/// Decodes and constant-time-verifies a `SinkToken` bound to `(node_secret, actor)`.
/// Returns `None` on wrong length, invalid base64url, MAC mismatch, or out-of-range fields.
pub fn decode_sink_token(node_secret: &[u8; 32], actor: SinkActorId, raw: &str) -> Option<SinkPayload> {
    let expected_wire_len = match raw.len() {
        STEALTH_TOKEN_B64_LEN => STEALTH_WIRE_LEN,
        TETRIS_TOKEN_B64_LEN => TETRIS_WIRE_LEN,
        _ => return None,
    };
    let mut scratch = [0u8; DECODE_SCRATCH_LEN];
    let decoded_len = URL_SAFE_NO_PAD.decode_slice(raw.as_bytes(), &mut scratch).ok()?;
    if decoded_len != expected_wire_len {
        return None;
    }
    match expected_wire_len {
        STEALTH_WIRE_LEN => decode_stealth_wire(node_secret, actor, scratch.get(..STEALTH_WIRE_LEN)?),
        TETRIS_WIRE_LEN => decode_tetris_wire(node_secret, actor, scratch.get(..TETRIS_WIRE_LEN)?),
        _ => None,
    }
}

pub(super) fn unpack_stealth_wire_checked(wire: &[u8], expected_mac: &[u8; MAC_LEN]) -> Option<SinkPayload> {
    let raw = wire.get(..STEALTH_RAW_LEN)?;
    let provided_mac = wire.get(STEALTH_RAW_LEN..STEALTH_WIRE_LEN)?;
    if *raw.first()? != TOKEN_VERSION || *raw.get(1)? != KIND_STEALTH || !bool::from(provided_mac.ct_eq(expected_mac)) {
        return None;
    }
    let stage = *raw.get(4)?;
    if stage > MAX_STEALTH_STAGE || *raw.get(23)? != 0 { return None; }
    Some(SinkPayload::Stealth(StealthState {
        step: read_u16_le(raw, 2)?, stage, puzzle_seed: read_u64_le(raw, 5)?,
        epoch: read_u16_le(raw, 13)?, last_input_hash: read_u64_le(raw, 15)?,
    }))
}

pub(super) fn unpack_tetris_wire_checked(wire: &[u8], expected_mac: &[u8; MAC_LEN]) -> Option<SinkPayload> {
    let raw = wire.get(..TETRIS_RAW_LEN)?;
    let provided_mac = wire.get(TETRIS_RAW_LEN..TETRIS_WIRE_LEN)?;
    if *raw.first()? != TETRIS_HEADER_BYTE || !bool::from(provided_mac.ct_eq(expected_mac)) {
        return None;
    }
    let score_phase = read_u16_le(raw, 26)?;
    let (score, phase) = (score_phase & SCORE_MASK_14, (score_phase >> 14) as u8);
    let piece_bag = read_u16_le(raw, 32)?;
    let (cur_piece, bag_mask) = ((piece_bag & PIECE_MASK_4) as u8, ((piece_bag >> 4) & BAG_MASK_8) as u8);
    if score >= TETRIS_TARGET_SCORE || cur_piece > MAX_TETRIS_PIECE || bag_mask > MAX_TETRIS_BAG_MASK || (piece_bag & PIECE_BAG_RESERVED_MASK) != 0 {
        return None;
    }
    let mut board = [0u8; 25];
    board.copy_from_slice(raw.get(1..26)?);
    Some(SinkPayload::Tetris(TetrisState {
        board, score, pieces_placed: read_u16_le(raw, 28)?, lines_cleared: read_u16_le(raw, 30)?,
        cur_piece, bag_mask, phase, rng_step: read_u16_le(raw, 34)?,
    }))
}

fn decode_stealth_wire(node_secret: &[u8; 32], actor: SinkActorId, wire: &[u8]) -> Option<SinkPayload> {
    let raw = wire.get(..STEALTH_RAW_LEN)?;
    if *raw.first()? != TOKEN_VERSION || *raw.get(1)? != KIND_STEALTH { return None; }
    let expected_mac = compute_sink_mac(node_secret, TOKEN_VERSION, KIND_STEALTH, actor, raw);
    unpack_stealth_wire_checked(wire, &expected_mac)
}

fn decode_tetris_wire(node_secret: &[u8; 32], actor: SinkActorId, wire: &[u8]) -> Option<SinkPayload> {
    let raw = wire.get(..TETRIS_RAW_LEN)?;
    if *raw.first()? != TETRIS_HEADER_BYTE { return None; }
    let expected_mac = compute_sink_mac(node_secret, TOKEN_VERSION, KIND_TETRIS, actor, raw);
    unpack_tetris_wire_checked(wire, &expected_mac)
}

fn compute_sink_mac(
    node_secret: &[u8; 32],
    version: u8,
    kind: u8,
    actor: SinkActorId,
    raw_payload: &[u8],
) -> [u8; MAC_LEN] {
    let subkey = blake3::derive_key(SINK_KEY_CONTEXT, node_secret);
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    hasher.update(SINK_MAC_DOMAIN);
    hasher.update(&[version, kind]);
    hasher.update(&actor.0);
    hasher.update(raw_payload);
    let digest = hasher.finalize();
    let mut mac = [0u8; MAC_LEN];
    if let Some(prefix) = digest.as_bytes().get(..MAC_LEN) {
        mac.copy_from_slice(prefix);
    }
    mac
}

fn canonical_ip_bytes(ip: IpAddr) -> [u8; 16] {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn update_ascii_lower(hasher: &mut blake3::Hasher, input: &str) {
    let bytes = input.as_bytes();
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        hasher.update(bytes);
        return;
    }
    let mut buf = [0u8; 64];
    for chunk in bytes.chunks(buf.len()) {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(filled) = buf.get(..chunk.len()) {
            hasher.update(filled);
        }
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(offset..offset.checked_add(8)?)?.try_into().ok()?))
}
