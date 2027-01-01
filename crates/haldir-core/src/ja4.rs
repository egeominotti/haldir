//! Pure Sans-IO FoxIO JA4 TLS ClientHello fingerprinter (`t<ver><sni><c><e><alpn>_<b12>_<c12>`).
//!
//! Parses raw TLS record bytes non-destructively (e.g. from `MSG_PEEK` before `rustls` handshake)
//! with zero `unsafe`, zero panics, and strict bounds checking. Any truncated, non-TLS, or
//! malformed input fails open to `None`.

use sha2::{Digest, Sha256};

/// Exact byte length of a canonical JA4 fingerprint (`10 + 1 + 12 + 1 + 12 = 36` ASCII bytes).
pub const JA4_LEN: usize = 36;

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SNI: u16 = 0x0000;
const EXT_SIG_ALGS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
#[cfg(not(kani))]
const MAX_PARSED_ITEMS: usize = 128;
#[cfg(kani)]
const MAX_PARSED_ITEMS: usize = 8;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
const fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

#[inline]
fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = bytes.get(*pos..pos.checked_add(2)?)?;
    *pos += 2;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u8(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let &b = bytes.get(*pos)?;
    *pos += 1;
    Some(b)
}

#[inline]
fn read_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

const fn version_code(v: u16) -> Option<[u8; 2]> {
    match v {
        0x0304 => Some(*b"13"),
        0x0303 => Some(*b"12"),
        0x0302 => Some(*b"11"),
        0x0301 => Some(*b"10"),
        0x0300 => Some(*b"s3"),
        0x0002 => Some(*b"s2"),
        _ => None,
    }
}

fn parse_sni_has_domain(ext: &[u8]) -> bool {
    let mut pos = 0usize;
    let Some(list_len) = read_u16(ext, &mut pos).map(usize::from) else { return false };
    let Some(list) = read_slice(ext, &mut pos, list_len) else { return false };
    let mut lp = 0usize;
    while lp < list.len() {
        let Some(kind) = read_u8(list, &mut lp) else { break };
        let Some(name_len) = read_u16(list, &mut lp).map(usize::from) else { break };
        let Some(name) = read_slice(list, &mut lp, name_len) else { break };
        if kind == 0 && !name.is_empty() {
            return true;
        }
    }
    false
}

fn parse_alpn_pair(ext: &[u8]) -> [u8; 2] {
    let mut pos = 0usize;
    let Some(list_len) = read_u16(ext, &mut pos).map(usize::from) else { return *b"00" };
    let Some(list) = read_slice(ext, &mut pos, list_len) else { return *b"00" };
    let mut lp = 0usize;
    let Some(proto_len) = read_u8(list, &mut lp).map(usize::from) else { return *b"00" };
    let Some(proto) = read_slice(list, &mut lp, proto_len) else { return *b"00" };
    let (Some(&first), Some(&last)) = (proto.first(), proto.last()) else { return *b"00" };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [first, last]
    } else {
        [HEX_LOWER[usize::from(first >> 4)], HEX_LOWER[usize::from(last & 0x0f)]]
    }
}

fn parse_supported_versions(ext: &[u8]) -> Option<u16> {
    let mut pos = 0usize;
    let list_len = usize::from(read_u8(ext, &mut pos)?);
    if list_len == 0 || list_len % 2 != 0 { return None; }
    let list = read_slice(ext, &mut pos, list_len)?;
    let mut highest: Option<u16> = None;
    for pair in list.as_chunks::<2>().0 {
        let v = u16::from_be_bytes(*pair);
        if !is_grease(v) && version_code(v).is_some() {
            highest = Some(highest.map_or(v, |cur| cur.max(v)));
        }
    }
    highest
}

fn parse_sig_algs(ext: &[u8], out: &mut [u16; MAX_PARSED_ITEMS]) -> usize {
    let mut pos = 0usize;
    let Some(list_len) = read_u16(ext, &mut pos).map(usize::from) else { return 0 };
    if list_len % 2 != 0 { return 0; }
    let Some(list) = read_slice(ext, &mut pos, list_len) else { return 0 };
    let mut n = 0usize;
    for pair in list.as_chunks::<2>().0 {
        let alg = u16::from_be_bytes(*pair);
        if !is_grease(alg) && let Some(slot) = out.get_mut(n) {
            *slot = alg;
            n += 1;
        }
    }
    n
}

fn write_u16_hex_list(hasher: &mut Sha256, items: &[u16]) {
    let mut hex = [0u8; 4];
    for (idx, &v) in items.iter().enumerate() {
        if idx > 0 { hasher.update(b","); }
        hex[0] = HEX_LOWER[usize::from((v >> 12) & 0xf)];
        hex[1] = HEX_LOWER[usize::from((v >> 8) & 0xf)];
        hex[2] = HEX_LOWER[usize::from((v >> 4) & 0xf)];
        hex[3] = HEX_LOWER[usize::from(v & 0xf)];
        hasher.update(hex);
    }
}

fn hash_12_hex(items: &[u16], sig_algs: Option<&[u16]>) -> [u8; 12] {
    if items.is_empty() {
        return *b"000000000000";
    }
    let mut hasher = Sha256::new();
    write_u16_hex_list(&mut hasher, items);
    if let Some(sigs) = sig_algs && !sigs.is_empty() {
        hasher.update(b"_");
        write_u16_hex_list(&mut hasher, sigs);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 12];
    for i in 0..6 {
        let b = digest[i];
        out[i * 2] = HEX_LOWER[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX_LOWER[usize::from(b & 0x0f)];
    }
    out
}

struct ParsedHello {
    ver: [u8; 2],
    has_sni: bool,
    cipher_count: usize,
    ext_count: usize,
    alpn: [u8; 2],
    ciphers: [u16; MAX_PARSED_ITEMS],
    cipher_stored: usize,
    exts: [u16; MAX_PARSED_ITEMS],
    ext_stored: usize,
    sig_algs: [u16; MAX_PARSED_ITEMS],
    sig_count: usize,
}

fn parse_client_hello_fields(record: &[u8]) -> Option<ParsedHello> {
    if record.len() < 9 || *record.first()? != TLS_RECORD_HANDSHAKE || *record.get(1)? != 0x03 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([*record.get(3)?, *record.get(4)?]));
    let payload = record.get(5..5usize.checked_add(rec_len)?)?;
    if *payload.first()? != TLS_HANDSHAKE_CLIENT_HELLO { return None; }
    let hs_len = (usize::from(*payload.get(1)?) << 16)
        | (usize::from(*payload.get(2)?) << 8)
        | usize::from(*payload.get(3)?);
    let body = payload.get(4..4usize.checked_add(hs_len)?)?;

    let mut pos = 0usize;
    let legacy_ver = read_u16(body, &mut pos)?;
    read_slice(body, &mut pos, 32)?;
    let sid_len = usize::from(read_u8(body, &mut pos)?);
    read_slice(body, &mut pos, sid_len)?;

    let cs_len = usize::from(read_u16(body, &mut pos)?);
    if cs_len == 0 || cs_len % 2 != 0 { return None; }
    let cs_bytes = read_slice(body, &mut pos, cs_len)?;
    let mut ciphers = [0u16; MAX_PARSED_ITEMS];
    let (mut cipher_count, mut cipher_stored) = (0usize, 0usize);
    for pair in cs_bytes.as_chunks::<2>().0 {
        let cs = u16::from_be_bytes(*pair);
        if !is_grease(cs) {
            cipher_count = cipher_count.saturating_add(1);
            if let Some(slot) = ciphers.get_mut(cipher_stored) { *slot = cs; cipher_stored += 1; }
        }
    }

    let comp_len = usize::from(read_u8(body, &mut pos)?);
    read_slice(body, &mut pos, comp_len)?;

    let mut exts = [0u16; MAX_PARSED_ITEMS];
    let mut sig_algs = [0u16; MAX_PARSED_ITEMS];
    let (mut ext_count, mut ext_stored, mut sig_count) = (0usize, 0usize, 0usize);
    let (mut has_sni, mut alpn, mut max_ver) = (false, *b"00", None::<u16>);

    if pos < body.len() {
        let exts_len = usize::from(read_u16(body, &mut pos)?);
        let exts_bytes = read_slice(body, &mut pos, exts_len)?;
        let mut ep = 0usize;
        while ep < exts_bytes.len() {
            let ext_type = read_u16(exts_bytes, &mut ep)?;
            let ext_len = usize::from(read_u16(exts_bytes, &mut ep)?);
            let ext_data = read_slice(exts_bytes, &mut ep, ext_len)?;
            if is_grease(ext_type) { continue; }
            ext_count = ext_count.saturating_add(1);
            match ext_type {
                EXT_SNI => { has_sni = parse_sni_has_domain(ext_data); }
                EXT_ALPN => { alpn = parse_alpn_pair(ext_data); }
                EXT_SUPPORTED_VERSIONS => {
                    max_ver = parse_supported_versions(ext_data).or(max_ver);
                    if let Some(slot) = exts.get_mut(ext_stored) { *slot = ext_type; ext_stored += 1; }
                }
                EXT_SIG_ALGS => {
                    sig_count = parse_sig_algs(ext_data, &mut sig_algs);
                    if let Some(slot) = exts.get_mut(ext_stored) { *slot = ext_type; ext_stored += 1; }
                }
                _ => {
                    if let Some(slot) = exts.get_mut(ext_stored) { *slot = ext_type; ext_stored += 1; }
                }
            }
        }
    }
    let ver = max_ver.and_then(version_code).or_else(|| version_code(legacy_ver)).unwrap_or(*b"00");
    Some(ParsedHello { ver, has_sni, cipher_count, ext_count, alpn, ciphers, cipher_stored, exts, ext_stored, sig_algs, sig_count })
}

fn assemble_ja4(parsed: &ParsedHello, ja4_b: [u8; 12], ja4_c: [u8; 12]) -> [u8; JA4_LEN] {
    let c_clamped = parsed.cipher_count.min(99);
    let e_clamped = parsed.ext_count.min(99);
    let mut out = [0u8; JA4_LEN];
    out[0] = b't';
    out[1] = parsed.ver[0];
    out[2] = parsed.ver[1];
    out[3] = if parsed.has_sni { b'd' } else { b'i' };
    out[4] = b'0' + (c_clamped / 10) as u8;
    out[5] = b'0' + (c_clamped % 10) as u8;
    out[6] = b'0' + (e_clamped / 10) as u8;
    out[7] = b'0' + (e_clamped % 10) as u8;
    out[8] = parsed.alpn[0];
    out[9] = parsed.alpn[1];
    out[10] = b'_';
    out[11..23].copy_from_slice(&ja4_b);
    out[23] = b'_';
    out[24..36].copy_from_slice(&ja4_c);
    out
}

/// Parses a complete TLS ClientHello record into a canonical 36-byte FoxIO JA4 fingerprint
/// (`t<ver><sni><ciphers><exts><alpn>_<cipher_sha256_12>_<ext_sha256_12>`).
/// Returns `None` on non-TLS, truncated, or malformed input.
pub fn parse_tls_client_hello_ja4(record: &[u8]) -> Option<[u8; JA4_LEN]> {
    let mut parsed = parse_client_hello_fields(record)?;
    let cipher_slice = parsed.ciphers.get_mut(..parsed.cipher_stored)?;
    cipher_slice.sort_unstable();
    let ext_slice = parsed.exts.get_mut(..parsed.ext_stored)?;
    ext_slice.sort_unstable();
    let ja4_b = hash_12_hex(cipher_slice, None);
    let ja4_c = hash_12_hex(ext_slice, parsed.sig_algs.get(..parsed.sig_count));
    Some(assemble_ja4(&parsed, ja4_b, ja4_c))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn verify_ja4_client_hello_parser_never_panics_and_validates() {
        let raw: [u8; 62] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        if let Some(parsed) = parse_client_hello_fields(&raw[..len]) {
            let fp = assemble_ja4(&parsed, *b"0123456789ab", *b"cdef01234567");
            assert_eq!(fp.len(), JA4_LEN);
            assert_eq!(fp[0], b't');
            assert!(fp[3] == b'd' || fp[3] == b'i');
            assert!(fp[4].is_ascii_digit() && fp[5].is_ascii_digit());
            assert!(fp[6].is_ascii_digit() && fp[7].is_ascii_digit());
            assert_eq!(fp[10], b'_');
            assert_eq!(fp[23], b'_');
            let idx: usize = kani::any();
            kani::assume(idx < JA4_LEN);
            assert!(fp[idx].is_ascii_graphic());
        }
    }
}
