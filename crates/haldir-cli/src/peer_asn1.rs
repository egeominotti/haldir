use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::error::CliError;

// Standard RFC 5280 / RFC 8410 OIDs (content bytes without tag/length).
pub(crate) const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112
pub(crate) const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
pub(crate) const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e]; // 2.5.29.14
pub(crate) const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
pub(crate) const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
pub(crate) const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
pub(crate) const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23]; // 2.5.29.35
pub(crate) const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
pub(crate) const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(crate) const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

pub(crate) fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

pub(crate) fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

pub(crate) fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

pub(crate) fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub(crate) fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

pub(crate) fn der_int_u8(val: u8) -> Vec<u8> {
    if val & 0x80 != 0 {
        der_tlv(0x02, &[0x00, val])
    } else {
        der_tlv(0x02, &[val])
    }
}

pub(crate) fn der_positive_int(bytes: &[u8]) -> Vec<u8> {
    let mut slice = bytes;
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    if slice.is_empty() {
        return der_tlv(0x02, &[0x01]);
    }
    if slice[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, slice)
    }
}

pub(crate) fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

pub(crate) fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub(crate) fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

pub(crate) fn der_ed25519_alg_id() -> Vec<u8> {
    let oid = der_oid(OID_ED25519);
    der_seq(&[&oid])
}

pub(crate) fn der_cn_name(cn: &str) -> Vec<u8> {
    let oid = der_oid(OID_COMMON_NAME);
    let val = der_utf8_string(cn);
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

pub(crate) fn der_ext(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_bytes);
    let oct = der_octet_string(value_der);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

pub(crate) fn der_san_entry(san: &str) -> Result<Vec<u8>, CliError> {
    let trimmed = san.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(CliError::Config(format!("invalid peer SAN `{san}`")));
    }
    let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(match ip {
            IpAddr::V4(v4) => der_tlv(0x87, &v4.octets()),
            IpAddr::V6(v6) => der_tlv(0x87, &v6.octets()),
        });
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) {
        return Err(CliError::Config(format!(
            "invalid DNS/IP SAN `{trimmed}` (allowed: IPv4, IPv6, or ASCII DNS hostname)"
        )));
    }
    Ok(der_tlv(0x82, trimmed.as_bytes()))
}

/// Encodes Unix seconds as RFC 5280 `UTCTime` (years 1950..=2049) or `GeneralizedTime` (>= 2050).
pub(crate) fn der_x509_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    if (1950..=2049).contains(&year) {
        let s = format!("{:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z", year % 100);
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(0x18, s.as_bytes())
    }
}

pub(crate) fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn pem_decode_first(pem_text: &str, expected_label: &str) -> Result<Vec<u8>, CliError> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start = pem_text.find(&begin).ok_or_else(|| {
        CliError::Config(format!("missing `{begin}` header in PEM file"))
    })? + begin.len();
    let tail = pem_text.get(start..).ok_or_else(|| CliError::Config("truncated PEM".to_owned()))?;
    let stop = tail.find(&end).ok_or_else(|| {
        CliError::Config(format!("missing `{end}` footer in PEM file"))
    })?;
    let compact: String = tail[..stop].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| CliError::Config(format!("invalid base64 in PEM `{expected_label}`: {err}")))
}

/// Extracts the verbatim DER-encoded `subject` Name TLV and raw 32-byte Ed25519 public key
/// from an X.509 v3 certificate DER blob's SubjectPublicKeyInfo.
pub(crate) fn extract_cert_subject_and_ed25519_pubkey(
    cert_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CliError> {
    let (cert_tag, cert_body, _) = read_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(CliError::Config("invalid X.509 certificate outer SEQUENCE".to_owned()));
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(CliError::Config("invalid X.509 TBSCertificate SEQUENCE".to_owned()));
    }
    // Optional [0] version
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity (4 TLVs)
    for _ in 0..4 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    let (_, _, after_subject) = read_tlv(tbs)?;
    let subject_len = tbs.len().saturating_sub(after_subject.len());
    let subject_der = tbs[..subject_len].to_vec();

    let (spki_tag, spki_body, _) = read_tlv(after_subject)?;
    if spki_tag != 0x30 {
        return Err(CliError::Config("invalid X.509 SubjectPublicKeyInfo SEQUENCE".to_owned()));
    }
    let (alg_tag, alg_body, after_alg) = read_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return Err(CliError::Config("invalid X.509 SPKI AlgorithmIdentifier".to_owned()));
    }
    let (oid_tag, oid_bytes, _) = read_tlv(alg_body)?;
    if oid_tag != 0x06 || oid_bytes != OID_ED25519 {
        return Err(CliError::Config("CA certificate public key is not Ed25519".to_owned()));
    }
    let (bits_tag, bits_body, _) = read_tlv(after_alg)?;
    let Some((&unused_bits, pubkey)) = bits_body.split_first() else {
        return Err(CliError::Config("empty X.509 subjectPublicKey BIT STRING".to_owned()));
    };
    if bits_tag != 0x03 || unused_bits != 0 || pubkey.len() != 32 {
        return Err(CliError::Config("invalid Ed25519 public key in CA certificate".to_owned()));
    }
    Ok((subject_der, pubkey.to_vec()))
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CliError> {
    let tag = *input.first().ok_or_else(|| CliError::Config("unexpected EOF in DER".to_owned()))?;
    let len_byte = *input.get(1).ok_or_else(|| CliError::Config("truncated DER length".to_owned()))?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let n = usize::from(len_byte & 0x7f);
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(CliError::Config("invalid DER length encoding".to_owned()));
        }
        let mut acc = 0usize;
        for &b in &input[2..2 + n] {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, 2 + n)
    };
    let end = hdr_len.checked_add(len).ok_or_else(|| CliError::Config("DER length overflow".to_owned()))?;
    if end > input.len() {
        return Err(CliError::Config("DER element exceeds buffer".to_owned()));
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}
