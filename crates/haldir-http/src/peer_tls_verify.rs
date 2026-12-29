use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use haldir_core::normalize_cert_serial_hex;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, UnixTime};

const MAX_CERT_PEM_BYTES: u64 = 1024 * 1024;

/// Wraps a standard `WebPkiClientVerifier` to enforce instant X.509 certificate serial revocation
/// (`http.peer_tls_revoked_serials`) during the PQ-TLS 1.3 handshake before any HTTP bytes flow.
pub(crate) struct RevokingClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revoked_serials: Arc<HashSet<String>>,
}

impl fmt::Debug for RevokingClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokingClientCertVerifier")
            .field("revoked_count", &self.revoked_serials.len())
            .finish()
    }
}

impl RevokingClientCertVerifier {
    pub(crate) fn new(inner: Arc<dyn ClientCertVerifier>, raw_revoked: &[String]) -> Self {
        let mut set = HashSet::with_capacity(raw_revoked.len());
        for raw in raw_revoked {
            if let Some(norm) = normalize_cert_serial_hex(raw) {
                set.insert(norm);
            }
        }
        Self {
            inner,
            revoked_serials: Arc::new(set),
        }
    }
}

impl ClientCertVerifier for RevokingClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        if !self.revoked_serials.is_empty() {
            let Some((serial_hex, _)) = parse_x509_serial_and_not_after_unix(end_entity.as_ref())
            else {
                metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "mtls")
                    .increment(1);
                return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
            };
            if self.revoked_serials.contains(&serial_hex) {
                metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "mtls")
                    .increment(1);
                return Err(Error::InvalidCertificate(CertificateError::Revoked));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// Parses an X.509 v1/v3 DER certificate and returns `(normalized_serial_hex, not_after_unix_secs)`.
pub fn parse_x509_serial_and_not_after_unix(cert_der: &[u8]) -> Option<(String, i64)> {
    let (cert_tag, cert_body, _) = read_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    let (serial_tag, serial_bytes, rest) = read_tlv(tbs)?;
    if serial_tag != 0x02 || serial_bytes.is_empty() {
        return None;
    }
    let mut raw_hex = String::with_capacity(serial_bytes.len() * 2);
    for b in serial_bytes {
        let _ = std::fmt::Write::write_fmt(&mut raw_hex, format_args!("{b:02X}"));
    }
    let serial_hex = normalize_cert_serial_hex(&raw_hex)?;

    // Skip signature AlgorithmIdentifier and issuer Name.
    let (_, _, rest) = read_tlv(rest)?;
    let (_, _, rest) = read_tlv(rest)?;
    let (val_tag, val_body, _) = read_tlv(rest)?;
    if val_tag != 0x30 {
        return None;
    }
    // Skip notBefore, read notAfter.
    let (_, _, after_before) = read_tlv(val_body)?;
    let (na_tag, na_bytes, _) = read_tlv(after_before)?;
    let not_after = parse_asn1_time_unix(na_tag, na_bytes)?;
    Some((serial_hex, not_after))
}

/// Reads the first certificate in a PEM file and returns `(normalized_serial_hex, days_remaining)`
/// relative to `now_unix_secs`.
pub fn inspect_pem_cert_serial_and_days(path: &str, now_unix_secs: i64) -> Option<(String, i64)> {
    let (serial, not_after) = pem_cert_serial_and_not_after(path)?;
    Some((serial, (not_after - now_unix_secs).div_euclid(86_400)))
}

/// The same with the second (Unix time) at which the certificate ends.
pub fn pem_cert_serial_and_not_after(path: &str) -> Option<(String, i64)> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let read = file.take(MAX_CERT_PEM_BYTES + 1).read_to_end(&mut buf).ok()?;
    if (read as u64) > MAX_CERT_PEM_BYTES {
        return None;
    }
    let first = CertificateDer::pem_slice_iter(&buf).next()?.ok()?;
    parse_x509_serial_and_not_after_unix(first.as_ref())
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let n = usize::from(len_byte & 0x7f);
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut acc = 0usize;
        for &b in &input[2..2 + n] {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let stripped = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if stripped.len() == 12 => {
            let yy: i64 = stripped.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, stripped.get(2..)?)
        }
        0x18 if stripped.len() == 14 => {
            let yyyy: i64 = stripped.get(0..4)?.parse().ok()?;
            (yyyy, stripped.get(4..)?)
        }
        _ => return None,
    };
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant `days_from_civil` (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
