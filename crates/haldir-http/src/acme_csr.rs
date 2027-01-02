//! Pure Safe Rust ACME v2 crypto helpers (`aws-lc-rs` ECDSA P-256, ES256 JWS/JWK, PKCS#10 DER CSR).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use serde_json::json;

use crate::state::HttpError;

/// Generates a fresh ECDSA P-256 PKCS#8 private key DER via `aws-lc-rs`.
pub(crate) fn generate_p256_pkcs8() -> Result<Vec<u8>, HttpError> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| HttpError::TlsConfig("failed to generate P-256 keypair".to_owned()))?;
    Ok(doc.as_ref().to_vec())
}

/// Encodes PKCS#8 DER bytes into standard `PRIVATE KEY` PEM text.
pub(crate) fn pkcs8_der_to_pem(der: &[u8]) -> String {
    let b64 = B64_STD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

/// Builds the canonical RFC 7638 JWK JSON object and base64url SHA-256 thumbprint for a P-256 key.
pub(crate) fn p256_jwk_and_thumbprint(
    pkcs8_der: &[u8],
) -> Result<(serde_json::Value, String), HttpError> {
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
        .map_err(|_| HttpError::TlsConfig("invalid P-256 account key".to_owned()))?;
    let pub_bytes = kp.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(HttpError::TlsConfig("unexpected P-256 public key format".to_owned()));
    }
    let x = B64_URL.encode(&pub_bytes[1..33]);
    let y = B64_URL.encode(&pub_bytes[33..65]);
    // RFC 7638 lexicographical key order: crv, kty, x, y
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumb = B64_URL.encode(digest(&SHA256, canonical.as_bytes()).as_ref());
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
    Ok((jwk, thumb))
}

/// Signs an ACME v2 flattened JWS request body (`ES256`) using either `jwk` or `kid`.
pub(crate) fn sign_acme_jws(
    pkcs8_der: &[u8],
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    payload_json: Option<&str>,
) -> Result<String, HttpError> {
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
        .map_err(|_| HttpError::TlsConfig("invalid P-256 signing key".to_owned()))?;
    let protected_val = match kid {
        Some(k) => json!({"alg": "ES256", "kid": k, "nonce": nonce, "url": url}),
        None => {
            let (jwk, _) = p256_jwk_and_thumbprint(pkcs8_der)?;
            json!({"alg": "ES256", "jwk": jwk, "nonce": nonce, "url": url})
        }
    };
    let protected_b64 = B64_URL.encode(protected_val.to_string().as_bytes());
    let payload_b64 = match payload_json {
        Some(p) => B64_URL.encode(p.as_bytes()),
        None => String::new(), // POST-as-GET empty payload per RFC 8555 §6.3
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let sig = kp
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| HttpError::TlsConfig("ES256 JWS sign failed".to_owned()))?;
    let sig_b64 = B64_URL.encode(sig.as_ref());
    Ok(json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64
    })
    .to_string())
}

/// Builds a valid RFC 2986 PKCS#10 DER Certificate Signing Request (`ECDSA P-256 + SHA-256`)
/// carrying the requested DNS `subjectAltName` list with zero external ASN.1 crates.
pub(crate) fn build_pkcs10_csr_der(
    leaf_pkcs8_der: &[u8],
    domains: &[String],
) -> Result<Vec<u8>, HttpError> {
    let first = domains
        .first()
        .ok_or_else(|| HttpError::TlsConfig("CSR requires at least one domain".to_owned()))?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8_der)
        .map_err(|_| HttpError::TlsConfig("invalid leaf P-256 key for CSR".to_owned()))?;
    let pub_uncompressed = kp.public_key().as_ref();

    // Subject: CN=<first>
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]); // 2.5.4.3
    let cn_val = der_tlv(0x0c, first.as_bytes()); // UTF8String
    let atv = der_seq(&[oid_cn, cn_val]);
    let rdn = der_tlv(0x31, &atv);
    let subject = der_seq(&[rdn]);

    // SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let oid_ec = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let spki_alg = der_seq(&[oid_ec, oid_p256]);
    let spki_bits = der_bit_string(pub_uncompressed);
    let spki = der_seq(&[spki_alg, spki_bits]);

    // extensionRequest (1.2.840.113549.1.9.14) -> subjectAltName (2.5.29.17) -> GeneralNames [dNSName]
    let dns_entries: Vec<Vec<u8>> = domains
        .iter()
        .map(|d| der_tlv(0x82, d.trim().as_bytes()))
        .collect();
    let san_seq = der_seq(&dns_entries);
    let oid_san = der_tlv(0x06, &[0x55, 0x1d, 0x11]); // 2.5.29.17
    let san_ext = der_seq(&[oid_san, der_tlv(0x04, &san_seq)]);
    let exts = der_seq(&[san_ext]);
    let oid_ext_req = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e],
    );
    let ext_attr = der_seq(&[oid_ext_req, der_tlv(0x31, &exts)]);
    let attrs = der_tlv(0xa0, &ext_attr);

    // CertificationRequestInfo ::= SEQUENCE { version INTEGER(0), subject, spki, attributes [0] }
    let version = der_tlv(0x02, &[0x00]);
    let cri = der_seq(&[version, subject, spki, attrs]);

    // Sign CertificationRequestInfo with ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let rng = SystemRandom::new();
    let sig = kp
        .sign(&rng, &cri)
        .map_err(|_| HttpError::TlsConfig("CSR ECDSA sign failed".to_owned()))?;
    let sig_alg = der_seq(&[der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    )]);
    let sig_bits = der_bit_string(sig.as_ref());
    Ok(der_seq(&[cri, sig_alg, sig_bits]))
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for it in items {
        inner.extend_from_slice(it);
    }
    der_tlv(0x30, &inner)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(bytes.len() + 1);
    inner.push(0x00); // 0 unused bits
    inner.extend_from_slice(bytes);
    der_tlv(0x03, &inner)
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}
