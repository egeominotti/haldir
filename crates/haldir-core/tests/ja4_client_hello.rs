use haldir_core::{JA4_LEN, parse_tls_client_hello_ja4, validate_ja4_trusted};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

fn build_ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn build_sni_ext(host: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(0u8); // host_name
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host.as_bytes());
    let mut data = Vec::new();
    data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    data.extend_from_slice(&entry);
    build_ext(0x0000, &data)
}

fn build_alpn_ext(protos: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    let mut data = Vec::new();
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    build_ext(0x0010, &data)
}

fn build_client_hello(legacy_ver: u16, ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&legacy_ver.to_be_bytes());
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0u8); // session_id len
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers { body.extend_from_slice(&c.to_be_bytes()); }
    body.extend_from_slice(&[1u8, 0u8]); // compression methods
    if !exts.is_empty() {
        let total_ext: usize = exts.iter().map(Vec::len).sum();
        body.extend_from_slice(&(total_ext as u16).to_be_bytes());
        for e in exts { body.extend_from_slice(e); }
    }
    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let bl = body.len();
    hs.extend_from_slice(&[((bl >> 16) & 0xff) as u8, ((bl >> 8) & 0xff) as u8, (bl & 0xff) as u8]);
    hs.extend_from_slice(&body);
    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn sha256_12(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn parses_tls13_client_hello_with_grease_sni_alpn_and_sig_algs() {
    // Supported versions: GREASE 0x0a0a + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
    let sv = build_ext(0x002b, &[6, 0x0a, 0x0a, 0x03, 0x04, 0x03, 0x03]);
    // Signature algorithms: ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804)
    let sa = build_ext(0x000d, &[0, 4, 0x04, 0x03, 0x08, 0x04]);
    let grease_ext = build_ext(0x2a2a, &[]);
    let rec = build_client_hello(
        0x0303,
        &[0x1a1a, 0x1303, 0x1301, 0x1302],
        &[grease_ext, build_sni_ext("shop.example.com"), build_alpn_ext(&["h2", "http/1.1"]), sv, sa],
    );
    let raw = parse_tls_client_hello_ja4(&rec).expect("valid TLS 1.3 ClientHello");
    let ja4 = std::str::from_utf8(&raw).expect("ascii");
    assert_eq!(ja4.len(), JA4_LEN);
    assert!(validate_ja4_trusted(ja4).is_some());
    let expected_b = sha256_12("1301,1302,1303");
    let expected_c = sha256_12("000d,002b_0403,0804");
    assert_eq!(ja4, format!("t13d0304h2_{expected_b}_{expected_c}"));
}

#[test]
fn parses_tls12_ip_no_sni_and_http11_alpn() {
    let rec = build_client_hello(
        0x0303,
        &[0xc02f, 0xc030],
        &[build_alpn_ext(&["http/1.1"])],
    );
    let raw = parse_tls_client_hello_ja4(&rec).expect("valid TLS 1.2 ClientHello");
    let ja4 = std::str::from_utf8(&raw).expect("ascii");
    let expected_b = sha256_12("c02f,c030");
    assert_eq!(ja4, format!("t12i0201h1_{expected_b}_000000000000"));
}

#[test]
fn rejects_non_tls_and_truncated_records_fail_open() {
    assert_eq!(parse_tls_client_hello_ja4(b""), None);
    assert_eq!(parse_tls_client_hello_ja4(b"GET / HTTP/1.1\r\n\r\n"), None);
    let rec = build_client_hello(0x0303, &[0x1301], &[build_sni_ext("a.test")]);
    for cut in 0..rec.len() {
        assert_eq!(parse_tls_client_hello_ja4(&rec[..cut]), None, "truncated at {cut}");
    }
}

proptest! {
    #[test]
    fn prop_arbitrary_bytes_never_panic_and_always_validate(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Some(fp) = parse_tls_client_hello_ja4(&bytes) {
            let s = std::str::from_utf8(&fp).expect("ja4 is always valid ASCII");
            prop_assert_eq!(s.len(), JA4_LEN);
            prop_assert!(validate_ja4_trusted(s).is_some());
        }
    }
}
