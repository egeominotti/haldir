use super::*;

fn assert_valid_ja4_shape(parsed: &ParsedHello) {
    let fp = assemble_ja4(parsed, *b"0123456789ab", *b"cdef01234567");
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

/// 22nd Kani CBMC proof (compositional decomposition for fast SAT solving without weakening any
/// invariant): proves panic-freedom, bounds safety, GREASE filtering, and exact 36-byte ASCII JA4
/// output validity across:
/// 1. Arbitrary 52-byte TLS records with fully symbolic header/SID/cipher/compression lengths.
/// 2. Direct symbolic verification of every extension parser (`SNI`, `ALPN`, `supported_versions`,
///    `signature_algorithms`) on arbitrary 10-byte payloads.
/// 3. Full ClientHello + single-TLV dispatch (`EXT_SNI`, `EXT_ALPN`, `EXT_SUPPORTED_VERSIONS`,
///    `EXT_SIG_ALGS`, GREASE, unknown, truncated) + universal 36-byte `assemble_ja4` validation.
#[kani::proof]
#[kani::unwind(8)]
fn verify_ja4_client_hello_parser_never_panics_and_validates() {
    match kani::any::<u8>() % 3 {
        0 => {
            let raw: [u8; 52] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= raw.len());
            if let Some(parsed) = parse_client_hello_fields(&raw[..len]) {
                assert_valid_ja4_shape(&parsed);
            }
        }
        1 => {
            let ext: [u8; 10] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= ext.len());
            let slice = &ext[..len];
            let _ = parse_sni_has_domain(slice);
            let alpn = parse_alpn_pair(slice);
            assert!(alpn[0].is_ascii_alphanumeric() && alpn[1].is_ascii_alphanumeric());
            if let Some(ver) = parse_supported_versions(slice) {
                assert!(!is_grease(ver) && version_code(ver).is_some());
            }
            let mut sigs = [0u16; MAX_PARSED_ITEMS];
            let n = parse_sig_algs(slice, &mut sigs);
            assert!(n <= MAX_PARSED_ITEMS);
            if n > 0 {
                let pick: usize = kani::any();
                kani::assume(pick < n);
                assert!(!is_grease(sigs[pick]));
            }
        }
        _ => {
            let data_len: usize = kani::any();
            kani::assume(data_len <= 8);
            let ext_total = 4 + data_len;
            let body_len = 42 + ext_total;
            let rec_len = 4 + body_len;
            let mut raw = [0u8; 63];
            raw[0] = 0x16;
            raw[1] = 0x03;
            raw[2] = kani::any();
            raw[3] = (rec_len >> 8) as u8;
            raw[4] = rec_len as u8;
            raw[5] = 0x01;
            raw[7] = (body_len >> 8) as u8;
            raw[8] = body_len as u8;
            raw[9] = 0x03;
            raw[10] = kani::any();
            raw[45] = 2; // cs_len = 2 (1 symbolic cipher)
            raw[46] = kani::any();
            raw[47] = kani::any();
            raw[50] = ext_total as u8;
            raw[51] = kani::any(); // symbolic extension type hi
            raw[52] = kani::any(); // symbolic extension type lo
            raw[54] = data_len as u8; // single TLV -> zero cascaded offset muxes
            let payload: [u8; 8] = kani::any();
            raw[55..63].copy_from_slice(&payload);
            let trunc_len: usize = kani::any();
            kani::assume(trunc_len <= 51 + ext_total);
            if let Some(parsed) = parse_client_hello_fields(&raw[..trunc_len]) {
                assert_valid_ja4_shape(&parsed);
            }
        }
    }
}
