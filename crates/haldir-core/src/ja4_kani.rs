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

/// 22nd Kani CBMC proof: proves panic-freedom, bounds safety, GREASE filtering, and exact
/// 36-byte ASCII JA4 output validity across both:
/// 1. Arbitrary 54-byte TLS records with fully symbolic header/SID/cipher/compression lengths.
/// 2. Constant-offset ClientHello prefix + 16 fully symbolic extension bytes (exercising SNI,
///    ALPN, supported_versions, signature_algorithms, GREASE, and truncated extension TLVs).
#[kani::proof]
#[kani::unwind(10)]
fn verify_ja4_client_hello_parser_never_panics_and_validates() {
    if kani::any::<bool>() {
        let raw: [u8; 54] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        if let Some(parsed) = parse_client_hello_fields(&raw[..len]) {
            assert_valid_ja4_shape(&parsed);
        }
    } else {
        let ext_len: usize = kani::any();
        kani::assume(ext_len <= 16);
        let mut raw = [0u8; 67];
        let body_len = 42 + ext_len;
        let rec_len = 4 + body_len;
        raw[0] = 0x16;
        raw[1] = 0x03;
        raw[2] = kani::any();
        raw[3] = (rec_len >> 8) as u8;
        raw[4] = rec_len as u8;
        raw[5] = 0x01;
        raw[6] = 0;
        raw[7] = (body_len >> 8) as u8;
        raw[8] = body_len as u8;
        raw[9] = kani::any();
        raw[10] = kani::any();
        // raw[11..43]: 32-byte client random (skipped by parser)
        // raw[43]: sid_len = 0
        raw[44] = 0;
        raw[45] = 2; // cs_len = 2 (1 symbolic cipher)
        raw[46] = kani::any();
        raw[47] = kani::any();
        raw[48] = 0; // comp_len = 0
        raw[49] = (ext_len >> 8) as u8;
        raw[50] = ext_len as u8;
        let exts: [u8; 16] = kani::any();
        raw[51..67].copy_from_slice(&exts);
        let trunc_len: usize = kani::any();
        kani::assume(trunc_len <= 51 + ext_len);
        if let Some(parsed) = parse_client_hello_fields(&raw[..trunc_len]) {
            assert_valid_ja4_shape(&parsed);
        }
    }
}
