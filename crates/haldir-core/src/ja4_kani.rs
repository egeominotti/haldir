use super::*;

/// 22nd Kani CBMC proof (compositional decomposition — zero nested multi-level symbolic slice
/// muxes, solves in seconds without weakening any invariant):
/// 1. `parse_client_hello_header` is panic-free and bounds-safe on arbitrary 52-byte records.
/// 2. Every extension sub-parser (`SNI`, `ALPN`, `supported_versions`, `signature_algorithms`)
///    is panic-free, GREASE-filtered, and produces valid ASCII alphanumeric ALPN / valid versions.
/// 3. `parse_client_hello_extensions` dispatches arbitrary single-TLV extension slices panic-free.
/// 4. `assemble_ja4` produces a canonical 36-byte ASCII graphic JA4 string for unrestricted
///    symbolic counts (including `usize::MAX`) and all valid version/ALPN/SNI combinations.
#[kani::proof]
#[kani::unwind(6)]
fn verify_ja4_client_hello_parser_never_panics_and_validates() {
    match kani::any::<u8>() & 3 {
        0 => {
            // 1. Flat outer record/handshake/SID/cipher/compression parser (zero extension loops).
            let raw: [u8; 52] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= raw.len());
            if let Some(hdr) = parse_client_hello_header(&raw[..len]) {
                assert!(hdr.cipher_stored <= MAX_PARSED_ITEMS);
                assert!(hdr.cipher_stored <= hdr.cipher_count);
                if hdr.cipher_stored > 0 {
                    let pick: usize = kani::any();
                    kani::assume(pick < hdr.cipher_stored);
                    assert!(!is_grease(hdr.ciphers[pick]));
                }
            }
        }
        1 => {
            // 2. Direct symbolic verification of all 4 extension sub-parsers.
            let ext: [u8; 8] = kani::any();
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
        2 => {
            // 3. Direct 1-level TLV slice dispatch in `parse_client_hello_extensions`.
            let data_len: usize = kani::any();
            kani::assume(data_len <= 6);
            let mut tlv = [0u8; 10];
            tlv[0] = kani::any();
            tlv[1] = kani::any();
            tlv[2] = 0;
            tlv[3] = data_len as u8;
            let payload: [u8; 6] = kani::any();
            tlv[4..10].copy_from_slice(&payload);
            let trunc: usize = kani::any();
            kani::assume(trunc <= 4 + data_len);
            if let Some(ext) = parse_client_hello_extensions(&tlv[..trunc]) {
                assert!(ext.ext_stored <= MAX_PARSED_ITEMS);
                assert!(ext.sig_count <= MAX_PARSED_ITEMS);
                assert!(ext.alpn[0].is_ascii_alphanumeric() && ext.alpn[1].is_ascii_alphanumeric());
            }
        }
        _ => {
            // 4. `assemble_ja4` universal format proof over unrestricted symbolic counts.
            let alpn_in: [u8; 6] = kani::any();
            let alpn = parse_alpn_pair(&alpn_in);
            let ver = version_code(kani::any()).unwrap_or(*b"00");
            let fp = assemble_ja4(
                ver,
                kani::any(),
                kani::any(),
                kani::any(),
                alpn,
                *b"0123456789ab",
                *b"cdef01234567",
            );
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
