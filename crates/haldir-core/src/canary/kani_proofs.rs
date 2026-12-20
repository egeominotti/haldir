use super::*;

#[kani::proof]
#[kani::unwind(38)]
fn verify_stateless_frame_no_panic_and_tamper_rejected() {
    assert_eq!(parse_stateless_frame_bytes(b""), None);
    assert_eq!(parse_stateless_frame_bytes(b"not-a-valid-canary"), None);
    assert_eq!(
        parse_stateless_frame_bytes(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        None
    );
    assert_eq!(
        parse_stateless_frame_bytes(b"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
        None
    );

    let version: u8 = 1;
    let id = CanaryId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let mac: [u8; crypto::STATELESS_MAC_LEN] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    ];

    let encoded = encode_stateless_frame_bytes(version, id, mac);
    assert!(encoded.is_some());
    if let Some(token) = encoded {
        let parsed = parse_stateless_frame_bytes(&token);
        assert_eq!(parsed, Some((version, id, mac)));

        // Mutating any single byte of the encoded base64 token either fails decoding
        // or alters the decoded `(version, id, mac)` tuple.
        let mut tampered = token;
        let pos: usize = kani::any();
        kani::assume(pos < tampered.len());
        let replacement: u8 = kani::any();
        if let Some(b) = tampered.get_mut(pos) {
            kani::assume(replacement != *b);
            *b = replacement;
        }
        if let Some((v2, id2, mac2)) = parse_stateless_frame_bytes(&tampered) {
            assert!(v2 != version || id2 != id || !crypto::ct_eq_bytes(&mac2, &mac));
        }
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn verify_ct_eq_bytes_length_and_equality() {
    let a: [u8; 16] = kani::any();
    let b: [u8; 16] = kani::any();
    assert_eq!(crypto::ct_eq_bytes(&a, &b), a == b);
    assert!(!crypto::ct_eq_bytes(&a, &b[..15]));

    // Any 1-bit flip in a 16-byte MAC tag is rejected by constant-time comparison.
    let mut flipped = a;
    let idx: usize = kani::any();
    kani::assume(idx < 16);
    let bit: u8 = kani::any();
    kani::assume(bit < 8);
    if let Some(byte) = flipped.get_mut(idx) {
        *byte ^= 1u8 << bit;
    }
    assert!(!crypto::ct_eq_bytes(&flipped, &a));
}
