use super::*;

#[kani::proof]
fn verify_stateless_verify_no_panic_and_tamper_rejected() {
    let keyring = KeyRing::new(1, [0x42u8; 32], Vec::new());
    let engine = CanaryEngine::new(keyring, Vec::new());

    let raw: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    if let Some(slice) = raw.get(..len) {
        if let Ok(s) = std::str::from_utf8(slice) {
            let _ = engine.verify_stateless(CanaryKind::BearerToken, s, DEFAULT_HTTP_BEARER_SCOPE);
        }
    }

    let id = CanaryId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let token = engine.mint_stateless(CanaryKind::BearerToken, id, DEFAULT_HTTP_BEARER_SCOPE);
    assert_eq!(
        engine.verify_stateless(CanaryKind::BearerToken, &token, DEFAULT_HTTP_BEARER_SCOPE),
        Some(id)
    );

    let mut tampered = token.into_bytes();
    if let Some(byte) = tampered.get_mut(32) {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
    }
    if let Ok(tampered_str) = std::str::from_utf8(&tampered) {
        assert_eq!(
            engine.verify_stateless(
                CanaryKind::BearerToken,
                tampered_str,
                DEFAULT_HTTP_BEARER_SCOPE
            ),
            None
        );
    }
}
