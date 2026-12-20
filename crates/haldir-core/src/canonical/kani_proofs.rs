use super::*;

#[kani::proof]
#[kani::unwind(12)]
fn verify_normalize_path_no_panic_and_clean() {
    let bytes: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    if let Some(slice) = bytes.get(..len) {
        if is_already_canonical_bytes(slice) {
            assert!(!slice.is_empty() && slice[0] == b'/');
            if slice.len() > 1 {
                assert!(slice[slice.len() - 1] != b'/');
            }
            let mut i = 0;
            while i < slice.len() {
                assert!(slice[i] != 0 && slice[i] != b'%' && slice[i] != b'\\');
                if i + 1 < slice.len() {
                    assert!(!(slice[i] == b'/' && slice[i + 1] == b'/'));
                }
                i += 1;
            }
            assert!(slice != b"/." && slice != b"/..");
        }

        let mut out = [0u8; 10];
        if let Ok((written, changed)) = percent_decode_into(slice, &mut out) {
            assert!(written <= slice.len());
            let mut i = 0;
            while i < written {
                assert!(out[i] != 0);
                if !changed {
                    assert!(out[i] == slice[i] && slice[i] != b'%');
                }
                i += 1;
            }
        }
    }
}
