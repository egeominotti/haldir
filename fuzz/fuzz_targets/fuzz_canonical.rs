#![no_main]

use haldir_core::{
    CanonicalError, MAX_AUDIT_PATH_BYTES, audit_safe_path, contains_encoded_or_raw_null,
    normalize_path, normalize_path_cow,
};
use libfuzzer_sys::fuzz_target;

fn exercise(input: &str) {
    let has_null = contains_encoded_or_raw_null(input);
    let owned = normalize_path(input);
    let cow = normalize_path_cow(input);

    match (&owned, &cow) {
        (Ok(o), Ok(c)) => {
            assert_eq!(o.as_str(), c.as_ref());
            assert!(o.as_str().starts_with('/'));
            assert!(!o.as_str().as_bytes().contains(&0));
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        _ => panic!("normalize_path and normalize_path_cow diverged"),
    }

    let logged = audit_safe_path(input);
    assert!(logged.len() <= MAX_AUDIT_PATH_BYTES);
    assert!(!logged.contains(['?', '#']) && !logged.chars().any(char::is_control));

    if has_null {
        assert_eq!(owned, Err(CanonicalError::NullByte));
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(exact) = std::str::from_utf8(data) {
        exercise(exact);
    }
    let lossy = String::from_utf8_lossy(data);
    exercise(&lossy);
});
