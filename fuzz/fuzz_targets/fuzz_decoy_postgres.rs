#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = haldir_decoy::fuzz_api::fuzz_parse_postgres_bytes(data);
});
