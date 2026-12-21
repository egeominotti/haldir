#![no_main]

use haldir_sentinel_proto::arch::TENSOR_SPECS;
use haldir_sentinel_proto::hmdl_format::{
    ML_DSA_65_SIG_LEN, parse_hmdl_envelope, parse_hmdl_header_and_sig,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((header, body, sig)) = parse_hmdl_header_and_sig(data) {
        assert_eq!(body.len() as u64, header.payload_len);
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert!(header.tarpit_prob_q16 >= header.shadow_prob_q16);
        assert!(header.min_window_events >= 4);
        assert!(header.eval_stride >= 1);
    }

    if let Ok(env) = parse_hmdl_envelope(data) {
        assert_eq!(env.descriptors.len(), TENSOR_SPECS.len());
        for spec in &TENSOR_SPECS {
            let bytes = env.tensor_bytes(spec.id);
            assert!(bytes.is_some());
            if let (Some(actual), Some(expected)) = (bytes, spec.byte_len()) {
                assert_eq!(actual.len(), expected);
            }
        }
    }
});
