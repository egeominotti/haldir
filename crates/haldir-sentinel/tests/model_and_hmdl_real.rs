use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use haldir_sentinel_proto::arch::{
    CONV_CHANNELS, CONV_DILATIONS, EVENT_FEATURES, EXPECTED_PARAM_COUNT, SUMMARY_FEATURES,
    TENSOR_SPECS, TensorId, WINDOW_LEN,
};
use haldir_sentinel_proto::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_MAGIC, HMDL_SIG_DOMAIN,
    HMDL_TENSOR_DESC_LEN, HMDL_VERSION, HmdlDtype, HmdlFormatError, HmdlHeader,
    append_hmdl_signature, compute_payload_blake3, serialize_hmdl_unsigned,
};
use haldir_sentinel_proto::wire::SentinelClass;

use haldir_sentinel::hmdl::{HmdlLoadError, load_verified_hmdl, verify_hmdl_bytes};
use haldir_sentinel::matmul::{
    depthwise_conv1d_dilated_i8, linear_i8_acc_i32, quantize_activations_i8, relu6_inplace,
    rmsnorm_inplace, silu_inplace, softmax4,
};
use haldir_sentinel::model::{ScratchBuf, SentinelModel};

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_f32(&mut self, lo: f32, hi: f32) -> f32 {
        let u = (self.next_u64() >> 40) as f32 / ((1u32 << 24) as f32);
        lo + (hi - lo) * u
    }

    fn next_i8(&mut self, max_abs: i8) -> i8 {
        let span = (i16::from(max_abs) * 2 + 1) as u64;
        ((self.next_u64() % span) as i16 - i16::from(max_abs)) as i8
    }
}

fn default_header() -> HmdlHeader {
    HmdlHeader {
        magic: HMDL_MAGIC,
        version: HMDL_VERSION,
        arch_id: HMDL_ARCH_V1,
        flags: HMDL_FLAG_INT8_PER_CHANNEL,
        created_unix_secs: 1_766_340_000,
        param_count: EXPECTED_PARAM_COUNT as u32,
        tensor_count: TENSOR_SPECS.len() as u32,
        payload_len: 0,
        model_id: [0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        tarpit_prob_q16: 60_292,
        shadow_prob_q16: 49_152,
        anomaly_mse_q16: 65_536,
        min_window_events: 6,
        eval_stride: 4,
        reserved: [0; 18],
        payload_blake3: [0; 32],
    }
}

fn is_scale_tensor(id: TensorId) -> bool {
    matches!(
        id,
        TensorId::InProjScale
            | TensorId::B0DwScale
            | TensorId::B0PwScale
            | TensorId::B1DwScale
            | TensorId::B1PwScale
            | TensorId::B2DwScale
            | TensorId::B2PwScale
            | TensorId::B3DwScale
            | TensorId::B3PwScale
            | TensorId::Trunk1Scale
            | TensorId::Trunk2Scale
            | TensorId::Trunk3Scale
            | TensorId::ClsHeadScale
            | TensorId::AeEncScale
            | TensorId::AeDecScale
    )
}

fn is_norm_tensor(id: TensorId) -> bool {
    matches!(
        id,
        TensorId::InProjNorm
            | TensorId::B0Norm
            | TensorId::B1Norm
            | TensorId::B2Norm
            | TensorId::B3Norm
            | TensorId::Trunk1Norm
            | TensorId::Trunk2Norm
            | TensorId::Trunk3Norm
    )
}

fn build_tensor_bytes(seed: u64) -> Vec<(TensorId, Vec<u8>)> {
    let mut rng = Xorshift64(seed);
    TENSOR_SPECS
        .iter()
        .map(|spec| {
            let elems = spec.elem_count().expect("valid elem count");
            let data = match spec.dtype {
                HmdlDtype::I8 => (0..elems).map(|_| rng.next_i8(32) as u8).collect(),
                HmdlDtype::F32 => {
                    let mut buf = Vec::with_capacity(elems * 4);
                    for _ in 0..elems {
                        let val = if is_scale_tensor(spec.id) {
                            rng.next_f32(0.002, 0.015)
                        } else if is_norm_tensor(spec.id) {
                            rng.next_f32(0.8, 1.2)
                        } else {
                            rng.next_f32(-0.1, 0.1)
                        };
                        buf.extend_from_slice(&val.to_le_bytes());
                    }
                    buf
                }
            };
            (spec.id, data)
        })
        .collect()
}

fn sign_hmdl(tensors: &[(TensorId, Vec<u8>)], sk: &ml_dsa_65::PrivateKey) -> Vec<u8> {
    let refs: Vec<(TensorId, &[u8])> = tensors
        .iter()
        .map(|(id, b)| (*id, b.as_slice()))
        .collect();
    let unsigned =
        serialize_hmdl_unsigned(&default_header(), &refs).expect("serialize unsigned hmdl");
    let mut msg = [0u8; HMDL_SIG_DOMAIN.len() + HMDL_HEADER_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(&unsigned[..HMDL_HEADER_LEN]);
    let sig = sk.try_sign(&msg, &[]).expect("ml-dsa-65 sign");
    append_hmdl_signature(unsigned, &sig).expect("append signature")
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set perms");
    }
}

#[test]
fn test_real_mldsa65_hmdl_verify_and_tamper_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk, sk) = ml_dsa_65::try_keygen().expect("ml-dsa-65 keygen");
    let (wrong_pk, _) = ml_dsa_65::try_keygen().expect("wrong keygen");
    let pk_bytes = pk.into_bytes();
    let wrong_pk_bytes = wrong_pk.into_bytes();

    let tensors = build_tensor_bytes(0xDEAD_BEEF_1234_5678);
    let valid_hmdl = sign_hmdl(&tensors, &sk);

    let model_path = dir.path().join("model.hmdl");
    let pk_path = dir.path().join("model.pk");
    let wrong_pk_path = dir.path().join("wrong.pk");
    let short_pk_path = dir.path().join("short.pk");
    write_mode(&model_path, &valid_hmdl, 0o644);
    write_mode(&pk_path, &pk_bytes, 0o644);
    write_mode(&wrong_pk_path, &wrong_pk_bytes, 0o644);
    write_mode(&short_pk_path, &pk_bytes[..pk_bytes.len() - 1], 0o644);

    let verified = load_verified_hmdl(&model_path, &pk_path).expect("valid model must verify");
    assert_eq!(verified.header().param_count, EXPECTED_PARAM_COUNT as u32);
    assert_eq!(verified.header().model_id, default_header().model_id);
    assert!(verify_hmdl_bytes(&valid_hmdl, &pk_bytes).is_ok());

    // (a) 1-bit flip in tensor payload -> digest mismatch
    let mut bad_payload = valid_hmdl.clone();
    bad_payload[HMDL_HEADER_LEN + 53 * HMDL_TENSOR_DESC_LEN + 64] ^= 0x01;
    let bad_payload_path = dir.path().join("bad_payload.hmdl");
    write_mode(&bad_payload_path, &bad_payload, 0o644);
    assert!(matches!(
        load_verified_hmdl(&bad_payload_path, &pk_path),
        Err(HmdlLoadError::Format(HmdlFormatError::DigestMismatch))
    ));

    // (b) 1-bit flip in ML-DSA-65 signature
    let mut bad_sig = valid_hmdl.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    let bad_sig_path = dir.path().join("bad_sig.hmdl");
    write_mode(&bad_sig_path, &bad_sig, 0o644);
    assert!(matches!(
        load_verified_hmdl(&bad_sig_path, &pk_path),
        Err(HmdlLoadError::SignatureInvalid)
    ));

    // Verify order: corrupt BOTH tensor dir and signature -> must fail at signature first!
    let mut bad_both = bad_sig;
    bad_both[HMDL_HEADER_LEN] ^= 0xFF;
    assert!(matches!(
        verify_hmdl_bytes(&bad_both, &pk_bytes),
        Err(HmdlLoadError::SignatureInvalid)
    ));

    // (c) wrong public key and truncated public key
    assert!(matches!(
        load_verified_hmdl(&model_path, &wrong_pk_path),
        Err(HmdlLoadError::SignatureInvalid)
    ));
    assert!(matches!(
        load_verified_hmdl(&model_path, &short_pk_path),
        Err(HmdlLoadError::InvalidPublicKeyLength(1951))
    ));

    // (d) symlinks rejected for both model and pk
    #[cfg(unix)]
    {
        let sym_model = dir.path().join("sym.hmdl");
        let sym_pk = dir.path().join("sym.pk");
        std::os::unix::fs::symlink(&model_path, &sym_model).expect("symlink model");
        std::os::unix::fs::symlink(&pk_path, &sym_pk).expect("symlink pk");
        assert!(matches!(
            load_verified_hmdl(&sym_model, &pk_path),
            Err(HmdlLoadError::SymlinkRejected)
        ));
        assert!(matches!(
            load_verified_hmdl(&model_path, &sym_pk),
            Err(HmdlLoadError::SymlinkRejected)
        ));

        // (e) world-writable 0666 rejected for both model and pk
        let ww_model = dir.path().join("ww.hmdl");
        let ww_pk = dir.path().join("ww.pk");
        write_mode(&ww_model, &valid_hmdl, 0o666);
        write_mode(&ww_pk, &pk_bytes, 0o666);
        assert!(matches!(
            load_verified_hmdl(&ww_model, &pk_path),
            Err(HmdlLoadError::WorldWritable)
        ));
        assert!(matches!(
            load_verified_hmdl(&model_path, &ww_pk),
            Err(HmdlLoadError::WorldWritable)
        ));
    }

    // (f) NaN inside a signed F32 bias tensor must be rejected fail-closed
    let mut nan_tensors = tensors.clone();
    nan_tensors[TensorId::InProjBias.as_u16() as usize].1[0..4]
        .copy_from_slice(&f32::NAN.to_le_bytes());
    let nan_hmdl = sign_hmdl(&nan_tensors, &sk);
    assert!(matches!(
        verify_hmdl_bytes(&nan_hmdl, &pk_bytes),
        Err(HmdlLoadError::NonFiniteFloat {
            tensor: TensorId::InProjBias,
            index: 0
        })
    ));

    // (g) negative scale inside a signed F32 scale tensor must be rejected fail-closed
    let mut neg_tensors = tensors;
    neg_tensors[TensorId::Trunk1Scale.as_u16() as usize].1[4..8]
        .copy_from_slice(&(-0.5_f32).to_le_bytes());
    let neg_hmdl = sign_hmdl(&neg_tensors, &sk);
    assert!(matches!(
        verify_hmdl_bytes(&neg_hmdl, &pk_bytes),
        Err(HmdlLoadError::NegativeScale {
            tensor: TensorId::Trunk1Scale,
            index: 1
        })
    ));

    // Ensure recomputed-digest header tamper without re-signing still fails signature
    let mut rehashed = valid_hmdl;
    rehashed[60] = 8; // min_window_events
    let payload_len = usize::try_from(u64::from_le_bytes(
        rehashed[28..36].try_into().expect("8 bytes"),
    ))
    .expect("fits usize");
    let prefix: [u8; 80] = rehashed[..80].try_into().expect("80 bytes");
    let digest = compute_payload_blake3(
        &prefix,
        &rehashed[HMDL_HEADER_LEN..HMDL_HEADER_LEN + payload_len],
    );
    rehashed[80..112].copy_from_slice(&digest);
    assert!(matches!(
        verify_hmdl_bytes(&rehashed, &pk_bytes),
        Err(HmdlLoadError::SignatureInvalid)
    ));
}

#[test]
fn test_int8_matmul_matches_f32_reference_within_quant_tolerance() {
    let mut rng = Xorshift64(0xCAFE_BABE_9876_5432);
    for (in_dim, out_dim) in [(32usize, 128usize), (128, 128), (1024, 512)] {
        // Xavier-like per-channel scale keeps variance bounded as fan-in grows (realistic NN weights).
        let scale_hi = 0.04 / (in_dim as f32).sqrt();
        let w: Vec<i8> = (0..out_dim * in_dim).map(|_| rng.next_i8(64)).collect();
        let w_scale: Vec<f32> = (0..out_dim)
            .map(|_| rng.next_f32(scale_hi * 0.25, scale_hi))
            .collect();
        let bias: Vec<f32> = (0..out_dim).map(|_| rng.next_f32(-0.5, 0.5)).collect();
        let x: Vec<f32> = (0..in_dim).map(|_| rng.next_f32(-1.5, 1.5)).collect();

        let mut x_q = vec![0i8; in_dim];
        let act_scale = quantize_activations_i8(&x, &mut x_q);
        let mut out_q = vec![0.0_f32; out_dim];
        linear_i8_acc_i32(&w, &w_scale, &bias, &x_q, act_scale, &mut out_q);

        let mut max_err = 0.0_f32;
        let mut max_q_err = 0.0_f32;
        for o in 0..out_dim {
            let mut acc_f32 = bias[o];
            let mut acc_deq = bias[o];
            for i in 0..in_dim {
                let wf = f32::from(w[o * in_dim + i]) * w_scale[o];
                acc_f32 += wf * x[i];
                acc_deq += wf * (f32::from(x_q[i]) * act_scale);
            }
            assert!(out_q[o].is_finite());
            max_err = max_err.max((out_q[o] - acc_f32).abs());
            max_q_err = max_q_err.max((out_q[o] - acc_deq).abs());
        }
        assert!(
            max_q_err < 1e-4,
            "linear {in_dim}->{out_dim} dequant ref max_q_err={max_q_err}"
        );
        assert!(
            max_err < 0.05,
            "linear {in_dim}->{out_dim} max_abs_err={max_err}"
        );
    }

    // Depthwise dilated causal Conv1D matches f32 reference and respects causality
    let len = 17usize;
    for &dilation in &CONV_DILATIONS {
        let dw_w: Vec<i8> = (0..CONV_CHANNELS * 3).map(|_| rng.next_i8(64)).collect();
        let dw_scale: Vec<f32> = (0..CONV_CHANNELS).map(|_| rng.next_f32(0.002, 0.01)).collect();
        let dw_bias: Vec<f32> = (0..CONV_CHANNELS).map(|_| rng.next_f32(-0.2, 0.2)).collect();
        let x: Vec<f32> = (0..len * CONV_CHANNELS)
            .map(|_| rng.next_f32(-1.0, 1.0))
            .collect();

        let mut x_q = vec![0i8; x.len()];
        let act_scale = quantize_activations_i8(&x, &mut x_q);
        let mut out_q = vec![0.0_f32; x.len()];
        depthwise_conv1d_dilated_i8(
            &dw_w,
            &dw_scale,
            &dw_bias,
            &x_q,
            act_scale,
            len,
            CONV_CHANNELS,
            dilation,
            &mut out_q,
        );

        let mut max_err = 0.0_f32;
        for t in 0..len {
            for c in 0..CONV_CHANNELS {
                let mut acc = dw_bias[c];
                for k_idx in 0..3usize {
                    let offset = (2 - k_idx) * dilation;
                    if t >= offset {
                        let t_src = t - offset;
                        acc += (f32::from(dw_w[c * 3 + k_idx]) * dw_scale[c])
                            * x[t_src * CONV_CHANNELS + c];
                    }
                }
                let got = out_q[t * CONV_CHANNELS + c];
                assert!(got.is_finite());
                max_err = max_err.max((got - acc).abs());
            }
        }
        assert!(max_err < 0.05, "dw conv d={dilation} max_abs_err={max_err}");

        // Causality check: modifying quantized future step t=10 does not affect steps 0..10
        let mut x_q_f = x_q.clone();
        for c in 0..CONV_CHANNELS {
            x_q_f[10 * CONV_CHANNELS + c] = x_q_f[10 * CONV_CHANNELS + c].wrapping_neg();
        }
        let mut out_f = vec![0.0_f32; x.len()];
        depthwise_conv1d_dilated_i8(
            &dw_w,
            &dw_scale,
            &dw_bias,
            &x_q_f,
            act_scale,
            len,
            CONV_CHANNELS,
            dilation,
            &mut out_f,
        );
        for t in 0..10 {
            for c in 0..CONV_CHANNELS {
                assert_eq!(out_q[t * CONV_CHANNELS + c], out_f[t * CONV_CHANNELS + c]);
            }
        }
    }

    // All-zero and NaN/Inf resilience
    let zeros = [0.0_f32; 32];
    let mut zq = [1i8; 32];
    let z_scale = quantize_activations_i8(&zeros, &mut zq);
    assert_eq!(z_scale, 1.0);
    assert!(zq.iter().all(|&v| v == 0));

    let mut bad = [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0];
    rmsnorm_inplace(&mut bad, &[1.0; 4]);
    assert!(bad.iter().all(|v| v.is_finite()));
    let mut bad_r = [f32::NAN, -5.0, 3.0, 99.0];
    relu6_inplace(&mut bad_r);
    assert_eq!(bad_r, [0.0, 0.0, 3.0, 6.0]);
    let mut bad_s = [f32::NAN, -100.0, 0.0, 100.0];
    silu_inplace(&mut bad_s);
    assert!(bad_s.iter().all(|v| v.is_finite()));
    assert!((bad_s[3] - 100.0).abs() < 1e-4);
    let sm = softmax4([f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1.0]);
    assert!(sm.iter().all(|v| v.is_finite()));
    assert!((sm.iter().sum::<f32>() - 1.0).abs() < 1e-5);
}

#[test]
fn test_full_2m_model_inference_deterministic_and_bounded() {
    let (pk, sk) = ml_dsa_65::try_keygen().expect("ml-dsa-65 keygen");
    let pk_bytes = pk.into_bytes();
    let tensors = build_tensor_bytes(0x0123_4567_89AB_CDEF);
    let signed = sign_hmdl(&tensors, &sk);
    let verified = verify_hmdl_bytes(&signed, &pk_bytes).expect("verify 2M hmdl");
    let model = SentinelModel::from_verified(&verified).expect("build SentinelModel");
    assert_eq!(model.header().param_count, EXPECTED_PARAM_COUNT as u32);

    let mut rng = Xorshift64(0x55AA_55AA_1234_9999);
    let seq: Vec<[i16; EVENT_FEATURES]> = (0..WINDOW_LEN)
        .map(|_| core::array::from_fn(|_| (rng.next_i8(100) as i16) * 8))
        .collect();
    let summary: [f32; SUMMARY_FEATURES] = core::array::from_fn(|_| rng.next_f32(0.0, 1.0));

    let mut scratch = ScratchBuf::new();
    let out1 = model.infer(&seq, WINDOW_LEN, &summary, &mut scratch);
    let out2 = model.infer(&seq, WINDOW_LEN, &summary, &mut scratch);
    assert_eq!(out1.predicted_class, out2.predicted_class);
    assert_eq!(out1.confidence_q16, out2.confidence_q16);
    assert_eq!(out1.anomaly_mse_q16, out2.anomaly_mse_q16);
    for (p1, p2) in out1.probs.iter().zip(out2.probs.iter()) {
        assert_eq!(p1.to_bits(), p2.to_bits());
        assert!(p1.is_finite() && (0.0..=1.0).contains(p1));
    }
    let prob_sum: f32 = out1.probs.iter().sum();
    assert!((prob_sum - 1.0).abs() < 1e-4, "prob_sum={prob_sum}");
    let expected_conf = (out1.probs[out1.predicted_class.as_u8() as usize].clamp(0.0, 1.0)
        * 65_535.0)
        .round() as u16;
    assert_eq!(out1.confidence_q16, expected_conf);
    assert!(out1.anomaly_mse_q16 > 0);

    // Empty window returns safe Benign output
    let empty_out = model.infer(&seq, 0, &summary, &mut scratch);
    assert_eq!(empty_out.predicted_class, SentinelClass::Benign);
    assert_eq!(empty_out.confidence_q16, 0);
    assert_eq!(empty_out.anomaly_mse_q16, 0);
    assert_eq!(empty_out.probs, [1.0, 0.0, 0.0, 0.0]);

    // Non-finite summary entries are sanitized without producing NaN/Inf
    let mut bad_summary = summary;
    bad_summary[0] = f32::NAN;
    bad_summary[1] = f32::INFINITY;
    bad_summary[2] = f32::NEG_INFINITY;
    let bad_out = model.infer(&seq, 6, &bad_summary, &mut scratch);
    assert!(bad_out.probs.iter().all(|p| p.is_finite()));
    assert!((bad_out.probs.iter().sum::<f32>() - 1.0).abs() < 1e-4);
}

#[test]
fn test_linear_i8_simd_bit_exact_across_all_shapes() {
    let mut rng = Xorshift64(0x9E37_79B9_7F4A_7C15);
    let shapes = [
        (0usize, 5usize),
        (1, 1),
        (3, 7),
        (15, 5),
        (16, 4),
        (17, 6),
        (31, 4),
        (32, 128),
        (33, 9),
        (48, 4),
        (63, 7),
        (64, 48),
        (400, 1024),
        (512, 64),
        (1024, 512),
    ];
    for (in_dim, out_dim) in shapes {
        let mut w: Vec<i8> = (0..out_dim * in_dim).map(|_| rng.next_i8(127)).collect();
        let mut x_q: Vec<i8> = (0..in_dim).map(|_| rng.next_i8(127)).collect();
        if !w.is_empty() {
            w[0] = i8::MIN;
        }
        if !x_q.is_empty() {
            x_q[0] = i8::MIN;
        }
        let w_scale: Vec<f32> = (0..out_dim).map(|_| rng.next_f32(0.001, 0.02)).collect();
        let bias: Vec<f32> = (0..out_dim).map(|_| rng.next_f32(-1.0, 1.0)).collect();
        let act_scale = rng.next_f32(0.005, 0.05);

        let mut got = vec![-123.0_f32; out_dim];
        linear_i8_acc_i32(&w, &w_scale, &bias, &x_q, act_scale, &mut got);

        for o in 0..out_dim {
            let expected = if in_dim == 0 {
                if bias[o].is_finite() { bias[o] } else { 0.0 }
            } else {
                let mut acc: i32 = 0;
                for i in 0..in_dim {
                    acc = acc.wrapping_add(i32::from(w[o * in_dim + i]) * i32::from(x_q[i]));
                }
                let y = (acc as f32) * (w_scale[o] * act_scale) + bias[o];
                if y.is_finite() { y } else { 0.0 }
            };
            assert_eq!(
                got[o].to_bits(),
                expected.to_bits(),
                "bit-exact mismatch at shape ({in_dim},{out_dim}) row {o}: got={} expected={}",
                got[o],
                expected
            );
        }
    }

    // Verify branchless quantize_activations_i8 matches f32::round bit-for-bit on critical edges
    // including the famous 0.49999997 (0x3effffff) half-ULP boundary.
    let edges = [
        127.0_f32,
        -127.0,
        0.5,
        -0.5,
        f32::from_bits(0x3eff_ffff),
        -f32::from_bits(0x3eff_ffff),
        1.5,
        -1.5,
        126.5,
        -126.5,
        0.0,
        -0.0,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    let mut q_got = [0i8; 15];
    let scale = quantize_activations_i8(&edges, &mut q_got);
    assert_eq!(scale, 1.0);
    for (i, &x) in edges.iter().enumerate() {
        let xf = if x.is_finite() { x } else { 0.0 };
        let expected = (xf / scale).round().clamp(-127.0, 127.0) as i8;
        assert_eq!(q_got[i], expected, "quantize edge mismatch at idx={i} x={x}");
    }
}
