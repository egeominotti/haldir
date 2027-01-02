//! Offline pure-Rust trainer, Caddy log calibrator, INT8 quantizer, and `ML-DSA-65` signer
//! for Haldir Sentinel (`DualHeadDilatedConvMlpV1`).
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod augment;
pub mod caddy_extract;
mod caddy_parse;
mod caddy_session;
mod calibrate;
pub mod dataset;
pub mod error;
pub mod export;
pub mod kv_extract;
mod kv_export;
pub mod kv_overrides;
pub mod nn_bwd;
mod nn_bwd_layers;
pub mod nn_fwd;
mod nn_fwd_layers;
pub mod nn_optim;
pub mod nn_params;
pub mod nn_train;
mod nn_train_cfg;
pub mod pu_trim;
pub mod qat;
pub mod quantize;
pub mod quantize_eval;
mod sim_attacks;
mod sim_attacks_web;
mod sim_benign;
pub mod sim_gen;
