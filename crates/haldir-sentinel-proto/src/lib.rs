//! Pure Sans-IO protocol, feature extraction, sliding-window ring, and `.hmdl` v1
//! envelope definitions shared by `haldir-core`, `haldir-sentinel`, `haldir-sentinel-train`,
//! and `fuzz/`.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod arch;
pub mod behavior_kv;
mod behavior_kv_codec;
mod behavior_kv_parse;
pub mod features;
mod features_classify;
mod hmdl_codec;
pub mod hmdl_format;
pub mod window_ring;
pub mod wire;
