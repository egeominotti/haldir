//! Pure-safe Rust INT8 behavioral inference engine and `ML-DSA-65` `.hmdl` verifier.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod hmdl;
pub mod matmul;
pub mod model;
mod model_load;
