//! Pure-safe Rust INT8 behavioral inference engine and `ML-DSA-65` `.hmdl` verifier.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod hmdl;
mod lru;
pub mod matmul;
pub mod model;
mod model_load;
pub mod sandbox;
pub mod server;
mod server_io;
pub mod window;
