//! The allocator counts bits with a function of `libgcc`, which Rust does not link for musl.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let musl = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "musl");
    if musl { println!("cargo:rustc-link-arg=-lgcc"); }
}
