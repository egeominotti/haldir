use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=proto/tetragon.proto");

    // Compile protobuf definitions in pure Rust so builds never require an external `protoc`.
    let file_descriptors = protox::compile(["proto/tetragon.proto"], ["proto"])?;

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(file_descriptors)?;

    Ok(())
}
