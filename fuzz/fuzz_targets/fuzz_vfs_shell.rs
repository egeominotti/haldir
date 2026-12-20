#![no_main]

use haldir_core::{
    BuiltinResult, MAX_SHELL_OUTPUT_BYTES, MAX_VFS_INODES, MAX_VFS_OVERLAY_BYTES, VirtualFs,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut vfs = VirtualFs::with_ubuntu_seed("AKIAFUZZCANARY000001", "fuzz-readme-nonce");
    let mut cwd = String::from("/home/deploy");

    for cmd in text.lines().take(16) {
        if let BuiltinResult::Handled(out) = vfs.execute_builtin(&mut cwd, cmd) {
            assert!(out.stdout.len() <= MAX_SHELL_OUTPUT_BYTES);
            assert!(out.stderr.len() <= MAX_SHELL_OUTPUT_BYTES);
        }
        assert!(vfs.overlay_inode_count() <= MAX_VFS_INODES);
        assert!(vfs.overlay_bytes() <= MAX_VFS_OVERLAY_BYTES);
    }
});
