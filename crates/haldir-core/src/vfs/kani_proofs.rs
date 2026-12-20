use super::*;

#[kani::proof]
pub fn verify_vfs_quotas_never_exceeded() {
    let inodes: usize = kani::any();
    let old_file_bytes: usize = kani::any();
    let new_file_bytes: usize = kani::any();
    let current_overlay_bytes: usize = kani::any();
    let depth: usize = kani::any();
    let is_new_inode: bool = kani::any();

    if let Ok((next_inodes, next_bytes)) = validate_overlay_write(
        inodes,
        old_file_bytes,
        new_file_bytes,
        current_overlay_bytes,
        depth,
        is_new_inode,
    ) {
        assert!(next_inodes <= MAX_VFS_INODES);
        assert!(new_file_bytes <= MAX_VFS_FILE_BYTES);
        assert!(next_bytes <= MAX_VFS_OVERLAY_BYTES);
        assert!(depth <= MAX_VFS_PATH_DEPTH);
    }
}
