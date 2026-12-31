#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::*;
use serde_json::Value;
use tempfile::tempdir;

#[test]
fn rotates_backups_preserves_complete_json_lines_and_enforces_0600() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("nested").join("audit.jsonl");
    let mut writer = RotatingAuditWriter::open(&path, 90, 2).expect("open writer");

    for seq in 0..8u32 {
        let line = format!("{{\"seq\":{seq},\"event_kind\":\"security_audit\"}}\n");
        writer.write_all(line.as_bytes()).expect("write line");
    }
    writer.flush().expect("flush");

    let b1 = backup_path(&path, 1);
    let b2 = backup_path(&path, 2);
    let b3 = backup_path(&path, 3);
    assert!(path.exists(), "active audit file must exist");
    assert!(b1.exists(), "backup .1 must exist");
    assert!(b2.exists(), "backup .2 must exist");
    assert!(!b3.exists(), "backup .3 must be dropped by max_backups=2");

    let mut seen = Vec::new();
    for file_path in [&b2, &b1, &path] {
        #[cfg(unix)]
        {
            let mode = fs::metadata(file_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", file_path.display());
        }
        let content = fs::read_to_string(file_path).expect("read file");
        assert!(!content.is_empty());
        for line in content.lines() {
            let parsed: Value = serde_json::from_str(line).expect("complete valid JSON line");
            seen.push(parsed["seq"].as_u64().expect("seq"));
        }
    }
    // Oldest lines dropped, newest retained in strict order with zero split lines.
    assert_eq!(seen.last().copied(), Some(7));
    assert!(seen.windows(2).all(|w| w[1] == w[0] + 1));
    assert!(seen.len() < 8, "oldest records should have been rotated out");
}

#[test]
fn zero_backups_truncates_in_place_and_recovers_after_external_unlink() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let mut writer = RotatingAuditWriter::open(&path, 50, 0).expect("open writer");

    writer.write_all(b"{\"seq\":1,\"msg\":\"first-line-padding\"}\n").expect("w1");
    writer.write_all(b"{\"seq\":2,\"msg\":\"second-line-padding\"}\n").expect("w2");
    assert!(!backup_path(&path, 1).exists());
    let after_trunc = fs::read_to_string(&path).expect("read");
    assert_eq!(after_trunc.lines().count(), 1);
    assert_eq!(serde_json::from_str::<Value>(after_trunc.trim()).expect("json")["seq"], 2);

    fs::remove_file(&path).expect("external unlink");
    writer.write_all(b"{\"seq\":3,\"msg\":\"after-unlink\"}\n").expect("w3");
    let recreated = fs::read_to_string(&path).expect("read recreated");
    assert_eq!(serde_json::from_str::<Value>(recreated.trim()).expect("json")["seq"], 3);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlink_target_without_touching_permissions_or_contents() {
    let dir = tempdir().expect("tempdir");
    let target = dir.path().join("victim.txt");
    fs::write(&target, b"keep-me\n").expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let link = dir.path().join("audit.jsonl");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");
    let err = RotatingAuditWriter::open(&link, 1024, 2).err().expect("refuse symlink");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(fs::metadata(&target).expect("meta").permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::read(&target).expect("read"), b"keep-me\n");
}

fn line(seq: u32) -> String {
    format!("{{\"seq\":{seq},\"event_kind\":\"security_audit\"}}\n")
}

fn seqs(path: &Path) -> Vec<u64> {
    let text = fs::read_to_string(path).expect("read");
    let seq = |line| serde_json::from_str::<Value>(line).expect("complete line")["seq"].as_u64().expect("seq");
    text.lines().map(seq).collect()
}

#[test]
fn a_rotation_that_fails_does_not_stop_the_log() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    // Stands for every reason why the file cannot be renamed, such as a mount of the single file.
    fs::create_dir(backup_path(&path, 1)).expect("in the way of the backup");
    let mut writer = RotatingAuditWriter::open(&path, 60, 1).expect("open writer");
    for seq in 0..50 {
        writer.write_all(line(seq).as_bytes()).expect("the event is kept");
        assert_eq!(seqs(&path).last().copied(), Some(u64::from(seq)));
        assert!(fs::metadata(&path).expect("meta").len() <= 120, "no more than both files together");
    }

    fs::remove_dir(backup_path(&path, 1)).expect("out of the way");
    writer.write_all(line(50).as_bytes()).expect("write");
    assert_eq!(seqs(&path), [50], "rotated as soon as it is possible");
    assert_eq!(seqs(&backup_path(&path, 1)).last().copied(), Some(49));
}

#[test]
fn rotations_that_fail_do_not_use_up_the_backups() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    fs::create_dir(backup_path(&path, 1)).expect("in the way of the backup");
    for idx in 2..=4 {
        fs::write(backup_path(&path, idx), line(100 + u32::try_from(idx).expect("small"))).expect("old backup");
    }
    let mut writer = RotatingAuditWriter::open(&path, 60, 4).expect("open writer");
    for seq in 0..5 {
        writer.write_all(line(seq).as_bytes()).expect("the event is kept");
    }
    // One is dropped by the first try, as by every rotation.
    assert_eq!(seqs(&backup_path(&path, 3)), [102]);
    assert_eq!(seqs(&backup_path(&path, 4)), [103]);
}

/// logrotate has moved the file away in a directory that only root can write, and will create the
/// new one in a moment.
#[cfg(unix)]
#[test]
fn an_event_during_a_rotation_by_others_is_kept() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let moved = dir.path().join("moved");
    let chmod = |mode| fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).expect("chmod");
    let mut writer = RotatingAuditWriter::open(&path, 1_000, 2).expect("open writer");
    writer.write_all(line(1).as_bytes()).expect("write");

    fs::rename(&path, &moved).expect("rename");
    chmod(0o500);
    if File::create(dir.path().join("probe")).is_ok() {
        return; // root may write everywhere
    }
    let written = writer.write_all(line(2).as_bytes());
    chmod(0o700);
    written.expect("the event is kept");
    assert_eq!(seqs(&moved), [1, 2]);

    File::create(&path).expect("the new file");
    writer.write_all(line(3).as_bytes()).expect("write");
    assert_eq!(seqs(&path), [3]);
}

#[cfg(unix)]
#[test]
fn a_symlink_put_in_place_of_the_open_log_is_refused() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"keep-me\n").expect("write victim");
    let mut writer = RotatingAuditWriter::open(&path, 60, 2).expect("open writer");
    writer.write_all(line(1).as_bytes()).expect("write");
    fs::remove_file(&path).expect("remove");
    std::os::unix::fs::symlink(&victim, &path).expect("create symlink");
    for seq in 2..5 {
        let err = writer.write_all(line(seq).as_bytes()).expect_err("refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(fs::read(&victim).expect("read"), b"keep-me\n");
}

#[cfg(unix)]
#[test]
fn failed_reopen_after_rotation_never_truncates_rotated_backup_1() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let b1 = backup_path(&path, 1);
    let mut writer = RotatingAuditWriter::open(&path, 60, 1).expect("open writer");
    let first = line(1);
    writer.write_all(first.as_bytes()).expect("write 1");

    // Simulate rename(audit.jsonl -> audit.jsonl.1) succeeding while reopen(true) failed.
    fs::rename(&path, &b1).expect("rename to .1");
    {
        let mut inner = writer.0.lock().expect("lock");
        inner.holding_rotated_backup = true;
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("chmod 0500");
    if File::create(dir.path().join("probe")).is_ok() {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        return; // root bypasses 0500
    }

    // Writing more than max_total_bytes must error rather than truncating audit.jsonl.1.
    let big = format!("{{\"seq\":2,\"pad\":\"{}\"}}\n", "x".repeat(200));
    assert!(writer.write_all(big.as_bytes()).is_err(), "reopen must fail while dir is 0500");
    assert_eq!(fs::read_to_string(&b1).expect("read .1"), first, "rotated backup .1 must remain intact");

    // Once the directory is writable again, the next write cleanly reopens audit.jsonl.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let third = line(3);
    writer.write_all(third.as_bytes()).expect("recover after reopen");
    assert_eq!(fs::read_to_string(&b1).expect("read .1"), first, "backup .1 must stay untouched");
    assert_eq!(fs::read_to_string(&path).expect("read active"), third);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_open_clears_o_nonblock_after_opening_regular_file() {
    use rustix::fs::{OFlags, fcntl_getfl};
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let writer = RotatingAuditWriter::open(&path, 1024, 1).expect("open");
    let inner = writer.0.lock().expect("lock");
    let flags = fcntl_getfl(&inner.file).expect("fcntl_getfl");
    assert!(!flags.contains(OFlags::NONBLOCK), "O_NONBLOCK must be cleared on regular audit fd");
}
