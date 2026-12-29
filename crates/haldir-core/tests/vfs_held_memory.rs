//! What one command line may hold. The peak of the resident memory of this process is measured, so
//! everything counts that a command keeps, whatever it prints in the end. There is one test in this
//! file, because other tests in the same process would count too.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use haldir_core::{BuiltinResult, ScanBudget, VfsDelta, VirtualFs};

/// A line may look at 4 MiB (`ScanBudget`). What it keeps of that has headers and spare room.
const MAX_HELD: usize = 24 * 1024 * 1024;

/// `VmRSS` or `VmHWM` of this process in bytes.
fn memory(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status.lines().find(|line| line.starts_with(field)).expect(field);
    let kib = line.split_whitespace().nth(1).expect("number");
    kib.parse::<usize>().expect("number") * 1024
}

/// Peak of the memory that `work` took on top of what was in use.
fn held_by(work: impl FnOnce()) -> usize {
    std::fs::write("/proc/self/clear_refs", "5").expect("reset the peak");
    let before = memory("VmRSS:");
    work();
    memory("VmHWM:").saturating_sub(before)
}

#[test]
fn test_no_line_holds_more_than_it_pays_for() {
    let mut seeded = VirtualFs::with_ubuntu_seed("canary-test-token-a1b2", "abc123nonce");
    // Ten names of the greatest length, one below the other, and room for as many `..`.
    let deep = format!("/{}", vec!["d".repeat(255); 10].join("/"));
    let up = format!("{deep}{}", "/..".repeat(10));
    let mut deltas = vec![VfsDelta::Mkdir { path: deep.clone() }];
    deltas.extend((0..200).map(|idx| VfsDelta::Mkdir { path: format!("/tmp/{idx}") }));
    seeded.apply_deltas(&deltas).expect("within the quota");

    let lines = [
        ("many batches", "/", format!("find {up} {}", "-exec w {} + ".repeat(300))),
        ("one long word", "/", format!("find {up} -exec w {} \\;", "{}".repeat(20_000))),
        ("operands of ls", deep.as_str(), format!("ls -d {}", ". ".repeat(20_000))),
    ];
    let mut too_much = Vec::new();
    for (what, cwd, line) in lines {
        let mut vfs = seeded.clone();
        let mut cwd = cwd.to_owned();
        let held = held_by(|| {
            let mut budget = ScanBudget::new();
            let result = vfs.execute_builtin_with_home(&mut cwd, "/root", &line, &mut budget);
            assert!(matches!(result, BuiltinResult::Handled(_)), "{what} needs no model");
        });
        eprintln!("{what}: {} KiB", held / 1024);
        if held > MAX_HELD {
            too_much.push(what);
        }
    }
    assert!(too_much.is_empty(), "{too_much:?} held more than {MAX_HELD} bytes");
}
