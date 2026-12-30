//! Names and paths have the limits of Linux, and count towards the quota of a session.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use haldir_core::{
    BuiltinResult, MAX_VFS_FILE_BYTES, MAX_VFS_NAME_BYTES, MAX_VFS_OVERLAY_BYTES,
    MAX_VFS_PATH_BYTES, ShellOutput, VfsDelta, VfsQuotaError, VirtualFs,
};

fn seeded() -> VirtualFs {
    VirtualFs::with_ubuntu_seed("canary-test-token-a1b2", "abc123nonce")
}

fn run(vfs: &mut VirtualFs, cwd: &mut String, line: &str) -> ShellOutput {
    match vfs.execute_builtin(cwd, line) {
        BuiltinResult::Handled(out) => out,
        BuiltinResult::NeedsLlm => panic!("`{line:.60}` must be handled by a builtin"),
    }
}

#[test]
fn test_too_long_names_are_refused_as_linux_does() {
    let mut vfs = seeded();
    let mut cwd = "/tmp".to_owned();
    let long = "n".repeat(MAX_VFS_NAME_BYTES + 1);
    let path = format!("/tmp{}", "/.".repeat(MAX_VFS_PATH_BYTES / 2));
    for name in [&long, &path] {
        for (line, exit_code, stderr) in [
            (format!("mkdir {name}"), 1, format!("mkdir: cannot create directory '{name}'")),
            (format!("mkdir -p {name}"), 1, format!("mkdir: cannot create directory '{name}'")),
            (format!("touch {name}"), 1, format!("touch: cannot touch '{name}'")),
            (format!("echo a > {name}"), 1, format!("bash: {name}")),
            (format!("cd {name}"), 1, format!("cd: {name}")),
            (format!("cat {name}"), 1, format!("cat: {name}")),
            (format!("ls {name}"), 2, format!("ls: cannot access '{name}'")),
            (format!("find {name}"), 1, format!("find: '{name}'")),
            (format!("rm {name}"), 1, format!("rm: cannot remove '{name}'")),
            (
                format!("cp /etc/passwd {name}"),
                1,
                format!("cp: cannot create regular file '{name}'"),
            ),
            (
                format!("mv /etc/passwd /etc/hosts {name}"),
                1,
                format!("mv: target '{name}'"),
            ),
        ] {
            let out = run(&mut vfs, &mut cwd, &line);
            let expected = format!("{stderr}: File name too long\n");
            assert_eq!((out.exit_code, out.stderr), (exit_code, expected), "`{line:.30}`");
        }
    }
    assert_eq!((vfs.overlay_inode_count(), cwd.as_str()), (0, "/tmp"));

    // The longest name that Linux accepts still works.
    let longest = "n".repeat(MAX_VFS_NAME_BYTES);
    assert_eq!(run(&mut vfs, &mut cwd, &format!("mkdir {longest}")).stderr, "");
    assert_eq!(run(&mut vfs, &mut cwd, &format!("cd {longest}")).stderr, "");
    assert_eq!(cwd, format!("/tmp/{longest}"));
}

#[test]
fn test_names_count_towards_the_quota() {
    let mut vfs = seeded();
    let mut cwd = "/".to_owned();
    let files: Vec<VfsDelta> = (0..15)
        .map(|idx| VfsDelta::WriteFile {
            path: format!("/tmp/f{idx}"),
            content: "x".repeat(MAX_VFS_FILE_BYTES),
        })
        .collect();
    vfs.apply_deltas(&files).expect("below the quota");
    let long = format!("/{}", vec!["d".repeat(200); 15].join("/"));
    assert_eq!(run(&mut vfs, &mut cwd, &format!("mkdir -p {long}")).stderr, "");
    let mut refused = 0;
    for idx in 0..200 {
        let out = run(&mut vfs, &mut cwd, &format!("mkdir {long}/{idx}"));
        refused += usize::from(out.stderr.ends_with("': Disk quota exceeded\n"));
    }
    assert!(refused > 150, "{refused} of 200 long names were refused");
    let held: usize = vfs
        .export_overlay()
        .iter()
        .map(|delta| match delta {
            VfsDelta::Mkdir { path } => path.len(),
            VfsDelta::WriteFile { path, content } => path.len() + content.len(),
            VfsDelta::Remove { path } => panic!("nothing removed {path}"),
            VfsDelta::Times { .. } => 0,
        })
        .sum();
    assert!(held <= MAX_VFS_OVERLAY_BYTES, "{held} bytes held");
    assert_eq!(held, vfs.overlay_bytes());

    // Removing makes room again.
    assert_eq!(run(&mut vfs, &mut cwd, "rm /tmp/f0").stderr, "");
    assert_eq!(run(&mut vfs, &mut cwd, &format!("mkdir {long}/again")).stderr, "");
}

#[test]
fn test_an_overlay_of_an_older_version_still_loads() {
    // The content alone fills the quota, which was allowed when names were not counted.
    let mut stored: Vec<VfsDelta> = (0..16)
        .map(|idx| VfsDelta::WriteFile {
            path: format!("/tmp/f{idx}"),
            content: "x".repeat(MAX_VFS_FILE_BYTES),
        })
        .collect();
    let long = format!("/tmp/{}", "n".repeat(4000));
    stored.insert(0, VfsDelta::Mkdir { path: long.clone() });
    stored.insert(0, VfsDelta::Remove { path: "/etc/hosts".to_owned() });
    stored.push(VfsDelta::WriteFile { path: format!("{long}/file"), content: String::new() });

    let mut vfs = seeded();
    assert!(matches!(
        vfs.apply_deltas(&stored),
        Err(VfsQuotaError::NameTooLong { len: 4000, max: MAX_VFS_NAME_BYTES })
    ));
    vfs.restore_overlay(&stored).expect("an old overlay loads");
    assert_eq!(vfs.read_file("/tmp/f15").map(str::len), Some(MAX_VFS_FILE_BYTES));
    assert_eq!(vfs.read_file("/etc/hosts"), None);
    assert_eq!(vfs.overlay_inode_count(), 17, "all but what nobody can name any more");

    // It is saved and loaded again as it is, and takes nothing new before something is removed.
    let mut again = seeded();
    again.restore_overlay(&vfs.export_overlay()).expect("loads again");
    assert_eq!(again, vfs);
    let mut cwd = "/tmp".to_owned();
    let full = "mkdir: cannot create directory 'a': Disk quota exceeded\n";
    assert_eq!(run(&mut vfs, &mut cwd, "mkdir a").stderr, full);
    assert_eq!(run(&mut vfs, &mut cwd, "rm f0").stderr, "");
    assert_eq!(run(&mut vfs, &mut cwd, "mkdir a").stderr, "");
}
