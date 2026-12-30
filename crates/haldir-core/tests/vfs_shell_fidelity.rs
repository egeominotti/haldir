//! Regression tests for shell behaviour an attacker can compare with a real Ubuntu host. Expected
//! texts were taken from GNU coreutils, grep, findutils and bash.

use std::sync::Arc;

use haldir_core::{
    BuiltinResult, Company, MAX_VFS_FILE_BYTES, MAX_VFS_INODES, PassiveOnlySanitizer, ReaderKeys, ScanBudget,
    ShellHost, ShellOutput, VfsDelta, VirtualFs, Visit, detect_lateral_movement_command,
};

struct Shell {
    vfs: VirtualFs,
    cwd: String,
}

impl Shell {
    fn new() -> Self {
        Self {
            vfs: VirtualFs::with_ubuntu_seed("CANARY_DB_SECRET_999", "SEMANTIC_NONCE_4242"),
            cwd: "/home/deploy".to_owned(),
        }
    }

    /// `root` on another machine, for lines that go through the whole disk.
    fn as_root() -> Self {
        let secret = || "CANARY".to_owned();
        let host = ShellHost::new(Visit {
            company: Arc::new(Company::of(&[0; 32])),
            keys: ReaderKeys { aws_key_id: secret(), aws_secret: secret(), bearer: secret(), api_key: secret() },
            note: "note".to_owned(),
            user: "root".to_owned(),
            accounts: vec!["root".to_owned()],
            address: "203.0.113.7".parse().expect("an address"),
            port: 40_112,
            key: None,
            since_ms: 1_798_655_280_000,
        });
        Self { cwd: host.home(), vfs: VirtualFs::of_host(Arc::new(host), 1_798_655_285_000) }
    }

    fn run(&mut self, cmd: &str) -> ShellOutput {
        match self.vfs.execute_builtin(&mut self.cwd, cmd) {
            BuiltinResult::Handled(out) => out,
            BuiltinResult::NeedsLlm => panic!("`{cmd}` must be handled by a builtin"),
        }
    }

    /// Runs a command that must succeed without error output.
    fn ok(&mut self, cmd: &str) -> String {
        let out = self.run(cmd);
        assert_eq!(
            (out.exit_code, out.stderr.as_str()),
            (0, ""),
            "`{cmd}` failed"
        );
        out.stdout
    }

    fn write(&mut self, path: &str, content: &str) {
        self.vfs
            .apply_deltas(&[VfsDelta::WriteFile {
                path: path.to_owned(),
                content: content.to_owned(),
            }])
            .expect("seed test file");
    }
}

#[test]
fn test_cp_and_mv_take_the_last_operand_as_destination() {
    let mut sh = Shell::new();
    let hosts = sh.vfs.read_file("/etc/hosts").expect("seeded").to_owned();
    sh.ok("cp /etc/passwd /etc/hosts /tmp");
    assert_eq!(sh.vfs.read_file("/etc/hosts"), Some(hosts.as_str()));
    assert_eq!(sh.vfs.read_file("/tmp/hosts"), Some(hosts.as_str()));
    assert_eq!(
        sh.vfs.read_file("/tmp/passwd"),
        sh.vfs.read_file("/etc/passwd")
    );

    sh.ok("echo 1 > /tmp/a");
    sh.ok("echo 2 > /tmp/b");
    sh.ok("mkdir /tmp/d");
    sh.ok("mv /tmp/a /tmp/b /tmp/d");
    assert_eq!(sh.vfs.read_file("/tmp/d/a"), Some("1\n"));
    assert_eq!(sh.vfs.read_file("/tmp/d/b"), Some("2\n"));
    assert_eq!(sh.vfs.read_file("/tmp/a"), None);
    assert_eq!(sh.vfs.read_file("/tmp/b"), None);

    // Several sources need a directory, and a refused command changes nothing.
    sh.cwd = "/tmp/d".to_owned();
    let before = sh.vfs.clone();
    for (cmd, stderr) in [
        ("cp a b a", "cp: target 'a': Not a directory\n"),
        (
            "mv a b nope",
            "mv: target 'nope': No such file or directory\n",
        ),
        ("cp a", "cp: missing destination file operand after 'a'\n"),
        ("cp a a", "cp: 'a' and 'a' are the same file\n"),
        (
            "cp -r /tmp/d /tmp/d",
            "cp: cannot copy a directory, '/tmp/d', into itself, '/tmp/d/d'\n",
        ),
        (
            "mv a /etc/passwd/x",
            "mv: cannot stat '/etc/passwd/x': Not a directory\n",
        ),
    ] {
        let out = sh.run(cmd);
        assert_eq!(
            (out.exit_code, out.stderr.lines().next()),
            (1, stderr.lines().next()),
            "{cmd}"
        );
        assert_eq!(sh.vfs, before, "`{cmd}` changed the filesystem");
    }

    // `-t` names the destination, and then every operand is a source.
    sh.ok("mkdir /tmp/t /tmp/moved");
    sh.ok("mv -t /tmp/t /tmp/moved");
    assert_eq!(sh.ok("ls -d /tmp/t/moved"), "/tmp/t/moved\n");
    sh.ok("cp -t /tmp/t a b");
    sh.ok("cp --target-directory=/tmp/t/moved a");
    sh.ok("cp -rt/tmp/t /srv");
    assert_eq!(sh.ok("ls /tmp/t"), "a\nb\nmoved\nsrv\n");
    assert_eq!(sh.vfs.read_file("/tmp/t/moved/a"), Some("1\n"));
    for (cmd, stderr) in [
        (
            "cp -t /nope a",
            "cp: target directory '/nope': No such file or directory\n",
        ),
        (
            "mv --target-directory a b",
            "mv: target directory 'a': Not a directory\n",
        ),
        (
            "cp a -t",
            "cp: option requires an argument -- 't'\nTry 'cp --help' for more information.\n",
        ),
    ] {
        assert_eq!(sh.run(cmd).stderr, stderr, "`{cmd}`");
    }

    // A failing source does not stop the others, and two sources never overwrite each other.
    let out = sh.run("cp a nope b /srv");
    assert_eq!(
        (out.exit_code, out.stderr.as_str()),
        (1, "cp: cannot stat 'nope': No such file or directory\n")
    );
    assert_eq!(sh.vfs.read_file("/srv/b"), Some("2\n"));
    let out = sh.run("mv /srv/a a /home");
    assert_eq!(
        out.stderr,
        "mv: will not overwrite just-created '/home/a' with 'a'\n"
    );
    assert_eq!(sh.vfs.read_file("/tmp/d/a"), Some("1\n"));
}

#[test]
fn test_failed_mv_leaves_no_partial_copy() {
    let mut sh = Shell::new();
    sh.ok("mkdir /tmp/src /tmp/dst");
    for name in ["a", "b", "c"] {
        sh.ok(&format!("echo {name} > /tmp/src/{name}"));
    }
    for idx in sh.vfs.overlay_inode_count()..MAX_VFS_INODES - 2 {
        sh.ok(&format!("touch /tmp/fill{idx}"));
    }
    let before = sh.vfs.clone();
    let out = sh.run("mv /tmp/src /tmp/dst");
    assert_eq!(out.exit_code, 1);
    assert!(
        out.stderr.ends_with(": Disk quota exceeded\n"),
        "{}",
        out.stderr
    );
    assert_eq!(sh.vfs, before);
}

#[test]
fn test_grep_honours_its_options_and_patterns() {
    let mut sh = Shell::new();
    let sshd = sh.ok("ps aux | grep sshd | grep -v grep");
    assert!(sshd.contains("/usr/sbin/sshd"), "{sshd}");

    let others = sh.ok("grep -v root /etc/passwd");
    assert_eq!(others.lines().count(), 25);
    assert!(others.lines().all(|l| !l.starts_with("root:")));

    let root = "root:x:0:0:root:/root:/bin/bash\n";
    let deploy = "deploy:x:1000:1000:,,,:/home/deploy:/bin/bash\n";
    for (cmd, stdout) in [
        ("grep -c root /etc/passwd", "1\n"),
        ("grep -vc root /etc/passwd", "25\n"),
        ("grep -q root /etc/passwd", ""),
        ("grep -qc root /etc/passwd", ""),
        ("grep -A0 -m1 -C1 root /etc/passwd", root),
        ("grep -l root /etc/passwd /etc/hostname", "/etc/passwd\n"),
        ("grep -L root /etc/passwd /etc/hostname", "/etc/hostname\n"),
        ("grep --color=auto root /etc/passwd", root),
        ("grep '^root' /etc/passwd", root),
        ("grep -m1 : /etc/passwd", root),
        ("grep -w Root -i /etc/passwd", root),
        (
            "grep -h -e '^dep' -e ^root /etc/passwd",
            &format!("{root}{deploy}"),
        ),
        (
            "grep -E 'root|deploy' /etc/passwd",
            &format!("{root}{deploy}"),
        ),
        (
            "grep 'root\\|deploy' /etc/passwd",
            &format!("{root}{deploy}"),
        ),
        (
            "grep \"root\\|deploy\" /etc/passwd",
            &format!("{root}{deploy}"),
        ),
        (
            "grep -E '^(root|deploy):.*bash$' /etc/passwd",
            &format!("{root}{deploy}"),
        ),
        ("grep -oE '^d.*[0-9]{4}:' /etc/passwd", "deploy:x:1000:1000:\n"),
        ("grep -on 'o[a-z]*' /etc/hostname", "1:od\n"),
        ("grep -x prod.app.01 /etc/hostname", "prod-app-01\n"),
        (
            "grep -F prod.app /etc/hostname /etc/hostname -c",
            "/etc/hostname:0\n/etc/hostname:0\n",
        ),
        ("echo 'a+b' | grep 'a+b'", "a+b\n"),
        ("echo aab | grep -oE 'a+'", "aa\n"),
        ("echo a.b | grep -o '\\.'", ".\n"),
        (
            "grep -n -A1 root /etc/passwd",
            "1:root:x:0:0:root:/root:/bin/bash\n2-daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        ),
        (
            "grep -B1 -H www /etc/passwd",
            "/etc/passwd-proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n\
             /etc/passwd:www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
        ),
        (
            "grep -A0 -e root -e deploy /etc/passwd",
            &format!("{root}--\n{deploy}"),
        ),
        ("grep -c \"^$\" /srv/app/README.md", "4\n"),
        ("grep -c bash$ /etc/passwd", "2\n"),
        (
            "grep -r --include=*.yml billing_prod /srv",
            "/srv/app/config/database.yml:  database: billing_prod\n",
        ),
    ] {
        let out = sh.run(cmd);
        assert_eq!(out.stdout, stdout, "`{cmd}`");
        assert_eq!(out.stderr, "", "`{cmd}`");
    }
    assert_eq!(
        sh.ok("grep -C1 -e root -e deploy /etc/passwd")
            .lines()
            .nth(2),
        Some("--"),
        "separate context groups are divided"
    );

    sh.cwd = "/srv/app".to_owned();
    assert_eq!(sh.ok("grep -rl billing_prod ."), "./.env\n./config/database.yml\n");
    assert_eq!(sh.ok("grep -rl billing_prod"), ".env\nconfig/database.yml\n");

    // Lines of a program file are not printed, unless they are asked for as text.
    for (cmd, stdout) in [
        (
            "grep -r ELF /usr/bin/ls",
            "grep: /usr/bin/ls: binary file matches\n",
        ),
        ("grep -c ELF /usr/bin/ls", "1\n"),
        ("grep -ao ELF /usr/bin/ls", "ELF\n"),
        ("grep -rlI ELF /usr/bin /usr/sbin", ""),
        ("grep -Ic ELF /usr/bin/ls", "0\n"),
    ] {
        assert_eq!(sh.run(cmd).stdout, stdout, "`{cmd}`");
    }

    for (cmd, code, stderr) in [
        ("grep nosuch /etc/passwd", 1, ""),
        ("grep -s x /nope", 2, ""),
        ("grep -qc nosuch /etc/passwd", 1, ""),
        ("grep -qL nosuch /etc/passwd", 1, ""),
        ("grep -q root /etc/passwd /nope", 0, ""),
        ("grep -Y x /etc/passwd", 2, "grep: invalid option -- 'Y'"),
        (
            "grep --nope x /etc/passwd",
            2,
            "grep: unrecognized option '--nope'",
        ),
        ("grep -A", 2, "grep: option requires an argument -- 'A'"),
        (
            "grep '[a' /etc/passwd",
            2,
            "grep: Unmatched [, [^, [:, [., or [=",
        ),
        ("grep '[z-a]' /etc/passwd", 2, "grep: Invalid range end"),
        (
            "grep -E 'a{2,1}' /etc/passwd",
            2,
            "grep: Invalid content of \\{\\}",
        ),
        (
            "grep -E '((a{1000}){1000}){1000}' /etc/passwd",
            2,
            "grep: Regular expression too big",
        ),
        ("grep -E '(' /etc/passwd", 2, "grep: Unmatched ( or \\("),
        ("grep", 2, "Usage: grep [OPTION]... PATTERNS [FILE]..."),
    ] {
        let out = sh.run(cmd);
        assert_eq!((out.exit_code, out.stdout.as_str()), (code, ""), "`{cmd}`");
        assert_eq!(out.stderr.lines().next().unwrap_or(""), stderr, "`{cmd}`");
    }
}

#[test]
fn test_seeded_config_files_keep_their_indentation() {
    let mut sh = Shell::new();
    let yml = sh.ok("cat /srv/app/config/database.yml");
    assert!(
        yml.starts_with("production:\n  adapter: postgresql\n"),
        "{yml}"
    );
    assert!(
        yml.contains("\n  password: CANARY_DB_SECRET_999\n"),
        "{yml}"
    );
    let ssh = sh.ok("cat /home/deploy/.ssh/config");
    assert!(
        ssh.contains("Host prod-db-01\n    HostName 10.240.0.12\n    User dbadmin\n"),
        "{ssh}"
    );
    let addr = sh.ok("ip addr");
    assert!(addr.contains("\n    inet 10.240.0.8/24"), "{addr}");
    assert!(addr.contains("\n       valid_lft forever"), "{addr}");
}

#[test]
fn test_unquoted_tilde_expands_to_a_home_directory() {
    let mut sh = Shell::new();
    assert_eq!(
        sh.ok("cat ~/.ssh/config"),
        sh.ok("cat /home/deploy/.ssh/config")
    );
    assert_eq!(
        sh.ok("cat ~deploy/.bashrc"),
        sh.ok("cat /home/deploy/.bashrc")
    );
    sh.ok("echo k >> ~/.ssh/authorized_keys");
    assert_eq!(
        sh.vfs.read_file("/home/deploy/.ssh/authorized_keys"),
        Some("k\n")
    );
    sh.ok("cd ~/.ssh");
    assert_eq!(sh.cwd, "/home/deploy/.ssh");
    assert_eq!(sh.run("cd ~root").stderr, "cd: /root: Permission denied\n");
    assert_eq!(sh.cwd, "/home/deploy/.ssh");
    sh.ok("cd");
    assert_eq!(sh.cwd, "/home/deploy");
    assert_eq!(
        sh.ok("echo ~ ~/x ~/'y z' '~/x' \"~\" \\~ a~ ~\"/x\" ~nobody ~somebody"),
        "/home/deploy /home/deploy/x /home/deploy/y z ~/x ~ ~ a~ ~/x /nonexistent ~somebody\n"
    );
    assert_eq!(sh.ok("echo ~/x | cat"), "/home/deploy/x\n");
}

#[test]
fn test_find_applies_predicates_and_prints_start_relative_paths() {
    let mut sh = Shell::new();
    for cmd in [
        "find / -perm -4000 -type f",
        "find / -perm -u=s -type f",
        "find / -perm /6000",
    ] {
        let suid = Shell::as_root().ok(cmd);
        assert!(
            suid.lines().all(|p| p.ends_with("/sudo")),
            "`{cmd}` listed {suid}"
        );
    }
    sh.ok("mkdir /tmp/dir");
    sh.ok("touch /tmp/dir/empty.TXT");
    for (cmd, stdout) in [
        ("find /srv /home -iname readme.md", "/srv/app/README.md\n"),
        ("find . -name .bashrc", "./.bashrc\n"),
        ("find -name .bashrc", "./.bashrc\n"),
        ("find /tmp /etc -name passwd", "/etc/passwd\n"),
        ("find /tmp/ -mindepth 1", "/tmp/dir\n/tmp/dir/empty.TXT\n"),
        ("find /tmp /tmp/dir -prune", "/tmp\n/tmp/dir\n"),
        ("find /tmp -type d", "/tmp\n/tmp/dir\n"),
        ("find /tmp -type f -empty", "/tmp/dir/empty.TXT\n"),
        (
            "find /tmp /etc/hostname -newer /etc/hostname",
            "/tmp\n/tmp/dir\n/tmp/dir/empty.TXT\n",
        ),
        ("find /tmp/dir /etc/hostname -mmin -10", "/tmp/dir\n/tmp/dir/empty.TXT\n"),
        ("find /tmp/dir /etc/hostname -mtime +1", "/etc/hostname\n"),
        ("find /etc -name host* ! -name '*s'", "/etc/hostname\n"),
        (
            "find /etc -name hosts -o -name hostname",
            "/etc/hostname\n/etc/hosts\n",
        ),
        (
            "find /srv \\( -name .env -o -name '*.yml' \\) -type f",
            "/srv/app/.env\n/srv/app/config/database.yml\n",
        ),
        (
            "find /srv -path '*config*' -type f",
            "/srv/app/config/database.yml\n",
        ),
        ("find /etc -name passwd -size -1k", ""),
        ("find /etc -name passwd -size 3 -user root", "/etc/passwd\n"),
        ("find /etc -maxdepth 1 -name passwd -writable", ""),
        (
            "find /home -name '.b*' -user deploy -print",
            "/home/deploy/.bash_history\n/home/deploy/.bashrc\n",
        ),
        ("find /etc -name hostname -exec cat {} \\;", "prod-app-01\n"),
        (
            "find /etc -name 'host[ns]*' -exec grep -c prod {} +",
            "/etc/hostname:1\n/etc/hosts:3\n",
        ),
    ] {
        assert_eq!(sh.ok(cmd), stdout, "`{cmd}`");
    }
    assert_eq!(sh.ok("find /etc /srv -type f -print -quit").lines().count(), 1);
    assert_eq!(
        sh.ok("find /etc -exec echo {} + -quit"),
        "/etc\n",
        "files collected for `-exec +` are still handled"
    );
    let listed = sh.ok("find /home -name .ssh -ls");
    let columns: Vec<&str> = listed.split_whitespace().collect();
    assert_eq!(
        columns[1..6],
        ["4", "drwx------", "2", "deploy", "deploy"],
        "{listed}"
    );
    assert_eq!(columns.last(), Some(&"/home/deploy/.ssh"), "{listed}");
    let shallow = sh.ok("find /home/deploy -maxdepth 1");
    assert!(shallow.starts_with("/home/deploy\n"), "{shallow}");
    assert!(
        shallow.contains("/home/deploy/.ssh\n") && !shallow.contains(".ssh/config"),
        "{shallow}"
    );
    assert!(sh.ok("find / -maxdepth 1").starts_with("/\n/bin\n"));

    for (cmd, stdout, stderr) in [
        ("find . -xyz", "", "find: unknown predicate `-xyz'\n"),
        ("find . -name", "", "find: missing argument to `-name'\n"),
        ("find . -type x", "", "find: Unknown argument to -type: x\n"),
        (
            "find . -name a b",
            "",
            "find: paths must precede expression: `b'\n",
        ),
        (
            "find /nope /etc -name passwd",
            "/etc/passwd\n",
            "find: '/nope': No such file or directory\n",
        ),
        (
            "find /tmp -name empty.TXT -delete",
            "",
            "find: cannot delete '/tmp/dir/empty.TXT': Permission denied\n",
        ),
    ] {
        let out = sh.run(cmd);
        assert_eq!(
            (out.exit_code, out.stdout.as_str(), out.stderr.as_str()),
            (1, stdout, stderr),
            "`{cmd}`"
        );
    }
}

#[test]
fn test_unquoted_globs_expand_to_existing_names() {
    let mut sh = Shell::new();
    sh.ok("touch /tmp/a /tmp/b /tmp/.h /tmp/c-1");
    sh.ok("mkdir /tmp/sub");
    sh.ok("touch /tmp/sub/f");
    assert!(sh.ok("cat /etc/*release").contains("Ubuntu 24.04"));
    assert!(
        sh.ok("cat /etc/*release | grep PRETTY")
            .contains("Ubuntu 24.04")
    );
    sh.cwd = "/tmp".to_owned();
    for (cmd, stdout) in [
        ("echo *", "a b c-1 sub\n"),
        ("echo .*", ".h\n"),
        ("echo [ab] ? [!a-b]* [[:alpha:]]", "a b a b c-1 sub a b\n"),
        ("echo */ */* /tmp/s?b/*", "sub/ sub/f /tmp/sub/f\n"),
        ("echo ./s* ../tmp//s*", "./sub ../tmp//sub\n"),
        (
            "echo '*' \"*\" \\* '['ab] no* c'-'*",
            "* * * [ab] no* c-1\n",
        ),
    ] {
        assert_eq!(sh.ok(cmd), stdout, "`{cmd}`");
    }
    assert_eq!(
        sh.run("ls /nope/*").stderr,
        "ls: cannot access '/nope/*': No such file or directory\n"
    );

    sh.ok("rm -rf /tmp/*");
    assert_eq!(sh.ok("ls -A /tmp"), ".h\n");

    // A pattern that reads the seeded key is audited like the name of the key.
    assert!(sh.ok("cat ~/.ssh/*").contains("HostName 10.240.0.12"));
    assert_eq!(
        detect_lateral_movement_command("cat ~/.ssh/*"),
        Some("credential_harvest")
    );
    assert_eq!(
        detect_lateral_movement_command("echo k >> ~/.ssh/authorized_keys"),
        None
    );

    // A short line of patterns cannot multiply into unbounded work or output.
    let bomb = format!("echo {}", "/*/..".repeat(40));
    assert!(sh.ok(&bomb).len() <= bomb.len());
    for idx in 0..200 {
        sh.ok(&format!("touch /tmp/{idx}"));
    }
    let many = sh.ok(&format!("echo {}", "/tmp/* ".repeat(500)));
    assert!(
        many.split(' ').count() < 1_100,
        "{} operands",
        many.split(' ').count()
    );
}

#[test]
fn test_echo_decodes_escapes_and_keeps_backslashes_in_double_quotes() {
    let mut sh = Shell::new();
    for (cmd, stdout) in [
        (r#"echo -e "\x6F\x6B""#, "ok\n"),
        (r"echo -e '\x47\x72\x6f\x70/'", "Grop/\n"),
        ("echo -ne 'a'", "a"),
        ("echo -n -e a", "a"),
        (r"echo -e 'a\tb\\\0101\101\q\x'", "a\tb\\A\\101\\q\\x\n"),
        (r"echo -e 'a\cb' c", "a"),
        (r"echo -E 'a\n'", "a\\n\n"),
        (r"echo -eE 'a\n'", "a\\n\n"),
        (r"echo -e '\xff'", "\u{fffd}\n"),
        (r"echo -e '\u0041\u20ac\U00000042\u'", "A\u{20ac}B\\u\n"),
        ("echo -x a", "-x a\n"),
        ("echo -nq a", "-nq a\n"),
        ("echo - a -n", "- a -n\n"),
        (r#"echo "a\nb""#, "a\\nb\n"),
        (r#"echo "\$HOME \q \" \\ \`""#, "$HOME \\q \" \\ `\n"),
        (r#"echo -e "a\nb" | wc -l"#, "2\n"),
    ] {
        assert_eq!(sh.ok(cmd), stdout, "`{cmd}`");
    }
    sh.ok(r"echo -e '\x47\x72\x6f\x70/' > /tmp/.n");
    assert_eq!(sh.ok("cat /tmp/.n"), "Grop/\n");
    sh.ok(r#"echo "a\nb" > /tmp/f"#);
    assert_eq!(sh.ok("cat /tmp/f"), "a\\nb\n");
}

#[test]
fn test_one_command_line_reads_a_bounded_amount() {
    let mut sh = Shell::new();
    for idx in 0..14 {
        sh.write(&format!("/tmp/fill{idx}"), &"x".repeat(MAX_VFS_FILE_BYTES));
    }
    sh.write("/tmp/marker", "needle\n");

    // The marker is printed once per pass over the tree, which holds almost 1 MiB.
    let passes = |out: &str| out.matches("needle").count();
    let grep = sh.run(&format!("grep -ri needle {}", "/ ".repeat(2000)));
    assert!(
        (1..=5).contains(&passes(&grep.stdout)),
        "{} passes",
        passes(&grep.stdout)
    );
    let grep = sh.run(&format!("grep -rE 'n(e|x)+dle' {}", "/ ".repeat(2000)));
    assert!(passes(&grep.stdout) <= 5, "{} passes", passes(&grep.stdout));
    let piped = sh.run(&format!(
        "cat /tmp/marker | grep -r needle - {}",
        "/ ".repeat(2000)
    ));
    assert!(
        (1..=5).contains(&passes(&piped.stdout)),
        "{} passes",
        passes(&piped.stdout)
    );

    for cmd in ["wc -c", "tail -n 1 -v", "head -n 1 -v"] {
        sh.write("/tmp/lines", &"\n".repeat(MAX_VFS_FILE_BYTES));
        let out = sh.run(&format!("{cmd} {}", "/tmp/lines ".repeat(300)));
        let reads = out.stdout.matches("/tmp/lines").count();
        assert!(
            (1..=64).contains(&reads),
            "`{cmd}` read the file {reads} times"
        );
    }
    let walks = sh
        .run(&format!("find {} -name marker", "/ ".repeat(1900)))
        .stdout
        .lines()
        .count();
    assert!((1..1000).contains(&walks), "{walks} walks");

    // Empty lines are not free: every pattern is looked for in each of them.
    let patterns: String = ('a'..='z').cycle().take(900).map(|c| format!("-e{c} ")).collect();
    let out = sh.run(&format!("grep -c {patterns} {}", "/tmp/lines ".repeat(20)));
    assert_eq!(out.stdout, "", "900 patterns fit no file of 65536 lines");
    // Nor are the empty segments of a filename pattern, which copy each name found so far.
    let mut dirs = Shell::new();
    for idx in 0..200 {
        dirs.ok(&format!("mkdir /tmp/{idx}"));
    }
    let slashes = format!("/tmp/*{}", "/".repeat(4000));
    assert_eq!(dirs.ok(&format!("echo {slashes}")), format!("{slashes}\n"));

    // One full search of a full overlay completes, and repeated operands are still repeated.
    assert_eq!(passes(&sh.run("grep -r needle /").stdout), 1);
    assert_eq!(
        sh.ok("grep -h root /etc/passwd /etc/passwd")
            .lines()
            .count(),
        2
    );
}

#[test]
fn test_chained_commands_share_one_scan_budget() {
    let mut sh = Shell::new();
    for idx in 0..14 {
        sh.write(&format!("/tmp/fill{idx}"), &"x".repeat(MAX_VFS_FILE_BYTES));
    }
    sh.write("/tmp/marker", "needle\n");
    let mut budget = ScanBudget::new();
    let found: usize = (0..16)
        .map(|_| {
            let line = "grep -r needle /";
            let home = "/home/deploy";
            match sh.vfs.execute_builtin_with_home(&mut sh.cwd, home, line, &mut budget) {
                BuiltinResult::Handled(out) => out.stdout.lines().count(),
                BuiltinResult::NeedsLlm => panic!("`{line}` must be handled by a builtin"),
            }
        })
        .sum();
    assert!((1..=5).contains(&found), "{found} full searches");
}

#[test]
fn test_refused_writes_report_linux_errors_not_quota_names() {
    let mut sh = Shell::new();
    let deep = sh.run("mkdir -p a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q");
    assert_eq!(
        deep.stderr,
        "mkdir: cannot create directory 'a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q': File name too long\n"
    );
    for (cmd, stderr) in [
        (
            "mkdir -p /etc/passwd/x/y",
            "mkdir: cannot create directory '/etc/passwd': Not a directory\n",
        ),
        (
            "mkdir /etc/passwd/x",
            "mkdir: cannot create directory '/etc/passwd/x': Not a directory\n",
        ),
        (
            "mkdir \"\"",
            "mkdir: cannot create directory '': No such file or directory\n",
        ),
        (
            "touch \"\"",
            "touch: cannot touch '': No such file or directory\n",
        ),
        (
            "touch /etc/passwd/x",
            "touch: cannot touch '/etc/passwd/x': Not a directory\n",
        ),
        (
            "rm \"\"",
            "rm: cannot remove '': No such file or directory\n",
        ),
        (
            "cp \"\" /tmp",
            "cp: cannot stat '': No such file or directory\n",
        ),
        (
            "cp /etc/passwd /nope/x",
            "cp: cannot create regular file '/nope/x': No such file or directory\n",
        ),
        (
            "echo a > /etc/passwd/x",
            "bash: /etc/passwd/x: Not a directory\n",
        ),
        (
            "echo a > /nope/x",
            "bash: /nope/x: No such file or directory\n",
        ),
        ("echo a > /etc", "bash: /etc: Is a directory\n"),
        ("echo a > \"\"", "bash: : No such file or directory\n"),
    ] {
        let out = sh.run(cmd);
        assert_eq!((out.exit_code, out.stderr.as_str()), (1, stderr), "`{cmd}`");
    }

    let chunk = "x".repeat(MAX_VFS_FILE_BYTES / 2);
    sh.ok(&format!("echo {chunk} > /tmp/big"));
    let full = sh.run(&format!("echo {chunk} >> /tmp/big"));
    assert_eq!(
        (full.exit_code, full.stderr.as_str()),
        (1, "bash: /tmp/big: Disk quota exceeded\n")
    );
    assert_eq!(
        sh.vfs.read_file("/tmp/big").map(str::len),
        Some(chunk.len() + 1)
    );

    let refused: Vec<ShellOutput> = (0..=MAX_VFS_INODES)
        .map(|idx| sh.run(&format!("touch /tmp/n{idx}")))
        .filter(|out| out.exit_code != 0)
        .collect();
    assert_eq!(refused.len(), 2);
    for out in refused {
        assert!(
            out.stderr.ends_with("': Disk quota exceeded\n"),
            "{}",
            out.stderr
        );
    }
    assert_eq!(
        sh.run("cp /etc/passwd /tmp/copy").stderr,
        "cp: cannot create regular file '/tmp/copy': Disk quota exceeded\n"
    );
}

#[test]
fn test_a_failing_operand_does_not_stop_the_others() {
    let mut sh = Shell::new();
    sh.ok("touch /tmp/a /tmp/b");
    let rm = sh.run("rm /tmp/a /tmp/nope /tmp/b");
    assert_eq!(
        (rm.exit_code, rm.stderr.as_str()),
        (
            1,
            "rm: cannot remove '/tmp/nope': No such file or directory\n"
        )
    );
    assert_eq!(sh.ok("ls /tmp"), "");

    let mkdir = sh.run("mkdir /tmp/x /tmp /tmp/y");
    assert_eq!(
        (mkdir.exit_code, mkdir.stderr.as_str()),
        (1, "mkdir: cannot create directory '/tmp': File exists\n")
    );
    assert_eq!(sh.ok("ls /tmp"), "x\ny\n");

    let touch = sh.run("touch /nope/z /tmp/zz");
    assert_eq!(
        (touch.exit_code, touch.stderr.as_str()),
        (
            1,
            "touch: cannot touch '/nope/z': No such file or directory\n"
        )
    );
    assert!(sh.vfs.read_file("/tmp/zz").is_some());

    let rm = sh.run("rm /tmp/x /tmp/zz");
    assert_eq!(
        (rm.exit_code, rm.stderr.as_str()),
        (1, "rm: cannot remove '/tmp/x': Is a directory\n")
    );
    assert_eq!(sh.ok("ls /tmp"), "x\ny\n");
}

#[test]
fn test_partly_failed_rm_never_leaves_files_in_a_missing_directory() {
    let mut sh = Shell::new();
    for idx in 0..MAX_VFS_INODES - 2 {
        sh.ok(&format!("touch /tmp/n{idx}"));
    }
    // Two tombstones fit, the seeded tree below /srv needs more.
    let out = sh.run("rm -rf /srv");
    assert_eq!(
        (out.exit_code, out.stderr.as_str()),
        (1, "rm: cannot remove '/srv': Disk quota exceeded\n")
    );
    let left = sh.run("find /srv");
    assert_eq!(left.exit_code, 0, "{}", left.stderr);
    for path in left.stdout.lines() {
        assert_eq!(sh.run(&format!("ls -d {path}")).exit_code, 0);
        let parent = path
            .rsplit_once('/')
            .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
        assert_eq!(
            sh.run(&format!("ls -d {parent}")).exit_code,
            0,
            "{path} has no parent"
        );
    }
}

#[test]
fn test_uname_and_hostname_print_the_selected_fields() {
    let mut sh = Shell::new();
    let bot = sh.ok("uname -s -v -n -r -m");
    assert!(
        bot.starts_with("Linux prod-app-01 6.8.0-49-generic #49-Ubuntu SMP"),
        "{bot}"
    );
    assert!(bot.ends_with(" UTC 2024 x86_64\n"), "{bot}");
    let all = sh.ok("uname -a");
    assert!(
        all.starts_with(bot.trim_end()) && all.ends_with(" x86_64 x86_64 x86_64 GNU/Linux\n"),
        "{all}"
    );
    for (cmd, stdout) in [
        ("uname", "Linux\n"),
        ("uname -sr", "Linux 6.8.0-49-generic\n"),
        ("uname -rm", "6.8.0-49-generic x86_64\n"),
        ("uname -mrs", "Linux 6.8.0-49-generic x86_64\n"),
        (
            "uname --kernel-release --machine",
            "6.8.0-49-generic x86_64\n",
        ),
        ("uname -o", "GNU/Linux\n"),
        ("hostname", "prod-app-01\n"),
        ("hostname -s", "prod-app-01\n"),
        ("hostname -I", "10.240.0.8 \n"),
        ("hostname -i", "10.240.0.8\n"),
        ("hostname -f", "prod-app-01.internal\n"),
        ("hostname -A", "prod-app-01.internal \n"),
    ] {
        assert_eq!(sh.ok(cmd), stdout, "`{cmd}`");
    }
    assert!(
        sh.ok("uname -v")
            .starts_with("#49-Ubuntu SMP PREEMPT_DYNAMIC ")
    );
    let bad = sh.run("uname -srx");
    assert_eq!(
        (bad.exit_code, bad.stderr.lines().next()),
        (1, Some("uname: invalid option -- 'x'"))
    );
}

#[test]
fn test_ls_honours_flags_and_shows_plausible_owners() {
    let mut sh = Shell::new();
    assert_eq!(sh.ok("ls -A /home/deploy"), ".bash_history\n.bashrc\n.ssh\n");
    assert_eq!(sh.ok("ls -a /home/deploy"), ".\n..\n.bash_history\n.bashrc\n.ssh\n");
    assert_eq!(sh.ok("ls -a -A /home/deploy"), ".bash_history\n.bashrc\n.ssh\n");
    assert_eq!(sh.ok("ls -d .ssh"), ".ssh\n");
    assert_eq!(sh.ok("ls --all --color=auto -d /etc"), "/etc\n");
    assert_eq!(sh.ok("ls -r /srv/app"), "config\nbilling-svc\nREADME.md\n");

    let root = sh.ok("ls -ld /root");
    assert!(
        root.starts_with("drwx------ ") && root.ends_with(" /root\n"),
        "{root}"
    );
    assert_eq!(root.lines().count(), 1);
    let passwd = sh.ok("ls -l /etc/passwd");
    assert!(passwd.starts_with("-rw-r--r-- 1 root root "), "{passwd}");

    let ssh = sh.ok("ls -la /home/deploy/.ssh");
    assert!(ssh.starts_with("total "), "{ssh}");
    let line = |out: &str, name: &str| {
        out.lines()
            .find(|l| l.ends_with(&format!(" {name}")))
            .unwrap_or_default()
            .to_owned()
    };
    assert!(line(&ssh, ".").starts_with("drwx------ "), "{ssh}");
    assert!(
        line(&ssh, "deploy_prod.key").starts_with("-rw------- 1 deploy deploy "),
        "{ssh}"
    );
    PassiveOnlySanitizer::sanitize(&ssh, "").expect("passive output");
    let top = sh.ok("ls -la /");
    assert!(
        line(&top, "tmp").starts_with("drwxrwxrwt ") && line(&top, "tmp").contains(" root root "),
        "{top}"
    );
    sh.ok("touch /tmp/x");
    assert!(line(&sh.ok("ls -l /tmp"), "x").contains(" deploy deploy "));

    assert_eq!(
        sh.ok("ls /tmp /etc/passwd /home"),
        "/etc/passwd\n\n/home:\ndeploy\n\n/tmp:\nx\n"
    );
    let tree = sh.ok("ls -R /srv");
    assert!(
        tree.starts_with("/srv:\napp\n\n/srv/app:\nREADME.md\nbilling-svc\nconfig\n\n/srv/app/config:\n"),
        "{tree}"
    );
    for (cmd, stderr) in [
        ("ls --bogus", "ls: unrecognized option '--bogus'"),
        ("ls -y", "ls: invalid option -- 'y'"),
    ] {
        let out = sh.run(cmd);
        assert_eq!(
            (out.exit_code, out.stderr.lines().next()),
            (2, Some(stderr)),
            "`{cmd}`"
        );
    }
    let missing = sh.run("ls /nope /etc/hosts");
    assert_eq!(
        (missing.exit_code, missing.stdout.as_str()),
        (2, "/etc/hosts\n")
    );
}

#[test]
fn test_head_and_tail_read_signed_counts_and_common_flags() {
    let mut sh = Shell::new();
    let passwd = sh.vfs.read_file("/etc/passwd").expect("seeded").to_owned();
    let lines: Vec<&str> = passwd.split_inclusive('\n').collect();
    let last = lines[lines.len() - 1];
    for (cmd, stdout) in [
        ("tail -n +2 /etc/passwd", lines[1..].concat()),
        ("tail -n+2 /etc/passwd", lines[1..].concat()),
        ("tail -n +0 /etc/passwd", passwd.clone()),
        ("tail -n 2 /etc/passwd", lines[lines.len() - 2..].concat()),
        ("tail -n -2 /etc/passwd", lines[lines.len() - 2..].concat()),
        ("tail -2 /etc/passwd", lines[lines.len() - 2..].concat()),
        ("tail -c 5 /etc/passwd", "bash\n".to_owned()),
        ("tail -c +230 /etc/passwd", passwd[229..].to_owned()),
        ("tail --lines=1 /etc/passwd", last.to_owned()),
        ("tail -1f /etc/passwd", last.to_owned()),
        ("tail -v -n 0 /etc/passwd", String::new()),
        ("tail -fn1 /etc/passwd", last.to_owned()),
        ("head -n 2 /etc/passwd", lines[..2].concat()),
        ("head -n +2 /etc/passwd", lines[..2].concat()),
        ("head -n -1 /etc/passwd", lines[..lines.len() - 1].concat()),
        ("head -c 4 /etc/passwd", "root".to_owned()),
        (
            "head -c -229 /etc/passwd",
            passwd[..passwd.len() - 229].to_owned(),
        ),
        ("head --bytes=1K /etc/passwd", passwd[..1024].to_owned()),
        (
            "head -qn1 /etc/passwd /etc/hostname",
            format!("{}prod-app-01\n", lines[0]),
        ),
        (
            "head -v -n1 /etc/passwd",
            format!("==> /etc/passwd <==\n{}", lines[0]),
        ),
    ] {
        assert_eq!(sh.ok(cmd), stdout, "`{cmd}`");
    }
    assert_eq!(
        sh.ok("tail -f /var/log/auth.log"),
        sh.ok("tail /var/log/auth.log")
    );

    // A byte count never splits a character.
    sh.write("/tmp/euro", "€€");
    assert_eq!(sh.ok("head -c 4 /tmp/euro"), "€");
    assert_eq!(sh.ok("tail -c 4 /tmp/euro"), "€");

    for (cmd, stderr) in [
        (
            "head /nope",
            "head: cannot open '/nope' for reading: No such file or directory",
        ),
        (
            "tail /etc/passwd/x",
            "tail: cannot open '/etc/passwd/x' for reading: Not a directory",
        ),
        ("head /etc", "head: error reading '/etc': Is a directory"),
        ("head -x /etc/passwd", "head: invalid option -- 'x'"),
        (
            "tail --nope /etc/passwd",
            "tail: unrecognized option '--nope'",
        ),
        (
            "head -n x /etc/passwd",
            "head: invalid number of lines: 'x'",
        ),
        (
            "tail -c x /etc/passwd",
            "tail: invalid number of bytes: 'x'",
        ),
        ("tail -n", "tail: option requires an argument -- 'n'"),
    ] {
        let out = sh.run(cmd);
        assert_eq!(
            (out.exit_code, out.stderr.lines().next()),
            (1, Some(stderr)),
            "`{cmd}`"
        );
    }
}

#[test]
fn test_sudo_runs_the_command_that_sudo_l_grants() {
    let mut sh = Shell::new();
    assert!(
        sh.ok("sudo -l")
            .contains("NOPASSWD: /usr/bin/systemctl status app")
    );
    for cmd in [
        "sudo systemctl status app",
        "sudo /usr/bin/systemctl status app",
        "sudo -n -u root systemctl status app",
    ] {
        let status = sh.ok(cmd);
        assert!(
            status.contains("Active: active (running)"),
            "`{cmd}`: {status}"
        );
        assert!(
            status.contains("Main PID: 1088 (billing-svc)"),
            "`{cmd}`: {status}"
        );
        PassiveOnlySanitizer::sanitize(&status, "").expect("passive output");
    }
    for cmd in [
        "sudo id",
        "sudo systemctl restart app",
        "sudo -u deploy systemctl status app",
        "sudo",
    ] {
        let out = sh.run(cmd);
        assert_eq!((out.exit_code, out.stdout.as_str()), (1, ""), "`{cmd}`");
        assert!(
            out.stderr.ends_with("sudo: a password is required\n"),
            "`{cmd}`: {}",
            out.stderr
        );
    }
}

#[test]
fn test_proc_dev_and_bin_look_like_a_running_system() {
    let mut sh = Shell::new();
    let cpus: usize = sh
        .ok("cat /proc/cpuinfo | grep name | wc -l")
        .trim()
        .parse()
        .expect("count");
    assert!(cpus > 0);
    assert_eq!(
        sh.ok("grep -c ^processor /proc/cpuinfo"),
        format!("{cpus}\n")
    );
    let release = sh.ok("uname -r");
    assert!(sh.ok("cat /proc/version").contains(release.trim_end()));
    assert!(
        sh.ok("cat /proc/version")
            .contains(sh.ok("uname -v").trim_end())
    );
    assert_eq!(sh.ok("cat /proc/1/cgroup"), "0::/init.scope\n");
    for dir in [
        "/dev", "/bin", "/sbin", "/lib", "/opt", "/run", "/sys", "/proc", "/usr/bin", "/usr/lib",
    ] {
        assert_eq!(sh.run(&format!("ls {dir}")).exit_code, 0, "{dir}");
    }
    assert!(sh.ok("ls /bin").lines().any(|name| name == "ls"));
    assert!(sh.ok("ls -l /bin/ls").starts_with("-rwxr-xr-x "));
    assert!(
        sh.ok("ls -l /dev/null")
            .starts_with("crw-rw-rw- 1 root root 1, 3 ")
    );

    // What is written to the null device is gone and uses no overlay space.
    sh.ok("echo secret > /dev/null");
    sh.ok("cp /etc/passwd /dev/null");
    assert_eq!(sh.ok("cat /dev/null"), "");
    assert_eq!(sh.vfs.overlay_inode_count(), 0);

    // Every seeded file passes the passive-only check...
    let mut sh = Shell::as_root();
    for path in sh.ok("find / -type f").lines() {
        let content = sh
            .vfs
            .read_file(path)
            .unwrap_or_else(|| panic!("{path} is listed but missing"));
        PassiveOnlySanitizer::sanitize(content, "").unwrap_or_else(|e| panic!("{path}: {e}"));
    }
    // ...and removing all of them leaves room in the overlay.
    sh.ok("rm -rf /*");
    assert_eq!(sh.ok("ls -A /"), "");
    assert!(
        sh.vfs.overlay_inode_count() + 100 < MAX_VFS_INODES,
        "{}",
        sh.vfs.overlay_inode_count()
    );
}

/// How long a line may run that has nothing to do, on this machine and with its present load.
fn time_limit(plain: std::time::Duration) -> std::time::Duration {
    plain * 10 + std::time::Duration::from_millis(500)
}

#[test]
fn test_find_is_charged_for_removed_entries() {
    let mut sh = Shell::new();
    // One entry of a directory that is not empty is enough to know it; an empty one is searched.
    assert_eq!(sh.ok("find /etc -maxdepth 0 -empty"), "");
    sh.ok("mkdir /tmp/void");
    assert_eq!(sh.ok("find /tmp/void -empty"), "/tmp/void\n");

    let mut sh = Shell::as_root();
    sh.ok("rm -rf /*");
    // Removed entries do not count, neither for one search nor for a few in one line.
    assert_eq!(sh.ok("find / -empty"), "/\n");
    assert_eq!(sh.ok("find / / / -maxdepth 0 -empty"), "/\n".repeat(3));
    let mut time = |test: &str| {
        let line = format!("find {}-maxdepth 0 {}", "/ ".repeat(500), test.repeat(280));
        assert!(line.len() <= 4096);
        let started = std::time::Instant::now();
        sh.run(&line);
        started.elapsed()
    };
    let plain = time("-true ");
    let empty = time("-empty ");
    assert!(empty < time_limit(plain), "-empty took {empty:?}, -true took {plain:?}");
}

#[test]
fn test_find_exec_is_charged_for_the_patterns_it_compiles() {
    let mut sh = Shell::new();
    assert_eq!(sh.ok("find /etc/hostname -exec grep -cE '^.{1,200}$' {} \\;"), "1\n");
    let mut time = |command: &str| {
        let line = format!("find {}{command}", "/ ".repeat(200));
        assert!(line.len() <= 4096);
        let started = std::time::Instant::now();
        sh.run(&line);
        started.elapsed()
    };
    let plain = time("-exec grep a /nope \\;");
    for command in [
        "-exec grep -E 'a{4000}' /nope \\;".to_owned(),
        "-exec grep -E '(a{4000}){4000}' /nope \\;".to_owned(),
        format!("-exec grep -E '({}a){{4000}}' /nope \\;", "()".repeat(1700)),
    ] {
        let taken = time(&command);
        assert!(taken < time_limit(plain), "{:.60} took {taken:?}, plain {plain:?}", command);
    }
}

#[test]
fn test_grep_does_not_search_lines_shorter_than_its_text() {
    let mut sh = Shell::new();
    for name in ["a", "b", "c", "d"] {
        sh.write(&format!("/tmp/{name}"), &"\n".repeat(MAX_VFS_FILE_BYTES - 1));
    }
    let mut time = |text: &str| {
        let started = std::time::Instant::now();
        assert_eq!(sh.run(&format!("grep '{text}' /tmp/*")).exit_code, 1);
        started.elapsed()
    };
    let plain = time("x");
    let long = time(&"()".repeat(2000));
    assert!(long < time_limit(plain), "4000 bytes took {long:?}, one byte {plain:?}");

    // A line that is just long enough is searched.
    sh.write("/tmp/e", "short\nabcdef\n");
    assert_eq!(sh.ok("grep abcdef /tmp/e"), "abcdef\n");
    assert_eq!(sh.run("grep abcdefg /tmp/e").exit_code, 1);
}
