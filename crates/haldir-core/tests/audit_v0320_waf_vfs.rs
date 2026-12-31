//! Regression tests for v0.3.20 WAF (`WAF-01`..`WAF-04`) and VFS (`VFS-01`..`VFS-05`) fixes.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use haldir_core::{
    BuiltinResult, Company, Login, MAX_SHELL_OUTPUT_BYTES, PassiveOnlySanitizer, ReaderKeys,
    ResponseLeakKind, ScanBudget, ShellHost, VirtualFs, Visit, WafConfig, WafFindingKind,
    WafRequestView, inspect_request, inspect_response_leak, is_path_excluded,
};

const NOW: u64 = 1_798_655_285;

fn enabled_waf() -> WafConfig {
    WafConfig {
        enabled: true,
        inspect_post_body_bytes: 65_536,
        ..WafConfig::default()
    }
}

fn post_text(body: &str) -> Option<(WafFindingKind, &'static str)> {
    let cfg = enabled_waf();
    let req = WafRequestView {
        method: "POST",
        path: "/search",
        query: None,
        headers: &[("Content-Type", "text/plain")],
        body: Some(body.as_bytes()),
        is_http10: false,
    };
    inspect_request(&cfg, &req).map(|f| (f.kind, f.fingerprint))
}

fn get_query(path: &str, query: &str, cfg: &WafConfig) -> Option<(WafFindingKind, &'static str)> {
    let req = WafRequestView {
        method: "GET",
        path,
        query: Some(query),
        headers: &[],
        body: None,
        is_http10: false,
    };
    inspect_request(cfg, &req).map(|f| (f.kind, f.fingerprint))
}

fn make_host(user: &str, at_secs: u64) -> Arc<ShellHost> {
    Arc::new(ShellHost::new(Visit {
        company: Arc::new(Company::of(&[7; 32])),
        keys: ReaderKeys {
            aws_key_id: "id-visitor".to_owned(),
            aws_secret: "aws-visitor".to_owned(),
            bearer: "token-visitor".to_owned(),
            api_key: "password-visitor".to_owned(),
        },
        note: "note-visitor".to_owned(),
        user: user.to_owned(),
        accounts: vec!["ubuntu".to_owned(), "root".to_owned()],
        address: IpAddr::from([203, 0, 113, 9]),
        port: 40_112,
        key: None,
        since_ms: at_secs.saturating_mul(1_000),
    }))
}

#[test]
fn waf_01_mysql_mariadb_conditional_comment_version_digits() {
    let cfg = enabled_waf();
    let payloads = [
        "1' or /*!1=1*/",
        "1' or /*!1=1*/ -- -",
        "1' or /*!1*/ -- -",
        "0 or /*!1=1*/#",
        "1 and /*!8859=8859*/",
        "1' or /*!500001=1*/ -- -",
        "1' or /*M!1001001=1*/ -- -",
        "1' or /*!1001001=1*/ -- -",
    ];
    for p in payloads {
        assert_eq!(
            post_text(p).map(|f| f.0),
            Some(WafFindingKind::SyntacticSqli),
            "WAF-01 POST bypass: {p:?}"
        );
        let q = format!("q={}", p.bytes().map(|b| format!("%{b:02X}")).collect::<String>());
        assert_eq!(
            get_query("/login", &q, &cfg).map(|f| f.0),
            Some(WafFindingKind::SyntacticSqli),
            "WAF-01 GET bypass: {p:?}"
        );
    }
    assert_eq!(post_text("/* note 1=1 */"), None);
}

#[test]
fn waf_01_mysql_5_digit_10xxxx_to_12xxxx_conditional_comments_detected() {
    let cfg = enabled_waf();
    let payloads = [
        "1' OR /*!100001=1*/",
        "0 OR /*!100001=1*/",
        "1' OR /*!110001=1*/ -- -",
        "1' OR /*!120001=1*/ -- -",
        "1' OR /*M!1001001=1*/ -- -",
        "1' OR /*!1001001=1*/ -- -",
    ];
    for p in payloads {
        assert_eq!(
            post_text(p).map(|f| f.0),
            Some(WafFindingKind::SyntacticSqli),
            "WAF-01 (polish) POST bypass: {p:?}"
        );
        let q = format!("q={}", p.bytes().map(|b| format!("%{b:02X}")).collect::<String>());
        assert_eq!(
            get_query("/login", &q, &cfg).map(|f| f.0),
            Some(WafFindingKind::SyntacticSqli),
            "WAF-01 (polish) GET bypass: {p:?}"
        );
    }
}

#[test]
fn waf_02_is_path_excluded_rejects_encoded_slashes() {
    let excludes = vec!["/wp-admin".to_owned(), "/api/webhooks/".to_owned()];
    for bypass in [
        "/wp-admin%2Fsearch",
        "/wp-admin%2fsearch",
        "/wp-admin%252Fx",
        "/wp-admin%252fx",
        "/wp-admin%25%32%66search",
        "/wp-admin%252525252fsearch",
        "/wp-admin/%2f",
        "/api/webhooks%2Fevil",
    ] {
        assert!(
            !is_path_excluded(bypass, &excludes),
            "WAF-02 encoded slash path must never be excluded: {bypass:?}"
        );
    }
    assert!(is_path_excluded("/wp-admin/post.php", &excludes));
    assert!(is_path_excluded("/wp-admin/a%20b", &excludes));

    let mut cfg = enabled_waf();
    cfg.exclude_paths = excludes;
    assert_eq!(
        get_query("/wp-admin%2Fsearch", "q=' OR 1=1--", &cfg).map(|f| f.0),
        Some(WafFindingKind::SyntacticSqli)
    );
    let post_bypass = WafRequestView {
        method: "POST",
        path: "/wp-admin%252Fx",
        query: None,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body: Some(b"q=1'+OR+'1'%3D'1"),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &post_bypass).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );
}

#[test]
fn waf_03_xss_string_newlines_keywords_and_uri_evasions() {
    let cfg = enabled_waf();
    let attacks = [
        "';\nalert(1)//",
        "1;\nalert(1)",
        "x'-\nalert(1)-'",
        "${1;\nalert(1)}",
        "';\r\nalert(1)//",
        "';void alert(1)//",
        "';throw alert(1)//",
        "';var x=fetch('//evil.test')//",
        "';let x=alert(1)//",
        "';const x=alert(1)//",
        "1;void alert(1)",
        "x onfocus=void alert(1)",
        "javascript&colon; alert (1)",
        "&#106;avascript: alert (1)",
        "java\tscript: alert (1)",
        "javascript: alert/*x*/(1)",
        "javascript: location = '//evil.test'",
    ];
    for attack in attacks {
        assert_eq!(
            post_text(attack).map(|f| f.0),
            Some(WafFindingKind::SyntacticXss),
            "WAF-03 POST bypass: {attack:?}"
        );
        let q = format!("x={}", attack.bytes().map(|b| format!("%{b:02X}")).collect::<String>());
        assert_eq!(
            get_query("/search", &q, &cfg).map(|f| f.0),
            Some(WafFindingKind::SyntacticXss),
            "WAF-03 GET bypass: {attack:?}"
        );
    }

    for benign in [
        "JavaScript: The Good Parts & more",
        "JavaScript: The Good Parts (2008) &amp; beyond",
        "JavaScript: == and === explained",
        "JavaScript: The Good Parts = great",
        "JavaScript: x => x + 1",
        "1; avoid alert(1)",
        "5\"; ok.\nprint()",
        "don't; alert me",
        "1) confirm, 2) cancel",
    ] {
        assert_eq!(post_text(benign), None, "WAF-03 false positive: {benign:?}");
    }
}

#[test]
fn waf_03_uri_scheme_line_comments_preserve_glued_code_without_breaking_prose_urls() {
    let cfg = enabled_waf();
    for attack in [
        "javascript: alert//x\n(1)",
        "javascript: location//a b\n= '//evil.test'",
    ] {
        assert_eq!(
            post_text(attack).map(|f| f.0),
            Some(WafFindingKind::SyntacticXss),
            "WAF-03 (polish) POST bypass: {attack:?}"
        );
        let q = format!("x={}", attack.bytes().map(|b| format!("%{b:02X}")).collect::<String>());
        assert_eq!(
            get_query("/search", &q, &cfg).map(|f| f.0),
            Some(WafFindingKind::SyntacticXss),
            "WAF-03 (polish) GET bypass: {attack:?}"
        );
    }

    for benign in [
        "JavaScript: see http://example.com (guide)",
        "JavaScript: see https://example.com/docs (guide)",
    ] {
        assert_eq!(post_text(benign), None, "WAF-03 (polish) false positive: {benign:?}");
    }
}

#[test]
fn waf_04_response_dlp_truncated_pem_json_and_armor_headers() {
    let leaks: &[&[u8]] = &[
        br#"{"key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"#,
        br#"{"key":"-----BEGIN RSA PRIVATE KEY-----\r\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"#,
        br#"{"key":"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI\/abcdefghijklmnopqrst\/uvwxyz0123456789ABCD"#,
        b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0A1B2C3D4E5F\n\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
        br#"{"k":"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0A1B2C3D4E5F\n\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw"#,
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBGP1234567890abcdefghijklmnopqr",
        br#"{"pgp":"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBGP1234567890abcdefghijklmnopqr"#,
    ];
    for body in leaks {
        let f = inspect_response_leak(body)
            .unwrap_or_else(|| panic!("WAF-04 missed truncated PEM: {}", String::from_utf8_lossy(body)));
        assert_eq!(f.kind, ResponseLeakKind::PrivateKeyPem);
        assert_eq!(f.fingerprint, "pem_private_key_truncated");
    }

    let benign: &[&[u8]] = &[
        br#"{"placeholder":"-----BEGIN PRIVATE KEY-----\n...\n"#,
        b"-----BEGIN PRIVATE KEY-----\nPlease paste your key here and save the file.",
        b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n(paste encrypted key here)",
    ];
    for body in benign {
        assert_eq!(
            inspect_response_leak(body),
            None,
            "WAF-04 false positive: {}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn vfs_01_date_respects_budget_and_output_cap() {
    let host = make_host("ubuntu", NOW);
    let mut vfs = VirtualFs::of_host(Arc::clone(&host), NOW * 1_000 + 321);
    vfs.set_time(NOW * 1_000 + 321, true);
    let mut cwd = host.home();

    // Amplification via %c must cap early at MAX_SHELL_OUTPUT_BYTES without blowing up memory/time.
    let big_fmt = format!("date '+{}'", "%c".repeat(4_000));
    let started = Instant::now();
    let BuiltinResult::Handled(out) = vfs.execute_builtin(&mut cwd, &big_fmt) else {
        panic!("expected date handled");
    };
    assert!(started.elapsed().as_secs() < 2, "date %c took {:?}", started.elapsed());
    assert!(out.stdout.len() <= MAX_SHELL_OUTPUT_BYTES);
    assert!(!out.stdout.is_empty());

    // Repeated %N must compute nanoseconds once (all chunks identical) and stay fast.
    let nanos_fmt = format!("date '+{}'", "%N,".repeat(20));
    let BuiltinResult::Handled(nanos_out) = vfs.execute_builtin(&mut cwd, &nanos_fmt) else {
        panic!("expected date %N handled");
    };
    let parts: Vec<&str> = nanos_out.stdout.trim_end().trim_end_matches(',').split(',').collect();
    assert_eq!(parts.len(), 20);
    assert!(parts.iter().all(|p| p.len() == 9 && *p == parts[0]), "{parts:?}");

    // `find -exec date` must charge ScanBudget and terminate quickly.
    let mut budget = ScanBudget::new();
    let cmd = format!("find / -exec date '+{}' \\;", "%c".repeat(300));
    let started = Instant::now();
    let BuiltinResult::Handled(find_out) =
        vfs.execute_builtin_with_home(&mut cwd, &host.home(), &cmd, &mut budget)
    else {
        panic!("expected find -exec date handled");
    };
    assert!(started.elapsed().as_secs() < 2, "find -exec date took {:?}", started.elapsed());
    assert!(find_out.stdout.len() <= MAX_SHELL_OUTPUT_BYTES);

    // Exhausted ScanBudget (4 MiB / 4096 = 1024) must cause `date` to return empty output.
    let mut spent = ScanBudget::new();
    for _ in 0..1_030 {
        let _ = vfs.execute_builtin_with_home(&mut cwd, &host.home(), "date +%s", &mut spent);
    }
    let BuiltinResult::Handled(after_budget) =
        vfs.execute_builtin_with_home(&mut cwd, &host.home(), "date +%s", &mut spent)
    else {
        panic!("expected date handled when budget spent");
    };
    assert_eq!(after_budget.stdout, "", "VFS-01: date must charge ScanBudget (REPORT_COST)");
}

#[test]
fn vfs_02_free_and_df_saturating_arithmetic_on_corrupted_proc() {
    let host = make_host("root", NOW);
    let mut vfs = VirtualFs::of_host(Arc::clone(&host), NOW * 1_000);
    vfs.set_time(NOW * 1_000, true);
    let mut cwd = host.home();

    let max_u64 = u64::MAX.to_string();
    for line in [
        format!("echo \"MemTotal: {max_u64} kB\" > /proc/meminfo"),
        format!("echo \"MemFree: {max_u64} kB\" >> /proc/meminfo"),
        "echo \"MemAvailable: 0 kB\" >> /proc/meminfo".to_owned(),
        format!("echo \"Buffers: {max_u64} kB\" >> /proc/meminfo"),
        format!("echo \"Cached: {max_u64} kB\" >> /proc/meminfo"),
        format!("echo \"tmpfs /run tmpfs size={max_u64}k 0 0\" > /proc/mounts"),
    ] {
        assert!(matches!(vfs.execute_builtin(&mut cwd, &line), BuiltinResult::Handled(o) if o.exit_code == 0));
    }

    for cmd in ["free", "free -b", "free -h", "free -m", "free -g", "df", "df -h", "df -T"] {
        let BuiltinResult::Handled(out) = vfs.execute_builtin(&mut cwd, cmd) else {
            panic!("expected {cmd} handled");
        };
        assert_eq!(out.exit_code, 0, "{cmd}: {}", out.stderr);
        assert!(!out.stdout.is_empty(), "{cmd} produced empty output");
    }
}

#[test]
fn vfs_03_backward_ntp_clock_step_does_not_panic_in_last() {
    let host = make_host("ubuntu", NOW);
    let mut vfs = VirtualFs::of_host(Arc::clone(&host), NOW * 1_000);
    vfs.set_other_logins(vec![Login {
        user: "ubuntu".to_owned(),
        address: IpAddr::from([203, 0, 113, 9]),
        port: 41_111,
        key: None,
        since_ms: NOW * 1_000,
        until_ms: Some((NOW - 120) * 1_000),
        active_ms: (NOW - 120) * 1_000,
        has_terminal: true,
    }]);
    vfs.set_time((NOW + 10) * 1_000, true);
    let mut cwd = host.home();

    let BuiltinResult::Handled(last) = vfs.execute_builtin(&mut cwd, "last") else {
        panic!("expected last handled");
    };
    assert_eq!(last.exit_code, 0);
    assert!(last.stdout.contains("(00:00)"), "expected clamped duration: {}", last.stdout);
}

#[test]
fn vfs_04_epoch_zero_auth_log_deployed_clamp_and_forward_clock_jump() {
    // 1. Epoch-0 clock: /var/log/auth.log must not be wiped and deployed must be <= login.
    let epoch_host = make_host("ubuntu", 0);
    let mut vfs = VirtualFs::of_host(Arc::clone(&epoch_host), 0);
    vfs.set_time(0, true);
    let mut cwd = epoch_host.home();

    let BuiltinResult::Handled(log) = vfs.execute_builtin(&mut cwd, "cat /var/log/auth.log") else {
        panic!("expected auth.log");
    };
    assert!(
        log.stdout.contains("Accepted ") && log.stdout.contains("ubuntu"),
        "VFS-04: /var/log/auth.log must not be empty at Epoch-0: {:?}",
        log.stdout
    );

    let app_dir = epoch_host.app_folder().to_owned();
    let BuiltinResult::Handled(future_files) =
        vfs.execute_builtin(&mut cwd, &format!("find {app_dir} -mmin -0"))
    else {
        panic!("expected find");
    };
    assert_eq!(
        future_files.stdout, "",
        "VFS-04: deployed app files must not lie in the future at Epoch-0"
    );

    // 2. Forward clock jump (1970 -> 2026 and 1970 -> far future): must stay fast & overflow-free.
    for jump_ms in [NOW * 1_000, u64::MAX - 10_000] {
        let started = Instant::now();
        vfs.set_time(jump_ms, true);
        assert!(
            started.elapsed().as_secs() < 2,
            "VFS-04: forward clock jump to {jump_ms}ms took {:?}",
            started.elapsed()
        );
        for cmd in ["ps aux", "last", "w", "uptime"] {
            let BuiltinResult::Handled(out) = vfs.execute_builtin(&mut cwd, cmd) else {
                panic!("expected {cmd} handled");
            };
            assert_eq!(out.exit_code, 0, "{cmd}: {}", out.stderr);
        }
    }
}

#[test]
fn vfs_05_sudo_refusal_sanitizer_safe_and_root_sudo_paths_and_mutations() {
    let user_host = make_host("ubuntu", NOW);
    let mut user_vfs = VirtualFs::of_host(Arc::clone(&user_host), NOW * 1_000);
    user_vfs.set_time(NOW * 1_000, true);

    for cmd in ["sudo cat /etc/shadow", "sudo cat ~/.ssh/id_rsa", "sudo /etc/shadow"] {
        let refusal = user_vfs.sudo_refusal(cmd);
        assert_eq!(
            PassiveOnlySanitizer::sanitize(&refusal, "").map(|_| ()),
            Ok(()),
            "VFS-05: sudo_refusal({cmd:?}) must pass PassiveOnlySanitizer: {refusal:?}"
        );
        assert!(
            refusal.starts_with("Sorry, user ubuntu ") || refusal.starts_with("sudo: "),
            "VFS-05: unexpected refusal for {cmd:?}: {refusal:?}"
        );
    }
    let normal = user_vfs.sudo_refusal("sudo cat /etc/passwd");
    assert!(
        normal.contains("'/usr/bin/cat /etc/passwd'"),
        "normal sudo_refusal must preserve safe args: {normal:?}"
    );

    // Root `sudo` must strip `/bin/` as well as `/usr/bin/` and execute mutating builtins.
    let root_host = make_host("root", NOW);
    let mut root_vfs = VirtualFs::of_host(Arc::clone(&root_host), NOW * 1_000);
    root_vfs.set_time(NOW * 1_000, true);
    let mut cwd = root_host.home();

    let BuiltinResult::Handled(ls_bin) = root_vfs.execute_builtin(&mut cwd, "sudo /bin/ls /etc") else {
        panic!("expected sudo /bin/ls handled");
    };
    assert_eq!(ls_bin.exit_code, 0, "sudo /bin/ls failed: {}", ls_bin.stderr);
    assert!(ls_bin.stdout.contains("passwd\n"), "{}", ls_bin.stdout);

    for cmd in [
        "sudo touch /tmp/root_touched",
        "sudo /bin/touch /tmp/root_touched2",
        "sudo mkdir -p /tmp/rdir/sub",
        "sudo cp /tmp/root_touched /tmp/rdir/sub/f",
        "sudo mv /tmp/rdir/sub/f /tmp/rdir/sub/g",
    ] {
        let BuiltinResult::Handled(out) = root_vfs.execute_builtin(&mut cwd, cmd) else {
            panic!("expected {cmd} handled");
        };
        assert_eq!(out.exit_code, 0, "{cmd} failed: {}", out.stderr);
    }
    assert!(root_vfs.read_file("/tmp/root_touched2").is_some());
    assert!(root_vfs.read_file("/tmp/rdir/sub/g").is_some());
    let BuiltinResult::Handled(rm) = root_vfs.execute_builtin(&mut cwd, "sudo rm -rf /tmp/rdir") else {
        panic!("expected sudo rm handled");
    };
    assert_eq!(rm.exit_code, 0, "sudo rm failed: {}", rm.stderr);
    assert!(root_vfs.read_file("/tmp/rdir/sub/g").is_none());
}
