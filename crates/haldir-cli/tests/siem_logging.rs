use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use haldir_cli::{
    HaldirRuntime, LoadedSecrets, RuntimeOptions, init_tracing,
};
use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_ROUTE_SCOPE, DeploymentMode,
    EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, LogFormat,
};
use haldir_enforce::{
    AuditOnlyEnforcer, Enforcer, HEADER_SIGNATURE_256, compute_hmac_sha256_header,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const NODE_SECRET: [u8; 32] = [0x44; 32];
const CANARY_SECRET: [u8; 32] = [0x66; 32];
const INGEST_SECRET: &[u8] = b"haldir-siem-test-ingest-secret-01";

fn collect_rotated_lines(base: &Path, max_backups: usize) -> Vec<Value> {
    let mut files: Vec<PathBuf> = (1..=max_backups)
        .rev()
        .map(|idx| {
            let mut os = base.as_os_str().to_os_string();
            os.push(format!(".{idx}"));
            PathBuf::from(os)
        })
        .filter(|p| p.exists())
        .collect();
    if base.exists() {
        files.push(base.to_path_buf());
    }

    let mut records = Vec::new();
    for path in files {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("audit meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "audit log file must be 0600: {}", path.display());
        }
        let text = fs::read_to_string(&path).expect("read audit jsonl");
        for line in text.lines() {
            assert!(
                !line.contains("Some(")
                    && !line.contains("Ip(")
                    && !line.contains("Session {")
                    && !line.contains("DropIp {")
                    && !line.contains("TarpitIp {")
                    && !line.contains("RevokeCredential {"),
                "Rust Debug dump leaked into SIEM JSONL: {line}"
            );
            let parsed: Value = serde_json::from_str(line).expect("every rotated line must be valid JSON");
            // Ensure tracing-subscriber metadata ("target") never collided with an event field.
            assert_eq!(
                line.matches("\"target\":").count(),
                1,
                "duplicate top-level \"target\" key in flat SIEM JSONL: {line}"
            );
            assert!(
                parsed.get("fields").is_none(),
                "flatten_event(true) must emit flat top-level SIEM keys, got: {line}"
            );
            assert!(
                parsed.get("span").is_none() && parsed.get("spans").is_none(),
                "span metadata must be suppressed in flat SIEM logs, got: {line}"
            );
            records.push(parsed);
        }
    }
    records
}

#[tokio::test]
async fn test_siem_flat_json_rotation_http_audit_unban_and_enforcer() {
    let dir = TempDir::new().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let sqlite_path = dir.path().join("haldir.db");

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = sqlite_path.to_string_lossy().into_owned();
    cfg.observability.log_format = LogFormat::Json;
    cfg.observability.log_level = "info".to_owned();
    cfg.observability.audit_jsonl_path = Some(audit_path.to_string_lossy().into_owned());
    // Tight byte cap forces real rotation across active + backups during this test.
    cfg.observability.audit_max_bytes = 900;
    cfg.observability.audit_max_backups = 8;

    init_tracing(&cfg.observability).expect("init_tracing");

    let keyring = KeyRing::new(1, CANARY_SECRET, Vec::new());
    let secrets = LoadedSecrets::from_parts(
        keyring.clone(),
        NODE_SECRET,
        Some(INGEST_SECRET.to_vec()),
        None,
        None,
    );
    let runtime = HaldirRuntime::start(
        cfg.clone(),
        secrets,
        RuntimeOptions {
            quiet: false,
            install_metrics: false,
        },
    )
    .await
    .expect("start runtime");

    let http_addr = runtime.http_addr().expect("http addr");
    let admin_addr = runtime.admin_addr().expect("admin addr");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // 1. Trigger a real stateless HTTP route canary trip -> `emit_audit_log`.
    let engine = CanaryEngine::new(keyring, Vec::new());
    let route_cid = CanaryId([0xaa; 8]);
    let route_token = engine.mint_stateless(CanaryKind::Route, route_cid, DEFAULT_HTTP_ROUTE_SCOPE);
    let resp = client
        .get(format!("http://{http_addr}/_internal/canary/{route_token}"))
        .header("x-forwarded-for", "198.51.100.77")
        .send()
        .await
        .expect("canary request");
    assert_eq!(resp.status().as_u16(), 403);
    // Subsequent request from the same IP is immediately blocked by BanTable.
    let blocked_resp = client
        .get(format!("http://{http_addr}/"))
        .header("x-forwarded-for", "198.51.100.77")
        .send()
        .await
        .expect("blocked follow-up request");
    assert_eq!(blocked_resp.status().as_u16(), 403);

    // 2. Trigger authenticated external canary ingest -> `RevokeCredential` with `credential_hash_prefix`.
    let ingest_body = serde_json::to_vec(&json!({
        "kind": "api_key",
        "token": "sk-haldir-canary-siem-test-99999999",
        "source": "siem_test_ingest",
        "actor_ip": "203.0.113.55",
        "ttl_secs": 300
    }))
    .expect("serialize ingest");
    let ingest_sig = compute_hmac_sha256_header(INGEST_SECRET, &ingest_body).expect("hmac");
    let ingest_resp = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header(HEADER_SIGNATURE_256, ingest_sig)
        .header("content-type", "application/json")
        .body(ingest_body)
        .send()
        .await
        .expect("ingest request");
    assert_eq!(ingest_resp.status().as_u16(), 202);

    // 3. Trigger authenticated admin unban -> `handle_admin_unban`.
    let unban_body = serde_json::to_vec(&json!({ "ip": "198.51.100.77" })).expect("unban body");
    let unban_sig = compute_hmac_sha256_header(INGEST_SECRET, &unban_body).expect("hmac");
    let unban_resp = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header(HEADER_SIGNATURE_256, unban_sig)
        .header("content-type", "application/json")
        .body(unban_body)
        .send()
        .await
        .expect("unban request");
    assert_eq!(unban_resp.status().as_u16(), 200);

    // 4. Exercise `AuditOnlyEnforcer::execute` across all 5 `EnforcementAction` variants.
    let enforcer = AuditOnlyEnforcer;
    let fp = [0xab; 16];
    let cid = CanaryId([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
    let cmds = [
        EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                ttl_secs: 120,
            },
            Some(cid),
            1,
            1_700_000_000_000,
            120,
        ),
        EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: ActorKey::Session {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    fingerprint: fp,
                },
                ttl_secs: 240,
            },
            Some(cid),
            1,
            1_700_000_000_001,
            240,
        ),
        EnforcementCommand::new(
            EnforcementAction::RevokeCredential {
                canary_id: cid,
                token_hash: [0xcd; 32],
            },
            Some(cid),
            1,
            1_700_000_000_002,
            300,
        ),
        EnforcementCommand::new(
            EnforcementAction::IsolateWorkload {
                cluster: "prod".to_owned(),
                namespace: "payments".to_owned(),
                pod: "api-0".to_owned(),
                pod_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))),
            },
            None,
            1,
            1_700_000_000_003,
            600,
        ),
        EnforcementCommand::new(
            EnforcementAction::AuditOnly {
                reason: "shadow_probe".to_owned(),
            },
            None,
            1,
            1_700_000_000_004,
            0,
        ),
    ];
    for cmd in &cmds {
        enforcer.execute(cmd).await.expect("audit-only execute");
    }

    runtime.shutdown().await.expect("shutdown runtime");

    // Verify rotation actually produced at least `.1` backup.
    let mut b1_os = audit_path.as_os_str().to_os_string();
    b1_os.push(".1");
    assert!(
        PathBuf::from(b1_os).exists(),
        "expected rotating audit writer to create .1 backup"
    );

    let events = collect_rotated_lines(&audit_path, cfg.observability.audit_max_backups);
    assert!(!events.is_empty());

    // Assert startup event has clean flat fields.
    let startup = events
        .iter()
        .find(|v| v["message"] == "haldir runtime started")
        .expect("startup log event");
    assert_eq!(startup["mode"], "standalone");
    assert_eq!(startup["shadow_mode"], false);
    assert_eq!(startup["http_addr"], http_addr.to_string());
    assert_eq!(startup["admin_addr"], admin_addr.to_string());
    assert!(startup.get("ssh_addr").is_none());

    // Assert HTTP route canary trip audit event.
    let route_audit = events
        .iter()
        .find(|v| v["event_kind"] == "security_audit" && v["client_ip"] == "198.51.100.77")
        .expect("route canary audit event");
    assert_eq!(route_audit["target"], "haldir::audit");
    assert_eq!(route_audit["actor_type"], "ip");
    assert_eq!(route_audit["canary_kind"], "route");
    assert_eq!(route_audit["canary_id"], "aaaaaaaaaaaaaaaa");
    assert_eq!(route_audit["containment"], "blocked");
    assert_eq!(route_audit["action_kind"], "drop_ip");

    // Assert credential revoke audit event includes 16-char lowercase hex prefix.
    let cred_audit = events
        .iter()
        .find(|v| v["event_kind"] == "security_audit" && v["client_ip"] == "203.0.113.55")
        .expect("ingest credential audit event");
    assert_eq!(cred_audit["action_kind"], "revoke_credential");
    let cred_prefix = cred_audit["credential_hash_prefix"]
        .as_str()
        .expect("credential_hash_prefix");
    assert_eq!(cred_prefix.len(), 16);
    assert!(cred_prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Assert admin unban event.
    let unban_ev = events
        .iter()
        .find(|v| v["event_kind"] == "admin_unban")
        .expect("admin unban event");
    assert_eq!(unban_ev["client_ip"], "198.51.100.77");
    assert!(unban_ev["memory_removed"].is_u64());
    assert!(unban_ev["storage_removed"].is_u64());

    // Assert AuditOnlyEnforcer events across all 5 EnforcementAction variants.
    let drop_enf = events
        .iter()
        .find(|v| v["event_kind"] == "enforcement_audit_only" && v["action_kind"] == "drop_ip")
        .expect("drop_ip enforcement event");
    assert_eq!(drop_enf["target"], "haldir_enforce");
    assert_eq!(drop_enf["client_ip"], "198.51.100.9");
    assert_eq!(drop_enf["enforcement_target"], "198.51.100.9");
    assert_eq!(drop_enf["action_tag"], 1);

    let session_enf = events
        .iter()
        .find(|v| v["event_kind"] == "enforcement_audit_only" && v["action_kind"] == "tarpit_ip")
        .expect("session tarpit enforcement event");
    assert_eq!(session_enf["client_ip"], "198.51.100.10");
    assert_eq!(session_enf["session_fp"], "abababababababababababababababab");
    assert_eq!(session_enf["enforcement_target"], "session:198.51.100.10:abababab");
    assert_eq!(session_enf["action_tag"], 2);

    let revoke_enf = events
        .iter()
        .find(|v| {
            v["event_kind"] == "enforcement_audit_only" && v["action_kind"] == "revoke_credential"
        })
        .expect("revoke_credential enforcement event");
    assert_eq!(
        revoke_enf["enforcement_target"],
        "canary:123456789abcdef0:cdcdcdcdcdcdcdcd"
    );
    assert_eq!(revoke_enf["action_tag"], 3);

    let workload_enf = events
        .iter()
        .find(|v| {
            v["event_kind"] == "enforcement_audit_only" && v["action_kind"] == "isolate_workload"
        })
        .expect("isolate_workload enforcement event");
    assert_eq!(workload_enf["client_ip"], "10.2.3.4");
    assert_eq!(workload_enf["enforcement_target"], "prod/payments/api-0");
    assert_eq!(workload_enf["action_tag"], 4);

    let audit_only_enf = events
        .iter()
        .find(|v| v["event_kind"] == "enforcement_audit_only" && v["action_kind"] == "audit_only")
        .expect("audit_only enforcement event");
    assert_eq!(audit_only_enf["enforcement_target"], "shadow_probe");
    assert_eq!(audit_only_enf["action_tag"], 5);
}

#[test]
fn test_haldir_run_suppresses_banner_in_json_and_non_tty_stdout() {
    use std::process::{Command, Stdio};

    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("haldir.toml");
    let audit_path = data_dir.join("audit.jsonl");

    // Seed keys + config via real `haldir init` (whose banner stays intact).
    let init_out = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .args([
            "init",
            "--output",
            cfg_path.to_str().expect("cfg path"),
            "--data-dir",
            data_dir.to_str().expect("data dir"),
        ])
        .output()
        .expect("run haldir init");
    assert!(init_out.status.success(), "init failed: {:?}", init_out);
    assert!(
        String::from_utf8_lossy(&init_out.stdout).contains("GUARDIAN OF THE PERIMETER"),
        "haldir init must keep printing banner"
    );

    // Patch ports to ephemeral :0 and disable SSH for fast startup.
    let toml_text = fs::read_to_string(&cfg_path)
        .expect("read config")
        .replace("listen_addr = \"127.0.0.1:8080\"", "listen_addr = \"127.0.0.1:0\"")
        .replace("admin_listen_addr = \"127.0.0.1:9090\"", "admin_listen_addr = \"127.0.0.1:0\"")
        .replace("check_listen_addr = \"127.0.0.1:9091\"", "check_listen_addr = \"127.0.0.1:0\"")
        .replace("[ssh]\nenabled = true", "[ssh]\nenabled = false");
    fs::write(&cfg_path, toml_text).expect("write ephemeral config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .args(["run", "--config", cfg_path.to_str().expect("cfg path")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn haldir run");

    // Wait up to 5s for startup event to land in `audit.jsonl`.
    let mut started = false;
    for _ in 0..50 {
        if let Ok(content) = fs::read_to_string(&audit_path)
            && content.contains("haldir runtime started")
        {
            started = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let out = child.wait_with_output().expect("collect output");
    assert!(
        started,
        "haldir run did not emit startup event; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("GUARDIAN OF THE PERIMETER"),
        "banner must be suppressed in JSON / non-TTY mode; stdout={stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let first_err_line = stderr.lines().next().expect("json log on stderr");
    let parsed: Value = serde_json::from_str(first_err_line).expect("flat JSON on stderr");
    assert!(parsed.get("fields").is_none(), "stderr JSON must be flattened: {first_err_line}");
}

#[cfg(unix)]
#[test]
fn test_audit_writer_refuses_post_open_and_backup_symlinks() {
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};

    use haldir_cli::RotatingAuditWriter;

    let dir = TempDir::new().expect("tempdir");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"preserve-me\n").expect("write victim");
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    // 1. Dangling symlink at open is refused and target is never created.
    let dangling_target = dir.path().join("never_created.log");
    let dangling_link = dir.path().join("dangling.jsonl");
    symlink(&dangling_target, &dangling_link).expect("symlink dangling");
    let err = RotatingAuditWriter::open(&dangling_link, 1024, 2)
        .err()
        .expect("dangling symlink refused");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(!dangling_target.exists());

    // 2. Post-open replacement of active audit file with a symlink is refused on write.
    let audit_path = dir.path().join("active.jsonl");
    let mut writer = RotatingAuditWriter::open(&audit_path, 512, 2).expect("open regular");
    writer.write_all(b"{\"seq\":1}\n").expect("initial write");
    fs::remove_file(&audit_path).expect("remove regular");
    symlink(&victim, &audit_path).expect("swap symlink");
    let swap_err = writer
        .write_all(b"{\"seq\":2}\n")
        .expect_err("write after symlink swap must fail");
    assert_eq!(swap_err.kind(), ErrorKind::InvalidInput);
    assert_eq!(fs::metadata(&victim).expect("meta").permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::read(&victim).expect("read"), b"preserve-me\n");

    // 3. Symlink planted at backup rotation slot `.1` is refused before renaming.
    let rot_path = dir.path().join("rotate.jsonl");
    let mut rot_writer = RotatingAuditWriter::open(&rot_path, 20, 2).expect("open rotate");
    rot_writer.write_all(b"{\"seq\":1,\"x\":123}\n").expect("seed record");
    let backup1 = dir.path().join("rotate.jsonl.1");
    symlink(&victim, &backup1).expect("plant backup symlink");
    let rot_err = rot_writer
        .write_all(b"{\"seq\":2,\"x\":456}\n")
        .expect_err("rotation onto symlink backup must fail");
    assert_eq!(rot_err.kind(), ErrorKind::InvalidInput);
    assert_eq!(fs::metadata(&victim).expect("meta").permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::read(&victim).expect("read"), b"preserve-me\n");
}

/// The disk is full in the middle of an event. Its beginning stayed in the file, and the next event
/// was glued to it.
#[cfg(unix)]
#[test]
fn test_audit_writer_leaves_no_half_event_on_a_full_disk() {
    const FILE: &str = "HALDIR_TEST_FULL_AUDIT";
    if let Some(path) = std::env::var_os(FILE) {
        let mut audit = haldir_cli::RotatingAuditWriter::open(&path, 1 << 20, 1).expect("open");
        let event = |word: &str| format!("{{\"event\":\"{word}\"}}\n");
        let long = event(&"x".repeat(300));
        let fits = (0..100).take_while(|_| audit.write_all(long.as_bytes()).is_ok()).count();
        assert!((1..100).contains(&fits), "{fits}");
        let text = || std::fs::read_to_string(&path).expect("read");
        assert_eq!(text(), long.repeat(fits));
        // macOS goes on refusing: it looks at the place of the last write, not at the end of the file.
        if cfg!(target_os = "linux") {
            audit.write_all(event("short").as_bytes()).expect("there is room for this one");
            assert_eq!(text(), long.repeat(fits) + &event("short"));
        }
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    // The shell limits the size of files, and a write over the limit fails after a part of it.
    let out = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 2; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().expect("test binary"))
        .args(["test_audit_writer_leaves_no_half_event_on_a_full_disk", "--exact", "--nocapture"])
        .env(FILE, dir.path().join("audit.jsonl"))
        .output()
        .expect("run the test in a child");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}

/// `chattr +a` lets a log grow and nothing else. The mode is right already, but the daemon wanted to
/// set it once more, was not allowed to, and did not start.
#[cfg(unix)]
#[test]
fn test_audit_writer_opens_an_append_only_file() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    drop(haldir_cli::RotatingAuditWriter::open(&path, 1 << 20, 1).expect("create"));
    let flag = |on: bool| {
        let (program, flag) = match (cfg!(target_os = "macos"), on) {
            (true, true) => ("chflags", "uappnd"),
            (true, false) => ("chflags", "nouappnd"),
            (false, true) => ("chattr", "+a"),
            (false, false) => ("chattr", "-a"),
        };
        std::process::Command::new(program).arg(flag).arg(&path).output().is_ok_and(|out| out.status.success())
    };
    if !flag(true) {
        eprintln!("skipped: this user or file system has no append-only files");
        return;
    }
    let opened = haldir_cli::RotatingAuditWriter::open(&path, 1 << 20, 1).and_then(|mut audit| audit.write_all(b"{}\n"));
    assert!(flag(false));
    opened.expect("an append-only log is a log");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), "{}\n");
}
