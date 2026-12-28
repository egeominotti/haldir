use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use haldir_cli::{
    HaldirRuntime, LoadedSecrets, RotatingAuditWriter, RuntimeOptions, SandboxOutcome,
    apply_runtime_sandbox, build_sandbox_plan,
};
use haldir_core::{
    ActorKey, CanaryId, DeploymentMode, EnforcementAction, EnforcementCommand, FirewallBackend,
    HaldirConfig, KeyRing,
};
use haldir_enforce::{BanTable, BanVerdict};
use serde_json::Value;
use tempfile::TempDir;

const NODE_SECRET: [u8; 32] = [0x21; 32];
const CANARY_SECRET: [u8; 32] = [0x42; 32];
const INGEST_SECRET: &[u8] = b"haldir-concurrency-stress-ingest-01";

#[test]
fn ban_table_concurrent_read_write_unban_allowlist_stress() {
    const READERS: usize = 8;
    const WRITERS: usize = 4;
    const ITERS: usize = 2_000;

    let allowlisted_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1));
    let unbanned_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250));
    let allowlisted_actor = ActorKey::Ip(allowlisted_ip);
    let unbanned_actor = ActorKey::Ip(unbanned_ip);

    let table = Arc::new(BanTable::new(vec!["10.99.0.0/16".parse().expect("cidr")]));
    // Seed a ban on `unbanned_ip` at ts=10_000 and immediately unban at ts=50_000.
    // Writers will continuously replay stale pre-unban commands (ts=20_000 < 50_000);
    // the unban tombstone must prevent resurrection under full read/write contention.
    let seed_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: unbanned_ip,
            ttl_secs: 3600,
        },
        None,
        1,
        10_000,
        3600,
    );
    table.apply(&seed_cmd, 10_000);
    assert_eq!(table.check(&unbanned_actor, None, 15_000), BanVerdict::Drop);
    assert_eq!(table.unban_ip_at(unbanned_ip, 50_000), 1);
    assert_eq!(table.check(&unbanned_actor, None, 55_000), BanVerdict::Allow);

    let barrier = Arc::new(Barrier::new(READERS + WRITERS));
    let mut handles = Vec::with_capacity(READERS + WRITERS);

    for reader_id in 0..READERS {
        let table = Arc::clone(&table);
        let barrier = Arc::clone(&barrier);
        let allowlisted_actor = allowlisted_actor.clone();
        let unbanned_actor = unbanned_actor.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..ITERS {
                let now_ms = 55_000 + (iter as u64);
                assert_eq!(
                    table.check(&allowlisted_actor, None, now_ms),
                    BanVerdict::Allow,
                    "allowlisted IP must always be allowed (reader={reader_id}, iter={iter})"
                );
                assert_eq!(
                    table.check(&unbanned_actor, None, now_ms),
                    BanVerdict::Allow,
                    "unbanned IP must never be resurrected by stale replays (reader={reader_id}, iter={iter})"
                );

                let hot_ip = IpAddr::V4(Ipv4Addr::new(
                    198,
                    51,
                    100,
                    ((reader_id * 17 + iter) % 64 + 1) as u8,
                ));
                let _ = table.check(&ActorKey::Ip(hot_ip), None, now_ms);
                let _ = table.check(
                    &ActorKey::Session {
                        ip: hot_ip,
                        fingerprint: [reader_id as u8; 16],
                    },
                    Some([(iter & 0xff) as u8; 32]),
                    now_ms,
                );
            }
        }));
    }

    for writer_id in 0..WRITERS {
        let table = Arc::clone(&table);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..ITERS {
                let ts = 60_000 + (iter as u64);
                let octet = ((writer_id * 16 + (iter % 16)) % 64 + 1) as u8;
                let target_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
                let batch = vec![
                    // Attempt to ban allowlisted IP (must be overridden by allowlist).
                    EnforcementCommand::new(
                        EnforcementAction::DropIp {
                            ip: allowlisted_ip,
                            ttl_secs: 600,
                        },
                        None,
                        1,
                        ts,
                        600,
                    ),
                    // Replay stale pre-unban ban for `unbanned_ip` (ts=20_000 < tombstone 50_000).
                    EnforcementCommand::new(
                        EnforcementAction::DropIp {
                            ip: unbanned_ip,
                            ttl_secs: 3600,
                        },
                        None,
                        1,
                        20_000,
                        3600,
                    ),
                    EnforcementCommand::new(
                        EnforcementAction::TarpitIp {
                            actor: ActorKey::Session {
                                ip: target_ip,
                                fingerprint: [writer_id as u8; 16],
                            },
                            ttl_secs: 120,
                        },
                        Some(CanaryId([writer_id as u8; 8])),
                        1,
                        ts,
                        120,
                    ),
                    EnforcementCommand::new(
                        EnforcementAction::DropIp {
                            ip: target_ip,
                            ttl_secs: 120,
                        },
                        None,
                        1,
                        ts,
                        120,
                    ),
                ];
                table.apply_batch(&batch, ts);

                if iter % 4 == 0 {
                    let _ = table.unban_ip_at(target_ip, ts + 1);
                }
                if iter % 10 == 0 {
                    let mut nets = vec!["10.99.0.0/16".parse().expect("base cidr")];
                    if (iter / 10 + writer_id) % 2 == 0 {
                        nets.push("10.100.0.0/16".parse().expect("extra cidr"));
                    }
                    table.replace_allowlist(nets);
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("stress worker must not panic");
    }

    // Post-stress invariant checks.
    assert_eq!(table.check(&allowlisted_actor, None, 70_000), BanVerdict::Allow);
    assert_eq!(table.check(&unbanned_actor, None, 70_000), BanVerdict::Allow);

    let post_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: post_ip,
                ttl_secs: 300,
            },
            None,
            1,
            70_000,
            300,
        ),
        70_000,
    );
    assert_eq!(table.check(&ActorKey::Ip(post_ip), None, 70_500), BanVerdict::Drop);
    assert!(table.unban_ip_at(post_ip, 71_000) >= 1);
    assert_eq!(table.check(&ActorKey::Ip(post_ip), None, 71_500), BanVerdict::Allow);
}

#[test]
fn rotating_audit_writer_concurrent_multi_thread_ndjson() {
    const THREADS: usize = 8;
    const LINES_PER_THREAD: usize = 200;
    const MAX_BYTES: u64 = 4_096;
    const MAX_BACKUPS: usize = 4;

    let dir = TempDir::new().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let writer = RotatingAuditWriter::open(&audit_path, MAX_BYTES, MAX_BACKUPS)
        .expect("open rotating audit writer");
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for tid in 0..THREADS {
        let mut w = writer.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for seq in 0..LINES_PER_THREAD {
                let line = format!(
                    "{{\"thread\":{tid},\"seq\":{seq},\"event_kind\":\"stress_audit\",\"pad\":\"0123456789abcdef0123456789\"}}\n"
                );
                w.write_all(line.as_bytes()).expect("write audit line");
            }
            w.flush().expect("flush thread writer");
        }));
    }

    for handle in handles {
        handle.join().expect("audit writer thread must not panic");
    }

    // Rotation must have produced backups `.1`..=`.4` and never exceeded `max_backups = 4`.
    assert!(audit_path.exists(), "active audit file must exist");
    for idx in 1..=MAX_BACKUPS {
        assert!(
            backup_path(&audit_path, idx).exists(),
            "expected rotated backup .{idx} to exist"
        );
    }
    assert!(
        !backup_path(&audit_path, MAX_BACKUPS + 1).exists(),
        "backup .{} must not exist when max_backups={MAX_BACKUPS}",
        MAX_BACKUPS + 1
    );

    let mut files: Vec<PathBuf> = (1..=MAX_BACKUPS)
        .rev()
        .map(|idx| backup_path(&audit_path, idx))
        .collect();
    files.push(audit_path);

    let mut total_lines = 0usize;
    let mut seen_pairs = HashSet::new();
    for path in files {
        let content = fs::read_to_string(&path).expect("read audit file");
        assert!(
            content.len() as u64 <= MAX_BYTES,
            "rotated file {} exceeded max_bytes ({} > {MAX_BYTES})",
            path.display(),
            content.len()
        );
        for line in content.lines() {
            let parsed: Value = serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("torn/invalid JSON in {}: {err}: {line}", path.display()));
            assert_eq!(parsed["event_kind"], "stress_audit");
            let tid = parsed["thread"].as_u64().expect("thread id");
            let seq = parsed["seq"].as_u64().expect("seq");
            assert!(
                seen_pairs.insert((tid, seq)),
                "duplicate audit record ({tid}, {seq}) detected across rotated files"
            );
            total_lines += 1;
        }
    }

    assert!(total_lines > 0, "expected retained audit records");
    assert!(
        total_lines <= THREADS * LINES_PER_THREAD,
        "retained lines ({total_lines}) cannot exceed total written ({})",
        THREADS * LINES_PER_THREAD
    );
}

#[tokio::test]
async fn http_config_reload_concurrent_requests_zero_torn_reads() {
    let dir = TempDir::new().expect("tempdir");
    let mut base_cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        allowlist_cidrs: vec!["10.88.0.0/16".parse().expect("base allowlist")],
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("trusted proxy")],
        heuristic_blocking: false,
        ..HaldirConfig::default()
    };
    base_cfg.http.enabled = true;
    base_cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    base_cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    base_cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    base_cfg.ssh.enabled = false;
    base_cfg.storage.sqlite_path = dir.path().join("reload_stress.db").to_string_lossy().into_owned();

    let make_secrets = || {
        LoadedSecrets::from_parts(
            KeyRing::new(1, CANARY_SECRET, Vec::new()),
            NODE_SECRET,
            Some(INGEST_SECRET.to_vec()),
            None,
            None,
        )
    };

    let runtime = Arc::new(
        HaldirRuntime::start(
            base_cfg.clone(),
            make_secrets(),
            RuntimeOptions {
                quiet: true,
                install_metrics: false,
            },
        )
        .await
        .expect("start forward_auth runtime"),
    );
    let check_addr = runtime.check_addr().expect("check listener addr");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    let mut client_tasks = Vec::with_capacity(8);
    for worker_id in 0..8usize {
        let client = client.clone();
        client_tasks.push(tokio::spawn(async move {
            for req_idx in 0..40usize {
                let (path, ip) = if (worker_id + req_idx) % 2 == 0 {
                    // Always-allowlisted IP hitting a decoy path must ALWAYS pass even mid-reload.
                    ("/_haldir/check/.env", "10.88.1.42")
                } else {
                    ("/_haldir/check/api/items", "203.0.113.25")
                };
                let resp = client
                    .get(format!("http://{check_addr}{path}"))
                    .header("x-forwarded-for", ip)
                    .send()
                    .await
                    .unwrap_or_else(|err| {
                        panic!("request failed (worker={worker_id}, req={req_idx}): {err}")
                    });
                assert_eq!(
                    resp.status().as_u16(),
                    200,
                    "unexpected status for {path} from {ip} (worker={worker_id}, req={req_idx})"
                );
            }
        }));
    }

    let reload_rt = Arc::clone(&runtime);
    let reload_cfg = base_cfg.clone();
    let reloader = tokio::spawn(async move {
        for round in 0..12usize {
            let mut next_cfg = reload_cfg.clone();
            next_cfg.shadow_mode = round % 2 == 1;
            let mut cidrs = vec!["10.88.0.0/16".parse().expect("base allowlist")];
            if round % 2 == 0 {
                cidrs.push("10.77.0.0/16".parse().expect("toggle allowlist"));
            } else {
                cidrs.push("192.0.2.0/24".parse().expect("alt allowlist"));
            }
            next_cfg.allowlist_cidrs = cidrs;
            let summary = reload_rt
                .reload_config(next_cfg, make_secrets())
                .await
                .unwrap_or_else(|err| panic!("reload round {round} failed: {err}"));
            assert_eq!(summary.allowlist_count, 2);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    for task in client_tasks {
        task.await.expect("http client task panicked");
    }
    reloader.await.expect("reloader task panicked");

    let runtime = Arc::try_unwrap(runtime)
        .ok()
        .expect("unique Arc ownership before shutdown");
    runtime.shutdown().await.expect("clean runtime shutdown");
}

#[test]
fn sandbox_plan_collects_required_paths_and_skips_external_firewall() {
    let dir = TempDir::new().expect("tempdir");
    let db_dir = dir.path().join("db");
    let log_dir = dir.path().join("logs");
    let ssh_dir = dir.path().join("ssh");
    let tet_sock_dir = dir.path().join("tet-sock");
    let tet_log_dir = dir.path().join("tet-log");
    let bpf_dir = dir.path().join("bpf");
    let ebpf_obj_dir = dir.path().join("ebpf-obj");
    let conf_dir = dir.path().join("conf");
    let tls_live_dir = dir.path().join("tls-live");
    let tls_archive_dir = dir.path().join("tls-archive");
    for d in [&tls_live_dir, &tls_archive_dir] {
        fs::create_dir_all(d).expect("create tls test dir");
    }

    let archive_cert = tls_archive_dir.join("fullchain1.pem");
    let archive_key = tls_archive_dir.join("privkey1.pem");
    fs::write(&archive_cert, b"cert").expect("write archive cert");
    fs::write(&archive_key, b"key").expect("write archive key");
    let live_cert = tls_live_dir.join("fullchain.pem");
    let live_key = tls_live_dir.join("privkey.pem");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&archive_cert, &live_cert).expect("symlink cert");
        std::os::unix::fs::symlink(&archive_key, &live_key).expect("symlink key");
    }
    #[cfg(not(unix))]
    {
        fs::write(&live_cert, b"cert").expect("write live cert");
        fs::write(&live_key, b"key").expect("write live key");
    }

    let cfg_path = conf_dir.join("haldir.toml");
    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = db_dir.join("haldir.db").to_string_lossy().into_owned();
    cfg.observability.audit_jsonl_path =
        Some(log_dir.join("audit.jsonl").to_string_lossy().into_owned());
    cfg.ssh.enabled = true;
    cfg.ssh.host_key_path = ssh_dir.join("host_ed25519").to_string_lossy().into_owned();
    cfg.tetragon.enabled = true;
    cfg.tetragon.grpc_endpoint = Some(format!("unix://{}/tetragon.sock", tet_sock_dir.display()));
    cfg.tetragon.json_log_path = Some(tet_log_dir.join("events.jsonl").to_string_lossy().into_owned());
    cfg.enforce.ebpf_enabled = true;
    cfg.enforce.ebpf_pin_path = bpf_dir.join("haldir").to_string_lossy().into_owned();
    cfg.enforce.ebpf_program_path = Some(ebpf_obj_dir.join("haldir-xdp.o").to_string_lossy().into_owned());
    cfg.http.tls_cert_path = Some(live_cert.to_string_lossy().into_owned());
    cfg.http.tls_key_path = Some(live_key.to_string_lossy().into_owned());

    let plan = build_sandbox_plan(&cfg, Some(&cfg_path));

    for expected_rw in [&db_dir, &log_dir, &ssh_dir, &tet_sock_dir, &bpf_dir] {
        assert!(
            plan.rw_paths.contains(expected_rw),
            "missing RW path {} in {:?}",
            expected_rw.display(),
            plan.rw_paths
        );
    }
    assert!(
        plan.rw_paths.contains(&PathBuf::from("/sys/fs/bpf")),
        "missing /sys/fs/bpf in {:?}",
        plan.rw_paths
    );
    let cpu_list = PathBuf::from("/sys/devices/system/cpu/possible");
    assert!(plan.ro_paths.contains(&cpu_list), "XDP packet counters cannot be read without {cpu_list:?}: {:?}", plan.ro_paths);
    let without_xdp = build_sandbox_plan(&HaldirConfig::default(), None);
    assert!(!without_xdp.ro_paths.contains(&cpu_list), "{:?}", without_xdp.ro_paths);

    for expected_ro in [&conf_dir, &tls_live_dir, &tet_log_dir, &ebpf_obj_dir] {
        assert!(
            plan.ro_paths.contains(expected_ro),
            "missing RO path {} in {:?}",
            expected_ro.display(),
            plan.ro_paths
        );
    }
    #[cfg(unix)]
    {
        let canon_archive = fs::canonicalize(&tls_archive_dir).expect("canonical archive");
        assert!(
            plan.ro_paths.contains(&canon_archive),
            "missing canonical symlink target parent {} in {:?}",
            canon_archive.display(),
            plan.ro_paths
        );
    }

    let mut nft_cfg = cfg.clone();
    nft_cfg.enforce.firewall_backend = FirewallBackend::Nftables;
    assert_eq!(
        apply_runtime_sandbox(&nft_cfg, Some(&cfg_path)),
        SandboxOutcome::SkippedExternalFirewall
    );

    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(
            apply_runtime_sandbox(&cfg, Some(&cfg_path)),
            SandboxOutcome::UnsupportedOs
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_haldir_run_boots_and_shuts_down_cleanly_under_landlock() {
    use std::io::Read;
    use std::net::TcpStream;
    use std::process::{Command, Stdio};

    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("haldir.toml");
    let audit_path = data_dir.join("audit.jsonl");

    let bin = env!("CARGO_BIN_EXE_haldir");
    let init_out = Command::new(bin)
        .args(["init", "--output"])
        .arg(&cfg_path)
        .args(["--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("run haldir init");
    assert!(
        init_out.status.success(),
        "haldir init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let toml_text = fs::read_to_string(&cfg_path)
        .expect("read config")
        .replace("listen_addr = \"127.0.0.1:8080\"", "listen_addr = \"127.0.0.1:0\"")
        .replace("admin_listen_addr = \"127.0.0.1:9090\"", "admin_listen_addr = \"127.0.0.1:0\"")
        .replace("check_listen_addr = \"127.0.0.1:9091\"", "check_listen_addr = \"127.0.0.1:0\"")
        .replace("[ssh]\nenabled = true", "[ssh]\nenabled = false");
    fs::write(&cfg_path, toml_text).expect("write ephemeral config");

    let mut child = Command::new(bin)
        .args(["run", "--config"])
        .arg(&cfg_path)
        .arg("--quiet")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn haldir run");

    // Wait up to 8s for startup event in audit.jsonl and extract bound admin_addr.
    let mut admin_addr: Option<String> = None;
    for _ in 0..80 {
        if let Ok(content) = fs::read_to_string(&audit_path) {
            for line in content.lines() {
                if let Ok(parsed) = serde_json::from_str::<Value>(line)
                    && parsed["message"] == "haldir runtime started"
                    && let Some(addr) = parsed["admin_addr"].as_str()
                {
                    admin_addr = Some(addr.to_owned());
                    break;
                }
            }
            if admin_addr.is_some() {
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    let Some(admin_addr) = admin_addr else {
        let _ = child.kill();
        let out = child.wait_with_output().expect("collect output");
        panic!(
            "haldir run failed to emit startup event; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Probe /healthz on real loopback admin listener under active Landlock confinement.
    let mut stream = TcpStream::connect(&admin_addr).expect("connect admin /healthz");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .expect("write /healthz request");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read /healthz response");
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK from /healthz under Landlock, got: {resp}"
    );

    // Send graceful SIGTERM via POSIX kill (zero unsafe in workspace).
    let term_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(term_status.success(), "kill -TERM failed: {term_status}");

    let mut exited = false;
    for _ in 0..80 {
        if child.try_wait().expect("try_wait").is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !exited {
        let _ = child.kill();
    }
    let output = child.wait_with_output().expect("wait_with_output");
    assert!(
        exited && output.status.success(),
        "expected clean exit code 0 after SIGTERM (status={:?}); stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let audit_content = fs::read_to_string(&audit_path).unwrap_or_default();
    let stderr_content = String::from_utf8_lossy(&output.stderr);
    assert!(
        audit_content.contains("sandbox_status") || stderr_content.contains("sandbox_status"),
        "expected sandbox_status log event under Linux Landlock; audit={audit_content}; stderr={stderr_content}"
    );
}

fn backup_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

/// Landlock rules cannot be added later, and Tetragon creates its log directory (on a tmpfs) when
/// it starts, maybe after Haldir: the plan has to cover a directory that is not there yet.
#[test]
fn sandbox_plan_covers_a_tetragon_log_directory_created_later() {
    let dir = TempDir::new().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canonical");
    let log_dir = root.join("cilium").join("tetragon");
    let mut cfg = HaldirConfig::default();
    cfg.tetragon.json_log_path = Some(log_dir.join("tetragon.log").to_string_lossy().into_owned());
    assert!(!build_sandbox_plan(&cfg, None).ro_paths.contains(&root), "Tetragon is not enabled");
    cfg.tetragon.enabled = true;
    let plan = build_sandbox_plan(&cfg, None);
    assert!(plan.ro_paths.contains(&root), "missing {} in {:?}", root.display(), plan.ro_paths);
    assert!(!plan.rw_paths.contains(&root), "{:?}", plan.rw_paths);

    // Once the directory exists, nothing beyond it is readable.
    fs::create_dir_all(&log_dir).expect("mkdir");
    let plan = build_sandbox_plan(&cfg, None);
    assert!(plan.ro_paths.contains(&log_dir) && !plan.ro_paths.contains(&root), "{:?}", plan.ro_paths);
}

#[test]
fn sandbox_plan_never_exposes_root_filesystem() {
    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = "/haldir.db".to_owned();
    cfg.observability.audit_jsonl_path = Some("/audit.jsonl".to_owned());
    cfg.ssh.enabled = true;
    cfg.ssh.host_key_path = "/host_ed25519".to_owned();
    cfg.tetragon.enabled = true;
    cfg.tetragon.grpc_endpoint = Some("unix:///tetragon.sock".to_owned());
    cfg.tetragon.json_log_path = Some("/tetragon.jsonl".to_owned());
    cfg.enforce.ebpf_enabled = true;
    cfg.enforce.ebpf_pin_path = "/haldir".to_owned();
    cfg.enforce.ebpf_program_path = Some("/haldir-xdp.o".to_owned());
    cfg.http.tls_cert_path = Some("/cert.pem".to_owned());
    cfg.http.tls_key_path = Some("/key.pem".to_owned());

    // The nearest directory that exists is `/` for this one.
    let mut missing_dir = cfg.clone();
    missing_dir.tetragon.json_log_path = Some("/haldir-no-such-dir/tetragon/t.log".to_owned());
    let plan = build_sandbox_plan(&missing_dir, None);
    assert!(!plan.ro_paths.contains(&PathBuf::from("/")), "{:?}", plan.ro_paths);

    let plan = build_sandbox_plan(&cfg, Some(Path::new("/haldir.toml")));
    for (label, list) in [("ro_paths", &plan.ro_paths), ("rw_paths", &plan.rw_paths)] {
        assert!(
            !list.contains(&PathBuf::from("/")),
            "root `/` leaked into {label}: {list:?}"
        );
        for p in list {
            assert_ne!(
                fs::canonicalize(p).ok().as_deref(),
                Some(Path::new("/")),
                "path {} in {label} canonicalizes to `/`: {list:?}",
                p.display()
            );
        }
    }

    // Passing `/` directly as sqlite_path or config_path must never push `/` or `.`.
    let mut direct_root = HaldirConfig::default();
    direct_root.storage.sqlite_path = "/".to_owned();
    direct_root.ssh.enabled = false;
    let direct_plan = build_sandbox_plan(&direct_root, Some(Path::new("/")));
    for (label, list) in [("ro_paths", &direct_plan.ro_paths), ("rw_paths", &direct_plan.rw_paths)] {
        assert!(!list.contains(&PathBuf::from("/")), "root `/` leaked into {label}: {list:?}");
        assert!(!list.contains(&PathBuf::from(".")), "cwd `.` leaked into {label}: {list:?}");
    }

    // A symlink whose canonical target is `/` (same code path as CWD == `/`) must never be pushed.
    #[cfg(unix)]
    {
        let dir = TempDir::new().expect("tempdir");
        let root_link = dir.path().join("root-link");
        std::os::unix::fs::symlink(Path::new("/"), &root_link).expect("symlink to /");

        let mut sym_cfg = HaldirConfig::default();
        sym_cfg.storage.sqlite_path = root_link.join("haldir.db").to_string_lossy().into_owned();
        sym_cfg.http.tls_cert_path = Some(root_link.join("cert.pem").to_string_lossy().into_owned());
        sym_cfg.ssh.enabled = false;
        let sym_plan = build_sandbox_plan(&sym_cfg, Some(&root_link.join("haldir.toml")));
        for (label, list) in [("ro_paths", &sym_plan.ro_paths), ("rw_paths", &sym_plan.rw_paths)] {
            assert!(!list.contains(&root_link), "root symlink leaked into {label}: {list:?}");
            assert!(!list.contains(&PathBuf::from("/")), "root `/` leaked into {label}: {list:?}");
        }
    }
}

#[test]
fn forensic_report_counts_zero_rule_waf_events() {
    use haldir_cli::cli::ReportFormatArg;
    use haldir_cli::report::{ReportOptions, build_forensic_report};
    use haldir_core::{ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState};
    use haldir_storage::SqliteStore;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("waf_report.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let now_ms = 1_760_000_000_000u64;
    let attacker = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91)));
    let cid = CanaryId([0x7a; 8]);

    for (offset, decision, reason) in [
        (0u64, "tarpit", "zero_rule_waf:sqli:deadbeef:query"),
        (1_000u64, "block", "zero_rule_waf:xss:cafebabe:body"),
        (2_000u64, "deny_blocked", "hard_canary_tripped"),
    ] {
        let action = EnforcementAction::TarpitIp { actor: attacker.clone(), ttl_secs: 600 };
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: now_ms + offset,
                    actor: attacker.clone(),
                    canary_id: cid,
                    kind: CanaryKind::SemanticNonce,
                    token_hash: [offset as u8; 32],
                    source: "zero_rule_waf".to_owned(),
                    action: action.clone(),
                    shadow_mode: false,
                },
                &[],
                &AuditRecord {
                    timestamp_ms: now_ms + offset,
                    actor: attacker.clone(),
                    actor_class: ActorClass::Unknown,
                    containment: ContainmentState::Tarpitted,
                    offense_count: 1,
                    canary_id: Some(cid),
                    canary_kind: Some(CanaryKind::SemanticNonce),
                    action: Some(action),
                    decision: decision.to_owned(),
                    shadow_mode: false,
                    reason: reason.to_owned(),
                },
            )
            .expect("record audit event");
    }

    let report = build_forensic_report(
        &store,
        "waf_report.db",
        &ReportOptions {
            config_path: None,
            sqlite_path: Some(db_path),
            actor_filter: None,
            format: ReportFormatArg::Json,
            since_hours: 0,
            limit: 100,
            output: None,
        },
        now_ms + 10_000,
    )
    .expect("build report");
    assert_eq!(report.summary.total_events, 3);
    assert_eq!(report.summary.waf_bridge_events, 2);
    let _ = store.close();
}

#[tokio::test]
async fn reload_config_live_reloads_policy_across_subsystems_and_flags_structural_changes() {
    use haldir_core::DecoyServicesConfig;

    let dir = TempDir::new().expect("tempdir");
    let mut cfg = HaldirConfig {
        shadow_mode: false,
        allowlist_cidrs: vec!["10.10.0.0/16".parse().expect("cidr")],
        decoy_services: DecoyServicesConfig {
            enabled: true,
            redis_listen_addr: Some("127.0.0.1:0".to_owned()),
            mysql_listen_addr: None,
            elasticsearch_listen_addr: None,
            postgres_listen_addr: Some("127.0.0.1:0".to_owned()),
            max_connections: 16,
            max_connections_per_ip: 4,
            idle_timeout_secs: 5,
        },
        ..HaldirConfig::default()
    };
    cfg.http.enabled = false;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = dir.path().join("decoy_reload.db").to_string_lossy().into_owned();

    let make_secrets = || {
        LoadedSecrets::from_parts(
            KeyRing::new(1, CANARY_SECRET, Vec::new()),
            NODE_SECRET,
            None,
            None,
            None,
        )
    };

    let runtime = HaldirRuntime::start(
        cfg.clone(),
        make_secrets(),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start runtime with decoy_services");

    let mut live_cfg = cfg.clone();
    live_cfg.allowlist_cidrs = vec!["10.20.0.0/16".parse().expect("new cidr")];
    live_cfg.shadow_mode = true;
    let live_summary = runtime
        .reload_config(live_cfg.clone(), make_secrets())
        .await
        .expect("live reload config");
    assert!(
        live_summary.restart_required.is_empty(),
        "allowlist/shadow should hot-reload without restart across decoy_services: {:?}",
        live_summary.restart_required
    );

    let mut structural_cfg = live_cfg;
    structural_cfg.decoy_services.max_connections = 32;
    // The second reload of the same file still runs with the listener limits of the start.
    for attempt in 1..=2 {
        let summary = runtime
            .reload_config(structural_cfg.clone(), make_secrets())
            .await
            .expect("structural reload config");
        assert!(
            summary.restart_required.contains(&"decoy_services"),
            "missing decoy_services structural warning in reload {attempt}: {:?}",
            summary.restart_required
        );
    }
    let reverted = runtime.reload_config(cfg, make_secrets()).await.expect("reload original config");
    assert!(
        reverted.restart_required.is_empty(),
        "the process runs exactly this configuration: {:?}",
        reverted.restart_required
    );

    runtime.shutdown().await.expect("clean shutdown");
}
