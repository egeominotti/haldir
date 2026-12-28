//! Zero-Mock End-to-End integration suite for Haldir Sentinel (`haldir-sentinel` + `haldir`).
//!
//! Exercises real OS processes, real Unix Domain Sockets, real `ML-DSA-65`-signed `.hmdl` v1
//! models (2.10M params, 53 tensors), real keyed BLAKE3 verdict MACs, real loopback HTTP
//! `/_haldir/check` + `/metrics`, real SQLite WAL persistence, and real `haldir report`.
//!
//! `haldir-cli` intentionally has zero Cargo dependency on `haldir-sentinel` or
//! `haldir-sentinel-train`; this suite locates the compiled `haldir-sentinel` binary
//! dynamically next to `current_exe()` (building it offline if absent).

#![cfg(unix)]

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::sentinel::arch::{
    EXPECTED_PARAM_COUNT, NUM_CLASSES, POOLED_DIM, TENSOR_SPECS, TRUNK1_DIM, TRUNK3_DIM, TensorId,
};
use haldir_core::sentinel::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_MAGIC, HMDL_SIG_DOMAIN,
    HMDL_VERSION, HmdlDtype, HmdlHeader, append_hmdl_signature, serialize_hmdl_unsigned,
};
use haldir_core::{
    ActorKey, DeploymentMode, HaldirConfig, KeyRing, KillChainLayer, KillChainStage, SentinelMode,
    classify_audit_event,
};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::Mutex;

const NODE_SECRET: [u8; 32] = [0x41; 32];
const CANARY_SECRET: [u8; 32] = [0x62; 32];
const SENTINEL_SECRET: &[u8] = b"haldir-sentinel-e2e-shared-blake3-key-32b";
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

// Summary indices inside pooled[384..400] (CONV_CHANNELS * 3 = 384):
//   summary[7] = static_to_dynamic_ratio -> pooled[391]
//   summary[8] = referer_ratio           -> pooled[392]
//   summary[9] = cookie_ratio            -> pooled[393]
const POOL_SUMMARY_STATIC_RATIO: usize = 384 + 7;
const POOL_SUMMARY_REFERER_RATIO: usize = 384 + 8;
const POOL_SUMMARY_COOKIE_RATIO: usize = 384 + 9;

// Serializes live-runtime tests that share the process-global Prometheus recorder
// (`haldir_sentinel_connected` gauge and counters).
static E2E_METRICS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static SENTINEL_BIN: OnceLock<PathBuf> = OnceLock::new();

fn metrics_lock() -> &'static Mutex<()> {
    E2E_METRICS_LOCK.get_or_init(|| Mutex::new(()))
}

fn sentinel_bin_path() -> &'static Path {
    SENTINEL_BIN
        .get_or_init(|| {
            let bin_name = format!("haldir-sentinel{}", std::env::consts::EXE_SUFFIX);
            let exe = std::env::current_exe().expect("current_exe");
            let exe_dir = exe.parent().expect("exe parent");
            let candidates = [
                exe_dir.join(&bin_name),
                exe_dir
                    .parent()
                    .map(|p| p.join(&bin_name))
                    .unwrap_or_else(|| exe_dir.join(&bin_name)),
            ];
            for cand in &candidates {
                if cand.is_file() {
                    return cand.clone();
                }
            }

            let mut cmd = Command::new(env!("CARGO"));
            cmd.args(["build", "--offline", "--locked", "-p", "haldir-sentinel"]);
            if !cfg!(debug_assertions) {
                cmd.arg("--release");
            }
            // Where cargo puts it depends on its version, so it is asked.
            cmd.arg("--message-format=json-render-diagnostics").stderr(Stdio::inherit());
            let built = cmd.output().expect("spawn cargo build haldir-sentinel");
            assert!(built.status.success(), "cargo build -p haldir-sentinel failed: {}", built.status);
            String::from_utf8_lossy(&built.stdout)
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter_map(|message| message["executable"].as_str().map(PathBuf::from))
                .find(|path| path.file_name().is_some_and(|name| name == bin_name.as_str()))
                .expect("cargo names the haldir-sentinel binary")
        })
        .as_path()
}

/// RAII guard guaranteeing spawned `haldir-sentinel` OS processes are always reaped.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(sock_path: &Path, model_path: &Path, pk_path: &Path, secret_path: &Path) -> Self {
        let child = Command::new(sentinel_bin_path())
            .args(["--socket", sock_path.to_str().expect("utf8 socket")])
            .args(["--model", model_path.to_str().expect("utf8 model")])
            .args(["--model-pk", pk_path.to_str().expect("utf8 pk")])
            .args(["--secret-file", secret_path.to_str().expect("utf8 secret")])
            .arg("--no-sandbox")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn haldir-sentinel");
        Self { child: Some(child) }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn ensure_still_running(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Some(status) = child.try_wait().expect("try_wait haldir-sentinel")
        {
            let mut stderr = String::new();
            if let Some(mut err) = child.stderr.take() {
                use std::io::Read;
                let _ = err.read_to_string(&mut stderr);
            }
            panic!("haldir-sentinel exited unexpectedly with {status}: {stderr}");
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct TestArtifacts {
    _dir: TempDir,
    sock_path: PathBuf,
    model_path: PathBuf,
    pk_path: PathBuf,
    secret_path: PathBuf,
    db_path: PathBuf,
    cfg_path: PathBuf,
    hmdl_bytes: Vec<u8>,
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Builds a valid, `ML-DSA-65`-signed `DualHeadDilatedConvMlpV1` `.hmdl` v1 (53 tensors,
/// 2,098,548 params) whose weights deterministically classify:
/// - benign shopper (`cookie_ratio` + `referer_ratio` + `static_to_dynamic_ratio` > ~0.7) -> `Benign` (> 0.999)
/// - stealth AI agent (no cookies, no referers, no static assets) -> `StealthAiAgent` (> 0.999)
///
/// Conv/in_proj weights are zeroed so `pooled[0..384] == 0` and `pooled[384..400]` holds
/// the exact live `summary` vector computed by `RingWindow::materialize_into`.
fn build_deterministic_signed_hmdl(min_window_events: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_65::try_keygen().expect("ml-dsa-65 keygen");
    let mut owned: Vec<(TensorId, Vec<u8>)> = TENSOR_SPECS
        .iter()
        .map(|spec| {
            let elems = spec.elem_count().expect("elem count");
            let mut bytes = vec![0u8; elems * spec.dtype.byte_size()];
            // Default all scale and RMSNorm gamma tensors to 1.0 (non-negative finite).
            if spec.dtype == HmdlDtype::F32 && !is_bias_tensor(spec.id) {
                for chunk in bytes.as_chunks_mut::<4>().0 {
                    chunk.copy_from_slice(&1.0_f32.to_le_bytes());
                }
            }
            (spec.id, bytes)
        })
        .collect();

    let set_i8 = |tensors: &mut [(TensorId, Vec<u8>)], id: TensorId, idx: usize, val: i8| {
        let (_, buf) = tensors
            .iter_mut()
            .find(|(tid, _)| *tid == id)
            .expect("tensor present");
        buf[idx] = val as u8;
    };
    let set_f32 = |tensors: &mut [(TensorId, Vec<u8>)], id: TensorId, idx: usize, val: f32| {
        let (_, buf) = tensors
            .iter_mut()
            .find(|(tid, _)| *tid == id)
            .expect("tensor present");
        let off = idx * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    };

    // trunk1 (400 -> 1024):
    //   neuron 0 fires positive for benign shopper (high static/referer/cookie ratio)
    //   neuron 1 fires positive for stealth AI agent (zero static/referer/cookie ratio)
    for col in [
        POOL_SUMMARY_STATIC_RATIO,
        POOL_SUMMARY_REFERER_RATIO,
        POOL_SUMMARY_COOKIE_RATIO,
    ] {
        set_i8(&mut owned, TensorId::Trunk1Weight, col, 127);
        set_i8(&mut owned, TensorId::Trunk1Weight, POOLED_DIM + col, -127);
    }
    set_f32(&mut owned, TensorId::Trunk1Scale, 0, 0.04);
    set_f32(&mut owned, TensorId::Trunk1Scale, 1, 0.04);
    set_f32(&mut owned, TensorId::Trunk1Bias, 0, -3.0);
    set_f32(&mut owned, TensorId::Trunk1Bias, 1, 3.0);

    // trunk2 is zero-weighted with residual add + RMSNorm + SiLU, preserving neurons 0 and 1.

    // trunk3 (1024 -> 512): pass-through neurons 0 and 1.
    set_i8(&mut owned, TensorId::Trunk3Weight, 0, 127);
    set_i8(&mut owned, TensorId::Trunk3Weight, TRUNK1_DIM + 1, 127);
    set_f32(&mut owned, TensorId::Trunk3Scale, 0, 0.01);
    set_f32(&mut owned, TensorId::Trunk3Scale, 1, 0.01);

    // cls_head (512 -> 4): class 0 = Benign, class 1 = StealthAiAgent, classes 2/3 suppressed.
    set_i8(&mut owned, TensorId::ClsHeadWeight, 0, 127);
    set_i8(&mut owned, TensorId::ClsHeadWeight, 1, -127);
    set_i8(&mut owned, TensorId::ClsHeadWeight, TRUNK3_DIM, -127);
    set_i8(&mut owned, TensorId::ClsHeadWeight, TRUNK3_DIM + 1, 127);
    set_f32(&mut owned, TensorId::ClsHeadScale, 0, 0.002);
    set_f32(&mut owned, TensorId::ClsHeadScale, 1, 0.002);
    for cls in 2..NUM_CLASSES {
        set_f32(&mut owned, TensorId::ClsHeadBias, cls, -20.0);
    }

    let header = HmdlHeader {
        magic: HMDL_MAGIC,
        version: HMDL_VERSION,
        arch_id: HMDL_ARCH_V1,
        flags: HMDL_FLAG_INT8_PER_CHANNEL,
        created_unix_secs: 1_766_340_000,
        param_count: EXPECTED_PARAM_COUNT as u32,
        tensor_count: TENSOR_SPECS.len() as u32,
        payload_len: 0,
        model_id: [0xE2, 0xE2, 0x00, 0x01, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        tarpit_prob_q16: 60_292, // ~0.92
        shadow_prob_q16: 49_152, // ~0.75
        anomaly_mse_q16: 0,      // Classifier-only deterministic trigger
        min_window_events,
        eval_stride: 2,
        reserved: [0; 18],
        payload_blake3: [0; 32],
    };
    let refs: Vec<(TensorId, &[u8])> = owned
        .iter()
        .map(|(id, buf)| (*id, buf.as_slice()))
        .collect();
    let unsigned = serialize_hmdl_unsigned(&header, &refs).expect("serialize unsigned hmdl");
    let mut msg = [0u8; HMDL_SIG_DOMAIN.len() + HMDL_HEADER_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(&unsigned[..HMDL_HEADER_LEN]);
    let sig = sk.try_sign(&msg, &[]).expect("ml-dsa-65 sign hmdl");
    let signed = append_hmdl_signature(unsigned, &sig).expect("append hmdl sig");
    (signed, pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
}

const fn is_bias_tensor(id: TensorId) -> bool {
    matches!(
        id,
        TensorId::InProjBias
            | TensorId::B0DwBias
            | TensorId::B0PwBias
            | TensorId::B1DwBias
            | TensorId::B1PwBias
            | TensorId::B2DwBias
            | TensorId::B2PwBias
            | TensorId::B3DwBias
            | TensorId::B3PwBias
            | TensorId::Trunk1Bias
            | TensorId::Trunk2Bias
            | TensorId::Trunk3Bias
            | TensorId::ClsHeadBias
            | TensorId::AeEncBias
            | TensorId::AeDecBias
    )
}

fn prepare_artifacts(min_window_events: u8) -> TestArtifacts {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("s.sock");
    assert!(
        sock_path.as_os_str().len() < 100,
        "socket path exceeds safe SUN_LEN margin: {}",
        sock_path.display()
    );
    let model_path = dir.path().join("model.hmdl");
    let pk_path = dir.path().join("model.pk");
    let sk_path = dir.path().join("model.sk");
    let secret_path = dir.path().join("sentinel.key");
    let db_path = dir.path().join("haldir.db");
    let cfg_path = dir.path().join("haldir.toml");

    let (hmdl_bytes, pk_bytes, sk_bytes) = build_deterministic_signed_hmdl(min_window_events);
    write_mode(&model_path, &hmdl_bytes, 0o644);
    write_mode(&pk_path, &pk_bytes, 0o644);
    write_mode(&sk_path, &sk_bytes, 0o600);
    write_mode(&secret_path, SENTINEL_SECRET, 0o600);

    TestArtifacts {
        _dir: dir,
        sock_path,
        model_path,
        pk_path,
        secret_path,
        db_path,
        cfg_path,
        hmdl_bytes,
    }
}

fn build_config(artifacts: &TestArtifacts, mode: SentinelMode, allowlist: &[&str]) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("trusted proxy")],
        allowlist_cidrs: allowlist
            .iter()
            .map(|c| c.parse().expect("allowlist cidr"))
            .collect(),
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.allowed_origin = "https://shop.example.test".to_owned();
    cfg.http.inject_web_canaries = false;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = artifacts.db_path.to_string_lossy().into_owned();
    cfg.observability.metrics_enabled = true;
    cfg.sentinel.enabled = true;
    cfg.sentinel.socket_path = artifacts.sock_path.to_string_lossy().into_owned();
    cfg.sentinel.mode = mode;
    cfg.sentinel.min_window_events = 6;
    cfg.sentinel.shadow_threshold = 0.75;
    cfg.sentinel.tarpit_threshold = 0.92;
    cfg.sentinel.tarpit_ttl_secs = 1800;

    let toml_text = toml::to_string(&cfg).expect("serialize haldir.toml");
    fs::write(&artifacts.cfg_path, toml_text).expect("write haldir.toml");
    cfg
}

fn make_secrets() -> LoadedSecrets {
    LoadedSecrets::from_parts(
        KeyRing::new(1, CANARY_SECRET, Vec::new()),
        NODE_SECRET,
        None,
        None,
        None,
    )
    .with_sentinel_secret(Some(SENTINEL_SECRET.to_vec()))
}

async fn start_runtime(cfg: HaldirConfig) -> (HaldirRuntime, SocketAddr, SocketAddr) {
    let rt = HaldirRuntime::start(
        cfg,
        make_secrets(),
        RuntimeOptions {
            quiet: true,
            install_metrics: true,
        },
    )
    .await
    .expect("start HaldirRuntime");
    let check_addr = rt.check_addr().expect("check_addr");
    let admin_addr = rt.admin_addr().expect("admin_addr");
    (rt, check_addr, admin_addr)
}

async fn wait_for_socket(path: &Path, guard: &mut ChildGuard, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        guard.ensure_still_running();
        if path.exists() {
            return;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    panic!("timed out waiting for Unix socket {}", path.display());
}

async fn fetch_metrics(client: &Client, admin_addr: SocketAddr) -> String {
    let resp = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .expect("GET /metrics");
    assert_eq!(resp.status(), StatusCode::OK, "/metrics must return 200 OK");
    resp.text().await.expect("metrics body")
}

fn parse_metric_sum(text: &str, metric: &str, required_labels: &[(&str, &str)]) -> f64 {
    let mut sum = 0.0;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, labels, rest) = if let Some(open) = line.find('{') {
            let Some(rel_close) = line[open + 1..].find('}') else {
                continue;
            };
            let close = open + 1 + rel_close;
            (&line[..open], &line[open + 1..close], line[close + 1..].trim_start())
        } else {
            let Some(ws) = line.find(char::is_whitespace) else {
                continue;
            };
            (&line[..ws], "", line[ws..].trim_start())
        };
        if name != metric {
            continue;
        }
        let labels_match = required_labels.iter().all(|(k, v)| {
            let needle = format!("{k}=\"{v}\"");
            labels.split(',').any(|pair| pair.trim() == needle)
        });
        if !labels_match {
            continue;
        }
        if let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|tok| tok.parse::<f64>().ok())
        {
            sum += val;
        }
    }
    sum
}

async fn wait_for_connected(
    client: &Client,
    admin_addr: SocketAddr,
    expected: f64,
    label: &str,
) {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let text = fetch_metrics(client, admin_addr).await;
        let val = parse_metric_sum(&text, "haldir_sentinel_connected", &[]);
        if (val - expected).abs() < f64::EPSILON {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}; last haldir_sentinel_connected={val}\n{text}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn wait_for_counter_increase(
    client: &Client,
    admin_addr: SocketAddr,
    metric: &str,
    labels: &[(&str, &str)],
    baseline: f64,
) {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let text = fetch_metrics(client, admin_addr).await;
        let current = parse_metric_sum(&text, metric, labels);
        if current >= baseline + 1.0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {metric}{labels:?} > {baseline}; last={current}\n{text}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn wait_for_audit_reason(rt: &HaldirRuntime, actor: &ActorKey, prefix: &str) {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let found = rt
            .store()
            .list_audit_events(200)
            .map(|events| {
                events
                    .iter()
                    .any(|ev| ev.actor == *actor && ev.reason.starts_with(prefix))
            })
            .unwrap_or(false);
        if found {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for audit reason prefix `{prefix}` for {actor:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn send_stealth_ai_req(client: &Client, check_addr: SocketAddr, ip: &str, path: &str) -> (StatusCode, String) {
    let resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", ip)
        .header("X-Forwarded-Method", "GET")
        .header("X-Forwarded-Uri", path)
        .header("X-Forwarded-Host", "shop.example.test")
        .header(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        .send()
        .await
        .expect("send stealth AI check");
    let status = resp.status();
    let decision = resp
        .headers()
        .get("x-haldir-decision")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    (status, decision)
}

async fn send_benign_shopper_req(client: &Client, check_addr: SocketAddr, ip: &str, path: &str) -> (StatusCode, String) {
    let resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", ip)
        .header("X-Forwarded-Method", "GET")
        .header("X-Forwarded-Uri", path)
        .header("X-Forwarded-Host", "shop.example.test")
        .header(
            "User-Agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        .header("Cookie", "woocommerce_items_in_cart=1; wp_test_session=abc123")
        .header("Referer", "https://shop.example.test/shop")
        .header("Accept", "text/html,application/xhtml+xml")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header("Accept-Encoding", "gzip, deflate, br")
        .header("Sec-Fetch-Site", "same-origin")
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Dest", "document")
        .send()
        .await
        .expect("send benign shopper check");
    let status = resp.status();
    let decision = resp
        .headers()
        .get("x-haldir-decision")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    (status, decision)
}

const STEALTH_PATHS: [&str; 8] = [
    "/catalog/item-1",
    "/api/v1/products/1",
    "/catalog/item-2",
    "/api/v1/products/2",
    "/catalog/item-3",
    "/api/v1/products/3",
    "/catalog/item-4",
    "/api/v1/products/4",
];

const BENIGN_PATHS: [&str; 8] = [
    "/",
    "/shop",
    "/wp-content/themes/store/app.css",
    "/product/ceramic-mug",
    "/wp-content/uploads/mug.webp",
    "/product/linen-apron",
    "/cart",
    "/wp-content/themes/store/main.js",
];

fn http_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client")
}

#[tokio::test]
async fn test_e2e_shadow_mode_observes_without_blocking() {
    let _serial = metrics_lock().lock().await;
    let artifacts = prepare_artifacts(6);
    let mut sidecar = ChildGuard::spawn(
        &artifacts.sock_path,
        &artifacts.model_path,
        &artifacts.pk_path,
        &artifacts.secret_path,
    );
    wait_for_socket(&artifacts.sock_path, &mut sidecar, READY_TIMEOUT).await;

    let cfg = build_config(&artifacts, SentinelMode::Shadow, &[]);
    let (rt, check_addr, admin_addr) = start_runtime(cfg).await;
    let client = http_client();

    wait_for_connected(&client, admin_addr, 1.0, "shadow connected == 1").await;
    let metrics_before = fetch_metrics(&client, admin_addr).await;
    let verdict_base = parse_metric_sum(
        &metrics_before,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "shadow")],
    );

    let attacker_ip = "198.51.100.11";
    for path in STEALTH_PATHS {
        let (status, decision) = send_stealth_ai_req(&client, check_addr, attacker_ip, path).await;
        assert_eq!(status, StatusCode::OK, "shadow mode must allow {path}");
        assert_eq!(decision, "allow", "shadow mode must emit allow for {path}");
    }

    wait_for_counter_increase(
        &client,
        admin_addr,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "shadow")],
        verdict_base,
    )
    .await;

    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let found = rt
            .store()
            .list_audit_events(100)
            .map(|events| {
                events
                    .iter()
                    .any(|ev| ev.reason.starts_with("edge_sentinel:stealth_ai_agent:"))
            })
            .unwrap_or(false);
        if found {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for shadow edge_sentinel audit row in SQLite WAL"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }

    // Follow-up requests must stay 100% allowed and active bans must remain 0.
    let (status, decision) =
        send_stealth_ai_req(&client, check_addr, attacker_ip, "/catalog/item-9").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision, "allow");
    assert_eq!(
        rt.store()
            .list_active_enforcements(0, 100)
            .expect("list active enforcements")
            .len(),
        0,
        "shadow mode must record zero active bans"
    );

    rt.shutdown().await.expect("shutdown runtime");
    sidecar.ensure_still_running();
}

#[tokio::test]
async fn test_e2e_tarpit_mode_traps_stealth_ai_and_spares_benign_and_allowlist() {
    let _serial = metrics_lock().lock().await;
    let artifacts = prepare_artifacts(6);
    let mut sidecar = ChildGuard::spawn(
        &artifacts.sock_path,
        &artifacts.model_path,
        &artifacts.pk_path,
        &artifacts.secret_path,
    );
    wait_for_socket(&artifacts.sock_path, &mut sidecar, READY_TIMEOUT).await;

    let cfg = build_config(&artifacts, SentinelMode::Tarpit, &["203.0.113.50/32"]);
    let (rt, check_addr, admin_addr) = start_runtime(cfg).await;
    let client = http_client();

    wait_for_connected(&client, admin_addr, 1.0, "tarpit connected == 1").await;
    let metrics_before = fetch_metrics(&client, admin_addr).await;
    let tarpit_verdict_base = parse_metric_sum(
        &metrics_before,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "tarpit")],
    );
    let mut expected_pre_allow_sent =
        parse_metric_sum(&metrics_before, "haldir_sentinel_events_sent_total", &[]);

    // 1. Benign WooCommerce shopper stays 100% 200 OK (allow) across full window + follow-ups.
    let benign_ip = "198.51.100.10";
    for path in BENIGN_PATHS {
        let (status, decision) = send_benign_shopper_req(&client, check_addr, benign_ip, path).await;
        assert_eq!(status, StatusCode::OK, "benign shopper must stay 200 OK on {path}");
        assert_eq!(decision, "allow");
        expected_pre_allow_sent += 1.0;
    }

    // 2. Stealth AI agent triggers tarpit verdict (never block/DropIp).
    let attacker_ip = "198.51.100.20";
    for path in STEALTH_PATHS {
        let (_, decision) = send_stealth_ai_req(&client, check_addr, attacker_ip, path).await;
        if decision == "allow" {
            expected_pre_allow_sent += 1.0;
        }
    }

    wait_for_counter_increase(
        &client,
        admin_addr,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "tarpit")],
        tarpit_verdict_base,
    )
    .await;

    // Follow-up request from the stealth AI session MUST receive 403 tarpit (never block).
    let (trap_status, trap_decision) =
        send_stealth_ai_req(&client, check_addr, attacker_ip, "/catalog/follow-up").await;
    assert_eq!(trap_status, StatusCode::FORBIDDEN);
    assert_eq!(
        trap_decision, "tarpit",
        "stealth AI must be tarpitted, never blocked"
    );

    // Confirm SQLite WAL persists edge_sentinel:* mapped to KillChainLayer::EdgeSentinel.
    let parsed_attacker_ip: IpAddr = attacker_ip.parse().expect("parse attacker ip");
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    let sentinel_audit = loop {
        let hit = rt
            .store()
            .list_audit_events(200)
            .ok()
            .and_then(|events| {
                events.into_iter().find(|ev| {
                    ev.actor.ip() == Some(parsed_attacker_ip)
                        && ev.reason.starts_with("edge_sentinel:stealth_ai_agent:")
                })
            });
        if let Some(ev) = hit {
            break ev;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for tarpit edge_sentinel audit row"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    };
    assert_eq!(
        classify_audit_event(&sentinel_audit),
        (KillChainLayer::EdgeSentinel, KillChainStage::Recon)
    );
    assert_eq!(KillChainLayer::EdgeSentinel.as_str(), "edge_sentinel");
    let attacker_actor = sentinel_audit.actor.clone();
    wait_for_audit_reason(&rt, &attacker_actor, "edge_sentinel:stealth_ai_agent:").await;

    // Verify no DropIp/DropCidr was ever emitted in active enforcements.
    let active = rt
        .store()
        .list_active_enforcements(0, 100)
        .expect("list active");
    assert!(!active.is_empty(), "expected active tarpit enforcement");
    for cmd in &active {
        assert!(
            !matches!(
                cmd.action,
                haldir_core::EnforcementAction::DropIp { .. }
                    | haldir_core::EnforcementAction::DropCidr { .. }
            ),
            "sentinel must never emit DropIp/DropCidr: {:?}",
            cmd.action
        );
    }

    // Benign shopper still gets 200 OK even after stealth AI was trapped.
    let (benign_status, benign_decision) =
        send_benign_shopper_req(&client, check_addr, benign_ip, "/checkout").await;
    assert_eq!(benign_status, StatusCode::OK);
    assert_eq!(benign_decision, "allow");
    expected_pre_allow_sent += 1.0;

    // Wait for every pre-allow queued event (including /checkout) to flush over the Unix socket
    // before snapshotting `sent_pre_allow`, eliminating any async flush race under load.
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    let sent_pre_allow = loop {
        let text = fetch_metrics(&client, admin_addr).await;
        let current = parse_metric_sum(&text, "haldir_sentinel_events_sent_total", &[]);
        if current >= expected_pre_allow_sent {
            break current;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pre-allow events to flush: got {current}, expected {expected_pre_allow_sent}\n{text}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    };
    assert_eq!(
        sent_pre_allow, expected_pre_allow_sent,
        "unexpected pre-allow event count before allowlist phase"
    );

    // 3. Allowlisted IP sending the exact same stealth AI trajectory stays 100% 200 OK
    //    (hot path skips emitting for allowlisted IPs, so zero events are emitted and zero bans apply).
    let allowlisted_ip = "203.0.113.50";
    for path in STEALTH_PATHS {
        let (st, dec) = send_stealth_ai_req(&client, check_addr, allowlisted_ip, path).await;
        assert_eq!(st, StatusCode::OK, "allowlisted IP must stay 200 OK on {path}");
        assert_eq!(dec, "allow");
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (st_final, dec_final) =
        send_stealth_ai_req(&client, check_addr, allowlisted_ip, "/catalog/final").await;
    assert_eq!(st_final, StatusCode::OK);
    assert_eq!(dec_final, "allow");
    let metrics_post_allow = fetch_metrics(&client, admin_addr).await;
    let sent_post_allow = parse_metric_sum(&metrics_post_allow, "haldir_sentinel_events_sent_total", &[]);
    assert_eq!(
        sent_post_allow, sent_pre_allow,
        "allowlisted IP must not emit Sentinel events on hot path"
    );
    let allow_ip_parsed: IpAddr = allowlisted_ip.parse().expect("allow ip");
    assert!(
        !rt.store()
            .list_audit_events(200)
            .expect("list audits")
            .iter()
            .any(|ev| ev.actor.ip() == Some(allow_ip_parsed)),
        "allowlisted IP must never receive an audit/ban record from Sentinel"
    );

    // 4. Real `haldir report --config ... --format json` surfaces the `edge_sentinel:*` detection.
    let report_out = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .args(["report", "--config"])
        .arg(&artifacts.cfg_path)
        .args(["--format", "json"])
        .output()
        .expect("run haldir report --format json");
    assert!(
        report_out.status.success(),
        "haldir report failed: {}",
        String::from_utf8_lossy(&report_out.stderr)
    );
    let report_json: Value = serde_json::from_slice(&report_out.stdout).expect("parse report json");
    let has_sentinel_step = report_json["timelines"]
        .as_array()
        .expect("timelines array")
        .iter()
        .any(|t| {
            t["steps"]
                .as_array()
                .expect("steps array")
                .iter()
                .any(|s| {
                    s["reason"]
                        .as_str()
                        .is_some_and(|r| r.starts_with("edge_sentinel:stealth_ai_agent:"))
                })
        });
    assert!(
        has_sentinel_step,
        "expected edge_sentinel step in haldir report JSON: {report_json}"
    );

    rt.shutdown().await.expect("shutdown runtime");
    sidecar.ensure_still_running();
}

#[tokio::test]
async fn test_e2e_sidecar_kill_fail_open_and_auto_reconnect() {
    let _serial = metrics_lock().lock().await;
    let artifacts = prepare_artifacts(6);
    let mut sidecar = ChildGuard::spawn(
        &artifacts.sock_path,
        &artifacts.model_path,
        &artifacts.pk_path,
        &artifacts.secret_path,
    );
    wait_for_socket(&artifacts.sock_path, &mut sidecar, READY_TIMEOUT).await;

    let cfg = build_config(&artifacts, SentinelMode::Tarpit, &[]);
    let (rt, check_addr, admin_addr) = start_runtime(cfg).await;
    let client = http_client();

    wait_for_connected(&client, admin_addr, 1.0, "initial connected == 1").await;

    // Kill haldir-sentinel abruptly mid-flight (SIGKILL + wait).
    sidecar.kill_and_wait();

    // Immediately send 20 HTTP requests: 20/20 must fail open (200 OK, allow).
    for i in 0..20usize {
        let path = format!("/catalog/fail-open-{i}");
        let (status, decision) =
            send_stealth_ai_req(&client, check_addr, "198.51.100.30", &path).await;
        assert_eq!(status, StatusCode::OK, "request {i} must fail open after SIGKILL");
        assert_eq!(decision, "allow", "request {i} must return allow after SIGKILL");
    }

    wait_for_connected(&client, admin_addr, 0.0, "disconnected == 0 after SIGKILL").await;

    let metrics_mid = fetch_metrics(&client, admin_addr).await;
    let verdict_base = parse_metric_sum(
        &metrics_mid,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "tarpit")],
    );

    // Respawn haldir-sentinel on the EXACT same Unix socket path.
    let mut sidecar2 = ChildGuard::spawn(
        &artifacts.sock_path,
        &artifacts.model_path,
        &artifacts.pk_path,
        &artifacts.secret_path,
    );
    wait_for_socket(&artifacts.sock_path, &mut sidecar2, READY_TIMEOUT).await;
    wait_for_connected(&client, admin_addr, 1.0, "reconnected == 1 after respawn").await;

    // Fresh attacker IP must be scored and tarpitted after automatic reconnect.
    let fresh_ip = "198.51.100.40";
    for path in STEALTH_PATHS {
        let _ = send_stealth_ai_req(&client, check_addr, fresh_ip, path).await;
    }
    wait_for_counter_increase(
        &client,
        admin_addr,
        "haldir_sentinel_verdicts_total",
        &[("class", "stealth_ai_agent"), ("mode", "tarpit")],
        verdict_base,
    )
    .await;

    let (status, decision) =
        send_stealth_ai_req(&client, check_addr, fresh_ip, "/catalog/post-reconnect").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(decision, "tarpit", "fresh attacker must be tarpitted after reconnect");

    rt.shutdown().await.expect("shutdown runtime");
    sidecar2.ensure_still_running();
}

#[test]
fn test_e2e_tampered_hmdl_refuses_startup() {
    let artifacts = prepare_artifacts(6);
    let assert_refused = |label: &str, sock_name: &str, bytes: &[u8], expected_err: &str| {
        let bad_model = artifacts._dir.path().join(format!("bad-{label}.hmdl"));
        let sock_path = artifacts._dir.path().join(sock_name);
        assert!(
            sock_path.as_os_str().len() < 100,
            "socket path exceeds safe SUN_LEN margin: {}",
            sock_path.display()
        );
        write_mode(&bad_model, bytes, 0o644);
        assert!(!sock_path.exists());

        let out = Command::new(sentinel_bin_path())
            .args(["--socket", sock_path.to_str().expect("utf8 socket")])
            .args(["--model", bad_model.to_str().expect("utf8 model")])
            .args(["--model-pk", artifacts.pk_path.to_str().expect("utf8 pk")])
            .args(["--secret-file", artifacts.secret_path.to_str().expect("utf8 secret")])
            .arg("--no-sandbox")
            .output()
            .expect("spawn haldir-sentinel with tampered hmdl");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "tampered .hmdl ({label}) must refuse startup"
        );
        assert!(
            stderr.contains(expected_err),
            "tampered .hmdl ({label}) stderr missing `{expected_err}`: {stderr}"
        );
        assert!(
            !sock_path.exists(),
            "tampered .hmdl ({label}) must never bind Unix socket"
        );
    };

    // 1. Flip 1 bit in the tensor payload (fails BLAKE3 payload integrity).
    let mut bad_payload = artifacts.hmdl_bytes.clone();
    let payload_idx = HMDL_HEADER_LEN + 64;
    bad_payload[payload_idx] ^= 0x01;
    assert_refused("payload", "b1.sock", &bad_payload, "DigestMismatch");

    // 2. Flip 1 bit in the trailing ML-DSA-65 signature (fails PQ signature verification).
    let mut bad_sig = artifacts.hmdl_bytes.clone();
    let last_idx = bad_sig.len() - 1;
    bad_sig[last_idx] ^= 0x01;
    assert_refused(
        "sig",
        "b2.sock",
        &bad_sig,
        "ML-DSA-65 signature verification failed",
    );
}
