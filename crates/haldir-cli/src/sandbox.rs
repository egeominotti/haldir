use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use haldir_core::{FirewallBackend, HaldirConfig};

#[cfg(target_os = "linux")]
use crate::sandbox_landlock::{apply_landlock, prepare_writable_dirs};
use crate::secrets::{ENV_ML_DSA_PK_FILE, ENV_ML_DSA_SK_FILE, sqlite_data_dir};

static LAST_SANDBOX_ENFORCED: AtomicU8 = AtomicU8::new(0);
static LAST_SANDBOX_SKIPPED: AtomicBool = AtomicBool::new(false);

/// Returns `1.0` when Linux Landlock confinement is enforced or partially enforced, else `0.0`.
pub fn last_sandbox_enforced_gauge() -> f64 {
    if LAST_SANDBOX_ENFORCED.load(Ordering::Relaxed) > 0 { 1.0 } else { 0.0 }
}

/// Returns `1.0` when Landlock is off on purpose because of `enforce.firewall_backend`, else `0.0`.
pub(crate) fn last_sandbox_skipped_gauge() -> f64 {
    f64::from(u8::from(LAST_SANDBOX_SKIPPED.load(Ordering::Relaxed)))
}

const SYSTEM_RO_PATHS: &[&str] = &[
    "/etc/ssl", "/etc/ca-certificates", "/etc/ca-certificates.conf", "/usr/share/ca-certificates",
    "/etc/pki", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/gai.conf",
    "/etc/localtime", "/usr/share/zoneinfo", "/proc/self", "/dev/null", "/dev/urandom",
];

/// Filesystem paths permitted once the Linux Landlock self-sandbox is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
}

/// Structured outcome of attempting to apply Linux Landlock confinement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxOutcome {
    Enforced { abi: &'static str, ro_paths: usize, rw_paths: usize },
    PartiallyEnforced { abi: &'static str, ro_paths: usize, rw_paths: usize },
    UnsupportedKernel, SkippedExternalFirewall, UnsupportedOs,
    Failed(String),
}

/// Derives the minimal read-only and read-write filesystem allowlist for `cfg`.
pub fn build_sandbox_plan(cfg: &HaldirConfig, config_path: Option<&Path>) -> SandboxPlan {
    let mut rw_paths = Vec::new();
    let mut ro_paths = Vec::new();

    for dir in writable_data_dirs(cfg) {
        push_path_and_canonical(&mut rw_paths, dir);
    }
    if cfg.tetragon.enabled
        && let Some(sock) = cfg.tetragon.grpc_endpoint.as_deref().and_then(strip_unix_scheme)
    {
        warn_if_socket_parent_missing("tetragon", Path::new(sock));
        push_parent_and_canonical_target(&mut rw_paths, Path::new(sock));
    }
    if cfg.http.enabled
        && let Some(sock) = non_empty(cfg.http.check_unix_socket.as_deref())
    {
        push_parent_and_canonical_target(&mut rw_paths, Path::new(sock));
    }
    if cfg.sentinel.enabled
        && let Some(sock) = non_empty(Some(cfg.sentinel.socket_path.as_str()))
    {
        warn_if_socket_parent_missing("sentinel", Path::new(sock));
        push_parent_and_canonical_target(&mut rw_paths, Path::new(sock));
    }
    if cfg.enforce.ebpf_enabled {
        if let Some(pin) = non_empty(Some(cfg.enforce.ebpf_pin_path.as_str())) {
            push_path_and_canonical(&mut rw_paths, parent_dir_of(Path::new(pin)));
        }
        push_path_and_canonical(&mut rw_paths, PathBuf::from("/sys/fs/bpf"));
        // Per-CPU packet counters can only be read by a process that knows the number of CPUs.
        push_unique(&mut ro_paths, PathBuf::from("/sys/devices/system/cpu/possible"));
    }

    if let Some(cfg_path) = config_path {
        push_parent_and_canonical_target(&mut ro_paths, cfg_path);
    }
    let optional_ro = [
        cfg.http.tls_cert_path.as_deref(), cfg.http.tls_key_path.as_deref(),
        cfg.http.peer_tls_cert_path.as_deref(), cfg.http.peer_tls_key_path.as_deref(),
        cfg.http.peer_tls_client_ca_path.as_deref(), cfg.enforce.peer_ca_cert_path.as_deref(),
        cfg.enforce.peer_client_cert_path.as_deref(), cfg.enforce.peer_client_key_path.as_deref(),
        cfg.tetragon.enabled.then_some(cfg.tetragon.json_log_path.as_deref()).flatten(),
        cfg.enforce.ebpf_enabled.then_some(cfg.enforce.ebpf_program_path.as_deref()).flatten(),
    ];
    for p in optional_ro.into_iter().filter_map(non_empty) {
        push_parent_and_canonical_target(&mut ro_paths, Path::new(p));
    }
    if cfg.tetragon.enabled && let Some(log) = non_empty(cfg.tetragon.json_log_path.as_deref()) {
        push_ancestor_of_missing_dir(&mut ro_paths, &parent_dir_of(Path::new(log)));
    }
    for route in &cfg.http.proxy.routes {
        for p in [route.tls_cert_path.as_deref(), route.tls_key_path.as_deref()].into_iter().flatten().filter_map(|s| non_empty(Some(s))) {
            push_parent_and_canonical_target(&mut ro_paths, Path::new(p));
        }
    }
    if cfg.http.proxy.acme.enabled && let Some(ca) = non_empty(cfg.http.proxy.acme.ca_cert_path.as_deref()) {
        push_parent_and_canonical_target(&mut ro_paths, Path::new(ca));
    }
    for pk in &cfg.http.peer_ml_dsa_verify_keys {
        if let Some(p) = non_empty(Some(pk.as_str())) {
            push_parent_and_canonical_target(&mut ro_paths, Path::new(p));
        }
    }

    collect_secret_file_ro_paths(cfg, &mut ro_paths);

    for sys_path in SYSTEM_RO_PATHS.iter().map(Path::new).filter(|p| p.exists()) {
        push_path_and_canonical(&mut ro_paths, sys_path.to_path_buf());
    }

    SandboxPlan { ro_paths, rw_paths }
}

/// Applies Linux Landlock filesystem confinement for the running process.
///
/// MUST be called while single-threaded (before constructing the Tokio runtime) so every
/// worker thread spawned afterwards inherits the Landlock domain atomically on Linux `>= 5.13`.
pub fn apply_runtime_sandbox(cfg: &HaldirConfig, config_path: Option<&Path>) -> SandboxOutcome {
    let outcome = apply_runtime_sandbox_inner(cfg, config_path);
    let code = match outcome {
        SandboxOutcome::Enforced { .. } => 2,
        SandboxOutcome::PartiallyEnforced { .. } => 1,
        _ => 0,
    };
    LAST_SANDBOX_ENFORCED.store(code, Ordering::Relaxed);
    LAST_SANDBOX_SKIPPED.store(outcome == SandboxOutcome::SkippedExternalFirewall, Ordering::Relaxed);
    outcome
}

fn apply_runtime_sandbox_inner(cfg: &HaldirConfig, config_path: Option<&Path>) -> SandboxOutcome {
    if cfg.enforce.firewall_backend != FirewallBackend::None {
        let backend = match cfg.enforce.firewall_backend {
            FirewallBackend::Nftables => "nftables", FirewallBackend::Pf => "pf", FirewallBackend::None => "none",
        };
        tracing::info!(sandbox_status = "skipped_external_firewall", firewall_backend = backend, "skipping linux landlock sandbox because external firewall command execution is enabled");
        return SandboxOutcome::SkippedExternalFirewall;
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = config_path;
        tracing::debug!(sandbox_status = "unsupported_os", "linux landlock sandbox is only enforced on linux");
        SandboxOutcome::UnsupportedOs
    }

    #[cfg(target_os = "linux")]
    {
        prepare_writable_dirs(cfg);
        let plan = build_sandbox_plan(cfg, config_path);
        apply_landlock(&plan)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn group_socket_dirs(cfg: &HaldirConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if cfg.http.enabled && let Some(sock) = non_empty(cfg.http.check_unix_socket.as_deref()) {
        push_non_root_dir(&mut dirs, parent_dir_of(Path::new(sock)));
    }
    dirs
}

pub(crate) fn writable_data_dirs(cfg: &HaldirConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !is_memory_sqlite_path(&cfg.storage.sqlite_path) && !is_root_path(Path::new(cfg.storage.sqlite_path.trim())) {
        push_non_root_dir(&mut dirs, sqlite_data_dir(&cfg.storage.sqlite_path));
    }
    for log_path in [cfg.observability.audit_jsonl_path.as_deref(), cfg.observability.behavior_kv_path.as_deref()].into_iter().filter_map(non_empty) {
        push_non_root_dir(&mut dirs, parent_dir_of(Path::new(log_path)));
    }
    if cfg.ssh.enabled && let Some(host_key) = non_empty(Some(cfg.ssh.host_key_path.as_str())) {
        push_non_root_dir(&mut dirs, parent_dir_of(Path::new(host_key)));
    }
    if cfg.http.proxy.acme.enabled && let Some(acme_dir) = non_empty(Some(cfg.http.proxy.acme.storage_dir.as_str())) {
        push_non_root_dir(&mut dirs, PathBuf::from(acme_dir));
    }
    dirs
}

fn collect_secret_file_ro_paths(cfg: &HaldirConfig, ro_paths: &mut Vec<PathBuf>) {
    let suffixed_vars = [
        Some(cfg.canary.secret_env.as_str()), cfg.canary.previous_secrets_env.as_deref(),
        Some(cfg.canary.ingest_secret_env.as_str()), cfg.enforce.webhook_secret_env.as_deref(),
        cfg.enforce.peer_secret_env.as_deref(), cfg.enforce.cloudflare_api_token_env.as_deref(),
        cfg.enforce.crowdsec_api_key_env.as_deref(), cfg.enforce.alert_webhook_url_env.as_deref(),
        cfg.enforce.alert_auth_header_env.as_deref(), cfg.http.blocklist_feed_token_env.as_deref(),
        cfg.llm.tier1_api_key_env.as_deref(), cfg.llm.tier2_api_key_env.as_deref(),
    ];
    for trimmed in suffixed_vars.into_iter().filter_map(non_empty) {
        push_env_file_parent(ro_paths, &format!("{trimmed}_FILE"));
    }
    if cfg.sentinel.enabled
        && let Some(var) = non_empty(Some(cfg.sentinel.secret_env.as_str()))
    {
        push_env_file_parent(ro_paths, &format!("{var}_FILE"));
    }
    push_env_file_parent(ro_paths, ENV_ML_DSA_PK_FILE);
    push_env_file_parent(ro_paths, ENV_ML_DSA_SK_FILE);
}

fn push_env_file_parent(ro_paths: &mut Vec<PathBuf>, env_var: &str) {
    if let Ok(raw) = env::var(env_var)
        && let Some(trimmed) = non_empty(Some(raw.as_str()))
    {
        push_parent_and_canonical_target(ro_paths, Path::new(trimmed));
    }
}

fn is_root_path(path: &Path) -> bool {
    path == Path::new("/") || fs::canonicalize(path).ok().is_some_and(|c| c == Path::new("/"))
}

fn push_non_root_dir(list: &mut Vec<PathBuf>, dir: PathBuf) {
    if !is_root_path(&dir) { list.push(dir); }
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !is_root_path(&path) && !list.contains(&path) {
        list.push(path);
    }
}

fn push_canonical_parent_or_dir(list: &mut Vec<PathBuf>, canon: PathBuf) {
    if is_root_path(&canon) { return; }
    if canon.is_dir() { push_unique(list, canon); }
    else if let Some(p) = canon.parent().filter(|p| !p.as_os_str().is_empty() && !is_root_path(p)) { push_unique(list, p.to_path_buf()); }
    else { push_unique(list, canon); }
}

fn push_path_and_canonical(list: &mut Vec<PathBuf>, path: PathBuf) {
    if is_root_path(&path) { return; }
    let orig = path.clone();
    push_unique(list, path);
    if let Ok(canon) = fs::canonicalize(&orig) && canon != orig { push_canonical_parent_or_dir(list, canon); }
}

fn push_parent_and_canonical_target(list: &mut Vec<PathBuf>, file_path: &Path) {
    if file_path.as_os_str().is_empty() || is_root_path(file_path) { return; }
    let parent = parent_dir_of(file_path);
    if is_root_path(&parent) {
        if file_path.exists() { push_unique(list, file_path.to_path_buf()); }
    } else { push_path_and_canonical(list, parent); }
    if let Ok(canon) = fs::canonicalize(file_path) { push_canonical_parent_or_dir(list, canon); }
}

/// Landlock cannot add a rule for a runtime socket directory that does not exist yet.
fn warn_if_socket_parent_missing(sidecar: &str, sock: &Path) {
    let parent = parent_dir_of(sock);
    if !is_root_path(&parent) && !parent.exists() {
        tracing::warn!(sidecar, missing = %parent.display(), socket = %sock.display(), "sidecar Unix socket directory does not exist yet; Landlock cannot allow it until Haldir restarts");
    }
}

/// Landlock takes rules only for what exists, and only now.
fn push_ancestor_of_missing_dir(list: &mut Vec<PathBuf>, dir: &Path) {
    if dir.exists() { return; }
    match dir.ancestors().skip(1).find_map(|path| fs::canonicalize(path).ok()).filter(|path| !is_root_path(path)) {
        Some(above) => {
            tracing::warn!(missing = %dir.display(), allowed = %above.display(), "Tetragon log directory does not exist yet; allowing ancestor directory");
            push_unique(list, above);
        }
        None => tracing::warn!(missing = %dir.display(), "Tetragon log directory does not exist yet"),
    }
}

fn parent_dir_of(path: &Path) -> PathBuf {
    if is_root_path(path) { return PathBuf::from("/"); }
    path.parent().filter(|p| !p.as_os_str().is_empty()).map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn non_empty(val: Option<&str>) -> Option<&str> { val.map(str::trim).filter(|s| !s.is_empty()) }

pub(crate) fn is_memory_sqlite_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.is_empty() || trimmed == ":memory:" || trimmed.starts_with("file::memory:")
}

fn strip_unix_scheme(endpoint: &str) -> Option<&str> {
    let trimmed = endpoint.trim();
    (trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("unix://")).then(|| non_empty(Some(&trimmed[7..]))).flatten()
}
