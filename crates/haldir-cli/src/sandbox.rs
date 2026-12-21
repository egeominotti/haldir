use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};

use haldir_core::{FirewallBackend, HaldirConfig};

use crate::secrets::{ENV_ML_DSA_PK_FILE, ENV_ML_DSA_SK_FILE, sqlite_data_dir};

static LAST_SANDBOX_ENFORCED: AtomicU8 = AtomicU8::new(0);

/// Returns `1.0` when Linux Landlock confinement is enforced or partially enforced, else `0.0`.
pub fn last_sandbox_enforced_gauge() -> f64 {
    if LAST_SANDBOX_ENFORCED.load(Ordering::Relaxed) > 0 { 1.0 } else { 0.0 }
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
        push_parent_and_canonical_target(&mut rw_paths, Path::new(sock));
    }
    if cfg.enforce.ebpf_enabled {
        if let Some(pin) = non_empty(Some(cfg.enforce.ebpf_pin_path.as_str())) {
            push_path_and_canonical(&mut rw_paths, parent_dir_of(Path::new(pin)));
        }
        push_path_and_canonical(&mut rw_paths, PathBuf::from("/sys/fs/bpf"));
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

fn writable_data_dirs(cfg: &HaldirConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !is_memory_sqlite_path(&cfg.storage.sqlite_path) && !is_root_path(Path::new(cfg.storage.sqlite_path.trim())) {
        push_non_root_dir(&mut dirs, sqlite_data_dir(&cfg.storage.sqlite_path));
    }
    if let Some(audit) = non_empty(cfg.observability.audit_jsonl_path.as_deref()) {
        push_non_root_dir(&mut dirs, parent_dir_of(Path::new(audit)));
    }
    if cfg.ssh.enabled && let Some(host_key) = non_empty(Some(cfg.ssh.host_key_path.as_str())) {
        push_non_root_dir(&mut dirs, parent_dir_of(Path::new(host_key)));
    }
    dirs
}

fn collect_secret_file_ro_paths(cfg: &HaldirConfig, ro_paths: &mut Vec<PathBuf>) {
    let suffixed_vars = [
        Some(cfg.canary.secret_env.as_str()), cfg.canary.previous_secrets_env.as_deref(),
        Some(cfg.canary.ingest_secret_env.as_str()), cfg.enforce.webhook_secret_env.as_deref(),
        cfg.enforce.peer_secret_env.as_deref(), cfg.enforce.cloudflare_api_token_env.as_deref(),
        cfg.enforce.crowdsec_api_key_env.as_deref(), cfg.enforce.alert_webhook_url_env.as_deref(),
        cfg.enforce.alert_auth_header_env.as_deref(), cfg.llm.tier1_api_key_env.as_deref(),
        cfg.llm.tier2_api_key_env.as_deref(),
    ];
    for trimmed in suffixed_vars.into_iter().filter_map(non_empty) {
        push_env_file_parent(ro_paths, &format!("{trimmed}_FILE"));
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
    if canon.is_dir() {
        push_unique(list, canon);
    } else if let Some(p) = canon.parent().filter(|p| !p.as_os_str().is_empty() && !is_root_path(p)) {
        push_unique(list, p.to_path_buf());
    } else {
        push_unique(list, canon);
    }
}

fn push_path_and_canonical(list: &mut Vec<PathBuf>, path: PathBuf) {
    if is_root_path(&path) { return; }
    let orig = path.clone();
    push_unique(list, path);
    if let Ok(canon) = fs::canonicalize(&orig) && canon != orig {
        push_canonical_parent_or_dir(list, canon);
    }
}

fn push_parent_and_canonical_target(list: &mut Vec<PathBuf>, file_path: &Path) {
    if file_path.as_os_str().is_empty() || is_root_path(file_path) { return; }
    let parent = parent_dir_of(file_path);
    if is_root_path(&parent) {
        if file_path.exists() { push_unique(list, file_path.to_path_buf()); }
    } else {
        push_path_and_canonical(list, parent);
    }
    if let Ok(canon) = fs::canonicalize(file_path) {
        push_canonical_parent_or_dir(list, canon);
    }
}

fn parent_dir_of(path: &Path) -> PathBuf {
    if is_root_path(path) { return PathBuf::from("/"); }
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn is_memory_sqlite_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.is_empty() || trimmed == ":memory:" || trimmed.starts_with("file::memory:")
}

fn strip_unix_scheme(endpoint: &str) -> Option<&str> {
    let trimmed = endpoint.trim();
    (trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("unix://"))
        .then(|| non_empty(Some(&trimmed[7..])))
        .flatten()
}

#[cfg(target_os = "linux")]
fn prepare_writable_dirs(cfg: &HaldirConfig) {
    use std::os::unix::fs::DirBuilderExt;
    for dir in writable_data_dirs(cfg) {
        if dir != Path::new(".") && !dir.exists() {
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock(plan: &SandboxPlan) -> SandboxOutcome {
    use landlock::{
        ABI, Access, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
    };

    const TARGET_ABI: ABI = ABI::V5;
    const ABI_LABEL: &str = "v5";

    fn add_group(
        mut created: RulesetCreated, paths: &[PathBuf],
        dir_access: BitFlags<AccessFs>, file_access: BitFlags<AccessFs>,
    ) -> Result<(RulesetCreated, usize), RulesetError> {
        let mut added = 0usize;
        for path in paths {
            let Ok(fd) = PathFd::new(path) else { continue };
            let access = if path.is_dir() { dir_access } else { file_access };
            created = created.add_rule(PathBeneath::new(fd, access))?;
            added += 1;
        }
        Ok((created, added))
    }

    let all_handled = AccessFs::from_all(TARGET_ABI);
    let ro_dir = AccessFs::from_read(TARGET_ABI) & !AccessFs::Execute;
    let ro_file = ro_dir & AccessFs::from_file(TARGET_ABI);
    let rw_dir = all_handled & !AccessFs::Execute;
    let rw_file = rw_dir & AccessFs::from_file(TARGET_ABI);

    let result = (|| -> Result<(RulesetStatus, usize, usize), RulesetError> {
        let created = Ruleset::default().handle_access(all_handled)?.create()?;
        let (created, ro_count) = add_group(created, &plan.ro_paths, ro_dir, ro_file)?;
        let (created, rw_count) = add_group(created, &plan.rw_paths, rw_dir, rw_file)?;
        Ok((created.restrict_self()?.ruleset, ro_count, rw_count))
    })();

    match result {
        Ok((RulesetStatus::FullyEnforced, ro_paths, rw_paths)) => {
            tracing::info!(sandbox_status = "enforced", abi = ABI_LABEL, ro_paths, rw_paths, "linux landlock filesystem sandbox applied");
            SandboxOutcome::Enforced { abi: ABI_LABEL, ro_paths, rw_paths }
        }
        Ok((RulesetStatus::PartiallyEnforced, ro_paths, rw_paths)) => {
            tracing::info!(sandbox_status = "partially_enforced", abi = ABI_LABEL, ro_paths, rw_paths, "linux landlock filesystem sandbox partially applied");
            SandboxOutcome::PartiallyEnforced { abi: ABI_LABEL, ro_paths, rw_paths }
        }
        Ok((RulesetStatus::NotEnforced, _, _)) => {
            tracing::warn!(sandbox_status = "unsupported_kernel", "linux kernel does not support landlock filesystem sandboxing");
            SandboxOutcome::UnsupportedKernel
        }
        Err(err) => {
            tracing::warn!(sandbox_status = "failed", error = %err, "linux landlock filesystem sandbox failed; continuing fail-open");
            SandboxOutcome::Failed(err.to_string())
        }
    }
}
