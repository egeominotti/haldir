use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fips204::ml_dsa_65;
use fips204::traits::SerDes;
use haldir_core::HaldirConfig;
use haldir_enforce::PqSigningKeyPair;
use haldir_storage::SqliteStore;

use crate::banner::print_banner;
use crate::error::CliError;
use crate::profiles::{InitProfile, build_profile_canaries};
use crate::secrets::{
    ML_DSA_PK_FILENAME, ML_DSA_SK_FILENAME, NODE_KEY_FILENAME, encode_hex_lower,
};
use crate::stack_detect::{DetectedProxy, StackDiscovery, discover_host_stack};

/// Result returned by [`run_init`], [`run_init_with_profile`], and [`run_init_auto`].
#[derive(Debug, Clone)]
pub struct InitSummary {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub node_key_path: PathBuf,
    pub ml_dsa_pk_path: PathBuf,
    pub ml_dsa_sk_path: PathBuf,
    pub sqlite_path: PathBuf,
    pub profile: InitProfile,
    pub starter_canaries: usize,
    pub seeded_decoys: Vec<String>,
    pub discovered: Option<StackDiscovery>,
}

/// Generates keys, starter `haldir.toml`, and SQLite WAL DB seeded with default starter canaries.
pub fn run_init(output: &Path, data_dir: &Path, force: bool) -> Result<InitSummary, CliError> {
    run_init_with_profile(output, data_dir, force, InitProfile::Default)
}

/// Generates keys, ready-to-run `haldir.toml`, and SQLite WAL DB seeded with the chosen profile pack.
pub fn run_init_with_profile(
    output: &Path,
    data_dir: &Path,
    force: bool,
    profile: InitProfile,
) -> Result<InitSummary, CliError> {
    run_init_auto(output, data_dir, force, Some(profile), false)
}

/// Generates keys, `haldir.toml`, and SQLite WAL DB; when `auto` is enabled, discovers the host
/// reverse proxy and backend stack and writes a production-hardened configuration automatically.
pub fn run_init_auto(
    output: &Path,
    data_dir: &Path,
    force: bool,
    profile_override: Option<InitProfile>,
    auto: bool,
) -> Result<InitSummary, CliError> {
    let discovered = auto.then(discover_host_stack);
    let profile = profile_override.unwrap_or_else(|| {
        discovered.as_ref().map_or(InitProfile::Default, |d| d.profile)
    });

    let node_key_path = data_dir.join(NODE_KEY_FILENAME);
    let ml_dsa_pk_path = data_dir.join(ML_DSA_PK_FILENAME);
    let ml_dsa_sk_path = data_dir.join(ML_DSA_SK_FILENAME);
    let sqlite_path = data_dir.join("haldir.db");
    let host_key_path = data_dir.join("ssh_host_ed25519_key");
    let audit_jsonl_path = data_dir.join("audit.jsonl");

    if !force {
        for path in [output, &node_key_path, &ml_dsa_pk_path, &ml_dsa_sk_path] {
            if path.exists() {
                return Err(CliError::AlreadyExists(path.to_path_buf()));
            }
        }
    }

    fs::create_dir_all(data_dir).map_err(|err| CliError::io(data_dir, err))?;
    if let Some(parent) = output.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
    }

    let mut node_secret = [0u8; 32];
    getrandom::fill(&mut node_secret).map_err(|err| CliError::Rng(err.to_string()))?;
    write_atomic(&node_key_path, format!("{}\n", encode_hex_lower(&node_secret)).as_bytes(), true)?;

    let (pk, sk) = ml_dsa_65::try_keygen().map_err(|err| CliError::Keygen(err.to_owned()))?;
    let (pk_bytes, sk_bytes) = (pk.into_bytes(), sk.into_bytes());
    let _ = PqSigningKeyPair::from_bytes(&pk_bytes, &sk_bytes)?;
    write_atomic(&ml_dsa_pk_path, &pk_bytes, false)?;
    write_atomic(&ml_dsa_sk_path, &sk_bytes, true)?;

    let toml_text = render_starter_config(
        &sqlite_path, &host_key_path, &audit_jsonl_path, profile, discovered.as_ref(),
    )?;
    let _ = HaldirConfig::from_toml(&toml_text).map_err(|err| CliError::Config(err.to_string()))?;
    write_atomic(output, toml_text.as_bytes(), false)?;

    let seeded = build_profile_canaries(profile, node_secret, now_unix_ms())?;
    let store = SqliteStore::open(&sqlite_path)?;
    for canary in &seeded.canaries {
        store.save_canary(canary)?;
    }
    store.close()?;
    let starter_canaries = seeded.canaries.len();

    print_banner(false);
    println!("  1. Config & PQ keys written (profile={}): {}", profile.as_str(), output.display());
    if let Some(disc) = discovered.as_ref() {
        let stacks = if disc.detected_stacks.is_empty() {
            "generic".to_owned()
        } else {
            disc.detected_stacks.join(", ")
        };
        println!("     auto-detected: proxy={} stacks=[{}]", disc.proxy.as_str(), stacks);
    }
    println!("  2. Decoys seeded ({starter_canaries}): {}", sqlite_path.display());
    for label in &seeded.labels {
        println!("     - {label}");
    }
    println!("  3. Start daemon: haldir run --config {}", output.display());
    if let Some(disc) = discovered.as_ref() && disc.proxy != DetectedProxy::None {
        println!("     Proxy snippet: install.sh --print-proxy {}", disc.proxy.as_str());
    }

    Ok(InitSummary {
        config_path: output.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        node_key_path,
        ml_dsa_pk_path,
        ml_dsa_sk_path,
        sqlite_path,
        profile,
        starter_canaries,
        seeded_decoys: seeded.labels,
        discovered,
    })
}

fn render_starter_config(
    sqlite_path: &Path,
    host_key_path: &Path,
    audit_jsonl_path: &Path,
    profile: InitProfile,
    discovered: Option<&StackDiscovery>,
) -> Result<String, CliError> {
    let db = toml_string(sqlite_path)?;
    let host_key = toml_string(host_key_path)?;
    let audit = toml_string(audit_jsonl_path)?;
    let profile_comment = profile.config_comment();
    let maze_template = profile.default_maze_template().as_str();
    let auto = discovered.is_some();
    let mode = if discovered.is_some_and(|d| d.forward_auth) { "forward_auth" } else { "standalone" };
    let nat_safe = auto;
    let exploit_traps = auto || profile.default_exploit_traps();
    let wp_users_decoy = profile.default_wp_users_decoy();
    let waf_block = if auto {
        "\n[waf]\nenabled = true\nmode = \"tarpit\"\nscript_probe_threshold = 6\nresponse_dlp_enabled = true\nresponse_dlp_mode = \"detect\"\n"
    } else {
        ""
    };
    let ipv6_line = if auto { "\nipv6_prefix_ban_len = 64" } else { "" };

    Ok(format!(
        r#"# Generated by `haldir init`
{profile_comment}
# Secrets are loaded from *_env, {{VAR}}_FILE (e.g., HALDIR_CANARY_SECRET_FILE),
# or mode-0600 files alongside haldir.db (llm.tier{{1,2}}_api_key_env read from env vars directly).
mode = "{mode}"
shadow_mode = false
allowlist_cidrs = []
trusted_proxies = ["127.0.0.1/8", "::1/128"]
inline_decision_timeout_ms = 10
nat_safe_inline_blocking = {nat_safe}
heuristic_blocking = false
standalone_scanner_xdp_drop = true
blocked_ai_sink = "tarpit"

[http]
enabled = true
listen_addr = "127.0.0.1:8080"
# Control-plane admin listener (/metrics, /_haldir/ingest/canary-trip).
admin_listen_addr = "127.0.0.1:9090"
# Isolated data-plane forward-auth listener (/_haldir/check only).
check_listen_addr = "127.0.0.1:9091"
proxy_protocol_v2 = false
inline_proxy_permits = 1024
tarpit_permits = 256
tarpit_max_body_bytes = 32768
tarpit_idle_timeout_secs = 30
inject_web_canaries = false
exploit_traps = {exploit_traps}
wp_users_decoy = {wp_users_decoy}
maze_template = "{maze_template}"
allowed_origin = "http://127.0.0.1:8080"
{waf_block}
[ssh]
enabled = true
listen_addr = "127.0.0.1:2222"
banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
host_key_path = {host_key}
proxy_protocol_v2 = false
reject_first_n_auth_attempts = 1
ssh_tarpit_permits = 128
max_session_duration_secs = 600

[storage]
sqlite_path = {db}
busy_timeout_ms = 5000
retention_days = 30
prune_interval_secs = 3600

[llm]
enabled = false

[canary]
active_key_version = 1
secret_env = "HALDIR_CANARY_SECRET"
ingest_secret_env = "HALDIR_INGEST_SECRET"
route_prefix = "/_internal/canary"

[enforce]
firewall_backend = "none"
firewall_dry_run = true
ebpf_enabled = false{ipv6_line}

[tetragon]
enabled = false

[observability]
log_format = "json"
log_level = "info"
metrics_enabled = true
audit_jsonl_path = {audit}
"#
    ))
}

fn toml_string(path: &Path) -> Result<String, CliError> {
    Ok(serde_json::to_string(&path.to_string_lossy())?)
}

fn write_atomic(target: &Path, bytes: &[u8], secret_mode: bool) -> Result<(), CliError> {
    let orig_meta = match fs::symlink_metadata(target) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(CliError::Config(format!("refusing to write through symlink `{}`", target.display())));
        }
        Ok(m) => Some(m),
        Err(_) => None,
    };
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("haldir-file");
    let tmp_path = target.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = if secret_mode { 0o600 } else { orig_meta.as_ref().map_or(0o644, |m| m.permissions().mode() & 0o777) };
        opts.mode(mode);
    }
    let mut file = opts.open(&tmp_path).map_err(|err| CliError::io(&tmp_path, err))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
        if secret_mode {
            if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CliError::io(&tmp_path, err));
            }
        } else if let Some(m) = &orig_meta {
            let _ = file.set_permissions(m.permissions());
        }
        if let Some(m) = &orig_meta { let _ = chown(&tmp_path, Some(m.uid()), Some(m.gid())); }
    }

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::io(&tmp_path, err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::io(target, err));
    }
    let _ = secret_mode;
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
