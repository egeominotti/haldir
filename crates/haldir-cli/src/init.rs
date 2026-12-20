use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fips204::ml_dsa_65;
use fips204::traits::SerDes;
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE,
    HaldirConfig, KeyRing, RegisteredCanary,
};
use haldir_enforce::PqSigningKeyPair;
use haldir_storage::SqliteStore;

use crate::banner::print_banner;
use crate::error::CliError;
use crate::secrets::{
    ML_DSA_PK_FILENAME, ML_DSA_SK_FILENAME, NODE_KEY_FILENAME, encode_hex_lower,
};

/// Result returned by [`run_init`] summarizing created paths and starter canary IDs.
#[derive(Debug, Clone)]
pub struct InitSummary {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub node_key_path: PathBuf,
    pub ml_dsa_pk_path: PathBuf,
    pub ml_dsa_sk_path: PathBuf,
    pub sqlite_path: PathBuf,
    pub starter_canaries: usize,
}

/// Generates keys, ready-to-run `haldir.toml`, and SQLite WAL DB seeded with starter canaries.
pub fn run_init(output: &Path, data_dir: &Path, force: bool) -> Result<InitSummary, CliError> {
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
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
    }

    let mut node_secret = [0u8; 32];
    getrandom::fill(&mut node_secret).map_err(|err| CliError::Rng(err.to_string()))?;
    let node_key_hex = format!("{}\n", encode_hex_lower(&node_secret));
    write_atomic(&node_key_path, node_key_hex.as_bytes(), true)?;

    let (pk, sk) = ml_dsa_65::try_keygen().map_err(|err| CliError::Keygen(err.to_owned()))?;
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    // Validate the generated pair round-trips through haldir-enforce before persisting.
    let _ = PqSigningKeyPair::from_bytes(&pk_bytes, &sk_bytes)?;
    write_atomic(&ml_dsa_pk_path, &pk_bytes, false)?;
    write_atomic(&ml_dsa_sk_path, &sk_bytes, true)?;

    let toml_text = render_starter_config(&sqlite_path, &host_key_path, &audit_jsonl_path)?;
    let _ = HaldirConfig::from_toml(&toml_text)
        .map_err(|err| CliError::Config(err.to_string()))?;
    write_atomic(output, toml_text.as_bytes(), false)?;

    let starter_canaries = seed_starter_canaries(&sqlite_path, node_secret)?;

    print_banner(false);
    println!("  1. Config & PQ keys written: {}", output.display());
    println!("  2. Starter canaries seeded ({starter_canaries}): {}", sqlite_path.display());
    println!("  3. Start daemon: haldir run --config {}", output.display());

    Ok(InitSummary {
        config_path: output.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        node_key_path,
        ml_dsa_pk_path,
        ml_dsa_sk_path,
        sqlite_path,
        starter_canaries,
    })
}

fn seed_starter_canaries(sqlite_path: &Path, node_secret: [u8; 32]) -> Result<usize, CliError> {
    let store = SqliteStore::open(sqlite_path)?;
    let engine = CanaryEngine::new(KeyRing::new(1, node_secret, Vec::new()), Vec::new());
    let now_ms = now_unix_ms();

    let route_id = derived_id(&node_secret, b"haldir-init-route-v1");
    let route_tok = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let route = RegisteredCanary {
        id: route_id,
        kind: CanaryKind::Route,
        token: format!("/_internal/canary/{route_tok}"),
        secret: None,
        scope: DEFAULT_HTTP_ROUTE_SCOPE.to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    };

    let aws_id = derived_id(&node_secret, b"haldir-init-aws-v1");
    let mut aws = engine.mint_aws_keypair(aws_id);
    aws.created_at_ms = now_ms;

    let bearer_id = derived_id(&node_secret, b"haldir-init-bearer-v1");
    let bearer_tok =
        engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let bearer = RegisteredCanary {
        id: bearer_id,
        kind: CanaryKind::BearerToken,
        token: bearer_tok,
        secret: None,
        scope: DEFAULT_HTTP_BEARER_SCOPE.to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    };

    let starters = [route, aws, bearer];
    for canary in &starters {
        store.save_canary(canary)?;
    }
    store.close()?;
    Ok(starters.len())
}

fn render_starter_config(
    sqlite_path: &Path,
    host_key_path: &Path,
    audit_jsonl_path: &Path,
) -> Result<String, CliError> {
    let db = toml_string(sqlite_path)?;
    let host_key = toml_string(host_key_path)?;
    let audit = toml_string(audit_jsonl_path)?;

    Ok(format!(
        r#"# Generated by `haldir init`
# Secrets are loaded from *_env, {{VAR}}_FILE (e.g., HALDIR_CANARY_SECRET_FILE),
# or mode-0600 files alongside haldir.db (llm.tier{{1,2}}_api_key_env read from env vars directly).
mode = "standalone"
shadow_mode = false
allowlist_cidrs = []
trusted_proxies = ["127.0.0.1/8", "::1/128"]
inline_decision_timeout_ms = 10
nat_safe_inline_blocking = false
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
allowed_origin = "http://127.0.0.1:8080"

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
ebpf_enabled = false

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
    let raw = path.to_string_lossy();
    Ok(serde_json::to_string(&raw)?)
}

fn derived_id(secret: &[u8; 32], domain: &[u8]) -> CanaryId {
    let digest = blake3::keyed_hash(secret, domain);
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

fn write_atomic(target: &Path, bytes: &[u8], secret_mode: bool) -> Result<(), CliError> {
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("haldir-file");
    let tmp_path = target.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret_mode { 0o600 } else { 0o644 });
    }
    let mut file = opts.open(&tmp_path).map_err(|err| CliError::io(&tmp_path, err))?;

    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CliError::io(&tmp_path, err));
        }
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
