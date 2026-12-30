use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, Company, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    HaldirConfig, RegisteredCanary, aws_canary_id,
};
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::canary_cmd::WATCHED_AFTER_RELOAD;
use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::planted_files::{Planted, database_yml, env_file, ssh_public_key};
use crate::secrets::load_keyring_for_config;

const ENV_FILE: &str = ".env.production.bak";
const DB_YML: &str = "database.yml";
const SSH_PUB: &str = "id_ed25519_prod.pub";
/// Must be in the default `tetragon.detect_policies`, or its events are ignored.
const POLICY_NAME: &str = "haldir-planted-canaries";

/// Structured output emitted by `haldir canary plant`.
#[derive(Debug, Clone, Serialize)]
pub struct PlantedCanariesOutput {
    pub dir: String,
    pub files_written: Vec<String>,
    pub canaries_registered: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tetragon_policy_path: Option<String>,
    pub tetragon_policy_yaml: String,
    /// What to change in haldir.toml so that a read of these files is treated as a tripped canary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_hint: Option<String>,
    pub note: &'static str,
}

/// Plants realistic passive decoy credential files into `dir`, registers their cryptographic
/// canaries in SQLite WAL, and emits a matching Cilium Tetragon `TracingPolicy` YAML.
pub fn plant_canaries(
    config_path: &Path, cfg: &HaldirConfig, dir: &Path, tetragon_out: Option<&Path>, force: bool,
) -> Result<PlantedCanariesOutput, CliError> {
    let canon_dir = prepare_plant_dir(dir)?;
    let (env_path, db_yml_path, ssh_pub_path) =
        (canon_dir.join(ENV_FILE), canon_dir.join(DB_YML), canon_dir.join(SSH_PUB));
    for target in [&env_path, &db_yml_path, &ssh_pub_path] { validate_target_file(target, force)?; }
    if let Some(out_path) = tetragon_out { validate_target_file(out_path, force)?; }

    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let mut resolved = cfg.clone();
    resolved.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    let (keyring, node_secret) = load_keyring_for_config(&resolved)?;
    let company = Company::of(&node_secret);
    let mut engine = CanaryEngine::new(keyring, Vec::new());
    engine.set_aws_account(company.account);
    let (dir_str, now_ms) = (canon_dir.to_string_lossy().into_owned(), now_unix_ms());

    let mut aws = engine.mint_aws_keypair(aws_canary_id(&node_secret, format!("planted in {dir_str}").as_bytes()));
    aws.created_at_ms = now_ms;
    let api_id = derive_plant_id(&node_secret, "api-key", &dir_str);
    let api_tok = engine.mint_stateless(CanaryKind::ApiKey, api_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let api_rec = make_canary(api_id, CanaryKind::ApiKey, api_tok.clone(), DEFAULT_HTTP_API_KEY_SCOPE, now_ms);
    let bearer_id = derive_plant_id(&node_secret, "bearer", &dir_str);
    let bearer_tok = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let bearer_rec = make_canary(bearer_id, CanaryKind::BearerToken, bearer_tok.clone(), DEFAULT_HTTP_BEARER_SCOPE, now_ms);
    let ssh_id = derive_plant_id(&node_secret, "ssh-pubkey", &dir_str);
    let (ssh_pub_line, ssh_fp) = ssh_public_key(&company, &node_secret, &dir_str);
    let ssh_rec = make_canary(ssh_id, CanaryKind::SshPubKey, ssh_fp, "ssh:pubkey", now_ms);

    let keys = Planted { aws_key_id: &aws.token, aws_secret: aws.secret.as_deref().unwrap_or(""), api_key: &api_tok, bearer: &bearer_tok };
    let (env_body, db_yml_body) = (env_file(&company, &keys), database_yml(&company, &keys));

    let store = SqliteStore::open(&db_path)?;
    let records = [&aws, &api_rec, &bearer_rec, &ssh_rec];
    for rec in records { store.save_canary(rec)?; }
    store.close()?;

    write_decoy_file(&env_path, env_body.as_bytes(), force, true)?;
    write_decoy_file(&db_yml_path, db_yml_body.as_bytes(), force, true)?;
    write_decoy_file(&ssh_pub_path, ssh_pub_line.as_bytes(), force, true)?;

    let tetragon_policy_yaml = render_tetragon_policy_yaml(&dir_str, holds_only_decoys(&canon_dir)?)?;
    let tetragon_policy_path = match tetragon_out {
        Some(out_path) => {
            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
            }
            write_decoy_file(out_path, tetragon_policy_yaml.as_bytes(), force, false)?;
            Some(out_path.to_string_lossy().into_owned())
        }
        None => None,
    };
    let files_written: Vec<String> =
        [env_path, db_yml_path, ssh_pub_path].into_iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let config_hint = unwatched_files_hint(cfg, &files_written);
    Ok(PlantedCanariesOutput {
        dir: dir_str,
        files_written,
        canaries_registered: records.len(),
        tetragon_policy_path,
        tetragon_policy_yaml,
        config_hint,
        note: WATCHED_AFTER_RELOAD,
    })
}

/// Haldir contains the reader of a file only if `tetragon.canary_path_prefixes` covers the file.
/// The hint names the decoys and not their directory, which may hold files in normal use.
fn unwatched_files_hint(cfg: &HaldirConfig, files: &[String]) -> Option<String> {
    let tetragon = &cfg.tetragon;
    let is_watched = |file: &String| {
        tetragon.canary_path_prefixes.iter().any(|prefix| !prefix.is_empty() && Path::new(file).starts_with(prefix))
    };
    let mut changes = Vec::new();
    if !tetragon.enabled {
        changes.push("set tetragon.enabled = true".to_owned());
    }
    if !files.iter().all(is_watched) {
        changes.push(format!("add \"{}\" to tetragon.canary_path_prefixes", files.join("\", \"")));
    }
    if changes.is_empty() {
        return None;
    }
    let recorded = tetragon.enabled && tetragon.detect_policies.iter().any(|name| name == POLICY_NAME);
    Some(format!(
        "{} in haldir.toml and restart Haldir; until then reads of these files are {}",
        changes.join(" and "),
        if recorded { "only recorded" } else { "not reported at all" }
    ))
}

fn holds_only_decoys(dir: &Path) -> Result<bool, CliError> {
    for entry in fs::read_dir(dir).map_err(|err| CliError::io(dir, err))? {
        let name = entry.map_err(|err| CliError::io(dir, err))?.file_name();
        if ![ENV_FILE, DB_YML, SSH_PUB].iter().any(|decoy| name == *decoy) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn make_canary(id: CanaryId, kind: CanaryKind, token: String, scope: &str, now_ms: u64) -> RegisteredCanary {
    RegisteredCanary { id, kind, token, secret: None, scope: scope.to_owned(), revoked: false, created_at_ms: now_ms }
}

fn prepare_plant_dir(dir: &Path) -> Result<PathBuf, CliError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => return Err(CliError::Canary(format!("refusing to plant into symlink `{}`", dir.display()))),
        Ok(m) if !m.is_dir() => return Err(CliError::Canary(format!("target `{}` is not a directory", dir.display()))),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)] { use std::os::unix::fs::DirBuilderExt; b.mode(0o700); }
            b.create(dir).map_err(|err| CliError::io(dir, err))?;
        }
        Err(e) => return Err(CliError::io(dir, e)),
    }
    fs::canonicalize(dir).map_err(|err| CliError::io(dir, err))
}

fn validate_target_file(path: &Path, force: bool) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(CliError::Canary(format!("refusing to write through symlink `{}`", path.display()))),
        Ok(_) if !force => Err(CliError::AlreadyExists(path.to_path_buf())),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path, e)),
    }
}

fn write_decoy_file(path: &Path, bytes: &[u8], force: bool, secret_mode: bool) -> Result<(), CliError> {
    validate_target_file(path, force)?;
    if force && fs::symlink_metadata(path).is_ok() { fs::remove_file(path).map_err(|err| CliError::io(path, err))?; }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(if secret_mode { 0o600 } else { 0o644 }); }
    let mut file = opts.open(path).map_err(|err| CliError::io(path, err))?;
    #[cfg(unix)] if secret_mode { use std::os::unix::fs::PermissionsExt; file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| CliError::io(path, e))?; }
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| CliError::io(path, e))?;
    let _ = secret_mode;
    Ok(())
}

/// Watches the decoys, and the whole directory only if it is `dedicated` to them: elsewhere every
/// normal use of the other files would be reported.
fn render_tetragon_policy_yaml(canon_dir: &str, dedicated: bool) -> Result<String, CliError> {
    let trimmed = canon_dir.trim_end_matches('/');
    let prefix = serde_json::to_string(&format!("{trimmed}/"))?;
    let f_env = serde_json::to_string(&format!("{trimmed}/{ENV_FILE}"))?;
    let f_db = serde_json::to_string(&format!("{trimmed}/{DB_YML}"))?;
    let f_ssh = serde_json::to_string(&format!("{trimmed}/{SSH_PUB}"))?;
    let whole_dir = if dedicated {
        format!(
            "- matchArgs:\n            - index: 0\n              operator: \"Prefix\"\n              \
             values:\n                - {prefix}\n        "
        )
    } else {
        String::new()
    };
    Ok(format!(
        "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  \
         name: {POLICY_NAME}\nspec:\n  kprobes:\n    - call: \"security_file_open\"\n      \
         syscall: false\n      args:\n        - index: 0\n          type: \"file\"\n      \
         selectors:\n        {whole_dir}\
         - matchArgs:\n            - index: 0\n              operator: \"Equal\"\n              \
         values:\n                - {f_env}\n                - {f_db}\n                - {f_ssh}\n"
    ))
}

fn derive_plant_id(secret: &[u8; 32], kind: &str, dir: &str) -> CanaryId {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(b"haldir-canary-plant-v1:");
    h.update(kind.as_bytes());
    h.update(b":");
    h.update(dir.as_bytes());
    let d = h.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&d.as_bytes()[..8]);
    CanaryId(id)
}

fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
