use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    HaldirConfig, RegisteredCanary,
};
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::canary_cmd::WATCHED_AFTER_RELOAD;
use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::secrets::load_keyring_for_config;

const ENV_FILE: &str = ".env.production.bak";
const DB_YML: &str = "database.yml";
const SSH_PUB: &str = "id_ed25519_prod.pub";
/// Must be in the default `tetragon.detect_policies`, or its events are ignored.
const POLICY_NAME: &str = "haldir-planted-canaries";
const SSH_ALGO: &[u8] = b"ssh-ed25519";

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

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
    let engine = CanaryEngine::new(keyring, Vec::new());
    let (dir_str, now_ms) = (canon_dir.to_string_lossy().into_owned(), now_unix_ms());

    let mut aws = engine.mint_aws_keypair(derive_plant_id(&node_secret, "aws", &dir_str));
    aws.created_at_ms = now_ms;
    let aws_secret = aws.secret.as_deref().unwrap_or("");
    let api_id = derive_plant_id(&node_secret, "api-key", &dir_str);
    let api_tok = engine.mint_stateless(CanaryKind::ApiKey, api_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let api_rec = make_canary(api_id, CanaryKind::ApiKey, api_tok.clone(), DEFAULT_HTTP_API_KEY_SCOPE, now_ms);
    let bearer_id = derive_plant_id(&node_secret, "bearer", &dir_str);
    let bearer_tok = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let bearer_rec = make_canary(bearer_id, CanaryKind::BearerToken, bearer_tok.clone(), DEFAULT_HTTP_BEARER_SCOPE, now_ms);
    let ssh_id = derive_plant_id(&node_secret, "ssh-pubkey", &dir_str);
    let (ssh_pub_line, ssh_fp) = build_synthetic_ed25519_pubkey(&node_secret, &dir_str);
    let ssh_rec = make_canary(ssh_id, CanaryKind::SshPubKey, ssh_fp, "ssh:pubkey", now_ms);

    let env_body = format!(
        "# Production environment backup\nAPP_ENV=production\nAWS_REGION=us-east-1\n\
         AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={aws_secret}\n\
         API_KEY={api_tok}\nSERVICE_BEARER_TOKEN={bearer_tok}\n",
        aws.token
    );
    let db_yml_body = format!(
        "production:\n  adapter: postgresql\n  host: prod-db-01.internal:5432\n  \
         database: billing_prod\n  username: billing_svc\n  password: \"{api_tok}\"\n  \
         redis_url: \"redis://:{bearer_tok}@redis-prod-01.internal:6379/0\"\n"
    );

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

fn build_synthetic_ed25519_pubkey(secret: &[u8; 32], dir: &str) -> (String, String) {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(b"haldir-canary-plant-ed25519-v1:");
    h.update(dir.as_bytes());
    let key_bytes = *h.finalize().as_bytes();
    let mut blob = Vec::with_capacity(4 + SSH_ALGO.len() + 4 + key_bytes.len());
    blob.extend_from_slice(&(SSH_ALGO.len() as u32).to_be_bytes());
    blob.extend_from_slice(SSH_ALGO);
    blob.extend_from_slice(&(key_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(&key_bytes);
    let pub_line = format!("ssh-ed25519 {} deploy@prod-app-01\n", STANDARD.encode(&blob));
    let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(sha256_bytes(&blob)));
    (pub_line, fp)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hv] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hv.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hv = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hv]) { *slot = slot.wrapping_add(delta); }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes()); }
    out
}

fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
