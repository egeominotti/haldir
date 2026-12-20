use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, HaldirConfig, RegisteredCanary,
};
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::cli::CanaryKindArg;
use crate::error::CliError;
use crate::secrets::{decode_hex_exact, encode_hex_lower, load_keyring_for_config};

/// Structured output emitted by `haldir canary generate`.
#[derive(Debug, Clone, Serialize)]
pub struct GeneratedCanaryOutput {
    pub id_hex: String,
    pub kind: CanaryKind,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub scope: String,
    pub created_at_ms: u64,
}

/// Structured output emitted by `haldir canary revoke`.
#[derive(Debug, Clone, Serialize)]
pub struct RevokedCanaryOutput {
    pub id_hex: String,
    pub status: &'static str,
}

/// Mints a cryptographic canary artifact and persists it in the configured SQLite WAL store.
pub fn generate_canary(
    kind: CanaryKindArg,
    cfg: &HaldirConfig,
    pubkey: Option<&str>,
) -> Result<GeneratedCanaryOutput, CliError> {
    if kind == CanaryKindArg::SshPubkey {
        let Some(fp) = pubkey.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(CliError::Canary(
                "--pubkey <SHA256:...> is required when --kind ssh-pubkey".to_owned(),
            ));
        };
        if !fp.starts_with("SHA256:") {
            return Err(CliError::Canary(
                "--pubkey fingerprint must start with `SHA256:`".to_owned(),
            ));
        }
    } else if pubkey.is_some() {
        return Err(CliError::Canary(
            "--pubkey is only valid with --kind ssh-pubkey".to_owned(),
        ));
    }

    let (keyring, _) = load_keyring_for_config(cfg)?;
    let engine = CanaryEngine::new(keyring, Vec::new());

    let mut id_bytes = [0u8; 8];
    getrandom::fill(&mut id_bytes).map_err(|err| CliError::Rng(err.to_string()))?;
    let id = CanaryId(id_bytes);
    let id_hex = encode_hex_lower(&id.0);
    let now_ms = now_unix_ms();

    let record = match kind {
        CanaryKindArg::Route => {
            let prefix = cfg.canary.route_prefix.trim_end_matches('/');
            let tok = engine.mint_stateless(CanaryKind::Route, id, DEFAULT_HTTP_ROUTE_SCOPE);
            RegisteredCanary {
                id,
                kind: CanaryKind::Route,
                token: format!("{prefix}/{tok}"),
                secret: None,
                scope: DEFAULT_HTTP_ROUTE_SCOPE.to_owned(),
                revoked: false,
                created_at_ms: now_ms,
            }
        }
        CanaryKindArg::AwsKey => {
            let mut aws = engine.mint_aws_keypair(id);
            aws.created_at_ms = now_ms;
            aws
        }
        CanaryKindArg::Bearer => RegisteredCanary {
            id,
            kind: CanaryKind::BearerToken,
            token: engine.mint_stateless(CanaryKind::BearerToken, id, DEFAULT_HTTP_BEARER_SCOPE),
            secret: None,
            scope: DEFAULT_HTTP_BEARER_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: now_ms,
        },
        CanaryKindArg::ApiKey => RegisteredCanary {
            id,
            kind: CanaryKind::ApiKey,
            token: engine.mint_stateless(CanaryKind::ApiKey, id, DEFAULT_HTTP_API_KEY_SCOPE),
            secret: None,
            scope: DEFAULT_HTTP_API_KEY_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: now_ms,
        },
        CanaryKindArg::McpTool => RegisteredCanary {
            id,
            kind: CanaryKind::McpBaitTool,
            token: format!("haldir_tool_{id_hex}"),
            secret: None,
            scope: "mcp:tool".to_owned(),
            revoked: false,
            created_at_ms: now_ms,
        },
        CanaryKindArg::Semantic => RegisteredCanary {
            id,
            kind: CanaryKind::SemanticNonce,
            token: engine.mint_stateless(
                CanaryKind::SemanticNonce,
                id,
                DEFAULT_HTTP_SEMANTIC_SCOPE,
            ),
            secret: None,
            scope: DEFAULT_HTTP_SEMANTIC_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: now_ms,
        },
        CanaryKindArg::SshPubkey => RegisteredCanary {
            id,
            kind: CanaryKind::SshPubKey,
            token: pubkey.unwrap_or_default().trim().to_owned(),
            secret: None,
            scope: "ssh:pubkey".to_owned(),
            revoked: false,
            created_at_ms: now_ms,
        },
    };

    let store = SqliteStore::open(Path::new(&cfg.storage.sqlite_path))?;
    store.save_canary(&record)?;
    store.close()?;

    Ok(GeneratedCanaryOutput {
        id_hex,
        kind: record.kind,
        token: record.token,
        secret: record.secret,
        scope: record.scope,
        created_at_ms: record.created_at_ms,
    })
}

/// Revokes an active canary by its 16-character hexadecimal ID inside SQLite.
pub fn revoke_canary(id_hex: &str, cfg: &HaldirConfig) -> Result<RevokedCanaryOutput, CliError> {
    let Some(bytes) = decode_hex_exact::<8>(id_hex) else {
        return Err(CliError::Canary(
            "--id must be an exact 16-character hexadecimal CanaryId".to_owned(),
        ));
    };
    let id = CanaryId(bytes);
    let store = SqliteStore::open(Path::new(&cfg.storage.sqlite_path))?;
    let revoked = store.revoke_canary(id)?;
    store.close()?;

    if !revoked {
        return Err(CliError::Canary(format!(
            "canary `{}` not found or already revoked",
            encode_hex_lower(&bytes)
        )));
    }

    Ok(RevokedCanaryOutput {
        id_hex: encode_hex_lower(&bytes),
        status: "revoked",
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
