use std::fmt::Write as _;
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
use crate::rehydrate::print_unreadable_canaries;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

/// A running daemon reads the registered canaries when it starts and when it reloads.
pub(crate) const WATCHED_AFTER_RELOAD: &str =
    "a running Haldir recognises a new canary only after `haldir reload`";
const REVOKED_AFTER_RELOAD: &str =
    "a running Haldir goes on banning whoever uses this canary until `haldir reload`";

/// Structured output emitted by `haldir canary revoke`.
#[derive(Debug, Clone, Serialize)]
pub struct RevokedCanaryOutput {
    pub id_hex: String,
    pub status: &'static str,
    pub note: &'static str,
}

/// Secret-free summary row emitted by `haldir canary list`.
#[derive(Debug, Clone, Serialize)]
pub struct ListedCanaryOutput {
    pub id_hex: String,
    pub kind: CanaryKind,
    pub source: String,
    pub status: &'static str,
    pub created_at_ms: u64,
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
        // The other kinds are recognised by their signature.
        note: matches!(kind, CanaryKindArg::AwsKey | CanaryKindArg::McpTool | CanaryKindArg::SshPubkey)
            .then_some(WATCHED_AFTER_RELOAD),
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
        note: REVOKED_AFTER_RELOAD,
    })
}

/// Lists all registered canaries (active and revoked) stored in the configured SQLite DB
/// without exposing raw credential secrets.
pub fn list_canaries(cfg: &HaldirConfig) -> Result<Vec<ListedCanaryOutput>, CliError> {
    list_canaries_at(Path::new(&cfg.storage.sqlite_path))
}

/// Lists all registered canaries (active and revoked) from an explicit SQLite path.
pub fn list_canaries_at(sqlite_path: &Path) -> Result<Vec<ListedCanaryOutput>, CliError> {
    if !sqlite_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`",
            sqlite_path.display()
        )));
    }
    let store = SqliteStore::open(sqlite_path)?;
    let (rows, unreadable) = store.list_canaries()?;
    store.close()?;
    print_unreadable_canaries(unreadable);
    Ok(rows
        .into_iter()
        .map(|c| ListedCanaryOutput {
            id_hex: encode_hex_lower(&c.id.0),
            kind: c.kind,
            source: format_canary_source(&c),
            status: if c.revoked { "revoked" } else { "active" },
            created_at_ms: c.created_at_ms,
        })
        .collect())
}

/// Renders a human-readable table for `haldir canary list`.
pub fn format_canaries_table(canaries: &[ListedCanaryOutput]) -> String {
    if canaries.is_empty() {
        return "No canaries registered.\n".to_owned();
    }
    let mut out = format!(
        "{:<18} {:<16} {:<9} {:<15} {}\n",
        "ID", "KIND", "STATUS", "CREATED_MS", "SOURCE"
    );
    for c in canaries {
        let _ = writeln!(
            out,
            "{:<18} {:<16} {:<9} {:<15} {}",
            c.id_hex,
            canary_kind_str(c.kind),
            c.status,
            c.created_at_ms,
            c.source
        );
    }
    out
}

fn format_canary_source(c: &RegisteredCanary) -> String {
    match c.kind {
        CanaryKind::Route if c.token.starts_with('/') && !c.token.starts_with("/_internal/canary/") => {
            format!("{} ({})", c.scope, c.token)
        }
        CanaryKind::McpBaitTool | CanaryKind::SshPubKey => format!("{} ({})", c.scope, c.token),
        _ => c.scope.clone(),
    }
}

const fn canary_kind_str(kind: CanaryKind) -> &'static str {
    match kind {
        CanaryKind::Route => "route",
        CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key",
        CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key",
        CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
