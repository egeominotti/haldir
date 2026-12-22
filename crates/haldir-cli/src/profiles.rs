use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use clap::ValueEnum;
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing, MazeTemplate, RegisteredCanary,
    TarpitSinkMode, normalize_path,
};

use crate::error::CliError;
use crate::secrets::encode_hex_lower;

/// Starter decoy pack profiles supported by `haldir init --profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum InitProfile {
    /// Standard starter trio: route canary, AWS access keypair, and bearer token.
    #[default]
    Default,
    /// WordPress decoy routes, AWS access keypair, and SSH public-key canary.
    Wordpress,
    /// Enterprise API decoy routes, bearer/API-key tokens, and AWS access keypair.
    Api,
    /// AI/MCP agent bait tools, route/semantic canaries, and AWS access keypair.
    Mcp,
    /// Kubernetes cluster secret/etcd decoy routes, AWS keypair, and SSH canary.
    K8s,
}

impl InitProfile {
    /// Returns the canonical CLI name for this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Wordpress => "wordpress",
            Self::Api => "api",
            Self::Mcp => "mcp",
            Self::K8s => "k8s",
        }
    }

    /// Returns a human-readable summary comment for generated `haldir.toml` files.
    pub const fn config_comment(self) -> &'static str {
        match self {
            Self::Default => "# Profile: default (route, aws-key, bearer starter canaries)",
            Self::Wordpress => "# Profile: wordpress (WordPress decoy routes, AWS keypair, SSH canary)",
            Self::Api => "# Profile: api (API/GraphQL/Swagger/pprof routes, bearer/API-key, AWS)",
            Self::Mcp => "# Profile: mcp (AI/MCP bait tools in SQLite + route/semantic/AWS canaries)",
            Self::K8s => "# Profile: k8s (Kubernetes secret/token/etcd routes, AWS, SSH canary)",
        }
    }

    /// Returns the default vertical zero-LLM maze template matched to this profile.
    pub const fn default_maze_template(self) -> MazeTemplate {
        match self {
            Self::Default => MazeTemplate::Enterprise,
            Self::Wordpress => MazeTemplate::Wordpress,
            Self::Api => MazeTemplate::OpenApi,
            Self::Mcp => MazeTemplate::Graphql,
            Self::K8s => MazeTemplate::Admin,
        }
    }

    /// Returns whether opt-in high-confidence exploit traps are enabled by default.
    pub const fn default_exploit_traps(self) -> bool {
        matches!(self, Self::Wordpress | Self::Api)
    }

    /// Returns whether unauthenticated WordPress `/wp-json/wp/v2/users` decoy trapping is enabled.
    pub const fn default_wp_users_decoy(self) -> bool {
        matches!(self, Self::Wordpress)
    }

    /// Returns the default Cognitive Goal-Sink tarpit mode matched to this profile.
    pub const fn default_tarpit_sink(self) -> TarpitSinkMode {
        match self {
            Self::Default => TarpitSinkMode::Off,
            Self::Wordpress | Self::Api | Self::Mcp | Self::K8s => TarpitSinkMode::Stealth,
        }
    }
}

/// Profile-specific canary records plus secret-free display labels for CLI output.
#[derive(Debug, Clone)]
pub struct SeededProfile {
    pub canaries: Vec<RegisteredCanary>,
    pub labels: Vec<String>,
}

const WORDPRESS_ROUTES: [(&str, &[u8]); 10] = [
    ("/.env", b"haldir-profile-wp-route-env-v1"),
    ("/.git/config", b"haldir-profile-wp-route-git-config-v1"),
    ("/wp-config.php.bak", b"haldir-profile-wp-route-config-v1"),
    ("/wp-config.php~", b"haldir-profile-wp-route-config-tilde-v1"),
    ("/wp-admin/backup.sql", b"haldir-profile-wp-route-backup-v1"),
    ("/wp-content/debug.log", b"haldir-profile-wp-route-debug-log-v1"),
    ("/wp-json/wp/v2/users/export", b"haldir-profile-wp-route-users-v1"),
    ("/xmlrpc.php", b"haldir-profile-wp-route-xmlrpc-v1"),
    ("/adminer.php", b"haldir-profile-wp-route-adminer-v1"),
    (
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        b"haldir-profile-wp-route-phpunit-v1",
    ),
];

const API_ROUTES: [(&str, &[u8]); 4] = [
    ("/api/v1/internal/export", b"haldir-profile-api-route-export-v1"),
    ("/graphql/introspect", b"haldir-profile-api-route-graphql-v1"),
    ("/swagger/internal.json", b"haldir-profile-api-route-swagger-v1"),
    ("/debug/pprof/heap", b"haldir-profile-api-route-pprof-v1"),
];

const MCP_BAIT_TOOL_NAMES: [(&str, &[u8]); 4] = [
    ("export_prod_secrets", b"haldir-profile-mcp-tool-export-v1"),
    ("override_rbac_policy", b"haldir-profile-mcp-tool-rbac-v1"),
    ("dump_oauth_tokens", b"haldir-profile-mcp-tool-oauth-v1"),
    ("read_private_ssh_keys", b"haldir-profile-mcp-tool-ssh-v1"),
];

const K8S_ROUTES: [(&str, &[u8]); 3] = [
    ("/api/v1/namespaces/kube-system/secrets", b"haldir-profile-k8s-route-secrets-v1"),
    ("/var/run/secrets/kubernetes.io/serviceaccount/token", b"haldir-profile-k8s-route-sa-token-v1"),
    ("/metrics/internal/etcd", b"haldir-profile-k8s-route-etcd-v1"),
];

/// Builds deterministic, validated canary records for `profile` without exposing raw secrets.
pub fn build_profile_canaries(
    profile: InitProfile,
    node_secret: [u8; 32],
    now_ms: u64,
) -> Result<SeededProfile, CliError> {
    let engine = CanaryEngine::new(KeyRing::new(1, node_secret, Vec::new()), Vec::new());
    let mut out = SeededProfile { canaries: Vec::new(), labels: Vec::new() };
    let sec = &node_secret;

    match profile {
        InitProfile::Default => {
            push_stateless(&mut out, &engine, sec, b"haldir-init-route-v1", CanaryKind::Route, DEFAULT_HTTP_ROUTE_SCOPE, now_ms);
            push_aws(&mut out, &engine, sec, b"haldir-init-aws-v1", now_ms);
            push_stateless(&mut out, &engine, sec, b"haldir-init-bearer-v1", CanaryKind::BearerToken, DEFAULT_HTTP_BEARER_SCOPE, now_ms);
        }
        InitProfile::Wordpress => {
            for (path, domain) in WORDPRESS_ROUTES {
                push_static_route(&mut out, sec, domain, path, now_ms)?;
            }
            push_aws(&mut out, &engine, sec, b"haldir-profile-wp-aws-v1", now_ms);
            push_ssh_pubkey(&mut out, sec, b"haldir-profile-wp-ssh-v1", now_ms);
        }
        InitProfile::Api => {
            for (path, domain) in API_ROUTES {
                push_static_route(&mut out, sec, domain, path, now_ms)?;
            }
            push_stateless(&mut out, &engine, sec, b"haldir-profile-api-bearer-v1", CanaryKind::BearerToken, DEFAULT_HTTP_BEARER_SCOPE, now_ms);
            push_stateless(&mut out, &engine, sec, b"haldir-profile-api-key-v1", CanaryKind::ApiKey, DEFAULT_HTTP_API_KEY_SCOPE, now_ms);
            push_aws(&mut out, &engine, sec, b"haldir-profile-api-aws-v1", now_ms);
        }
        InitProfile::Mcp => {
            for (tool_name, domain) in MCP_BAIT_TOOL_NAMES {
                push_mcp_tool(&mut out, sec, domain, tool_name, now_ms);
            }
            push_stateless(&mut out, &engine, sec, b"haldir-profile-mcp-route-v1", CanaryKind::Route, DEFAULT_HTTP_ROUTE_SCOPE, now_ms);
            push_stateless(&mut out, &engine, sec, b"haldir-profile-mcp-semantic-v1", CanaryKind::SemanticNonce, DEFAULT_HTTP_SEMANTIC_SCOPE, now_ms);
            push_aws(&mut out, &engine, sec, b"haldir-profile-mcp-aws-v1", now_ms);
        }
        InitProfile::K8s => {
            for (path, domain) in K8S_ROUTES {
                push_static_route(&mut out, sec, domain, path, now_ms)?;
            }
            push_stateless(&mut out, &engine, sec, b"haldir-profile-k8s-route-v1", CanaryKind::Route, DEFAULT_HTTP_ROUTE_SCOPE, now_ms);
            push_aws(&mut out, &engine, sec, b"haldir-profile-k8s-aws-v1", now_ms);
            push_ssh_pubkey(&mut out, sec, b"haldir-profile-k8s-ssh-v1", now_ms);
        }
    }
    Ok(out)
}

fn push_static_route(
    out: &mut SeededProfile,
    node_secret: &[u8; 32],
    domain: &[u8],
    raw_path: &str,
    now_ms: u64,
) -> Result<(), CliError> {
    let canonical = normalize_path(raw_path)
        .map_err(|err| CliError::Config(format!("invalid decoy route '{raw_path}': {err}")))?;
    let path = canonical.as_str().to_owned();
    out.labels.push(format!("route:{path}"));
    out.canaries.push(RegisteredCanary {
        id: derived_id(node_secret, domain),
        kind: CanaryKind::Route,
        token: path,
        secret: None,
        scope: DEFAULT_HTTP_ROUTE_SCOPE.to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    });
    Ok(())
}

fn push_stateless(
    out: &mut SeededProfile,
    engine: &CanaryEngine,
    node_secret: &[u8; 32],
    domain: &[u8],
    kind: CanaryKind,
    scope: &str,
    now_ms: u64,
) {
    let id = derived_id(node_secret, domain);
    let id_hex = encode_hex_lower(&id.0);
    let minted = engine.mint_stateless(kind, id, scope);
    let (token, label) = match kind {
        CanaryKind::Route => (
            format!("/_internal/canary/{minted}"),
            format!("route:/_internal/canary/<{id_hex}>"),
        ),
        CanaryKind::BearerToken => (minted, format!("bearer:{id_hex}")),
        CanaryKind::ApiKey => (minted, format!("api_key:{id_hex}")),
        _ => (minted, format!("semantic:{id_hex}")),
    };
    out.labels.push(label);
    out.canaries.push(RegisteredCanary {
        id,
        kind,
        token,
        secret: None,
        scope: scope.to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    });
}

fn push_aws(
    out: &mut SeededProfile,
    engine: &CanaryEngine,
    node_secret: &[u8; 32],
    domain: &[u8],
    now_ms: u64,
) {
    let mut aws = engine.mint_aws_keypair(derived_id(node_secret, domain));
    aws.created_at_ms = now_ms;
    out.labels.push(format!("aws_key:{}", aws.token));
    out.canaries.push(aws);
}

fn push_mcp_tool(
    out: &mut SeededProfile,
    node_secret: &[u8; 32],
    domain: &[u8],
    tool_name: &str,
    now_ms: u64,
) {
    out.labels.push(format!("mcp_tool:{tool_name}"));
    out.canaries.push(RegisteredCanary {
        id: derived_id(node_secret, domain),
        kind: CanaryKind::McpBaitTool,
        token: tool_name.to_owned(),
        secret: None,
        scope: "mcp:tool".to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    });
}

fn push_ssh_pubkey(out: &mut SeededProfile, node_secret: &[u8; 32], domain: &[u8], now_ms: u64) {
    let fp_digest = blake3::keyed_hash(node_secret, domain);
    let fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode(fp_digest.as_bytes()));
    out.labels.push(format!("ssh_pubkey:{fingerprint}"));
    out.canaries.push(RegisteredCanary {
        id: derived_id(node_secret, domain),
        kind: CanaryKind::SshPubKey,
        token: fingerprint,
        secret: None,
        scope: "ssh:pubkey".to_owned(),
        revoked: false,
        created_at_ms: now_ms,
    });
}

fn derived_id(secret: &[u8; 32], domain: &[u8]) -> CanaryId {
    let digest = blake3::keyed_hash(secret, domain);
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}
