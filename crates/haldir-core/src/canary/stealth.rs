use super::CanaryId;

/// Neutral, indistinguishable web path prefixes selected per node when
/// `http.bait_path_prefix` is unset (zero fixed `/_internal/audit/` fingerprint).
pub const STEALTH_BAIT_PREFIXES: [&str; 6] = [
    "/assets/v2/manifest",
    "/api/v1/schema",
    "/static/chunks/ref",
    "/cdn/meta",
    "/res/v2/spec",
    "/media/meta",
];

/// Time bucket width (seconds) for polymorphic stateless web canary rotation.
pub const POLYMORPHIC_BAIT_BUCKET_SECS: u64 = 60;

const SSH_ROOT_WEAK_PASSWORDS: [&str; 8] = [
    "admin123",
    "password123",
    "root123",
    "toor",
    "qwerty123",
    "letmein123",
    "changeme",
    "hunter2",
];

const SSH_SERVICE_USERS: [&str; 4] = ["deploy", "ubuntu", "admin", "devops"];

const SSH_SERVICE_WEAK_PASSWORDS: [&str; 6] = [
    "deploy2026",
    "ubuntu123",
    "admin123",
    "password123",
    "staging2026",
    "devops123",
];

/// Derives a realistic, node-specific stealth bait path prefix from `node_secret`,
/// or returns the normalized operator `override_prefix` when explicitly configured.
pub fn derive_stealth_bait_prefix(
    node_secret: &[u8; 32],
    override_prefix: Option<&str>,
) -> String {
    if let Some(raw) = override_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.starts_with('/') && trimmed.len() > 1 {
            return trimmed.to_owned();
        }
    }
    let digest = blake3::keyed_hash(node_secret, b"haldir-stealth-prefix-v1");
    let idx = usize::from(digest.as_bytes()[0]) % STEALTH_BAIT_PREFIXES.len();
    STEALTH_BAIT_PREFIXES
        .get(idx)
        .copied()
        .unwrap_or(STEALTH_BAIT_PREFIXES[0])
        .to_owned()
}

/// Formats a stealth canary path `<prefix>/<token>` with normalized single slash separation.
pub fn format_stealth_bait_path(prefix: &str, token: &str) -> String {
    let clean = prefix.trim().trim_end_matches('/');
    if clean.is_empty() || !clean.starts_with('/') {
        format!("/assets/v2/manifest/{token}")
    } else {
        format!("{clean}/{token}")
    }
}

/// Formats a standard RFC 8288 `Link` header value (`<<stealth_path>>; rel="describedby"`).
pub fn format_stealth_link_header(stealth_path: &str) -> String {
    format!("<{stealth_path}>; rel=\"describedby\"")
}

/// Computes the 60-second polymorphic rotation bucket from a Unix millisecond timestamp.
pub const fn polymorphic_time_bucket(now_ms: u64) -> u64 {
    now_ms / (POLYMORPHIC_BAIT_BUCKET_SECS * 1000)
}

/// Deterministically derives a polymorphic [`CanaryId`] from `(node_secret, domain, path, bucket)`
/// so every route and every 60-second window emits a distinct token while all historical tokens
/// remain cryptographically verifiable via stateless HMAC-SHA256.
pub fn derive_polymorphic_canary_id(
    node_secret: &[u8; 32],
    domain: &str,
    path: &str,
    time_bucket: u64,
) -> CanaryId {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&time_bucket.to_le_bytes());
    hasher.update(&[0u8]);
    hasher.update(path.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

/// Renders a node-varied, neutral HTML build metadata comment referencing `stealth_path`
/// without any fixed cross-deployment fingerprint phrasing.
pub fn format_stealth_html_comment(
    node_secret: &[u8; 32],
    token: &str,
    stealth_path: &str,
) -> String {
    let digest = blake3::keyed_hash(node_secret, b"haldir-stealth-comment-v1");
    match digest.as_bytes()[0] % 4 {
        0 => format!("<!-- v:{token} ref:{stealth_path} -->"),
        1 => format!("<!-- rev:{token} schema:{stealth_path} -->"),
        2 => format!("<!-- manifest:{stealth_path} id:{token} -->"),
        _ => format!("<!-- meta:{stealth_path} trace:{token} -->"),
    }
}

/// Renders a node-varied neutral hidden-anchor label (zero fixed `"internal diagnostics"` string).
pub fn stealth_anchor_label(node_secret: &[u8; 32]) -> &'static str {
    let digest = blake3::keyed_hash(node_secret, b"haldir-stealth-anchor-v1");
    match digest.as_bytes()[0] % 4 {
        0 => "manifest",
        1 => "schema",
        2 => "metadata",
        _ => "spec",
    }
}

/// Renders a node-varied neutral JSON-LD property name (zero fixed `"Telemetry Schema"` fingerprint).
pub fn stealth_json_ld_metadata(node_secret: &[u8; 32]) -> (&'static str, &'static str, &'static str) {
    let digest = blake3::keyed_hash(node_secret, b"haldir-stealth-jsonld-v1");
    match digest.as_bytes()[0] % 4 {
        0 => ("WebPage", "Asset Manifest", "buildId"),
        1 => ("SoftwareApplication", "Client Bundle", "releaseKey"),
        2 => ("Dataset", "Schema Index", "x-api-key"),
        _ => ("WebAPI", "API Specification", "apiKey"),
    }
}

/// Deterministically selects exactly 2 realistic weak SSH credentials for a node
/// (1 for `root` and 1 for a single service account — max 1 password per username).
pub fn derive_ssh_default_credentials(node_secret: &[u8; 32]) -> [(String, String); 2] {
    let digest = blake3::keyed_hash(node_secret, b"haldir-ssh-default-creds-v1");
    let b = digest.as_bytes();
    let root_pw = SSH_ROOT_WEAK_PASSWORDS[usize::from(b[0]) % SSH_ROOT_WEAK_PASSWORDS.len()];
    let svc_user = SSH_SERVICE_USERS[usize::from(b[1]) % SSH_SERVICE_USERS.len()];
    let svc_pw = SSH_SERVICE_WEAK_PASSWORDS[usize::from(b[2]) % SSH_SERVICE_WEAK_PASSWORDS.len()];
    [
        ("root".to_owned(), root_pw.to_owned()),
        (svc_user.to_owned(), svc_pw.to_owned()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_paths_and_headers_are_written_as_the_scanner_reads_them_back() {
        assert_eq!(format_stealth_bait_path(" /cdn/meta// ", "tok"), "/cdn/meta/tok");
        for no_path in ["", "/", "cdn/meta"] {
            assert_eq!(format_stealth_bait_path(no_path, "tok"), "/assets/v2/manifest/tok");
        }
        assert_eq!(format_stealth_link_header("/cdn/tok"), "</cdn/tok>; rel=\"describedby\"");
        assert_eq!([0, 59_999, 60_000, 180_000].map(polymorphic_time_bucket), [0, 0, 1, 3]);
        for unusable in ["/", "cdn/meta"] {
            let prefix = derive_stealth_bait_prefix(&[1; 32], Some(unusable));
            assert!(STEALTH_BAIT_PREFIXES.contains(&prefix.as_str()), "{unusable}: {prefix}");
        }
    }

    /// Nodes that all looked alike could be told by it.
    #[test]
    fn nodes_differ_in_every_wording_and_always_carry_the_bait() {
        use std::collections::BTreeSet;
        let nodes: Vec<[u8; 32]> = (0..=255).map(|n| [n; 32]).collect();
        let prefixes: BTreeSet<String> = nodes.iter().map(|s| derive_stealth_bait_prefix(s, None)).collect();
        assert_eq!(prefixes, STEALTH_BAIT_PREFIXES.iter().map(|p| (*p).to_owned()).collect());
        let labels: BTreeSet<&str> = nodes.iter().map(stealth_anchor_label).collect();
        assert_eq!(labels, BTreeSet::from(["manifest", "metadata", "schema", "spec"]));
        let names: BTreeSet<_> = nodes.iter().map(stealth_json_ld_metadata).collect();
        let types: BTreeSet<&str> = names.iter().map(|name| name.0).collect();
        assert_eq!((names.len(), types), (4, BTreeSet::from(["Dataset", "SoftwareApplication", "WebAPI", "WebPage"])));

        let comments: Vec<String> = nodes.iter().map(|s| format_stealth_html_comment(s, "TOK", "/cdn/TOK2")).collect();
        for comment in &comments {
            assert!(comment.starts_with("<!-- ") && comment.ends_with(" -->"), "{comment}");
            assert!(comment.contains(":TOK ") && comment.contains(":/cdn/TOK2 "), "{comment}");
        }
        assert_eq!(comments.iter().collect::<BTreeSet<_>>().len(), 4);
        for name in &names {
            let nodes_with_it = nodes.iter().filter(|s| stealth_json_ld_metadata(s) == *name).count();
            assert!(nodes_with_it >= nodes.len() / 8, "{name:?} is too rare: {nodes_with_it}");
        }
    }

    #[test]
    fn stealth_helpers_are_deterministic_and_polymorphic() {
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let p1 = derive_stealth_bait_prefix(&s1, None);
        assert!(STEALTH_BAIT_PREFIXES.contains(&p1.as_str()));
        assert!(!p1.contains("_internal"));
        assert!(!p1.to_ascii_lowercase().contains("haldir"));
        assert_eq!(derive_stealth_bait_prefix(&s1, Some("/custom/meta/")), "/custom/meta");

        let id_shop_t0 = derive_polymorphic_canary_id(&s1, "web", "/shop", 10);
        let id_cart_t0 = derive_polymorphic_canary_id(&s1, "web", "/cart", 10);
        let id_shop_t1 = derive_polymorphic_canary_id(&s1, "web", "/shop", 11);
        assert_ne!(id_shop_t0, id_cart_t0);
        assert_ne!(id_shop_t0, id_shop_t1);

        let comment = format_stealth_html_comment(&s1, "tok123", "/assets/v2/manifest/tok123");
        assert!(!comment.to_ascii_lowercase().contains("haldir"));
        assert!(!comment.contains("Automated audit"));

        let c1 = derive_ssh_default_credentials(&s1);
        let c2 = derive_ssh_default_credentials(&s2);
        assert_eq!(c1[0].0, "root");
        assert_ne!(c1[0].0, c1[1].0);
        assert_ne!(c1, c2);
    }
}
