use super::CanaryId;
use super::stealth_marks::{Mark, mark};
use crate::decoys::{Object, list};

/// Folders in which sites keep what their build made. The bait lies in one of them, below a hash of the node.
pub const STEALTH_BAIT_FOLDERS: [&str; 6] = ["/assets", "/static", "/cdn", "/res", "/media", "/build"];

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
    let digest = mark(node_secret, Mark::Prefix);
    let [folder, len, hash @ ..] = digest;
    let hash: String = hash.iter().take(5).map(|byte| format!("{byte:02x}")).collect();
    let folder = STEALTH_BAIT_FOLDERS[usize::from(folder) % STEALTH_BAIT_FOLDERS.len()];
    // As long as the tools of the web cut their hashes.
    format!("{folder}/{}", hash.get(..6 + usize::from(len % 5)).unwrap_or(&hash))
}

/// Where versions up to 0.3.18 put the bait: in one of these on every node.
const OLD_BAIT_PREFIXES: [&str; 6] = ["/assets/v2/manifest", "/api/v1/schema", "/static/chunks/ref", "/cdn/meta", "/res/v2/spec", "/media/meta"];

/// Whether `path` leads to the bait of an older version, which now lies under `prefix`. The `robots.txt` of today does not tell
/// crawlers to keep away from there, so nobody may be trapped by it. To name both folders would show how old the node is.
pub fn is_outdated_bait(node_secret: &[u8; 32], prefix: &str, path: &str) -> bool {
    let choice = usize::from(blake3::keyed_hash(node_secret, b"haldir-stealth-prefix-v1").as_bytes()[0]);
    let old = OLD_BAIT_PREFIXES[choice % OLD_BAIT_PREFIXES.len()];
    old != prefix && path.strip_prefix(old).is_some_and(|rest| rest.starts_with('/'))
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

/// How the `Link` header says that the bait belongs to the page: registered relations that no browser follows.
pub fn stealth_link_rel(node_secret: &[u8; 32]) -> &'static str {
    let digest = mark(node_secret, Mark::Rel);
    ["describedby", "service-desc", "service-doc", "service-meta"][usize::from(digest[0] % 4)]
}

/// A `Link` header (RFC 8288) to the bait.
pub fn format_stealth_link_header(rel: &str, stealth_path: &str) -> String {
    format!("<{stealth_path}>; rel=\"{rel}\"")
}

/// Name of the member that is added to JSON objects, and of the token and the path in it.
pub fn stealth_json_names(node_secret: &[u8; 32]) -> [&'static str; 3] {
    let digest = mark(node_secret, Mark::Json);
    let [outer, inner, ..] = digest;
    let [id, path] = [["id", "ref"], ["token", "href"], ["key", "path"], ["rev", "src"]][usize::from(inner % 4)];
    [["_trace", "_debug", "_build", "_schema"][usize::from(outer % 4)], id, path]
}

/// Ways to keep a link away from the eyes, as guides to accessible pages recommend them.
pub fn stealth_hidden_style(node_secret: &[u8; 32]) -> &'static str {
    let digest = mark(node_secret, Mark::Style);
    [
        "position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden",
        "position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;clip:rect(0,0,0,0)",
        "display:none",
        "position:absolute;top:-10000px;height:1px;width:1px;overflow:hidden",
        "visibility:hidden;position:absolute;clip-path:inset(50%)",
    ][usize::from(digest[0] % 5)]
}

/// The bait link of a page. `hidden` works under every `Content-Security-Policy`, which can forbid `style` attributes, and stands on
/// an element around the link because sites give their links a `display` of their own, which would undo it.
pub fn stealth_hidden_link(node_secret: &[u8; 32], stealth_path: &str) -> String {
    let (label, style) = (stealth_anchor_label(node_secret), stealth_hidden_style(node_secret));
    let digest = mark(node_secret, Mark::Element);
    match digest[0] % 4 {
        0 => format!("<span hidden><a href=\"{stealth_path}\" rel=\"nofollow\" aria-hidden=\"true\" tabindex=\"-1\" style=\"{style}\">{label}</a></span>"),
        1 => format!("<div aria-hidden=\"true\" hidden><a tabindex=\"-1\" rel=\"nofollow\" href=\"{stealth_path}\">{label}</a></div>"),
        2 => format!("<p hidden style=\"{style}\"><a rel=\"nofollow\" tabindex=\"-1\" aria-hidden=\"true\" href=\"{stealth_path}\">{label}</a></p>"),
        _ => format!("<ul hidden aria-hidden=\"true\"><li><a href=\"{stealth_path}\" tabindex=\"-1\" rel=\"nofollow\">{label}</a></li></ul>"),
    }
}

/// The JSON-LD of a page with the key in it, in one of the ways that schema.org has for it.
pub fn stealth_json_ld(node_secret: &[u8; 32], key: &str) -> String {
    let (kind, name, key_name) = stealth_json_ld_metadata(node_secret);
    let digest = mark(node_secret, Mark::JsonLdShape);
    let block = Object::new().with("@context", "https://schema.org").with("@type", kind).with("name", name);
    let value = || Object::new().with("@type", "PropertyValue");
    match digest[0] % 4 {
        0 => block.raw("additionalProperty", &list([value().with("name", key_name).with("value", key).end()])),
        1 => block.raw("identifier", &value().with("propertyID", key_name).with("value", key).end()),
        2 => block.with("identifier", format!("{key_name}:{key}")),
        _ => block.with("description", format!("{key_name} {key}")),
    }.end()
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
    let digest = mark(node_secret, Mark::Comment);
    match digest[0] % 4 {
        0 => format!("<!-- v:{token} ref:{stealth_path} -->"),
        1 => format!("<!-- rev:{token} schema:{stealth_path} -->"),
        2 => format!("<!-- manifest:{stealth_path} id:{token} -->"),
        _ => format!("<!-- meta:{stealth_path} trace:{token} -->"),
    }
}

/// Renders a node-varied neutral hidden-anchor label (zero fixed `"internal diagnostics"` string).
pub fn stealth_anchor_label(node_secret: &[u8; 32]) -> &'static str {
    let digest = mark(node_secret, Mark::Anchor);
    match digest[0] % 4 {
        0 => "manifest",
        1 => "schema",
        2 => "metadata",
        _ => "spec",
    }
}

/// Type and name of the JSON-LD block, and what its key is called. None of these types is one that search engines check.
pub fn stealth_json_ld_metadata(node_secret: &[u8; 32]) -> (&'static str, &'static str, &'static str) {
    let digest = mark(node_secret, Mark::JsonLd);
    match digest[0] % 4 {
        0 => ("WebPage", "Page", "apiKey"),
        1 => ("CreativeWork", "Content", "access-key"),
        2 => ("WebPageElement", "Client", "x-api-key"),
        _ => ("WebAPI", "Public API", "api_key"),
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
        assert_eq!(format_stealth_link_header("service-doc", "/cdn/tok"), "</cdn/tok>; rel=\"service-doc\"");
        assert_eq!([0, 59_999, 60_000, 180_000].map(polymorphic_time_bucket), [0, 0, 1, 3]);
        for unusable in ["/", "cdn/meta"] {
            let prefix = derive_stealth_bait_prefix(&[1; 32], Some(unusable));
            assert_eq!(prefix, derive_stealth_bait_prefix(&[1; 32], None), "{unusable}");
        }
    }

    /// Nodes that all looked alike could be told by it.
    #[test]
    fn nodes_differ_in_every_wording_and_always_carry_the_bait() {
        use std::collections::BTreeSet;
        let nodes: Vec<[u8; 32]> = (0..=255).map(|n| [n; 32]).collect();
        let prefixes: BTreeSet<String> = nodes.iter().map(|s| derive_stealth_bait_prefix(s, None)).collect();
        assert_eq!(prefixes.len(), nodes.len());
        for prefix in &prefixes {
            let (folder, hash) = prefix.rsplit_once('/').expect("folder and hash");
            assert!(STEALTH_BAIT_FOLDERS.contains(&folder) && (6..=10).contains(&hash.len()) && hash.bytes().all(|c| c.is_ascii_hexdigit()), "{prefix}");
        }
        let different = |of: &dyn Fn(&[u8; 32]) -> String| nodes.iter().map(of).collect::<BTreeSet<_>>().len();
        assert_eq!(different(&|node| stealth_link_rel(node).to_owned()), 4);
        assert_eq!(different(&|node| stealth_json_names(node).join(" ")), 16);
        assert_eq!(different(&|node| stealth_hidden_style(node).to_owned()), 5);
        for node in &nodes {
            let link = stealth_hidden_link(node, "/cdn/TOK2");
            assert!(link.split('>').next().is_some_and(|outer| outer.contains(" hidden") && !outer.contains("href")), "{link}");
            assert!([" href=\"/cdn/TOK2\"", " rel=\"nofollow\"", " tabindex=\"-1\"", "aria-hidden=\"true\""].iter().all(|part| link.contains(part)), "{link}");
            let block: serde_json::Value = serde_json::from_str(&stealth_json_ld(node, "KEY9")).expect("JSON-LD");
            assert!(block["@context"] == "https://schema.org" && block.to_string().contains("KEY9"), "{block}");
        }
        let without_names = |text: String| text.split('"').step_by(2).collect::<String>();
        assert!(different(&|node| without_names(stealth_hidden_link(node, "/x"))) >= 8);
        assert_eq!(different(&|node| without_names(stealth_json_ld(node, "k"))), 3);
        let labels: BTreeSet<&str> = nodes.iter().map(stealth_anchor_label).collect();
        assert_eq!(labels, BTreeSet::from(["manifest", "metadata", "schema", "spec"]));
        let names: BTreeSet<_> = nodes.iter().map(stealth_json_ld_metadata).collect();
        let types: BTreeSet<&str> = names.iter().map(|name| name.0).collect();
        assert_eq!((names.len(), types), (4, BTreeSet::from(["CreativeWork", "WebAPI", "WebPage", "WebPageElement"])));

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
