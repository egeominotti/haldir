use haldir_core::{
    CanaryEngine, CanaryKind, CanaryMatch, DEFAULT_HTTP_SEMANTIC_SCOPE, normalize_path,
};
use sha2::{Digest, Sha256};

const MAX_COMMAND_SCAN_TOKENS: usize = 128;
const MIN_CANARY_TOKEN_LEN: usize = 12;
const MAX_CANARY_TOKEN_LEN: usize = 256;

/// Scans bounded command-line tokens for replayed credential or semantic canaries.
/// Credential canaries take precedence over semantic nonces, matching HTTP scan rules.
pub(crate) fn scan_command_for_canary(engine: &CanaryEngine, cmdline: &str) -> Option<CanaryMatch> {
    let root_path = normalize_path("/").ok()?;
    let mut semantic_match: Option<CanaryMatch> = None;

    let tokens = cmdline
        .split(|c: char| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '=' | ':'
                        | ';'
                        | ','
                        | '\''
                        | '"'
                        | '('
                        | ')'
                        | '/'
                        | '\\'
                        | '|'
                        | '&'
                        | '<'
                        | '>'
                        | '`'
                        | '@'
                )
        })
        // `mysql` takes the password in the same word as its option.
        .map(|tok| tok.strip_prefix("-p").unwrap_or(tok))
        .filter(|tok| tok.len() >= MIN_CANARY_TOKEN_LEN && tok.len() <= MAX_CANARY_TOKEN_LEN)
        .take(MAX_COMMAND_SCAN_TOKENS);

    for tok in tokens {
        if tok.starts_with("AKIA") {
            let headers = [(
                "authorization".to_owned(),
                format!("AWS4-HMAC-SHA256 Credential={tok}/20261220/us-east-1/s3/aws4_request"),
            )];
            if let Some(mut m) = engine.scan_http_headers_and_uri(&root_path, None, &headers) {
                m.source = "ssh_command".to_owned();
                return Some(m);
            }
        }

        let headers = [
            ("authorization".to_owned(), format!("Bearer {tok}")),
            ("x-api-key".to_owned(), tok.to_owned()),
        ];
        if let Some(mut m) = engine.scan_http_headers_and_uri(&root_path, None, &headers) {
            m.source = "ssh_command".to_owned();
            return Some(m);
        }

        if semantic_match.is_none()
            && let Some(canary_id) =
                engine.verify_stateless(CanaryKind::SemanticNonce, tok, DEFAULT_HTTP_SEMANTIC_SCOPE)
        {
            semantic_match = Some(CanaryMatch {
                canary_id,
                kind: CanaryKind::SemanticNonce,
                token_hash: sha256_bytes(tok.as_bytes()),
                source: "ssh_command".to_owned(),
            });
        }
    }

    semantic_match
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
