use std::fs;
use std::path::Path;

use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_SEMANTIC_SCOPE, HaldirConfig,
    derive_stealth_bait_prefix, format_stealth_bait_path, format_stealth_html_comment,
    format_stealth_link_header,
};

use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::secrets::load_keyring_for_config;

const WP_CANARY_DOMAIN: &str = "inline-web-canary";
const WP_CANARY_NAME: &str = "semantic";
const DEFAULT_STEALTH_PREFIX: &str = "/assets/v2/manifest";

/// Derives the deterministic stateless `SemanticNonce` token and 32-byte node secret
/// using the exact same keyring and `blake3` domain derivation as `haldir-http`.
pub(crate) fn derive_wp_semantic_token_and_secret(
    config_path: &Path,
    cfg: &HaldirConfig,
) -> Result<(String, [u8; 32]), CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let mut resolved = cfg.clone();
    resolved.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    let (keyring, node_secret) = load_keyring_for_config(&resolved)?;
    let canary_id = deterministic_canary_id(&node_secret, WP_CANARY_DOMAIN, WP_CANARY_NAME);
    let engine = CanaryEngine::new(keyring, Vec::new());
    let token = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        canary_id,
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CliError::Canary(
            "derived semantic canary token failed validation".to_owned(),
        ));
    }
    Ok((token, node_secret))
}

/// Derives the deterministic stateless `SemanticNonce` token for WordPress `mu-plugin` bait
/// using the exact same keyring and `blake3` domain derivation as `haldir-http`.
pub fn derive_wp_semantic_token(config_path: &Path, cfg: &HaldirConfig) -> Result<String, CliError> {
    let (token, _) = derive_wp_semantic_token_and_secret(config_path, cfg)?;
    Ok(token)
}

/// Renders a zero-dependency WordPress `mu-plugin` (`haldir-canary-comment.php`) that emits
/// a neutral HTML metadata comment in `wp_footer` and appends an RFC 8288 `Link` header on
/// public front-end HTML responses using the neutral default prefix.
pub fn render_wp_mu_plugin(token: &str) -> String {
    let stealth_path = format_stealth_bait_path(DEFAULT_STEALTH_PREFIX, token);
    let comment = format!("<!-- v:{token} ref:{stealth_path} -->");
    render_wp_mu_plugin_with(token, &stealth_path, &comment)
}

/// Renders a zero-dependency WordPress `mu-plugin` (`haldir-canary-comment.php`) using
/// node-derived stealth path and neutral HTML comment framing.
pub fn render_wp_mu_plugin_with(token: &str, stealth_path: &str, comment: &str) -> String {
    let link_value = format_stealth_link_header(stealth_path);
    let html_comment = if comment.is_empty() {
        format!("<!-- v:{token} ref:{stealth_path} -->")
    } else {
        comment.to_owned()
    };
    format!(
        r#"<?php
/**
 * Plugin Name: Haldir Canary Comment (mu-plugin)
 * Description: Emits a strictly passive semantic canary comment and RFC 8288 Link header for autonomous AI agent detection.
 * Version: 1.1.1
 * License: Apache-2.0
 */

if ( ! defined( 'ABSPATH' ) ) {{
	exit;
}}

if ( ! function_exists( 'haldir_is_public_html_request' ) ) {{
	/**
	 * Returns true only for public front-end requests (never admin, AJAX, feeds, robots, or REST).
	 */
	function haldir_is_public_html_request() {{
		if ( is_admin() || wp_doing_ajax() || is_feed() || is_robots() ) {{
			return false;
		}}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {{
			return false;
		}}
		return true;
	}}
}}

add_action(
	'send_headers',
	static function () {{
		if ( ! haldir_is_public_html_request() || headers_sent() ) {{
			return;
		}}
		if ( ! empty( $_SERVER['HTTP_LINK'] ) ) {{
			return;
		}}
		header( 'Link: {link_value}', false );
	}},
	20
);

add_action(
	'wp_footer',
	static function () {{
		if ( ! haldir_is_public_html_request() ) {{
			return;
		}}
		echo "\n{html_comment}\n";
	}},
	99
);
"#
    )
}

/// Derives the deterministic semantic canary token and node stealth prefix from `cfg`,
/// renders the WordPress `mu-plugin`, and optionally writes it to `output`.
pub fn emit_wp_plugin(
    config_path: &Path,
    cfg: &HaldirConfig,
    output: Option<&Path>,
) -> Result<String, CliError> {
    let (token, node_secret) = derive_wp_semantic_token_and_secret(config_path, cfg)?;
    let prefix = derive_stealth_bait_prefix(&node_secret, cfg.http.bait_path_prefix.as_deref());
    let stealth_path = format_stealth_bait_path(&prefix, &token);
    let comment = format_stealth_html_comment(&node_secret, &token, &stealth_path);
    let php = render_wp_mu_plugin_with(&token, &stealth_path, &comment);
    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        fs::write(out_path, &php).map_err(|err| CliError::io(out_path, err))?;
    }
    Ok(php)
}

fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str, name: &str) -> CanaryId {
    let input = format!("{domain}:{name}");
    let digest = blake3::keyed_hash(node_secret, input.as_bytes());
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}
