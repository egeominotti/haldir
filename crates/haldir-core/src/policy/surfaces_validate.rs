use std::net::SocketAddr;

use super::ConfigError;

pub(super) fn validate_tls_pair(
    cert: Option<&str>,
    key: Option<&str>,
    cert_field: &'static str,
    key_field: &'static str,
) -> Result<(), ConfigError> {
    match (cert, key) {
        (Some(c), Some(k)) => {
            if c.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: cert_field,
                    reason: "must not be empty when set",
                });
            }
            if k.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: key_field,
                    reason: "must not be empty when set",
                });
            }
        }
        (Some(_), None) => {
            return Err(ConfigError::InvalidValue {
                field: key_field,
                reason: "must be set together with certificate path",
            });
        }
        (None, Some(_)) => {
            return Err(ConfigError::InvalidValue {
                field: cert_field,
                reason: "must be set together with key path",
            });
        }
        (None, None) => {}
    }
    Ok(())
}

pub(super) fn addrs_conflict(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    match (a.parse::<SocketAddr>(), b.parse::<SocketAddr>()) {
        (Ok(sa), Ok(sb)) => sa.port() != 0 && sb.port() != 0 && sa == sb,
        _ => a == b,
    }
}

pub(super) fn validate_upstream_header_timeout(secs: u64) -> Result<(), ConfigError> {
    if !(1..=600).contains(&secs) {
        return Err(ConfigError::InvalidValue {
            field: "http.upstream_header_timeout_secs",
            reason: "must be within 1..=600 seconds",
        });
    }
    Ok(())
}

pub(super) fn validate_unix_socket_path(raw: Option<&str>) -> Result<(), ConfigError> {
    let Some(path) = raw else { return Ok(()); };
    let trimmed = path.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed == "/"
        || trimmed.len() > 100
        || trimmed.split('/').any(|seg| seg == "..")
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ConfigError::InvalidValue {
            field: "http.check_unix_socket",
            reason: "must be an absolute Unix path (<= 100 bytes) with no `..` or control bytes",
        });
    }
    Ok(())
}

pub(super) fn validate_bait_path_prefix(raw: Option<&str>) -> Result<(), ConfigError> {
    let Some(prefix) = raw else { return Ok(()); };
    let trimmed = prefix.trim();
    if trimmed.is_empty()
        || trimmed == "/"
        || trimmed.len() > 64
        || !trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'\\' | b'?' | b'#' | b'<' | b'>' | b'"' | b'\'')
        })
    {
        return Err(ConfigError::InvalidValue {
            field: "http.bait_path_prefix",
            reason: "must start with `/`, be 2..=64 safe path chars, and contain no `..` or query/whitespace",
        });
    }
    Ok(())
}

pub(super) fn validate_blocklist_feed_token_env(raw: Option<&str>) -> Result<(), ConfigError> {
    let Some(name) = raw else { return Ok(()); };
    let valid = !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(ConfigError::InvalidValue {
            field: "http.blocklist_feed_token_env",
            reason: "must be a non-empty ASCII alphanumeric/underscore environment variable name",
        });
    }
    Ok(())
}
