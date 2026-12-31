//! Timestamp-bound `v2` HMAC-SHA256 authentication headers for Haldir admin endpoints.

use haldir_enforce::{HEADER_SIGNATURE_256, HEADER_TIMESTAMP, compute_v2_hmac_header};

use crate::runtime_wiring::now_unix_ms;
use crate::secrets::read_env_or_file;

/// Signed `v2` headers (`X-Haldir-Timestamp` + `X-Haldir-Signature-256`), or why unsigned.
pub(crate) struct AdminAuthHeaders {
    headers: Option<(String, String)>,
    pub(crate) unsigned_because: Option<String>,
}

impl AdminAuthHeaders {
    pub(crate) fn as_pairs(&self) -> Vec<(&str, &str)> {
        match &self.headers {
            Some((ts, sig)) => vec![
                (HEADER_TIMESTAMP, ts.as_str()),
                (HEADER_SIGNATURE_256, sig.as_str()),
            ],
            None => Vec::new(),
        }
    }
}

/// Computes `v2\n<unix_secs>\n<METHOD>\n<PATH>\n<body>` HMAC-SHA256 headers when `secret_env`
/// resolves to a non-empty secret via `read_env_or_file`.
pub(crate) fn sign_admin_request(
    secret_env: Option<&str>,
    method: &str,
    path: &str,
    body: &[u8],
) -> AdminAuthHeaders {
    let Some(env_name) = secret_env else {
        return AdminAuthHeaders {
            headers: None,
            unsigned_because: Some("pass --config so the request can be signed".to_owned()),
        };
    };
    match read_env_or_file(env_name) {
        Ok(Some(secret)) => {
            let ts_secs = now_unix_ms() / 1_000;
            match compute_v2_hmac_header(secret.as_bytes(), ts_secs, method, path, body) {
                Ok(sig) => AdminAuthHeaders {
                    headers: Some((ts_secs.to_string(), sig)),
                    unsigned_because: None,
                },
                Err(err) => AdminAuthHeaders {
                    headers: None,
                    unsigned_because: Some(format!("cannot sign with {env_name}: {err}")),
                },
            }
        }
        Ok(None) => AdminAuthHeaders {
            headers: None,
            unsigned_because: Some(format!("set {env_name} to sign the request")),
        },
        Err(err) => AdminAuthHeaders {
            headers: None,
            unsigned_because: Some(err.to_string()),
        },
    }
}
