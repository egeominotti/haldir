use reqwest::{Method, StatusCode};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::EnforceError;
use crate::sinks::{read_redacted_error_preview_multi, sanitize_secrets};

const MAX_LOGIN_RESPONSE_BYTES: usize = 16 * 1024;

pub(super) enum CrowdSecAuth {
    ApiKey {
        api_key: String,
        header: HeaderValue,
    },
    WatcherJwt {
        login_url: String,
        machine_id: String,
        password: String,
        token: RwLock<Option<String>>,
        refresh_mu: Mutex<()>,
    },
}

impl CrowdSecAuth {
    pub(super) fn parse(base_url: &str, raw_key: &str) -> Result<Self, EnforceError> {
        let api_key = raw_key.trim().to_owned();
        if api_key.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "crowdsec api key must not be empty".to_owned(),
            ));
        }

        if let Some((machine_id, password)) = api_key.split_once(':') {
            if machine_id.is_empty() || password.is_empty() {
                return Err(EnforceError::InvalidConfig(
                    "crowdsec watcher credentials must have non-empty machine_id:password"
                        .to_owned(),
                ));
            }
            Ok(Self::WatcherJwt {
                login_url: format!("{base_url}/v1/watchers/login"),
                machine_id: machine_id.to_owned(),
                password: password.to_owned(),
                token: RwLock::new(None),
                refresh_mu: Mutex::new(()),
            })
        } else {
            let mut header = HeaderValue::from_str(&api_key).map_err(|_| {
                EnforceError::InvalidConfig(
                    "crowdsec api key contains invalid HTTP header bytes".to_owned(),
                )
            })?;
            header.set_sensitive(true);
            Ok(Self::ApiKey { api_key, header })
        }
    }

    pub(super) const fn mode_label(&self) -> &'static str {
        match self {
            Self::ApiKey { .. } => "api_key",
            Self::WatcherJwt { .. } => "watcher_jwt",
        }
    }

    pub(super) async fn send(
        &self,
        client: &reqwest::Client,
        method: &Method,
        url: &str,
        body: Vec<u8>,
    ) -> Result<(), EnforceError> {
        match self {
            Self::ApiKey { api_key, header } => {
                let resp = client
                    .request(method.clone(), url)
                    .header("X-Api-Key", header.clone())
                    .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                    .body(body)
                    .send()
                    .await
                    .map_err(|err| {
                        EnforceError::Transport(sanitize_secrets(&err.to_string(), &[api_key]))
                    })?;

                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                let preview = read_redacted_error_preview_multi(resp, &[api_key]).await;
                Err(EnforceError::WebhookStatus {
                    status: status.as_u16(),
                    body_preview: preview,
                })
            }
            Self::WatcherJwt {
                login_url,
                machine_id,
                password,
                token,
                refresh_mu,
            } => {
                let cached_jwt = { token.read().await.clone() };
                let mut jwt = match cached_jwt {
                    Some(cached) => cached,
                    None => {
                        refresh_watcher_token(
                            client, login_url, machine_id, password, token, refresh_mu, None,
                        )
                        .await?
                    }
                };

                let mut resp =
                    send_bearer(client, method, url, body.clone(), &jwt, password).await?;
                if resp.status() == StatusCode::UNAUTHORIZED {
                    jwt = refresh_watcher_token(
                        client,
                        login_url,
                        machine_id,
                        password,
                        token,
                        refresh_mu,
                        Some(&jwt),
                    )
                    .await?;
                    resp = send_bearer(client, method, url, body, &jwt, password).await?;
                }

                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                let preview = read_redacted_error_preview_multi(resp, &[password, &jwt]).await;
                Err(EnforceError::WebhookStatus {
                    status: status.as_u16(),
                    body_preview: preview,
                })
            }
        }
    }
}

async fn refresh_watcher_token(
    client: &reqwest::Client,
    login_url: &str,
    machine_id: &str,
    password: &str,
    token_cache: &RwLock<Option<String>>,
    refresh_mu: &Mutex<()>,
    stale_token: Option<&str>,
) -> Result<String, EnforceError> {
    let _refresh_guard = refresh_mu.lock().await;
    if let Some(current) = token_cache.read().await.clone()
        && stale_token != Some(current.as_str())
    {
        return Ok(current);
    }
    fetch_watcher_token(client, login_url, machine_id, password, token_cache).await
}

async fn fetch_watcher_token(
    client: &reqwest::Client,
    login_url: &str,
    machine_id: &str,
    password: &str,
    token_cache: &RwLock<Option<String>>,
) -> Result<String, EnforceError> {
    let login_body = serde_json::to_vec(&serde_json::json!({
        "machine_id": machine_id,
        "password": password,
    }))?;
    let resp = client
        .post(login_url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(login_body)
        .send()
        .await
        .map_err(|err| EnforceError::Transport(sanitize_secrets(&err.to_string(), &[password])))?;

    let status = resp.status();
    if !status.is_success() {
        let preview = read_redacted_error_preview_multi(resp, &[password]).await;
        return Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        });
    }

    let bytes = read_bounded_login_body(resp, password).await?;
    let parsed: Value = serde_json::from_slice(&bytes)?;
    let jwt = parsed
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            EnforceError::Transport("crowdsec watcher login response missing token".to_owned())
        })?
        .to_owned();

    let _ = HeaderValue::from_str(&format!("Bearer {jwt}")).map_err(|_| {
        EnforceError::Transport("crowdsec watcher token contains invalid header bytes".to_owned())
    })?;

    *token_cache.write().await = Some(jwt.clone());
    Ok(jwt)
}

async fn read_bounded_login_body(
    mut resp: reqwest::Response,
    password: &str,
) -> Result<Vec<u8>, EnforceError> {
    if let Some(content_len) = resp.content_length()
        && content_len > MAX_LOGIN_RESPONSE_BYTES as u64
    {
        return Err(EnforceError::Transport(format!(
            "crowdsec watcher login response exceeded {MAX_LOGIN_RESPONSE_BYTES} bytes"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| EnforceError::Transport(sanitize_secrets(&err.to_string(), &[password])))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_LOGIN_RESPONSE_BYTES {
            return Err(EnforceError::Transport(format!(
                "crowdsec watcher login response exceeded {MAX_LOGIN_RESPONSE_BYTES} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn send_bearer(
    client: &reqwest::Client,
    method: &Method,
    url: &str,
    body: Vec<u8>,
    jwt: &str,
    password: &str,
) -> Result<reqwest::Response, EnforceError> {
    let mut bearer = HeaderValue::from_str(&format!("Bearer {jwt}")).map_err(|_| {
        EnforceError::Transport("crowdsec watcher token contains invalid header bytes".to_owned())
    })?;
    bearer.set_sensitive(true);

    client
        .request(method.clone(), url)
        .header(AUTHORIZATION, bearer)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(body)
        .send()
        .await
        .map_err(|err| EnforceError::Transport(sanitize_secrets(&err.to_string(), &[password, jwt])))
}
