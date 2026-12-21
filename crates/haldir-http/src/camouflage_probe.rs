use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures_util::StreamExt;
use haldir_core::{CamouflageProfile, CognitiveTarpit, HaldirConfig};
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, HeaderMap};
use tracing::{debug, info, warn};

/// Maximum wall-clock duration allowed for each upstream auto-camouflage sample request.
pub(crate) const CAMOUFLAGE_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Bounded backoff schedule for transient upstream startup/reboot races (up to 5 total attempts).
const CAMOUFLAGE_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(2),
    Duration::from_secs(8),
    Duration::from_secs(20),
    Duration::from_secs(30),
];

/// Hard cap on sampled upstream HTML bytes read per auto-camouflage probe request (`128 KiB`).
pub(crate) const CAMOUFLAGE_MAX_BODY_BYTES: usize = 128 * 1024;

const CAMOUFLAGE_NOT_FOUND_PATH: &str = "/_haldir_probe_404_check";
const MAX_SAMPLED_HEADERS: usize = 32;

struct ProbeSample {
    body: String,
    headers: Vec<(String, String)>,
}

/// Resolves the target base URL for opt-in auto-camouflage probing, preferring
/// `camouflage_probe_url`, then `upstream_url`, then `allowed_origin`.
pub(crate) fn resolve_camouflage_target(policy: &HaldirConfig) -> Option<String> {
    if !policy.http.auto_camouflage {
        return None;
    }
    let candidates = [
        policy.http.camouflage_probe_url.as_deref(),
        policy.http.upstream_url.as_deref(),
        Some(policy.http.allowed_origin.as_str()),
    ];
    for candidate in candidates.into_iter().flatten() {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut parsed) = reqwest::Url::parse(trimmed) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            continue;
        }
        parsed.set_query(None);
        parsed.set_fragment(None);
        return Some(parsed.as_str().trim_end_matches('/').to_owned());
    }
    None
}

/// Spawns a non-blocking, strictly bounded upstream camouflage probe when `auto_camouflage = true`
/// and a Tokio runtime is active. Never blocks startup/reload and always fails open on errors.
pub(crate) fn spawn_camouflage_probe(
    client: reqwest::Client,
    policy: Arc<HaldirConfig>,
    node_secret: [u8; 32],
    tarpit_slot: Arc<ArcSwap<CognitiveTarpit>>,
    expected_tarpit: Arc<CognitiveTarpit>,
) {
    let Some(base_url) = resolve_camouflage_target(&policy) else {
        return;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if !Arc::ptr_eq(&tarpit_slot.load_full(), &expected_tarpit) {
        return;
    }
    handle.spawn(async move {
        probe_and_apply(
            client,
            base_url,
            policy,
            node_secret,
            tarpit_slot,
            expected_tarpit,
        )
        .await;
    });
}

async fn probe_and_apply(
    client: reqwest::Client,
    base_url: String,
    policy: Arc<HaldirConfig>,
    node_secret: [u8; 32],
    tarpit_slot: Arc<ArcSwap<CognitiveTarpit>>,
    expected_tarpit: Arc<CognitiveTarpit>,
) {
    let home_url = format!("{base_url}/");
    let mut home = None;
    for attempt in 0..=CAMOUFLAGE_RETRY_DELAYS.len() {
        if !Arc::ptr_eq(&tarpit_slot.load_full(), &expected_tarpit) {
            return;
        }
        match fetch_capped_sample(&client, &home_url, true).await {
            Ok(sample) if !sample.body.trim().is_empty() => {
                home = Some(sample);
                break;
            }
            Ok(_) => {
                warn!(
                    probe_url = %base_url,
                    "auto-camouflage home sample was empty; retaining configured maze_template"
                );
                return;
            }
            Err(reason) => {
                if is_retryable_probe_error(reason)
                    && let Some(&delay) = CAMOUFLAGE_RETRY_DELAYS.get(attempt)
                {
                    debug!(
                        probe_url = %base_url,
                        reason,
                        attempt = attempt + 1,
                        retry_in_secs = delay.as_secs(),
                        "auto-camouflage upstream probe transient failure; scheduling retry"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                warn!(
                    probe_url = %base_url,
                    reason,
                    attempts = attempt + 1,
                    "auto-camouflage upstream probe failed; retaining configured maze_template"
                );
                return;
            }
        }
    }
    let Some(home) = home else {
        return;
    };

    let not_found_url = format!("{base_url}{CAMOUFLAGE_NOT_FOUND_PATH}");
    let not_found_body = fetch_capped_sample(&client, &not_found_url, false)
        .await
        .ok()
        .map(|s| s.body);

    let header_refs: Vec<(&str, &str)> = home
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let profile = CamouflageProfile::extract_from_samples(
        &home.body,
        not_found_body.as_deref(),
        &header_refs,
        &policy.http.allowed_origin,
    );
    let title = profile.site_title.clone();
    let stylesheet_count = profile.stylesheets.len();
    let prefix_count = profile.url_prefixes.len();

    let camouflaged = CognitiveTarpit::with_camouflage(
        node_secret,
        policy.http.allowed_origin.clone(),
        policy.http.maze_template,
        Some(profile),
    );

    let prev = tarpit_slot.compare_and_swap(&expected_tarpit, Arc::new(camouflaged));
    if Arc::ptr_eq(&*prev, &expected_tarpit) {
        info!(
            probe_url = %base_url,
            title = %title,
            stylesheets = stylesheet_count,
            prefixes = prefix_count,
            "auto-camouflage maze profile activated"
        );
    }
}

async fn fetch_capped_sample(
    client: &reqwest::Client,
    url: &str,
    require_success: bool,
) -> Result<ProbeSample, &'static str> {
    tokio::time::timeout(CAMOUFLAGE_PROBE_TIMEOUT, async move {
        let resp = client
            .get(url)
            .header(ACCEPT, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| "request_error")?;

        let status = resp.status();
        if require_success {
            if !status.is_success() {
                return Err("non_2xx_status");
            }
            if !is_html_content_type(resp.headers()) {
                return Err("non_html_content_type");
            }
        } else if !status.is_success() && status != StatusCode::NOT_FOUND {
            return Err("unexpected_not_found_status");
        }

        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .take(MAX_SAMPLED_HEADERS)
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();

        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(next) = stream.next().await {
            let chunk = next.map_err(|_| "body_stream_error")?;
            let remaining = CAMOUFLAGE_MAX_BODY_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            if let Some(slice) = chunk.get(..take) {
                buf.extend_from_slice(slice);
            }
            if buf.len() >= CAMOUFLAGE_MAX_BODY_BYTES {
                break;
            }
        }

        Ok(ProbeSample {
            body: String::from_utf8_lossy(&buf).into_owned(),
            headers,
        })
    })
    .await
    .map_err(|_| "probe_timeout")?
}

fn is_retryable_probe_error(reason: &str) -> bool {
    matches!(
        reason,
        "request_error" | "probe_timeout" | "non_2xx_status" | "body_stream_error"
    )
}

fn is_html_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map(str::trim)
        .is_some_and(|mt| {
            mt.eq_ignore_ascii_case("text/html")
                || mt.eq_ignore_ascii_case("application/xhtml+xml")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_target_strips_query_fragment_and_rejects_userinfo() {
        let mut cfg = HaldirConfig::default();
        cfg.http.auto_camouflage = true;
        cfg.http.camouflage_probe_url = Some("https://shop.example/store/?utm=1#top".to_owned());
        assert_eq!(
            resolve_camouflage_target(&cfg).as_deref(),
            Some("https://shop.example/store")
        );

        cfg.http.camouflage_probe_url = Some("https://user:pass@shop.example/".to_owned());
        cfg.http.upstream_url = Some("http://user@internal.local:8080/".to_owned());
        cfg.http.allowed_origin = "http://127.0.0.1:8080/?x=1#y".to_owned();
        assert_eq!(
            resolve_camouflage_target(&cfg).as_deref(),
            Some("http://127.0.0.1:8080")
        );
    }
}
