use std::path::Path;
use std::time::Duration;

use reqwest::redirect::Policy;

use crate::error::CliError;
use crate::update_cmd::LibcArg;

const FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const MAX_SUMS_BYTES: usize = 1024 * 1024;

pub(crate) fn check_default_release_platform(
    os: &str,
    base_url: &str,
    default_base: &str,
) -> Result<(), CliError> {
    if os == "macos" && base_url.eq_ignore_ascii_case(default_base) {
        return Err(CliError::Config(
            "prebuilt Haldir GitHub Releases target Linux only (no macOS binary is published); \
             build from source via `cargo install` or `scripts/install.sh --from-source`, \
             or pass `--offline-dir` / `--base-url` for a custom release mirror"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_base_url(raw: &str) -> Result<(String, bool), CliError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") {
        return Ok((trimmed.to_owned(), false));
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        if rest.contains('@') {
            return Err(CliError::Config("http:// base URL must not contain userinfo".to_owned()));
        }
        let host_port = rest.split('/').next().unwrap_or("");
        let host = host_port.split(':').next().unwrap_or("");
        if host == "127.0.0.1" || host == "localhost" {
            return Ok((trimmed.to_owned(), true));
        }
    }
    Err(CliError::Config(format!(
        "insecure or unsupported release base URL `{raw}` (use https://, or http://127.0.0.1 for local tests)"
    )))
}

pub(crate) fn normalize_version(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("latest") {
        return Ok("latest".to_owned());
    }
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let mut parts = stripped.splitn(2, '-');
    let core = parts.next().unwrap_or("");
    let pre = parts.next();
    let nums: Vec<&str> = core.split('.').collect();
    let core_ok = nums.len() == 3
        && nums
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let pre_ok = pre.is_none_or(|p| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    });
    if !core_ok || !pre_ok {
        return Err(CliError::Config(format!(
            "invalid version `{raw}` (expected `latest` or semver X.Y.Z[-pre])"
        )));
    }
    Ok(format!("v{stripped}"))
}

/// Whether version `a` comes before `b` (`X.Y.Z[-pre]`, compared as in Semantic Versioning, where a
/// pre-release comes before its release). `false` when one of them is not a version.
pub(crate) fn is_older_version(a: &str, b: &str) -> bool {
    let parse = |raw: &str| {
        let (core, pre) = raw.split_once('-').map_or((raw, None), |(core, pre)| (core, Some(pre)));
        let core: Vec<u64> = core.split('.').map(str::parse).collect::<Result<_, _>>().ok()?;
        // Numbers come before words, and a release (no list) after all of its pre-releases.
        let ids: Option<Vec<_>> = pre.map(|p| {
            p.split('.').map(|id| id.parse::<u64>().map_or((1, 0, id.to_owned()), |n| (0, n, String::new()))).collect()
        });
        (core.len() == 3).then_some((core, ids.is_none(), ids))
    };
    matches!((parse(a), parse(b)), (Some(a), Some(b)) if a < b)
}

pub(crate) fn resolve_platform_asset(
    libc: LibcArg,
    offline_dir: Option<&Path>,
) -> Result<(String, String), CliError> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        other => return Err(CliError::Config(format!("unsupported OS `{other}` for haldir update"))),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => return Err(CliError::Config(format!("unsupported architecture `{other}`"))),
    };
    let suffix = if os == "linux" {
        match libc {
            LibcArg::Musl => "-musl",
            LibcArg::Glibc => "",
            LibcArg::Auto => {
                if let Some(dir) = offline_dir
                    && !dir.join(format!("haldir-{os}-{arch}-musl.tar.gz")).is_file()
                    && dir.join(format!("haldir-{os}-{arch}.tar.gz")).is_file()
                {
                    ""
                } else {
                    "-musl"
                }
            }
        }
    } else {
        ""
    };
    let bin_name = format!("haldir-{os}-{arch}{suffix}");
    let archive_name = format!("{bin_name}.tar.gz");
    Ok((bin_name, archive_name))
}

pub(crate) fn build_http_client(allow_http: bool) -> Result<reqwest::Client, CliError> {
    let policy = Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let scheme = attempt.url().scheme();
        if !allow_http && scheme != "https" {
            return attempt.error("refusing downgrade redirect from HTTPS to non-HTTPS");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .user_agent(format!("haldir/{}", env!("CARGO_PKG_VERSION")))
        .redirect(policy)
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|err| CliError::Config(format!("failed to build HTTPS client: {err}")))
}

pub(crate) async fn resolve_release_tag(
    client: &reqwest::Client,
    base_url: &str,
    normalized_ver: &str,
    allow_http: bool,
) -> Result<String, CliError> {
    if normalized_ver != "latest" {
        return Ok(normalized_ver.to_owned());
    }
    let latest_url = format!("{base_url}/releases/latest");
    let resp = client
        .get(&latest_url)
        .timeout(RESOLVE_TIMEOUT)
        .send()
        .await
        .map_err(|err| {
            CliError::Config(format!("failed to resolve latest release from `{latest_url}`: {err}"))
        })?;
    if !allow_http && resp.url().scheme() != "https" {
        return Err(CliError::Config("release redirect resolved to non-HTTPS URL".to_owned()));
    }
    let final_url = resp.url().as_str();
    if !resp.status().is_success() {
        return Err(CliError::Config(format!(
            "failed to resolve latest release: `{final_url}` returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let tag = final_url.rsplit('/').next().unwrap_or("");
    // `latest` itself passes for a version: the server did not redirect to a release.
    normalize_version(tag).ok().filter(|tag| tag != "latest").ok_or_else(|| {
        CliError::Config(format!("failed to parse latest release tag from `{final_url}`"))
    })
}

pub(crate) async fn fetch_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, CliError> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| CliError::Config(format!("failed to download `{url}`: {err}")))?;
    if !resp.status().is_success() {
        return Err(CliError::Config(format!(
            "download `{url}` returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(CliError::Config(format!(
            "release asset `{url}` exceeds {max_bytes} byte safety cap"
        )));
    }
    let init_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes).min(1024 * 1024));
    let mut bytes = Vec::with_capacity(init_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| CliError::Config(format!("failed reading response from `{url}`: {err}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::Config(format!(
                "release asset `{url}` exceeds {max_bytes} byte safety cap"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
