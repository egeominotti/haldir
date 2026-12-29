use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Duration;

use haldir_core::HaldirConfig;
use serde::Serialize;

use crate::config_lookup::{find_config_announced, not_found_message};
use crate::doctor_perms::check_key_and_db_permissions;
use crate::error::CliError;
use crate::top::client::http_get;
use crate::top::discovery::normalize_connect_host;
use crate::top::parse_prometheus_metrics;

pub use crate::doctor_perms::{
    ServiceIdentity, can_identity_read_file, can_identity_traverse_dir,
    evaluate_service_file_access, parse_systemd_service_user, resolve_service_identity_from_etc,
};
pub use crate::doctor_tetragon::linux_kernel_supports_tetragon_match_binaries;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Single check row emitted by `haldir doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
}

/// Full diagnostic report returned by `haldir doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub version: String,
    pub binary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub checks: Vec<DoctorCheck>,
}

/// Runs non-destructive preflight, permission, TLS, kernel, and live-daemon diagnostics.
pub async fn run_doctor(explicit_config: Option<&Path>) -> Result<DoctorReport, CliError> {
    let mut checks = Vec::new();
    let mut healthy = true;
    let bin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "haldir".to_owned());
    let version = format!("haldir {}", env!("CARGO_PKG_VERSION"));
    checks.push(DoctorCheck {
        name: "binary",
        status: "ok",
        detail: format!("{version} ({bin})"),
    });

    let (found_cfg, lookup_error) = match find_config_announced(explicit_config) {
        Ok(found) => (found.filter(|p| explicit_config.is_none() || p.is_file()), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let parsed_cfg = match (explicit_config, &found_cfg) {
        (Some(path), None) => {
            healthy = false;
            checks.push(DoctorCheck {
                name: "config",
                status: "fail",
                detail: format!("specified config not found: `{}`", path.display()),
            });
            None
        }
        (_, None) => {
            checks.push(DoctorCheck {
                name: "config",
                status: "warn",
                detail: lookup_error.unwrap_or_else(not_found_message),
            });
            None
        }
        (_, Some(path)) => match fs::read_to_string(path)
            .map_err(|err| err.to_string())
            .and_then(|txt| HaldirConfig::from_toml(&txt).map_err(|err| err.to_string()))
        {
            Ok(cfg) => {
                let detail = format!(
                    "valid ({}) mode={} shadow={} h2={} h3={} ws={} waf={} dlp={} ssh={} decoys={} sink={} xdp_ifaces={} peers={}",
                    path.display(), cfg.mode.as_str(), cfg.shadow_mode,
                    cfg.http.enable_http2, cfg.http.enable_http3, cfg.http.enable_websocket,
                    cfg.waf.enabled, cfg.waf.response_dlp_enabled, cfg.ssh.enabled,
                    cfg.decoy_services.enabled, cfg.http.tarpit_sink.as_str(),
                    cfg.enforce.resolved_ebpf_interfaces().len(), cfg.enforce.peer_urls.len(),
                );
                checks.push(DoctorCheck { name: "config", status: "ok", detail });
                checks.extend(cfg.notices().into_iter().map(|(name, detail)| DoctorCheck { name, status: "warn", detail }));
                if let Some(peer_addr) = cfg.http.peer_listen_addr.as_deref()
                    && cfg.http.peer_tls_client_ca_path.is_none()
                    && is_public_or_wildcard_peer_bind(peer_addr)
                {
                    checks.push(DoctorCheck {
                        name: "peer_bind",
                        status: "warn",
                        detail: format!(
                            "http.peer_listen_addr (`{peer_addr}`) is exposed without mandatory mTLS; enable http.peer_tls_client_ca_path (+ peer_allowed_cidrs) or bind a private/Tailscale IP"
                        ),
                    });
                }
                Some((path.clone(), cfg))
            }
            Err(err) => {
                healthy = false;
                checks.push(DoctorCheck {
                    name: "config",
                    status: "fail",
                    detail: format!("invalid `{}`: {err}", path.display()),
                });
                None
            }
        },
    };

    if let Some((cfg_path, cfg)) = parsed_cfg.as_ref() {
        check_tls_files(cfg, &mut checks, &mut healthy);
        check_peer_tls_files(cfg, &mut checks, &mut healthy);
        crate::doctor_peers::check_peer_push(cfg, &mut checks);
        crate::peer_status_cmd::check_peer_cert_expiry(cfg, &mut checks, &mut healthy);
        check_key_and_db_permissions(cfg_path, cfg, &mut checks, &mut healthy);
        crate::doctor_sentinel::check_sentinel(cfg_path, cfg, &mut checks, &mut healthy).await;
        crate::doctor_tetragon::check_tetragon(cfg, &mut checks);
        crate::doctor_firewall::check_firewall(cfg, &mut checks).await;
        check_live_daemon(cfg, &mut checks).await;
        crate::shadow_bans::check_bans_in_shadow_mode(cfg, &mut checks).await;
    }
    check_kernel_platform(&mut checks);

    Ok(DoctorReport {
        healthy,
        version,
        binary: bin,
        config_path: found_cfg.map(|p| p.display().to_string()),
        checks,
    })
}

/// Formats `haldir doctor` checks as a concise human-readable diagnostic table.
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let ver = report.version.strip_prefix("haldir ").unwrap_or(&report.version);
    let mut out = format!(
        "Haldir Doctor (v{ver}) — {}\n",
        if report.healthy { "HEALTHY" } else { "ISSUES DETECTED" }
    );
    for c in &report.checks {
        let badge = match c.status {
            "ok" => "[OK]  ",
            "warn" => "[WARN]",
            _ => "[FAIL]",
        };
        let _ = writeln!(out, "  {badge} {:<10} {}", c.name, c.detail);
    }
    out
}

fn check_tls_files(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>, healthy: &mut bool) {
    let (Some(cert), Some(key)) = (&cfg.http.tls_cert_path, &cfg.http.tls_key_path) else {
        return;
    };
    let cert_ok = fs::read_to_string(cert).is_ok_and(|s| s.contains("BEGIN CERTIFICATE"));
    let key_ok = fs::read_to_string(key).is_ok_and(|s| s.contains("PRIVATE KEY"));
    if cert_ok && key_ok {
        checks.push(DoctorCheck {
            name: "tls",
            status: "ok",
            detail: format!("PEM readable (cert={cert}, key={key})"),
        });
    } else {
        *healthy = false;
        checks.push(DoctorCheck {
            name: "tls",
            status: "fail",
            detail: format!("unreadable or invalid PEM (cert_ok={cert_ok}, key_ok={key_ok})"),
        });
    }
}

fn is_public_or_wildcard_peer_bind(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.starts_with("0.0.0.0:") || trimmed.starts_with("[::]:") {
        return true;
    }
    trimmed
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|sa| !haldir_core::is_private_or_mesh_peer_ip(sa.ip()))
}

fn check_peer_tls_files(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>, healthy: &mut bool) {
    let pems = [
        ("peer_tls_cert", cfg.http.peer_tls_cert_path.as_deref(), "BEGIN CERTIFICATE"),
        ("peer_tls_key", cfg.http.peer_tls_key_path.as_deref(), "PRIVATE KEY"),
        ("peer_tls_client_ca", cfg.http.peer_tls_client_ca_path.as_deref(), "BEGIN CERTIFICATE"),
        ("peer_ca_cert", cfg.enforce.peer_ca_cert_path.as_deref(), "BEGIN CERTIFICATE"),
        ("peer_client_cert", cfg.enforce.peer_client_cert_path.as_deref(), "BEGIN CERTIFICATE"),
        ("peer_client_key", cfg.enforce.peer_client_key_path.as_deref(), "PRIVATE KEY"),
    ];
    if pems.iter().all(|(_, p, _)| p.is_none()) && cfg.http.peer_ml_dsa_verify_keys.is_empty() { return; }
    let mut bad = Vec::new();
    for (lbl, path, needle) in pems {
        if let Some(p) = path && !fs::read_to_string(p).is_ok_and(|s| s.contains(needle)) {
            bad.push(format!("{lbl} unreadable/invalid (`{p}`)"));
        }
    }
    for pk in &cfg.http.peer_ml_dsa_verify_keys {
        if !fs::read(pk).is_ok_and(|b| b.len() == haldir_enforce::ML_DSA_65_PK_LEN) {
            bad.push(format!("peer_ml_dsa_verify_key unreadable/invalid (`{pk}`)"));
        }
    }
    if bad.is_empty() {
        let mode = match (cfg.http.peer_tls_client_ca_path.is_some(), !cfg.http.peer_ml_dsa_verify_keys.is_empty()) {
            (true, true) => "PQ-mTLS 1.3 + ML-DSA-65", (true, false) => "PQ-mTLS 1.3",
            (false, true) => "PQ-TLS 1.3 + ML-DSA-65", (false, false) => "PQ-TLS 1.3",
        };
        checks.push(DoctorCheck { name: "peer_tls", status: "ok", detail: format!("{mode} credentials readable") });
    } else { *healthy = false; checks.push(DoctorCheck { name: "peer_tls", status: "fail", detail: bad.join("; ") }); }
}

async fn check_live_daemon(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>) {
    let base = format!("http://{}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let health_url = format!("{base}/healthz");
    let metrics_url = format!("{base}/metrics");
    match http_get(&health_url, "application/json", &[], PROBE_TIMEOUT).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let mut detail = format!("reachable ({health_url})");
            if let Ok(m_resp) = http_get(&metrics_url, "text/plain", &[], PROBE_TIMEOUT).await
                && (200..300).contains(&m_resp.status)
            {
                let snap = parse_prometheus_metrics(&m_resp.body);
                let ll = snap.landlock_enforced.is_some_and(|v| v > 0.0);
                let _ = write!(
                    detail,
                    " landlock={} dead_letters={} xdp_drops={}",
                    ll,
                    snap.outbox_dead_letter_metric,
                    snap.xdp_drop_v4.saturating_add(snap.xdp_drop_v6)
                );
            }
            checks.push(DoctorCheck { name: "daemon", status: "ok", detail });
        }
        _ => {
            checks.push(DoctorCheck {
                name: "daemon",
                status: "warn",
                detail: format!("live daemon not reachable at {health_url}"),
            });
        }
    }
}

/// Returns `true` when `/sys/kernel/security/lsm` lists `landlock` as an active LSM.
pub fn kernel_lsm_supports_landlock(lsm_list: &str) -> bool {
    lsm_list.split(',').any(|entry| entry.trim() == "landlock")
}

/// Formats the Linux kernel diagnostic line from `/proc/mounts` BPF status and LSM support.
pub fn format_linux_kernel_detail(bpf_mounted: bool, landlock_supported: Option<bool>) -> String {
    match (bpf_mounted, landlock_supported) {
        (true, Some(true)) => "Linux (/sys/fs/bpf mounted; XDP & Landlock supported)".to_owned(),
        (true, Some(false)) => {
            "Linux (/sys/fs/bpf mounted; XDP supported; Landlock unavailable on this kernel)".to_owned()
        }
        (true, None) => "Linux (/sys/fs/bpf mounted; XDP supported; Landlock status unreadable)".to_owned(),
        (false, Some(true)) => {
            "Linux (/sys/fs/bpf not mounted; XDP map pinning unavailable; Landlock supported)".to_owned()
        }
        (false, Some(false)) => {
            "Linux (/sys/fs/bpf not mounted; XDP map pinning & Landlock unavailable)".to_owned()
        }
        (false, None) => "Linux (/sys/fs/bpf not mounted; XDP map pinning unavailable)".to_owned(),
    }
}

fn check_kernel_platform(checks: &mut Vec<DoctorCheck>) {
    #[cfg(target_os = "linux")]
    {
        let bpf_mounted = fs::read_to_string("/proc/mounts").is_ok_and(|m| m.contains(" /sys/fs/bpf "));
        let landlock_supported = fs::read_to_string("/sys/kernel/security/lsm")
            .ok()
            .map(|raw| kernel_lsm_supports_landlock(&raw));
        let detail = format_linux_kernel_detail(bpf_mounted, landlock_supported);
        checks.push(DoctorCheck { name: "kernel", status: "ok", detail });
    }
    #[cfg(not(target_os = "linux"))]
    {
        checks.push(DoctorCheck {
            name: "kernel",
            status: "ok",
            detail: format!("{} {} (userspace mode; Linux required for XDP & Landlock)", std::env::consts::OS, std::env::consts::ARCH),
        });
    }
}
