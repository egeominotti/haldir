use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use haldir_core::HaldirConfig;
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::top::client::http_get;
use crate::top::discovery::normalize_connect_host;
use crate::top::parse_prometheus_metrics;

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

    let found_cfg = resolve_config_candidate(explicit_config);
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
                detail: "no haldir.toml found (checked ./haldir.toml and /etc/haldir/haldir.toml)".to_owned(),
            });
            None
        }
        (_, Some(path)) => match fs::read_to_string(path)
            .map_err(|err| err.to_string())
            .and_then(|txt| HaldirConfig::from_toml(&txt).map_err(|err| err.to_string()))
        {
            Ok(cfg) => {
                let detail = format!(
                    "valid ({}) mode={} shadow={} h2={} h3={} ws={} waf={} ssh={} decoys={} xdp_ifaces={}",
                    path.display(),
                    cfg.mode.as_str(),
                    cfg.shadow_mode,
                    cfg.http.enable_http2,
                    cfg.http.enable_http3,
                    cfg.http.enable_websocket,
                    cfg.waf.enabled,
                    cfg.ssh.enabled,
                    cfg.decoy_services.enabled,
                    cfg.enforce.resolved_ebpf_interfaces().len(),
                );
                checks.push(DoctorCheck { name: "config", status: "ok", detail });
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
        check_key_and_db_permissions(cfg_path, cfg, &mut checks);
        check_live_daemon(cfg, &mut checks).await;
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

pub(crate) fn resolve_config_candidate(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return path.is_file().then(|| path.to_path_buf());
    }
    for cand in [Path::new("haldir.toml"), Path::new("/etc/haldir/haldir.toml")] {
        if cand.is_file() {
            return Some(cand.to_path_buf());
        }
    }
    None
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

fn check_key_and_db_permissions(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    checks: &mut Vec<DoctorCheck>,
) {
    let db_path = resolve_sqlite_path_for_config(cfg_path, cfg);
    let data_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    let targets = [
        data_dir.join("haldir-node.key"),
        data_dir.join("haldir-mldsa65.sk"),
        data_dir.join("ssh_host_ed25519_key"),
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
        PathBuf::from(format!("{}-shm", db_path.display())),
    ];
    let (mut checked, mut warnings) = (0usize, Vec::new());
    for path in &targets {
        let Ok(meta) = fs::symlink_metadata(path) else { continue };
        checked += 1;
        if meta.file_type().is_symlink() {
            warnings.push(format!("{} is a symlink", path.display()));
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o177 != 0 {
                warnings.push(format!("{} has mode {:04o} (recommend 0600)", path.display(), mode));
            }
        }
    }
    if checked == 0 {
        checks.push(DoctorCheck {
            name: "files",
            status: "ok",
            detail: format!("no key/SQLite files present yet in {}", data_dir.display()),
        });
    } else if warnings.is_empty() {
        checks.push(DoctorCheck {
            name: "files",
            status: "ok",
            detail: format!("{checked} sensitive key/SQLite file(s) symlink-safe & mode-0600"),
        });
    } else {
        checks.push(DoctorCheck {
            name: "files",
            status: "warn",
            detail: warnings.join("; "),
        });
    }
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
