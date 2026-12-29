//! `haldir doctor` check of the kernel.

#[cfg(target_os = "linux")]
use std::fs;

use crate::doctor_cmd::DoctorCheck;

/// Returns `true` when `/sys/kernel/security/lsm` lists `landlock` as an active LSM.
pub fn kernel_lsm_supports_landlock(lsm_list: &str) -> bool {
    lsm_list.split(',').any(|entry| entry.trim() == "landlock")
}

/// The major and minor version in `/proc/sys/kernel/osrelease`.
pub(crate) fn kernel_version(osrelease: &str) -> Option<(u32, u32)> {
    let mut parts = osrelease.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((major, minor))
}

/// Whether the XDP program was tried on kernels as old as this one: 5.10 takes it, 4.19 does not.
/// An unknown version gets the benefit of the doubt.
pub fn kernel_runs_xdp(osrelease: &str) -> bool {
    kernel_version(osrelease).is_none_or(|version| version >= (5, 10))
}

/// Formats the Linux kernel diagnostic line from `/proc/mounts` BPF status, LSM support and the version.
pub fn format_linux_kernel_detail(bpf_mounted: bool, landlock_supported: Option<bool>, runs_xdp: bool) -> String {
    let landlock = match landlock_supported {
        Some(true) => "supported",
        Some(false) => "unavailable on this kernel",
        None => "status unreadable",
    };
    let bpf = if bpf_mounted { "mounted" } else { "not mounted" };
    match (runs_xdp, bpf_mounted, landlock_supported) {
        (false, ..) => format!("Linux (/sys/fs/bpf {bpf}; XDP is made for Linux 5.10 and later, older kernels refuse it; Landlock {landlock})"),
        (true, true, Some(true)) => "Linux (/sys/fs/bpf mounted; XDP & Landlock supported)".to_owned(),
        (true, true, _) => format!("Linux (/sys/fs/bpf mounted; XDP supported; Landlock {landlock})"),
        (true, false, _) => format!("Linux (/sys/fs/bpf not mounted; XDP map pinning unavailable; Landlock {landlock})"),
    }
}

pub(crate) fn check_kernel_platform(xdp_wanted: bool, checks: &mut Vec<DoctorCheck>) {
    #[cfg(target_os = "linux")]
    {
        let bpf_mounted = fs::read_to_string("/proc/mounts").is_ok_and(|m| m.contains(" /sys/fs/bpf "));
        let landlock_supported = fs::read_to_string("/sys/kernel/security/lsm")
            .ok()
            .map(|raw| kernel_lsm_supports_landlock(&raw));
        let runs_xdp = fs::read_to_string("/proc/sys/kernel/osrelease").map_or(true, |rel| kernel_runs_xdp(&rel));
        let detail = format_linux_kernel_detail(bpf_mounted, landlock_supported, runs_xdp);
        let status = if xdp_wanted && !runs_xdp { "warn" } else { "ok" };
        checks.push(DoctorCheck { name: "kernel", status, detail });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = xdp_wanted;
        checks.push(DoctorCheck {
            name: "kernel",
            status: "ok",
            detail: format!("{} {} (userspace mode; Linux required for XDP & Landlock)", std::env::consts::OS, std::env::consts::ARCH),
        });
    }
}
