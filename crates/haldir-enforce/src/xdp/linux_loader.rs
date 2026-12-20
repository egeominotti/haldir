use std::fs;
use std::path::Path;

use aya::programs::{Xdp, XdpFlags};
use aya::{Ebpf, EbpfLoader};
use tracing::info;

use crate::EnforceError;

const XDP_PROGRAM_NAME: &str = "haldir_xdp";
const PINNED_MAPS: [&str; 4] = [
    "ALLOWLIST_V4",
    "ALLOWLIST_V6",
    "BLOCKLIST_V4",
    "BLOCKLIST_V6",
];

/// Loads a compiled `haldir-ebpf` BTF ELF object, pins all 4 kernel maps under `pin_path`,
/// and attaches `haldir_xdp` to `interface` (preferring native `DRV_MODE` with automatic
/// fallback to generic `SKB_MODE` for virtualized NICs).
pub(super) fn load_and_attach_xdp(
    pin_path: &Path,
    program_path: &Path,
    interface: &str,
) -> Result<(Ebpf, &'static str), EnforceError> {
    fs::create_dir_all(pin_path).map_err(|err| {
        EnforceError::Ebpf(format!(
            "failed to create BPF pin directory {}: {err}",
            pin_path.display()
        ))
    })?;

    let mut loader = EbpfLoader::new();
    let pin_targets: Vec<std::path::PathBuf> =
        PINNED_MAPS.iter().map(|name| pin_path.join(name)).collect();
    for (name, target) in PINNED_MAPS.iter().zip(&pin_targets) {
        loader.map_pin_path(name, target.as_path());
    }

    let mut ebpf = loader.load_file(program_path).map_err(|err| {
        EnforceError::Ebpf(format!(
            "failed to load XDP ELF {}: {err}",
            program_path.display()
        ))
    })?;

    let prog_ref = ebpf.program_mut(XDP_PROGRAM_NAME).ok_or_else(|| {
        EnforceError::Ebpf(format!(
            "XDP program `{XDP_PROGRAM_NAME}` not found in {}",
            program_path.display()
        ))
    })?;
    let xdp: &mut Xdp = prog_ref.try_into().map_err(|err| {
        EnforceError::Ebpf(format!("program `{XDP_PROGRAM_NAME}` is not XDP: {err}"))
    })?;
    xdp.load().map_err(|err| {
        EnforceError::Ebpf(format!("kernel rejected XDP program `{XDP_PROGRAM_NAME}`: {err}"))
    })?;

    let mode = match xdp.attach(interface, XdpFlags::DRV_MODE) {
        Ok(_link_id) => "drv",
        Err(drv_err) => {
            xdp.attach(interface, XdpFlags::SKB_MODE).map_err(|skb_err| {
                EnforceError::Ebpf(format!(
                    "failed to attach XDP on `{interface}` (DRV_MODE: {drv_err}; SKB_MODE: {skb_err})"
                ))
            })?;
            "skb"
        }
    };

    info!(
        interface,
        mode,
        program = %program_path.display(),
        pin_path = %pin_path.display(),
        "loaded and attached haldir_xdp kernel program"
    );
    Ok((ebpf, mode))
}
