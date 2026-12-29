use std::ffi::CString;
use std::fs;
use std::path::Path;

use aya::programs::{Xdp, XdpMode};
use aya::{Ebpf, EbpfLoader};
use tracing::info;

use crate::EnforceError;

const XDP_PROGRAM_NAME: &str = "haldir_xdp";

/// Loads a compiled `haldir-ebpf` BTF ELF object, pins all kernel maps under `pin_path`,
/// and attaches `haldir_xdp` to EVERY interface in `interfaces` (preferring native
/// `XdpMode::Driver` with automatic fallback to generic `XdpMode::Skb` per NIC).
pub(super) fn load_and_attach_xdp_many(
    pin_path: &Path,
    program_path: &Path,
    interfaces: &[String],
) -> Result<(Ebpf, Vec<(String, &'static str)>), EnforceError> {
    if interfaces.is_empty() {
        return Err(EnforceError::Ebpf(
            "at least one network interface is required to attach haldir_xdp".to_owned(),
        ));
    }
    let mut iface_cstrs = Vec::with_capacity(interfaces.len());
    for iface in interfaces {
        let cstr = CString::new(iface.as_str()).map_err(|_| {
            EnforceError::Ebpf(format!(
                "invalid network interface name containing NUL byte: `{iface}`"
            ))
        })?;
        iface_cstrs.push((iface.as_str(), cstr));
    }
    fs::create_dir_all(pin_path).map_err(|err| {
        EnforceError::Ebpf(format!(
            "failed to create BPF pin directory {}: {err}",
            pin_path.display()
        ))
    })?;

    let mut ebpf = EbpfLoader::new()
        .default_map_pin_directory(pin_path)
        .load_file(program_path)
        .map_err(|err| {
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
        EnforceError::Ebpf(format!("kernel rejected XDP program `{XDP_PROGRAM_NAME}`, which is made for Linux 5.10 and later: {err}"))
    })?;

    let mut attached = Vec::with_capacity(iface_cstrs.len());
    for (iface, iface_cstr) in iface_cstrs {
        let mode = match xdp.attach(iface_cstr.as_c_str(), XdpMode::Driver) {
            Ok(_link_id) => "drv",
            Err(drv_err) => {
                xdp.attach(iface_cstr.as_c_str(), XdpMode::Skb)
                    .map_err(|skb_err| {
                        EnforceError::Ebpf(format!(
                            "failed to attach XDP on `{iface}` (Driver: {drv_err}; Skb: {skb_err})"
                        ))
                    })?;
                "skb"
            }
        };
        info!(
            interface = iface,
            mode,
            program = %program_path.display(),
            pin_path = %pin_path.display(),
            "loaded and attached haldir_xdp kernel program"
        );
        attached.push((iface.to_owned(), mode));
    }
    Ok((ebpf, attached))
}
