use std::path::PathBuf;

use crate::cli::PeerAction;
use crate::error::CliError;
use crate::peer_apply::{PeerApplyOptions, run_peer_apply};
use crate::peer_bundle::{PeerPackOptions, run_peer_pack};
use crate::peer_pki::{
    PeerInitTlsOptions, PeerIssueCertOptions, parse_node_spec, run_peer_init_tls,
    run_peer_issue_cert,
};
use crate::peer_revoke::{PeerRevokeOptions, run_peer_revoke};
use crate::peer_status_cmd::{format_peer_status_table, run_peer_status};

/// Dispatches `haldir peer <init-tls|issue-cert|pack|apply|status|revoke>` subcommands.
pub async fn dispatch_peer_action(action: PeerAction) -> Result<(), CliError> {
    match action {
        PeerAction::InitTls { out_dir, nodes, days, with_secret, force, json } => {
            let mut specs = Vec::with_capacity(nodes.len());
            for raw in &nodes {
                specs.push(parse_node_spec(raw)?);
            }
            let out = run_peer_init_tls(&PeerInitTlsOptions {
                out_dir, nodes: specs, days, generate_secret: with_secret, force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("initialized Haldir PQ-TLS/mTLS Mesh CA: {}", out.ca_cert_path);
                for n in &out.nodes {
                    println!("  node {}: {} (SANs: {})", n.name, n.cert_path, n.sans.join(", "));
                }
                if let Some(sec) = &out.peer_secret_path {
                    println!("  shared HMAC key (0600): {sec}");
                }
            }
            Ok(())
        }
        PeerAction::IssueCert { ca_cert, ca_key, name, sans, out_dir, days, force, json } => {
            let out = run_peer_issue_cert(&PeerIssueCertOptions {
                ca_cert_path: ca_cert, ca_key_path: ca_key, name, sans, out_dir, days, force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("issued peer cert {}: {} (SANs: {})", out.name, out.cert_path, out.sans.join(", "));
            }
            Ok(())
        }
        PeerAction::Pack {
            pki_dir, node, listen_addr, peer_urls, peer_allowed_cidrs, peer_ml_dsa_pks,
            output, token, force, json,
        } => {
            let out = run_peer_pack(&PeerPackOptions {
                pki_dir,
                node_name: node,
                listen_addr,
                peer_urls,
                peer_allowed_cidrs,
                peer_ml_dsa_pks,
                output,
                as_token: token,
                force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if let Some(path) = &out.output_path {
                println!(
                    "packed PQ-mTLS enrollment bundle for `{}` -> {path} (peers={}, ml_dsa_keys={}, ca_key=EXCLUDED)",
                    out.node_name, out.peer_urls.len(), out.peer_ml_dsa_count
                );
                println!("  apply on target node: haldir peer apply --bundle {path} --config /etc/haldir/haldir.toml");
            } else if let Some(tok) = &out.token {
                println!("{tok}");
            }
            Ok(())
        }
        PeerAction::Apply {
            bundle, token, config, pki_dir, nft_out, systemd_dropin, install_systemd_dropin, json,
        } => {
            let systemd_dropin_out = systemd_dropin.or_else(|| {
                install_systemd_dropin
                    .then(|| PathBuf::from("/etc/systemd/system/haldir.service.d/30-peer.conf"))
            });
            let out = run_peer_apply(&PeerApplyOptions {
                bundle_path: bundle,
                token,
                config_path: config,
                pki_dir,
                nft_out,
                systemd_dropin_out,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "applied PQ-mTLS + ML-DSA-65 mesh config for `{}` -> {} (peers={}, ml_dsa_keys={})",
                    out.node_name, out.config_path, out.peer_urls_count, out.peer_ml_dsa_keys_count
                );
                if let Some(nft) = &out.nft_path {
                    println!("  stealth nftables written: {nft} (apply with: nft -f {nft})");
                }
                if let Some(dropin) = &out.systemd_dropin_path {
                    println!("  systemd drop-in written: {dropin} (reload: systemctl daemon-reload && haldir reload)");
                }
            }
            Ok(())
        }
        PeerAction::Status { config, json } => {
            let out = run_peer_status(config.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print!("{}", format_peer_status_table(&out));
            }
            if !out.healthy {
                return Err(CliError::Config(
                    "one or more mesh peers are unreachable or have certificates expiring soon"
                        .to_owned(),
                ));
            }
            Ok(())
        }
        PeerAction::Revoke {
            cert, serial, node_id, remove_cidrs, remove_urls, config, json,
        } => {
            let out = run_peer_revoke(&PeerRevokeOptions {
                config_path: config,
                cert_path: cert,
                serial,
                node_id,
                remove_cidrs,
                remove_urls,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "updated `{}`: revoked_serials=+{} (total={}), revoked_node_ids=+{} (total={}), removed_cidrs={}, removed_urls={}",
                    out.config_path, out.added_serials.len(), out.total_revoked_serials,
                    out.added_node_ids.len(), out.total_revoked_node_ids,
                    out.removed_cidrs, out.removed_urls
                );
                if out.allowlist_closed {
                    println!("  no peer network is left: peer_allowed_cidrs now admits this host (loopback) only");
                }
                println!("  activate with zero downtime: haldir reload --config {}", out.config_path);
            }
            Ok(())
        }
    }
}
