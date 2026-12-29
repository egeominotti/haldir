//! Lifting a ban on every peer.

use futures_util::future::join_all;
use haldir_core::{PEER_SYNC_VERSION, PEER_UNBAN_PATH, PeerUnbanRequest, PeerUnbanTarget};
use ipnet::IpNet;
use serde::Deserialize;

use super::{PeerBaseEndpoint, PeerCallOutcome, PeerMeshClient, read_bounded_bytes};
use crate::{EnforceError, NotLifted};

const MAX_UNBAN_RESPONSE_BYTES: usize = 64 * 1024;

/// The part of a peer's answer that tells what still blocks the target there. Older versions leave
/// some of it out.
#[derive(Default, Deserialize)]
struct PeerUnbanned {
    #[serde(default)]
    not_lifted: Vec<NotLifted>,
    /// Wider bans, which this node may know nothing of.
    #[serde(default)]
    still_covered_by: Vec<IpNet>,
    /// Bans on addresses or smaller networks inside.
    #[serde(default)]
    bans_inside: usize,
}

impl PeerMeshClient {
    /// Fans out a signed `POST /_haldir/ingest/peer-unban` to every configured peer at once, and
    /// returns one outcome per peer in configuration order.
    pub async fn push_unban(
        &self,
        target: PeerUnbanTarget,
        timestamp_ms: u64,
    ) -> Vec<PeerCallOutcome> {
        let req_payload = PeerUnbanRequest {
            version: PEER_SYNC_VERSION,
            origin_node_id: self.origin_node_id.clone(),
            target,
            timestamp_ms,
        };
        let body = match serde_json::to_vec(&req_payload) {
            Ok(b) => b,
            Err(err) => {
                return self
                    .peers
                    .iter()
                    .map(|p| PeerCallOutcome {
                        peer_url: p.display_url.clone(),
                        ok: false,
                        detail: err.to_string(),
                    })
                    .collect();
            }
        };
        let body = body.as_slice();
        join_all(self.peers.iter().map(|peer| async move {
            let sent = self.unban_on(peer, body).await;
            let (ok, detail) = sent.unwrap_or_else(|err| (false, err.to_string()));
            PeerCallOutcome { peer_url: peer.display_url.clone(), ok, detail }
        }))
        .await
    }

    /// Returns whether nothing on `peer` blocks the target any more, and what it answered.
    async fn unban_on(&self, peer: &PeerBaseEndpoint, body: &[u8]) -> Result<(bool, String), EnforceError> {
        let resp = self.signed_request(peer, "POST", PEER_UNBAN_PATH, Some(body)).await?;
        let mut detail = format!("HTTP {}", resp.status().as_u16());
        // The peer has accepted the unban, also if the rest of its answer cannot be read.
        let answer = read_bounded_bytes(resp, MAX_UNBAN_RESPONSE_BYTES).await.unwrap_or_default();
        let unbanned: PeerUnbanned = serde_json::from_slice(&answer).unwrap_or_default();
        let ok = unbanned.not_lifted.is_empty() && unbanned.still_covered_by.is_empty();
        let mut add = |what: &str, names: Vec<String>, by: &str| {
            if !names.is_empty() { detail.push_str(&format!(", {what} {}", names.join(by))); }
        };
        add("still blocked by the ban of", unbanned.still_covered_by.iter().map(ToString::to_string).collect(), ", ");
        let not_lifted = unbanned.not_lifted.iter().map(|failed| format!("{}: {}", failed.driver, failed.reason));
        add("not lifted yet by", not_lifted.collect(), "; ");
        if unbanned.bans_inside > 0 {
            detail.push_str(&format!(", {} ban(s) inside it still apply", unbanned.bans_inside));
        }
        Ok((ok, detail))
    }
}
