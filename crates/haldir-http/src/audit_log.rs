//! Flat NDJSON `security_audit` events for the HTTP surface.

use std::fmt::Write as _;

use haldir_core::{
    ActorKey, AuditRecord, CanaryKind, EnforcementAction, audit_safe_path, canonical_ip,
};
use haldir_storage::SavedRequest;

use crate::state::RequestContext;

/// Request behind an audit event. Borrows the raw path; it is cleaned only when an event is written.
#[derive(Clone, Copy)]
pub(crate) struct AuditRequest<'a> { method: Option<&'static str>, raw_path: &'a str }

impl<'a> AuditRequest<'a> {
    pub(crate) fn new(ctx: &RequestContext, raw_path: &'a str) -> Self {
        Self::with_method(ctx.method, raw_path)
    }

    pub(crate) const fn with_method(method: &'static str, raw_path: &'a str) -> Self {
        Self { method: Some(method), raw_path }
    }

    /// Request of which the method is not known, such as one that another system reported.
    pub(crate) const fn reported(uri: &'a str) -> Self { Self { method: None, raw_path: uri } }

    /// What is saved with the event: the method and the path as the log shows them.
    pub(crate) fn to_save(self) -> SavedRequest {
        SavedRequest { method: self.method.map(str::to_owned), path: audit_safe_path(self.raw_path) }
    }
}

/// Maps an untrusted method to a fixed name, so that it can be kept and logged without a copy.
pub(crate) fn audit_method(raw: &str) -> &'static str {
    const KNOWN: [&str; 16] = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "PROPFIND",
        "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
    ];
    KNOWN.into_iter().find(|known| raw.eq_ignore_ascii_case(known)).unwrap_or("OTHER")
}

/// Logs an audit event that no single HTTP request stands for.
pub(crate) fn emit_audit_log(audit: &AuditRecord) { emit_request_audit_log(audit, None); }

pub(crate) fn emit_request_audit_log(audit: &AuditRecord, request: Option<AuditRequest<'_>>) {
    let (actor_type, client_ip, session_fp, workload) = match &audit.actor {
        ActorKey::Ip(ip) => ("ip", Some(canonical_ip(*ip)), None, None),
        ActorKey::Session { ip, fingerprint } => (
            "session",
            Some(canonical_ip(*ip)),
            Some(encode_hex_lower(fingerprint)),
            None,
        ),
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => (
            "workload",
            pod_ip.map(canonical_ip),
            None,
            Some(format!("{cluster}/{namespace}/{pod}")),
        ),
    };
    let cred_prefix = match audit.action.as_ref() {
        Some(EnforcementAction::RevokeCredential { token_hash, .. }) => {
            Some(encode_hex_lower(&token_hash[..8]))
        }
        _ => None,
    };
    let canary_id_hex = audit.canary_id.map(|id| encode_hex_lower(&id.0));
    let canary_kind = audit.canary_kind.map(CanaryKind::as_str);
    let action_kind = audit.action.as_ref().map(EnforcementAction::action_kind);
    let path = request.map(|r| audit_safe_path(r.raw_path));

    tracing::warn!(
        target: "haldir::audit",
        event_kind = "security_audit",
        actor_type,
        client_ip = client_ip.map(tracing::field::display),
        session_fp = session_fp.as_deref(),
        credential_hash_prefix = cred_prefix.as_deref(),
        workload = workload.as_deref(),
        method = request.and_then(|r| r.method),
        path = path.as_deref(),
        actor_class = audit.actor_class.as_str(),
        containment = audit.containment.as_str(),
        offense_count = audit.offense_count,
        canary_kind,
        canary_id = canary_id_hex.as_deref(),
        action_kind,
        decision = %audit.decision,
        reason = %audit.reason,
        shadow_mode = audit.shadow_mode,
        "haldir security audit event"
    );
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes { let _ = write!(&mut out, "{byte:02x}"); }
    out
}

#[cfg(test)]
mod tests {
    use super::audit_method;

    #[test]
    fn methods_map_to_a_fixed_set() {
        assert_eq!(audit_method("post"), "POST");
        assert_eq!(audit_method("PROPFIND"), "PROPFIND");
        assert_eq!(audit_method("GET\n{\"forged\":1}"), "OTHER");
        assert_eq!(audit_method(""), "OTHER");
    }
}
