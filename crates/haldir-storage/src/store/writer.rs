use std::sync::mpsc;

use rusqlite::Connection;

use super::ops_actors::{
    op_get_actor, op_load_vfs_overlay, op_save_vfs_overlay, op_upsert_actor, op_upsert_session,
};
use super::ops_canaries::{
    op_count_rows, op_list_audit_events, op_load_active_canaries, op_load_all_canaries,
    op_prune_expired, op_revoke_canary, op_save_canary,
};
use super::ops_counters::{op_load_runtime_counters, op_save_runtime_counters};
use super::ops_offenses::op_load_offenses;
use super::ops_ops::{
    op_list_active_enforcements, op_list_dead_letter_outbox, op_record_llm_call,
    op_requeue_dead_letter_outbox, op_requeue_unexpired_dead_letters, op_unban_cidr, op_unban_ip,
};
use super::ops_outbox::{
    op_ack_outbox, op_claim_pending_outbox, op_list_active_delivered_enforcements,
    op_nack_outbox,
};
use super::ops_peer::op_record_peer_sync_durable;
use super::ops_prune::op_prune_excess_events;
use super::ops_trips::{MAX_TRIP_BATCH, op_record_trips};
use super::{StorageError, StoreMsg};

pub(super) fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<StoreMsg>) {
    // The message that ended a batch of trips, handled next so the queue order is kept.
    let mut deferred = None;
    while let Some(msg) = deferred.take().or_else(|| rx.recv().ok()) {
        match msg {
            StoreMsg::UpsertActor { actor, reply } => reply.send(op_upsert_actor(&conn, &actor)),
            StoreMsg::GetActor { key, reply } => reply.send(op_get_actor(&conn, &key)),
            StoreMsg::UpsertSession { session, reply } => {
                reply.send(op_upsert_session(&conn, &session))
            }
            StoreMsg::RecordTripAtomic(first) => {
                let mut batch = vec![first];
                while batch.len() < MAX_TRIP_BATCH
                    && let Ok(msg) = rx.try_recv()
                {
                    match msg {
                        StoreMsg::RecordTripAtomic(trip) => batch.push(trip),
                        other => {
                            deferred = Some(other);
                            break;
                        }
                    }
                }
                op_record_trips(&mut conn, batch);
            }
            StoreMsg::RecordPeerSyncDurable { cmd, audit, reply } => {
                reply.send(op_record_peer_sync_durable(&mut conn, &cmd, &audit))
            }
            StoreMsg::LoadOffenses { limit, reply } => reply.send(op_load_offenses(&conn, limit)),
            StoreMsg::ClaimPendingOutbox {
                now_ms,
                limit,
                reply,
            } => reply.send(op_claim_pending_outbox(&conn, now_ms, limit)),
            StoreMsg::ListActiveDeliveredEnforcements { now_ms, reply } => {
                reply.send(op_list_active_delivered_enforcements(&conn, now_ms))
            }
            StoreMsg::ListActiveEnforcements {
                now_ms,
                limit,
                reply,
            } => reply.send(op_list_active_enforcements(&conn, now_ms, limit)),
            StoreMsg::UnbanIp { ip, reply } => reply.send(op_unban_ip(&mut conn, ip)),
            StoreMsg::UnbanCidr { cidr, reply } => reply.send(op_unban_cidr(&mut conn, cidr)),
            StoreMsg::RecordLlmCall {
                timestamp_ms,
                surface,
                tier,
                tokens,
                reply,
            } => reply.send(op_record_llm_call(&conn, timestamp_ms, &surface, &tier, tokens)),
            StoreMsg::LoadRuntimeCounters { reply } => {
                reply.send(op_load_runtime_counters(&conn))
            }
            StoreMsg::SaveRuntimeCounters {
                entries,
                updated_at_ms,
                reply,
            } => reply.send(op_save_runtime_counters(&mut conn, &entries, updated_at_ms)),
            StoreMsg::ListDeadLetterOutbox { limit, reply } => {
                reply.send(op_list_dead_letter_outbox(&conn, limit))
            }
            StoreMsg::RequeueDeadLetterOutbox { now_ms, reply } => {
                reply.send(op_requeue_dead_letter_outbox(&conn, now_ms))
            }
            StoreMsg::RequeueUnexpiredDeadLetters { now_ms, reply } => {
                reply.send(op_requeue_unexpired_dead_letters(&conn, now_ms))
            }
            StoreMsg::AckOutbox { id, reply } => reply.send(op_ack_outbox(&conn, id)),
            StoreMsg::NackOutbox {
                id,
                next_attempt_ms,
                max_attempts,
                err,
                reply,
            } => reply.send(op_nack_outbox(&conn, id, next_attempt_ms, max_attempts, &err)),
            StoreMsg::SaveVfsOverlay {
                session_id,
                deltas,
                reply,
            } => reply.send(op_save_vfs_overlay(&conn, &session_id, &deltas)),
            StoreMsg::LoadVfsOverlay { session_id, reply } => {
                reply.send(op_load_vfs_overlay(&conn, &session_id))
            }
            StoreMsg::SaveCanary { canary, reply } => reply.send(op_save_canary(&conn, &canary)),
            StoreMsg::LoadActiveCanaries { reply } => reply.send(op_load_active_canaries(&conn)),
            StoreMsg::LoadAllCanaries { reply } => reply.send(op_load_all_canaries(&conn)),
            StoreMsg::RevokeCanary { id, reply } => reply.send(op_revoke_canary(&conn, id)),
            StoreMsg::PruneExpired { cutoff_ms, reply } => {
                reply.send(op_prune_expired(&mut conn, cutoff_ms))
            }
            StoreMsg::PruneExcessEvents { max_rows, reply } => {
                reply.send(op_prune_excess_events(&mut conn, max_rows))
            }
            StoreMsg::ListAuditEvents { limit, reply } => {
                reply.send(op_list_audit_events(&conn, limit))
            }
            StoreMsg::CountRows { reply } => reply.send(op_count_rows(&conn)),
            StoreMsg::BusyTimeoutMs { reply } => {
                let res = conn
                    .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                    .map_err(StorageError::from)
                    .and_then(|v| {
                        u64::try_from(v).map_err(|_| StorageError::CorruptData {
                            table: "pragma",
                            column: "busy_timeout",
                            reason: format!("negative value {v}"),
                        })
                    });
                reply.send(res);
            }
            StoreMsg::Shutdown { reply } => {
                let checkpoint = conn
                    .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                    .map_err(StorageError::from);
                drop(conn);
                reply.send(checkpoint);
                return;
            }
        }
    }

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
}
