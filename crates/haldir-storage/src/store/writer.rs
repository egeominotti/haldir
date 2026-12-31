use std::sync::mpsc;

use rusqlite::Connection;

use super::no_room::{Hindered, try_again};
use super::ops_actors::{
    OverlaySpace, op_get_actor, op_load_vfs_overlay, op_upsert_actor, op_upsert_session,
};
use super::ops_audit::op_list_audit_events;
use super::ops_canaries::{
    op_count_rows, op_load_active_canaries, op_load_all_canaries, op_revoke_canary, op_save_canary,
};
use super::ops_clock::op_correct_future_dates;
use super::ops_counters::{op_load_runtime_counters, op_save_runtime_counters};
use super::ops_history::{op_count_ended_bans, op_load_bans_of, op_load_events, op_load_events_of, op_load_takers};
use super::ops_offenses::op_load_offenses;
use super::ops_ops::{
    op_list_active_enforcements, op_list_dead_letter_outbox, op_record_llm_call,
    op_requeue_dead_letter_outbox, op_requeue_unexpired_dead_letters,
};
use super::ops_outbox::{
    op_ack_outbox, op_claim_pending_outbox, op_claim_untried, op_list_active_delivered_enforcements,
    op_nack_outbox,
};
use super::ops_peer::op_record_peer_sync_durable;
use super::ops_prune::{op_prune_excess_events, op_prune_expired};
use super::ops_releases::{
    op_confirm_command, op_due_releases, op_list_own_bans, op_releases_of, op_settle_releases,
};
use super::ops_trips::{MAX_TRIP_BATCH, op_record_trips};
use super::ops_unban::{op_load_unbans, op_unban};
use super::{StorageError, StoreMsg};

pub(super) fn writer_loop(
    conn: Connection,
    rx: mpsc::Receiver<StoreMsg>,
    mut hindered: Option<Hindered>,
) {
    let mut active = Some(conn);
    // The message that ended a batch of trips, handled next so the queue order is kept.
    let mut deferred = None;
    let mut overlays = OverlaySpace::default();
    while let Some(msg) = deferred.take().or_else(|| rx.recv().ok()) {
        if let StoreMsg::Shutdown { reply } = msg {
            let checkpoint = active.take().map_or(Ok(()), |conn| {
                let res = conn
                    .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                    .map_err(StorageError::from);
                drop(conn);
                res
            });
            reply.send(checkpoint);
            return;
        }
        try_again(&mut active, &mut hindered);
        let Some(conn) = active.as_mut() else {
            let err = hindered
                .as_ref()
                .map_or(StorageError::StoreClosed, Hindered::unavailable_error);
            msg.fail(err);
            continue;
        };
        match msg {
            StoreMsg::UpsertActor { actor, reply } => reply.send(op_upsert_actor(conn, &actor)),
            StoreMsg::GetActor { key, reply } => reply.send(op_get_actor(conn, &key)),
            StoreMsg::UpsertSession { session, reply } => {
                reply.send(op_upsert_session(conn, &session))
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
                op_record_trips(conn, batch);
            }
            StoreMsg::RecordPeerSyncDurable { cmd, audit, reply } => {
                reply.send(op_record_peer_sync_durable(conn, &cmd, &audit))
            }
            StoreMsg::LoadOffenses { limit, reply } => reply.send(op_load_offenses(conn, limit)),
            StoreMsg::ClaimPendingOutbox {
                now_ms,
                limit,
                reply,
            } => reply.send(op_claim_pending_outbox(conn, now_ms, limit)),
            StoreMsg::ClaimUntried { after, now_ms, limit, reply } => {
                reply.send(op_claim_untried(conn, after, now_ms, limit))
            }
            StoreMsg::ListActiveDeliveredEnforcements { now_ms, reply } => {
                reply.send(op_list_active_delivered_enforcements(conn, now_ms))
            }
            StoreMsg::ListActiveEnforcements {
                now_ms,
                limit,
                keep,
                reply,
            } => reply.send(op_list_active_enforcements(conn, now_ms, limit, keep)),
            StoreMsg::Unban { target, unbanned_at_ms, reply } => {
                reply.send(op_unban(conn, target, unbanned_at_ms))
            }
            StoreMsg::LoadUnbans { limit, reply } => reply.send(op_load_unbans(conn, limit)),
            StoreMsg::ConfirmCommand { id, created_at_ms, release, reply } => {
                reply.send(op_confirm_command(conn, id, created_at_ms, release))
            }
            StoreMsg::DueReleases { driver, now_ms, limit, reply } => {
                reply.send(op_due_releases(conn, driver, now_ms, limit))
            }
            StoreMsg::ReleasesOf { target, reply } => reply.send(op_releases_of(conn, target)),
            StoreMsg::SettleReleases { results, reply } => {
                reply.send(op_settle_releases(conn, &results))
            }
            StoreMsg::CorrectFutureDates { now_ms, latest_ms, latest_retry_ms, reply } => {
                reply.send(op_correct_future_dates(conn, now_ms, latest_ms, latest_retry_ms))
            }
            StoreMsg::ListOwnBans { now_ms, reply } => reply.send(op_list_own_bans(conn, now_ms)),
            StoreMsg::RecordLlmCall {
                timestamp_ms,
                surface,
                tier,
                tokens,
                reply,
            } => reply.send(op_record_llm_call(conn, timestamp_ms, &surface, &tier, tokens)),
            StoreMsg::LoadRuntimeCounters { reply } => {
                reply.send(op_load_runtime_counters(conn))
            }
            StoreMsg::SaveRuntimeCounters {
                entries,
                updated_at_ms,
                reply,
            } => reply.send(op_save_runtime_counters(conn, &entries, updated_at_ms)),
            StoreMsg::ListDeadLetterOutbox { limit, reply } => {
                reply.send(op_list_dead_letter_outbox(conn, limit))
            }
            StoreMsg::RequeueDeadLetterOutbox { now_ms, reply } => {
                reply.send(op_requeue_dead_letter_outbox(conn, now_ms))
            }
            StoreMsg::RequeueUnexpiredDeadLetters { now_ms, reply } => {
                reply.send(op_requeue_unexpired_dead_letters(conn, now_ms))
            }
            StoreMsg::AckOutbox { id, created_at_ms, reply } => {
                reply.send(op_ack_outbox(conn, id, created_at_ms))
            }
            StoreMsg::NackOutbox {
                id,
                created_at_ms,
                next_attempt_ms,
                max_attempts,
                err,
                accepted_by,
                counts,
                reply,
            } => reply.send(op_nack_outbox(
                conn, id, created_at_ms, next_attempt_ms, max_attempts, &err, &accepted_by, counts,
            )),
            StoreMsg::SaveVfsOverlay {
                session_id,
                deltas,
                reply,
            } => reply.send(overlays.save(conn, &session_id, &deltas)),
            StoreMsg::LoadVfsOverlay { session_id, reply } => {
                reply.send(op_load_vfs_overlay(conn, &session_id))
            }
            StoreMsg::SaveCanary { canary, reply } => reply.send(op_save_canary(conn, &canary)),
            StoreMsg::LoadActiveCanaries { reply } => reply.send(op_load_active_canaries(conn)),
            StoreMsg::LoadAllCanaries { stand_ins, reply } => {
                reply.send(op_load_all_canaries(conn, stand_ins))
            }
            StoreMsg::RevokeCanary { id, reply } => reply.send(op_revoke_canary(conn, id)),
            StoreMsg::PruneExpired { cutoff_ms, step, reply } => {
                overlays.forget();
                reply.send(op_prune_expired(conn, cutoff_ms, step))
            }
            StoreMsg::PruneExcessEvents { max_rows, reply } => {
                reply.send(op_prune_excess_events(conn, max_rows))
            }
            StoreMsg::ListAuditEvents { limit, reply } => {
                reply.send(op_list_audit_events(conn, limit))
            }
            StoreMsg::LoadEvents { after, since_ms, limit, reply } => {
                reply.send(op_load_events(conn, after, since_ms, limit))
            }
            StoreMsg::LoadEventsOf { whose, limit, reply } => {
                reply.send(op_load_events_of(conn, whose, limit))
            }
            StoreMsg::LoadBansOf { targets, limit, reply } => {
                reply.send(op_load_bans_of(conn, &targets, limit))
            }
            StoreMsg::LoadTakers { keys, reply } => reply.send(op_load_takers(conn, &keys)),
            StoreMsg::CountEndedBans { from_ms, to_ms, reply } => {
                reply.send(op_count_ended_bans(conn, from_ms, to_ms))
            }
            StoreMsg::CountRows { reply } => reply.send(op_count_rows(conn)),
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
                reply.send(Ok(()));
                return;
            }
        }
    }

    if let Some(conn) = active {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
}
