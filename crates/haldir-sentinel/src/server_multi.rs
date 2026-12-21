//! Multi-worker non-blocking Unix Domain Socket reactor with per-peer heartbeat barriers.

#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, mpsc};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, HEARTBEAT_FRAME_LEN,
    SentinelEventFrame, SentinelHeartbeatFrame,
};

#[cfg(unix)]
use crate::model::SentinelModel;
#[cfg(unix)]
use crate::server::{MAX_CONCURRENT_PEERS, SentinelServerConfig};
#[cfg(unix)]
use crate::server_io::{PeerSlot, PeerStep, ReadFrame, ServerError, check_peercred, wait_for_io};
#[cfg(unix)]
use crate::workers::{MAX_WORKERS, WorkerMsg, WorkerOut, WorkerPool, shard_for_actor};

#[cfg(unix)]
const MAX_BARRIERS_PER_PEER: usize = 8;
#[cfg(unix)]
const MAX_FRAMES_PER_PEER_TICK: usize = 64;

#[cfg(unix)]
enum PendingDispatch {
    None,
    Event(SentinelEventFrame),
    Barrier { barrier_id: u64, next_shard: usize },
}

#[cfg(unix)]
struct MultiPeer {
    slot: PeerSlot,
    pending: PendingDispatch,
}

#[cfg(unix)]
struct PendingBarrier {
    peer_id: u64,
    barrier_id: u64,
    ts_ms: u64,
    remaining: usize,
}

#[cfg(unix)]
fn drain_replies(
    pool: &mut WorkerPool,
    peers: &mut Vec<MultiPeer>,
    barriers: &mut Vec<PendingBarrier>,
    now: Instant,
) -> bool {
    pool.wake_signal.clear_and_drain(&mut pool.wake_rx);
    let mut progressed = false;
    while let Ok(msg) = pool.reply_rx.try_recv() {
        progressed = true;
        match msg {
            WorkerOut::Verdict { peer_id, bytes } => {
                if let Some(pos) = peers.iter().position(|p| p.slot.id == peer_id)
                    && !peers[pos].slot.queue_bytes(&bytes, now)
                {
                    peers.swap_remove(pos);
                    barriers.retain(|b| b.peer_id != peer_id);
                }
            }
            WorkerOut::BarrierAck { peer_id, barrier_id } => {
                if let Some(bpos) = barriers
                    .iter()
                    .position(|b| b.peer_id == peer_id && b.barrier_id == barrier_id)
                {
                    barriers[bpos].remaining = barriers[bpos].remaining.saturating_sub(1);
                    if barriers[bpos].remaining == 0 {
                        let done = barriers.swap_remove(bpos);
                        let encoded = SentinelHeartbeatFrame { ts_ms: done.ts_ms }.encode();
                        if let Some(pos) = peers.iter().position(|p| p.slot.id == peer_id)
                            && !peers[pos].slot.queue_bytes(&encoded, now)
                        {
                            peers.swap_remove(pos);
                            barriers.retain(|b| b.peer_id != peer_id);
                        }
                    }
                }
            }
        }
    }
    progressed
}

#[cfg(unix)]
fn flush_pending_dispatch(peer: &mut MultiPeer, pool: &WorkerPool) -> Result<bool, ()> {
    match peer.pending {
        PendingDispatch::None => Ok(true),
        PendingDispatch::Event(frame) => {
            let shard = shard_for_actor(&frame.actor_ip, pool.senders.len());
            match pool.senders[shard].try_send(WorkerMsg::Event { peer_id: peer.slot.id, frame }) {
                Ok(()) => {
                    peer.pending = PendingDispatch::None;
                    Ok(true)
                }
                Err(mpsc::TrySendError::Full(_)) => Ok(false),
                Err(mpsc::TrySendError::Disconnected(_)) => Err(()),
            }
        }
        PendingDispatch::Barrier { barrier_id, mut next_shard } => {
            while next_shard < pool.senders.len() {
                match pool.senders[next_shard].try_send(WorkerMsg::Barrier {
                    peer_id: peer.slot.id,
                    barrier_id,
                }) {
                    Ok(()) => next_shard += 1,
                    Err(mpsc::TrySendError::Full(_)) => {
                        peer.pending = PendingDispatch::Barrier { barrier_id, next_shard };
                        return Ok(false);
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => return Err(()),
                }
            }
            peer.pending = PendingDispatch::None;
            Ok(true)
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn step_multi_peer(
    peer: &mut MultiPeer,
    pool: &WorkerPool,
    barriers: &mut Vec<PendingBarrier>,
    next_barrier_id: &mut u64,
    io_timeout: Duration,
    idle_timeout: Duration,
    now: Instant,
) -> PeerStep {
    let mut progressed = false;
    if peer.slot.has_pending_out() {
        match peer.slot.flush_out(io_timeout, now) {
            PeerStep::Close => return PeerStep::Close,
            PeerStep::Keep(p) => progressed |= p,
        }
    }
    match flush_pending_dispatch(peer, pool) {
        Ok(true) => {}
        Ok(false) => return PeerStep::Keep(progressed),
        Err(()) => return PeerStep::Close,
    }
    let has_barrier = barriers.iter().any(|b| b.peer_id == peer.slot.id);
    if peer.slot.buffered_len() == 0
        && !peer.slot.has_pending_out()
        && !has_barrier
        && now.duration_since(peer.slot.last_active) >= idle_timeout
    {
        return PeerStep::Close;
    }
    if peer.slot.buffered_len() > 0
        && peer.slot.frame_started.is_some_and(|t| now.duration_since(t) >= io_timeout)
    {
        return PeerStep::Close;
    }

    for _ in 0..MAX_FRAMES_PER_PEER_TICK {
        match peer.slot.read_next_frame(now) {
            ReadFrame::Close => return PeerStep::Close,
            ReadFrame::Pending(p) => return PeerStep::Keep(progressed || p),
            ReadFrame::Complete(start, target) => {
                progressed = true;
                let frame_bytes = &peer.slot.buf[start..start + target];
                match frame_bytes[3] {
                    FRAME_KIND_EVENT if target == EVENT_FRAME_LEN => {
                        let Ok(ev) = SentinelEventFrame::decode(frame_bytes) else {
                            return PeerStep::Close;
                        };
                        peer.pending = PendingDispatch::Event(ev);
                    }
                    FRAME_KIND_HEARTBEAT if target == HEARTBEAT_FRAME_LEN => {
                        let Ok(hb) = SentinelHeartbeatFrame::decode(frame_bytes) else {
                            return PeerStep::Close;
                        };
                        if barriers.iter().filter(|b| b.peer_id == peer.slot.id).count() >= MAX_BARRIERS_PER_PEER {
                            return PeerStep::Close;
                        }
                        let barrier_id = *next_barrier_id;
                        *next_barrier_id = next_barrier_id.wrapping_add(1);
                        barriers.push(PendingBarrier {
                            peer_id: peer.slot.id,
                            barrier_id,
                            ts_ms: hb.ts_ms,
                            remaining: pool.senders.len(),
                        });
                        peer.pending = PendingDispatch::Barrier { barrier_id, next_shard: 0 };
                    }
                    _ => return PeerStep::Close,
                }
                match flush_pending_dispatch(peer, pool) {
                    Ok(true) => {}
                    Ok(false) => return PeerStep::Keep(true),
                    Err(()) => return PeerStep::Close,
                }
            }
        }
    }
    PeerStep::Keep(progressed)
}

#[cfg(unix)]
pub(crate) fn run_multi_worker_server(
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    listener: &UnixListener,
    model_id_prefix: [u8; 4],
    shutdown: Arc<AtomicBool>,
) -> Result<(), ServerError> {
    let workers = cfg.workers.clamp(2, MAX_WORKERS);
    let mut pool = WorkerPool::spawn(
        workers,
        Arc::new(model.clone()),
        Arc::from(cfg.secret.as_slice()),
        model_id_prefix,
    )?;
    let io_timeout = cfg.io_timeout.max(Duration::from_millis(1));
    let idle_timeout = cfg.idle_timeout.max(Duration::from_millis(1));
    let poll_wait = cfg.accept_poll_interval.max(Duration::from_millis(1)).min(io_timeout).min(idle_timeout);
    let mut peers: Vec<MultiPeer> = Vec::with_capacity(MAX_CONCURRENT_PEERS);
    let mut barriers: Vec<PendingBarrier> = Vec::new();
    let mut next_peer_id = 1u64;
    let mut next_barrier_id = 1u64;

    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut made_progress = drain_replies(&mut pool, &mut peers, &mut barriers, now);
        for _ in 0..MAX_CONCURRENT_PEERS {
            match listener.accept() {
                Ok((stream, _)) => {
                    if peers.len() >= MAX_CONCURRENT_PEERS
                        || stream.set_nonblocking(true).is_err()
                        || !check_peercred(&stream, cfg.allow_uid, cfg.allow_gid)
                    {
                        continue;
                    }
                    let id = next_peer_id;
                    next_peer_id = next_peer_id.wrapping_add(1);
                    peers.push(MultiPeer {
                        slot: PeerSlot::new(id, stream, now),
                        pending: PendingDispatch::None,
                    });
                    made_progress = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => {}
                Err(e) => {
                    pool.shutdown();
                    return Err(ServerError::Io(e));
                }
            }
        }
        let mut i = 0usize;
        while i < peers.len() {
            match step_multi_peer(
                &mut peers[i], &pool, &mut barriers, &mut next_barrier_id, io_timeout, idle_timeout, now,
            ) {
                PeerStep::Close => {
                    let closed_id = peers.swap_remove(i).slot.id;
                    barriers.retain(|b| b.peer_id != closed_id);
                }
                PeerStep::Keep(p) => {
                    made_progress |= p;
                    i += 1;
                }
            }
        }
        made_progress |= drain_replies(&mut pool, &mut peers, &mut barriers, Instant::now());
        if !made_progress {
            let backpressured = peers.iter().any(|p| !matches!(p.pending, PendingDispatch::None));
            let wait = if backpressured { poll_wait.min(Duration::from_millis(1)) } else { poll_wait };
            wait_for_io(
                listener,
                peers.iter().map(|p| {
                    (&p.slot.stream, matches!(p.pending, PendingDispatch::None), p.slot.has_pending_out())
                }),
                Some(&pool.wake_rx),
                wait,
            );
        }
    }
    pool.shutdown();
    Ok(())
}
