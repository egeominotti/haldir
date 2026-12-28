//! Cancel-safe framed Unix Domain Socket pump for `haldir-sentinel`.

#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use haldir_core::sentinel::{FRAME_KIND_HEARTBEAT, FRAME_KIND_VERDICT, WIRE_MAGIC, WIRE_VERSION};
#[cfg(unix)]
use haldir_core::{
    EVENT_FRAME_LEN, HEARTBEAT_FRAME_LEN, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictFrame, VERDICT_FRAME_LEN,
};
#[cfg(unix)]
use tokio::sync::{mpsc, watch};
#[cfg(unix)]
use tokio::time::{Instant, MissedTickBehavior};
#[cfg(unix)]
use tracing::{debug, info, warn};

#[cfg(unix)]
use crate::sentinel_client::{SentinelHandle, VerdictHandler};

#[cfg(unix)]
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
#[cfg(unix)]
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const FRAME_HEADER_LEN: usize = 4;

/// Why [`pump_connection`] returned.
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PumpEnd {
    /// The daemon stops, or nobody is left who could send an event.
    Stop,
    /// The connection was closed or carried a broken frame.
    Lost,
    /// The connection is open, but the sidecar does not answer or does not read: it hangs.
    Silent,
}

/// Runs one connection to its end. If `handle` does not count as connected yet, asks for a sign of
/// life at once and sets it with the first valid reply.
#[cfg(unix)]
pub(crate) async fn pump_connection(
    stream: tokio::net::UnixStream,
    handle: &SentinelHandle,
    rx: &mut mpsc::Receiver<SentinelEventFrame>,
    on_verdict: &VerdictHandler,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> PumpEnd {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut reader, mut writer) = stream.into_split();
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
    if handle.is_connected() {
        heartbeat.tick().await;
    }
    let mut awaiting_reply = false;

    let mut read_buf = [0u8; VERDICT_FRAME_LEN];
    let mut filled = 0usize;
    let mut frame_started: Option<Instant> = None;

    loop {
        let target = if filled < FRAME_HEADER_LEN {
            FRAME_HEADER_LEN
        } else {
            let Some(len) = reply_frame_len(&read_buf[..FRAME_HEADER_LEN]) else {
                warn!("sentinel sent corrupt frame header; resetting connection");
                return PumpEnd::Lost;
            };
            len
        };
        let stall_deadline = frame_started.map(|started| started + IO_TIMEOUT);

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return PumpEnd::Stop;
                }
            }
            () = async {
                match stall_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                warn!("sentinel partial frame stalled; resetting connection");
                return PumpEnd::Lost;
            }
            // Before the heartbeat, so that an answer that is already here is never overlooked.
            res = reader.read(&mut read_buf[filled..target]) => match res {
                Ok(0) => {
                    debug!("sentinel Unix socket closed by peer");
                    return PumpEnd::Lost;
                }
                Ok(n) => {
                    filled += n;
                    if frame_started.is_none() {
                        frame_started = Some(Instant::now());
                    }
                    if filled == FRAME_HEADER_LEN
                        && reply_frame_len(&read_buf[..FRAME_HEADER_LEN]).is_none()
                    {
                        warn!("sentinel sent invalid frame header; resetting connection");
                        return PumpEnd::Lost;
                    }
                    if filled == target && target > FRAME_HEADER_LEN {
                        let ok = dispatch_reply(&read_buf[..target], on_verdict);
                        filled = 0;
                        frame_started = None;
                        if !ok {
                            warn!("sentinel sent malformed frame body; resetting connection");
                            return PumpEnd::Lost;
                        }
                        awaiting_reply = false;
                        if !handle.is_connected() {
                            handle.set_connected(true);
                            info!("sentinel answers again");
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    debug!(error = %err, "sentinel Unix socket read error; reconnecting");
                    return PumpEnd::Lost;
                }
            },
            _ = heartbeat.tick() => {
                if awaiting_reply {
                    return PumpEnd::Silent;
                }
                let hb: [u8; HEARTBEAT_FRAME_LEN] = SentinelHeartbeatFrame {
                    ts_ms: crate::persist::now_unix_ms(),
                }.encode();
                match tokio::time::timeout(IO_TIMEOUT, writer.write_all(&hb)).await {
                    Ok(Ok(())) => awaiting_reply = true,
                    Ok(Err(err)) => {
                        debug!(error = %err, "sentinel heartbeat write failed; reconnecting");
                        return PumpEnd::Lost;
                    }
                    Err(_) => return PumpEnd::Silent,
                }
            }
            maybe_ev = rx.recv() => match maybe_ev {
                Some(ev) => {
                    let bytes: [u8; EVENT_FRAME_LEN] = ev.encode();
                    match tokio::time::timeout(IO_TIMEOUT, writer.write_all(&bytes)).await {
                        Ok(Ok(())) => metrics::counter!("haldir_sentinel_events_sent_total").increment(1),
                        Ok(Err(err)) => {
                            metrics::counter!("haldir_sentinel_events_dropped_total").increment(1);
                            debug!(error = %err, "sentinel event write failed; reconnecting");
                            return PumpEnd::Lost;
                        }
                        Err(_) => {
                            metrics::counter!("haldir_sentinel_events_dropped_total").increment(1);
                            debug!("sentinel event write timed out; reconnecting");
                            return PumpEnd::Silent;
                        }
                    }
                }
                None => return PumpEnd::Stop,
            },
        }
    }
}

#[cfg(unix)]
fn reply_frame_len(hdr: &[u8]) -> Option<usize> {
    if hdr.len() < FRAME_HEADER_LEN {
        return None;
    }
    let magic = u16::from_le_bytes([hdr[0], hdr[1]]);
    if magic != WIRE_MAGIC || hdr[2] != WIRE_VERSION {
        return None;
    }
    match hdr[3] {
        FRAME_KIND_VERDICT => Some(VERDICT_FRAME_LEN),
        FRAME_KIND_HEARTBEAT => Some(HEARTBEAT_FRAME_LEN),
        _ => None,
    }
}

#[cfg(unix)]
fn dispatch_reply(frame: &[u8], on_verdict: &VerdictHandler) -> bool {
    match frame.get(3).copied() {
        Some(FRAME_KIND_VERDICT) => match SentinelVerdictFrame::decode(frame) {
            Ok(verdict) => {
                on_verdict(verdict);
                true
            }
            Err(_) => false,
        },
        Some(FRAME_KIND_HEARTBEAT) => SentinelHeartbeatFrame::decode(frame).is_ok(),
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) fn drain_dropped(rx: &mut mpsc::Receiver<SentinelEventFrame>) {
    while rx.try_recv().is_ok() {
        metrics::counter!("haldir_sentinel_events_dropped_total").increment(1);
    }
}

#[cfg(unix)]
pub(crate) async fn wait_backoff_or_shutdown(
    rx: &mut mpsc::Receiver<SentinelEventFrame>,
    shutdown_rx: &mut watch::Receiver<bool>,
    backoff: Duration,
) -> bool {
    let sleep = tokio::time::sleep(backoff);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return true;
                }
            }
            () = &mut sleep => return false,
            ev = rx.recv() => match ev {
                Some(_) => metrics::counter!("haldir_sentinel_events_dropped_total").increment(1),
                None => return true,
            }
        }
    }
}
