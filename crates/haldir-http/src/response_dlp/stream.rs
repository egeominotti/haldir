//! Streaming Response DLP helpers for non-blocking `Detect` mode and delayed post-timeout chunks.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use futures_util::{FutureExt, Stream, StreamExt, stream};
use haldir_core::{WafMode, inspect_response_leak};

use crate::state::{HttpState, RequestContext};

use super::{record_and_ban_dlp_finding, report_dlp_finding};

const COALESCE_MIN_BYTES: usize = 1_024;
const COALESCE_FLUSH_DELAY: Duration = Duration::from_millis(50);
const DLP_HOLDBACK_BYTES: usize = 256;

/// A copy of the first bytes of a response that goes on to the client meanwhile. It is judged once
/// it is long enough, or when the response is over, also if the client leaves before.
pub(super) struct Beginning {
    seen: Vec<u8>,
    max_bytes: usize,
    client_ip: IpAddr,
    path: String,
    shadow_mode: bool,
}

impl Beginning {
    pub(super) fn new(max_bytes: usize, client_ip: IpAddr, path: String, shadow_mode: bool) -> Self {
        Self { seen: Vec::new(), max_bytes, client_ip, path, shadow_mode }
    }

    pub(super) fn beside<E>(
        self,
        body: impl Stream<Item = Result<Bytes, E>>,
    ) -> impl Stream<Item = Result<Bytes, E>> {
        let mut beginning = Some(self);
        body.inspect(move |part| {
            if let (Some(copy), Ok(part)) = (beginning.as_mut(), part) {
                copy.seen.extend_from_slice(part);
                if copy.seen.len() > copy.max_bytes {
                    beginning = None;
                }
            }
        })
    }
}

impl Drop for Beginning {
    fn drop(&mut self) {
        if let Some(finding) = inspect_response_leak(&self.seen) {
            report_dlp_finding(&finding, WafMode::Detect, self.client_ip, &self.path, self.shadow_mode);
        }
    }
}

struct DelayedDlpCtx {
    state: HttpState,
    req: RequestContext,
    path: String,
}

enum TailState<S> {
    Done,
    YieldErr(std::io::Error),
    Checking {
        rest: Pin<Box<S>>,
        seen: Vec<u8>,
        held: Vec<u8>,
        max_bytes: usize,
        ctx: Box<DelayedDlpCtx>,
    },
    Passthrough(Pin<Box<S>>),
}

/// Continues bounded Response DLP inspection up to `max_bytes` total after `DLP_BUFFER_TIMEOUT`
/// elapsed with fewer than `max_bytes` buffered, banning and aborting remaining chunks on leak.
pub(super) fn inspect_delayed_tail<S>(
    prefix: Vec<u8>,
    rest: Pin<Box<S>>,
    max_bytes: usize,
    state: &HttpState,
    ctx: &RequestContext,
    path: &str,
) -> axum::body::Body
where
    S: Stream<Item = Result<Bytes, axum::Error>> + Send + 'static,
{
    let seen = prefix.clone();
    let prefix_bytes = Bytes::from(prefix);
    let tail_ctx = Box::new(DelayedDlpCtx {
        state: state.clone(),
        req: clone_request_context(ctx),
        path: path.to_owned(),
    });
    let tail = stream::unfold(
        TailState::Checking { rest, seen, held: Vec::new(), max_bytes, ctx: tail_ctx },
        step_delayed_tail,
    );
    let head = (!prefix_bytes.is_empty()).then_some(Ok::<Bytes, std::io::Error>(prefix_bytes));
    axum::body::Body::from_stream(stream::iter(head).chain(tail))
}

async fn step_delayed_tail<S>(
    state: TailState<S>,
) -> Option<(Result<Bytes, std::io::Error>, TailState<S>)>
where
    S: Stream<Item = Result<Bytes, axum::Error>> + Send + 'static,
{
    match state {
        TailState::Done => None,
        TailState::YieldErr(err) => Some((Err(err), TailState::Done)),
        TailState::Passthrough(mut rest) => {
            let item = rest.next().await?;
            Some((item.map_err(std::io::Error::other), TailState::Passthrough(rest)))
        }
        TailState::Checking { mut rest, mut seen, mut held, max_bytes, ctx } => loop {
            let first = loop {
                match rest.next().await {
                    None => {
                        return (!held.is_empty())
                            .then_some((Ok(Bytes::from(held)), TailState::Done));
                    }
                    Some(Err(err)) => {
                        let io_err = std::io::Error::other(err);
                        return if !held.is_empty() {
                            Some((Ok(Bytes::from(held)), TailState::YieldErr(io_err)))
                        } else {
                            Some((Err(io_err), TailState::Done))
                        };
                    }
                    Some(Ok(chunk)) if chunk.is_empty() => continue,
                    Some(Ok(chunk)) => break chunk,
                }
            };
            let (out_bytes, eof, stream_err) =
                coalesce_checking_chunks(&mut rest, &mut seen, max_bytes, first).await;
            held.extend_from_slice(&out_bytes);

            if let Some(finding) = inspect_response_leak(&seen) {
                let policy = Arc::clone(&ctx.state.snapshot().policy);
                let mode = record_and_ban_dlp_finding(
                    &ctx.state, &policy, &ctx.req, &ctx.path, finding,
                );
                if mode != WafMode::Detect {
                    return Some((
                        Err(std::io::Error::other("response dlp leak detected")),
                        TailState::Done,
                    ));
                }
                let next = match stream_err {
                    Some(err) => TailState::YieldErr(err),
                    None if eof => TailState::Done,
                    None => TailState::Passthrough(rest),
                };
                return Some((Ok(Bytes::from(held)), next));
            }

            if stream_err.is_some() || eof || seen.len() >= max_bytes {
                let next = match stream_err {
                    Some(err) => TailState::YieldErr(err),
                    None if eof => TailState::Done,
                    None => TailState::Passthrough(rest),
                };
                return Some((Ok(Bytes::from(held)), next));
            }

            if held.len() > DLP_HOLDBACK_BYTES {
                let emit_len = held.len().saturating_sub(DLP_HOLDBACK_BYTES);
                let tail = held.split_off(emit_len);
                return Some((
                    Ok(Bytes::from(held)),
                    TailState::Checking { rest, seen, held: tail, max_bytes, ctx },
                ));
            }
        },
    }
}

async fn coalesce_checking_chunks<S>(
    rest: &mut Pin<Box<S>>,
    seen: &mut Vec<u8>,
    max_bytes: usize,
    first: Bytes,
) -> (Bytes, bool, Option<std::io::Error>)
where
    S: Stream<Item = Result<Bytes, axum::Error>> + Send + 'static,
{
    append_bounded(seen, &first, max_bytes);
    if first.len() >= COALESCE_MIN_BYTES || seen.len() >= max_bytes {
        return (first, false, None);
    }

    let mut pending = Vec::with_capacity(COALESCE_MIN_BYTES);
    pending.extend_from_slice(&first);
    let deadline = tokio::time::Instant::now() + COALESCE_FLUSH_DELAY;
    let mut eof = false;
    let mut stream_err = None;

    while pending.len() < COALESCE_MIN_BYTES && seen.len() < max_bytes {
        let next_item = if let Some(ready) = rest.next().now_or_never() {
            ready
        } else {
            match tokio::time::timeout_at(deadline, rest.next()).await {
                Ok(item) => item,
                Err(_) => break,
            }
        };
        match next_item {
            None => {
                eof = true;
                break;
            }
            Some(Err(err)) => {
                stream_err = Some(std::io::Error::other(err));
                break;
            }
            Some(Ok(chunk)) if !chunk.is_empty() => {
                append_bounded(seen, &chunk, max_bytes);
                pending.extend_from_slice(&chunk);
            }
            Some(Ok(_)) => {}
        }
    }
    (Bytes::from(pending), eof, stream_err)
}

fn append_bounded(seen: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) {
    let take = chunk.len().min(max_bytes.saturating_sub(seen.len()));
    if let Some(slice) = chunk.get(..take) {
        seen.extend_from_slice(slice);
    }
}

fn clone_request_context(ctx: &RequestContext) -> RequestContext {
    RequestContext {
        client_ip: ctx.client_ip,
        client_ip_resolved_from_header: ctx.client_ip_resolved_from_header,
        effective_peer_trusted: ctx.effective_peer_trusted,
        trusted_peer: ctx.trusted_peer,
        actor_key: ctx.actor_key.clone(),
        fingerprint: ctx.fingerprint,
        tls_ja4: ctx.tls_ja4,
        method: ctx.method,
    }
}
