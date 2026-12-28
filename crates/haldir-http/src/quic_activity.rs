//! What an HTTP/3 connection sends, for the streams on it.

use tokio::time::Instant;

use crate::line::Line;

/// When an HTTP/3 connection last sent response data. QUIC takes megabytes for one stream at once and
/// gives room that comes free to any of its streams. So on a slow line one stream can stand still for
/// minutes, although the client reads all it is sent.
pub(crate) struct QuicActivity { conn: quinn::Connection, line: Line, frames: u64, last_sent: Instant }

impl QuicActivity {
    pub(crate) fn new(conn: &quinn::Connection, line: Line) -> Self {
        Self { conn: conn.clone(), line, frames: conn.stats().frame_tx.stream, last_sent: Instant::now() }
    }

    pub(crate) fn last_sent(&mut self) -> Instant {
        let stats = self.conn.stats();
        self.line.moved_to(stats.udp_tx.bytes);
        if stats.frame_tx.stream != self.frames {
            self.frames = stats.frame_tx.stream;
            self.last_sent = Instant::now();
        }
        self.last_sent
    }
}
