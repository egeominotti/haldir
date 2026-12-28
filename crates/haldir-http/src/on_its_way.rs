//! How much of what was sent over TCP is still on its way, or waits for a client that does not read. Linux says only
//! whether that is at most two thirds of the size of the send buffer, so the question is asked with a fitting size.

use std::os::fd::AsFd;
use std::time::Duration;

use socket2::SockRef;

pub(crate) fn size_of(socket: &impl AsFd) -> usize { SockRef::from(socket).send_buffer_size().unwrap_or(0) }

/// Linux doubles the value, for its own bookkeeping, and allows no more than `net.core.wmem_max`.
pub(crate) fn set_size(socket: &impl AsFd, size: usize) { let _ = SockRef::from(socket).set_send_buffer_size(size / 2); }

/// Sets this size, and says whether at most two thirds of it are in use. Not after a shutdown: then Linux says so always.
#[cfg(target_os = "linux")]
pub(crate) fn fits(socket: &impl AsFd, size: usize) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    set_size(socket, size);
    // Else it would also say no because of the 8 KiB that wait for a client that pauses.
    let _ = SockRef::from(socket).set_tcp_notsent_lowat(i32::MAX.unsigned_abs());
    let at_once = Timespec { tv_sec: 0, tv_nsec: 0 };
    let fits = poll(&mut [PollFd::new(socket, PollFlags::OUT)], Some(&at_once)).is_ok_and(|ready| ready > 0);
    crate::buffers::bound_unsent(socket);
    fits
}

/// Elsewhere it is not known, and no limit counts it.
#[cfg(not(target_os = "linux"))]
pub(crate) fn fits(_: &impl AsFd, _: usize) -> bool { false }

/// Whether the client is known to have all but the last few bytes.
pub(crate) fn is_taken(socket: &impl AsFd, size: usize) -> bool {
    let taken = fits(socket, 2);
    // Lost packets are sent again more slowly with a small one.
    if cfg!(target_os = "linux") { set_size(socket, size); }
    taken
}

/// The system ends the connection once the client has confirmed nothing for so long, or has had no room.
pub(crate) fn ends_after(socket: &impl AsFd, time: Option<Duration>) {
    #[cfg(target_os = "linux")]
    let _ = SockRef::from(socket).set_tcp_user_timeout(time);
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, time);
}
