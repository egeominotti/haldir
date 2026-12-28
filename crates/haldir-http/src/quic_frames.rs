//! Which parts of a stream `h3` keeps until all of a frame is there: heads of up to 1 MiB, also after a body or on the
//! control stream, and settings. Bodies are passed on as they come, and frames of unknown types are skipped.

/// Types of frames, of which these are kept: HEADERS, CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY and MAX_PUSH_ID.
const KEPT: [u64; 6] = [1, 3, 4, 5, 7, 13];
/// The one type of one-way stream that has frames.
const CONTROL: u64 = 0;

enum At {
    /// The type of a one-way stream.
    Stream,
    /// The type and length of a frame.
    Frame,
    /// Its content, of which so much is still to come.
    Content { left: u64, kept: bool },
    /// Nothing of the rest is read.
    Other,
}

pub(crate) struct Frames { at: At, begin: [u8; 16], have: usize }

impl Frames {
    pub(crate) fn of_request() -> Self { Self { at: At::Frame, begin: [0; 16], have: 0 } }

    pub(crate) fn of_one_way_stream() -> Self { Self { at: At::Stream, ..Self::of_request() } }

    /// Goes on with `part`, and says how much of a frame that is not whole yet is kept.
    pub(crate) fn go_on(&mut self, mut part: &[u8]) -> Kept {
        let mut kept = Kept { whole: false, open: 0 };
        while let Some((&byte, rest)) = part.split_first() {
            match &mut self.at {
                At::Other => return kept,
                At::Content { left, kept: is_kept } => {
                    let now = usize::try_from(*left).map_or(part.len(), |left| left.min(part.len()));
                    *left -= now as u64;
                    if *is_kept { kept.open += now; }
                    if *left == 0 {
                        kept = Kept { whole: true, open: 0 };
                        self.at = At::Frame;
                    }
                    part = &part[now..];
                }
                At::Stream | At::Frame => {
                    if let Some(place) = self.begin.get_mut(self.have) { *place = byte; }
                    self.have += 1;
                    self.begun();
                    part = rest;
                }
            }
        }
        kept
    }

    fn begun(&mut self) {
        let begin = &self.begin[..self.have.min(16)];
        let Some((kind, rest)) = number(begin) else { return };
        self.at = match self.at {
            At::Stream if kind == CONTROL => At::Frame,
            At::Stream => At::Other,
            _ => match number(rest) {
                Some((0, _)) => At::Frame,
                Some((left, _)) => At::Content { left, kept: KEPT.contains(&kind) },
                None => return,
            },
        };
        self.have = 0;
    }
}

/// What `h3` keeps of a part.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The frame to which earlier parts belong is whole.
    pub(crate) whole: bool,
    /// So much belongs to one that is not.
    pub(crate) open: usize,
}

/// A number as QUIC writes it, and what follows it.
fn number(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let size = 1_usize << (bytes.first()? >> 6);
    let (number, rest) = bytes.split_at_checked(size)?;
    let value = number.iter().fold(0, |value, byte| (value << 8) | u64::from(*byte));
    Some((value & (u64::MAX >> (66 - 8 * size)), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(frames: &mut Frames, part: &[u8]) -> (bool, usize) { let Kept { whole, open } = frames.go_on(part); (whole, open) }

    #[test]
    fn numbers_of_all_sizes() {
        // The examples of RFC 9000, A.1.
        assert_eq!(number(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]), Some((151_288_809_941_952_652, &[][..])));
        assert_eq!(number(&[0x9d, 0x7f, 0x3e, 0x7d, 9]), Some((494_878_333, &[9][..])));
        assert_eq!(number(&[0x7b, 0xbd]), Some((15_293, &[][..])));
        assert_eq!(number(&[0x25]), Some((37, &[][..])));
        assert_eq!((number(&[]), number(&[0x40]), number(&[0xff; 7])), (None, None, None));
    }

    #[test]
    fn a_head_is_kept_until_it_is_whole_and_a_body_is_not() {
        let mut frames = Frames::of_request();
        assert_eq!(kept(&mut frames, &[1, 5, b'a', b'b']), (false, 2));
        assert_eq!(kept(&mut frames, b"c"), (false, 1));
        assert_eq!(kept(&mut frames, b"de"), (true, 0));
        // A body of 300 bytes, whose length comes in two parts.
        assert_eq!(kept(&mut frames, &[0, 0x41]), (false, 0));
        assert_eq!(kept(&mut frames, &[0x2c, b'x', b'x']), (false, 0));
        assert_eq!(kept(&mut frames, &[b'x'; 298]), (true, 0));
        // An unknown one, an empty one, and the beginning of a second head in one part.
        assert_eq!(kept(&mut frames, &[0x21, 2, 9, 9, 0, 0, 1, 9, b'a']), (true, 1));
    }

    /// However it is cut, as much is kept at the end, and never more on the way.
    #[test]
    fn it_does_not_matter_in_which_parts_it_comes() {
        let mut all = vec![0x21, 3, 1, 1, 1, 1, 0x40, 0x64];
        all.extend([b'h'; 100]);
        all.extend([0, 0x80, 0, 2, 0]);
        all.extend([b'b'; 512]);
        all.extend([0x80, 0, 0, 1, 0xc0, 0, 0, 0, 0, 0, 0, 200]);
        all.extend([b't'; 150]);
        for size in 1..=all.len() {
            let (mut frames, mut open, mut most) = (Frames::of_request(), 0, 0);
            for part in all.chunks(size) {
                let kept = frames.go_on(part);
                open = if kept.whole { kept.open } else { open + kept.open };
                most = most.max(open);
            }
            assert_eq!(open, 150, "{size} at a time");
            assert!(most <= 150 && (size > 50 || most >= 100), "{size} at a time: {most}");
        }
    }

    #[test]
    fn of_the_one_way_streams_only_the_control_stream_has_frames() {
        let mut control = Frames::of_one_way_stream();
        assert_eq!(kept(&mut control, &[0]), (false, 0));
        assert_eq!(kept(&mut control, &[4, 8, 1, 2]), (false, 2));
        assert_eq!(kept(&mut control, &[0; 6]), (true, 0));
        let mut qpack = Frames::of_one_way_stream();
        assert_eq!(kept(&mut qpack, &[2, 1, 8, 1, 1]), (false, 0));
    }
}
