//! Unpacks request bodies in gzip, zlib and bare deflate (RFC 1950 to 1952).
//!
//! It stops at `limit` bytes, and its time grows with the length of the input only: the tables of a
//! block are small, and those that the format fixes are built once. Decoders made for speed build
//! large ones for each block, and 64 KiB hold 50,000 empty blocks (70 ms in `flate2`).

use super::part::find_ci;

const MAX_CODE_BITS: usize = 15;
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_BITS: [u8; 29] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
/// The order in which a block lists the lengths of the codes for its code lengths.
const LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// What a backend may unpack from `body`, at most `limit` bytes each. Only the labels gzip and deflate
/// count: Brotli and Zstandard are not unpacked, nor is a body that is packed twice.
pub(super) fn unpacked_bodies(headers: &[(&str, &str)], body: &[u8], limit: usize) -> Vec<Vec<u8>> {
    let has = |label: &str, name: &str| find_ci(label.as_bytes(), name).next().is_some();
    let is_packed = headers.iter().any(|(key, label)| {
        key.eq_ignore_ascii_case("content-encoding") && (has(label, "gzip") || has(label, "deflate"))
    });
    if is_packed { unpack(body, limit) } else { Vec::new() }
}

/// `deflate` means zlib to most backends and bare deflate to some, so both are tried. If the data is
/// cut off or invalid, the result is what comes before that.
fn unpack(data: &[u8], limit: usize) -> Vec<Vec<u8>> {
    if data.starts_with(b"\x1f\x8b\x08") {
        return vec![unpack_gzip(data, limit)];
    }
    let has_zlib_header = matches!(data, [method, flags, ..]
        if method & 0x0f == 8 && (u16::from(*method) << 8 | u16::from(*flags)) % 31 == 0);
    let starts = has_zlib_header.then_some(2).into_iter().chain([0]);
    starts
        .map(|start| {
            let mut stream = Inflater::new(data, start, limit);
            stream.run();
            stream.out
        })
        .collect()
}

/// Unpacks all members, one behind the other, as zlib does.
fn unpack_gzip(data: &[u8], limit: usize) -> Vec<u8> {
    let mut stream = Inflater::new(data, 0, limit);
    while let Some([0x1f, 0x8b, 8, flags, rest @ ..]) = data.get(stream.pos..) {
        let mut at = data.len() - rest.len() + 6;
        if flags & 0x04 != 0 {
            at += match data.get(at..) {
                Some([low, high, ..]) => 2 + usize::from(u16::from_le_bytes([*low, *high])),
                _ => 2,
            };
        }
        // A file name and a comment.
        for flag in [0x08, 0x10] {
            if flags & flag != 0 {
                at += data.get(at..).and_then(|t| t.iter().position(|b| *b == 0)).map_or(data.len(), |n| n + 1);
            }
        }
        (stream.pos, stream.bits, stream.bit_count) = (at + usize::from(flags & 0x02), 0, 0);
        if stream.run().is_none() { break; }
        stream.pos += 8;
    }
    stream.out
}

struct Inflater<'a> {
    data: &'a [u8],
    /// The next byte. Up to 7 bits of the one before are still in `bits`.
    pos: usize,
    bits: u32,
    bit_count: u32,
    out: Vec<u8>,
    limit: usize,
    fixed: Option<(Code, Code)>,
}

/// Each step returns `None` at the end of the data, at the limit and where the data is invalid.
impl<'a> Inflater<'a> {
    fn new(data: &'a [u8], pos: usize, limit: usize) -> Self {
        Self { data, pos, bits: 0, bit_count: 0, out: Vec::new(), limit, fixed: None }
    }

    /// Reads up to the end of the last block.
    fn run(&mut self) -> Option<()> {
        while !self.block()? {}
        Some(())
    }

    /// Reads one block and returns whether it is the last one.
    fn block(&mut self) -> Option<bool> {
        let is_last = self.take(1)? == 1;
        match self.take(2)? {
            0 => self.stored()?,
            1 => {
                let codes = self.fixed.take().unwrap_or_else(fixed_codes);
                let end = self.symbols(&codes.0, &codes.1);
                self.fixed = Some(codes);
                end?;
            }
            2 => {
                let (literals, distances) = self.codes()?;
                self.symbols(&literals, &distances)?;
            }
            _ => return None,
        }
        Some(is_last)
    }

    /// The next `count` bits (at most 13), the first one lowest.
    fn take(&mut self, count: u32) -> Option<usize> {
        while self.bit_count < count {
            self.bits |= u32::from(*self.data.get(self.pos)?) << self.bit_count;
            self.bit_count += 8;
            self.pos += 1;
        }
        let value = self.bits & ((1 << count) - 1);
        self.bits >>= count;
        self.bit_count -= count;
        Some(value as usize)
    }

    fn push(&mut self, byte: u8) -> Option<()> {
        (self.out.len() < self.limit).then(|| self.out.push(byte))
    }

    fn stored(&mut self) -> Option<()> {
        (self.bits, self.bit_count) = (0, 0);
        let len = self.take(8)? | self.take(8)? << 8;
        let check = self.take(8)? | self.take(8)? << 8;
        if len ^ check != 0xffff { return None; }
        for _ in 0..len {
            let byte = *self.data.get(self.pos)?;
            self.push(byte)?;
            self.pos += 1;
        }
        Some(())
    }

    /// Reads the codes of a block that brings its own.
    fn codes(&mut self) -> Option<(Code, Code)> {
        let (literals, distances) = (self.take(5)? + 257, self.take(5)? + 1);
        let listed = self.take(4)? + 4;
        let mut lengths = [0u8; 320];
        for at in LENGTH_ORDER.iter().take(listed) {
            let bits = self.take(3)? as u8;
            *lengths.get_mut(*at)? = bits;
        }
        let code = Code::new(lengths.get(..19)?);
        lengths = [0; 320];
        let mut at = 0usize;
        while at < literals + distances {
            let (value, count) = match self.symbol(&code)? {
                len @ 0..=15 => (len as u8, 1),
                16 => (*lengths.get(at.checked_sub(1)?)?, 3 + self.take(2)?),
                17 => (0, 3 + self.take(3)?),
                _ => (0, 11 + self.take(7)?),
            };
            lengths.get_mut(at..at + count)?.fill(value);
            at += count;
        }
        let (literals, rest) = lengths.split_at_checked(literals)?;
        Some((Code::new(literals), Code::new(rest.get(..distances)?)))
    }

    fn symbols(&mut self, literals: &Code, distances: &Code) -> Option<()> {
        loop {
            let symbol = self.symbol(literals)?;
            if symbol < 256 {
                self.push(symbol as u8)?;
                continue;
            }
            if symbol == 256 { return Some(()); }
            let extra = *LENGTH_BITS.get(symbol - 257)?;
            let len = usize::from(*LENGTH_BASE.get(symbol - 257)?) + self.take(u32::from(extra))?;
            let symbol = self.symbol(distances)?;
            if symbol > 29 { return None; }
            // 1, 2, 3, 4, then two for each number of extra bits: 5, 7, 9, 13, 17, 25 …
            let extra = (symbol / 2).saturating_sub(1);
            let base = if symbol < 4 { symbol } else { (2 + symbol % 2) << extra };
            let distance = base + 1 + self.take(extra as u32)?;
            for _ in 0..len {
                // In front of the first byte some decoders read zeros, and others give up.
                let byte = self.out.len().checked_sub(distance).and_then(|p| self.out.get(p)).copied();
                self.push(byte.unwrap_or(0))?;
            }
        }
    }

    fn symbol(&mut self, code: &Code) -> Option<usize> {
        let (mut value, mut first, mut index) = (0usize, 0usize, 0usize);
        for count in code.counts.iter().skip(1).map(|c| usize::from(*c)) {
            value |= self.take(1)?;
            if value < first + count {
                return code.symbols.get(index + value - first).map(|s| usize::from(*s));
            }
            index += count;
            first = (first + count) << 1;
            value <<= 1;
        }
        None
    }
}

fn fixed_codes() -> (Code, Code) {
    let mut lengths = [8u8; 288];
    lengths.iter_mut().take(256).skip(144).for_each(|len| *len = 9);
    lengths.iter_mut().take(280).skip(256).for_each(|len| *len = 7);
    (Code::new(&lengths), Code::new(&[5; 32]))
}

/// A Huffman code: how many symbols have a code of each length, and the symbols in the order of codes.
struct Code {
    counts: [u16; MAX_CODE_BITS + 1],
    symbols: [u16; 288],
}

impl Code {
    fn new(lengths: &[u8]) -> Self {
        let (mut counts, mut symbols) = ([0u16; MAX_CODE_BITS + 1], [0u16; 288]);
        let used = || lengths.iter().map(|len| usize::from(*len)).enumerate().filter(|(_, len)| *len > 0);
        for (_, len) in used() {
            if let Some(count) = counts.get_mut(len) { *count += 1; }
        }
        // Where the symbols with a code of each length begin.
        let mut next = [0usize; MAX_CODE_BITS + 1];
        let mut start = 0;
        for (slot, count) in next.iter_mut().zip(&counts) {
            *slot = start;
            start += usize::from(*count);
        }
        for (symbol, len) in used() {
            if let Some(at) = next.get_mut(len) {
                if let Some(slot) = symbols.get_mut(*at) { *slot = symbol as u16; }
                *at += 1;
            }
        }
        Self { counts, symbols }
    }
}
