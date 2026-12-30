//! Packets of the protocol that MySQL and MariaDB speak.

use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::server::MAX_LINE_BYTES;
use crate::sql_run::{Output, Shown};
use crate::sql_table::{Column, Kind};

pub(crate) const NATIVE: &str = "mysql_native_password";
pub(crate) const STATUS_IN_TRANSACTION: u16 = 1;
pub(crate) const STATUS_AUTOCOMMIT: u16 = 2;
pub(crate) const STATUS_MORE: u16 = 8;

const CLIENT_NOT_MARIA: u32 = 1;
const CLIENT_WITH_DB: u32 = 1 << 3;
const CLIENT_SSL: u32 = 1 << 11;
const CLIENT_SECURE: u32 = 1 << 15;
const CLIENT_MULTI: u32 = 1 << 16;
const CLIENT_PLUGIN: u32 = 1 << 19;
const CLIENT_LONG_AUTH: u32 = 1 << 21;
const CLIENT_TRACKS: u32 = 1 << 23;
const CLIENT_NO_EOF: u32 = 1 << 24;
/// Flags that only clients of MariaDB have: columns tell more about their type, and may be left out.
const MORE_ABOUT_COLUMNS: u32 = 1 << 3;
const COLUMNS_ONCE: u32 = 1 << 4;

/// Number and content of a packet. `None` at the end and for one that is too long.
pub(crate) async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 4];
    if let Err(err) = reader.read_exact(&mut head).await {
        return if err.kind() == std::io::ErrorKind::UnexpectedEof { Ok(None) } else { Err(err) };
    }
    let [a, b, c, number] = head;
    let size = u32::from_le_bytes([a, b, c, 0]) as usize;
    // The first bytes of another protocol say an odd number. Nobody waits for the rest of it.
    if size > MAX_LINE_BYTES { return Ok(Some((number, Vec::new()))); }
    let mut body = vec![0u8; size];
    reader.read_exact(&mut body).await?;
    Ok(Some((number, body)))
}

/// The packets of one answer.
pub(crate) struct Packets {
    number: u8,
    pub(crate) bytes: Vec<u8>,
    without_eof: bool,
    tracks: bool,
    more: u32,
    pub(crate) status: u16,
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    match bytes.len() {
        size @ 0..=250 => out.push(size as u8),
        size @ 251..=0xffff => {
            out.push(0xfc);
            out.extend_from_slice(&(size as u16).to_le_bytes());
        }
        size => {
            out.push(0xfd);
            out.extend_from_slice(&(size as u32).to_le_bytes()[..3]);
        }
    }
    out.extend_from_slice(bytes);
}

impl Packets {
    pub(crate) fn after(number: u8, client: &Client) -> Self {
        Self { number: number.wrapping_add(1), bytes: Vec::new(), without_eof: client.without_eof, tracks: client.tracks, more: client.more, status: STATUS_AUTOCOMMIT }
    }

    pub(crate) fn push(&mut self, body: &[u8]) {
        self.bytes.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
        self.bytes.push(self.number);
        self.bytes.extend_from_slice(body);
        self.number = self.number.wrapping_add(1);
    }

    pub(crate) fn ok(&mut self) {
        let [low, high] = self.status.to_le_bytes();
        self.push(&[0, 0, 0, low, high, 0, 0]);
    }

    /// After a change of the database, which clients follow that ask for it.
    pub(crate) fn ok_with_database(&mut self, name: &str) {
        if !self.tracks { return self.ok(); }
        let [low, high] = (self.status | 0x4000).to_le_bytes();
        let mut body = vec![0, 0, 0, low, high, 0, 0, 0];
        let mut change = vec![1, name.len() as u8 + 1];
        put(&mut change, name.as_bytes());
        put(&mut body, &change);
        self.push(&body);
    }

    pub(crate) fn eof(&mut self, scanned: bool) {
        // The server notes that a question read a whole table.
        let [low, high] = (self.status | if scanned { 0x20 } else { 0 }).to_le_bytes();
        if self.without_eof { self.push(&[0xfe, 0, 0, low, high, 0, 0]) } else { self.push(&[0xfe, 0, 0, low, high]) }
    }

    pub(crate) fn error(&mut self, code: u16, state: &str, text: &str) {
        let mut body = vec![0xff];
        body.extend_from_slice(&code.to_le_bytes());
        body.push(b'#');
        body.extend_from_slice(state.as_bytes());
        body.extend_from_slice(text.as_bytes());
        self.push(&body);
    }

    /// `alias` is the name that the question gives the table.
    pub(crate) fn rows(&mut self, output: &Output, alias: Option<&str>) {
        self.columns(output, alias);
        for row in &output.rows {
            let mut body = Vec::new();
            for cell in row {
                match cell {
                    Some(text) => put(&mut body, text.as_bytes()),
                    None => body.push(0xfb),
                }
            }
            self.push(&body);
        }
        self.eof(output.table.is_some());
    }

    pub(crate) fn columns(&mut self, output: &Output, alias: Option<&str>) {
        let count = output.columns.len() as u8;
        if self.more & COLUMNS_ONCE != 0 { self.push(&[count, 1]) } else { self.push(&[count]) }
        for (at, shown) in output.columns.iter().enumerate() {
            let longest = output.rows.iter().filter_map(|row| row.get(at)?.as_ref()).map(|text| text.chars().count()).max().unwrap_or(0);
            self.push(&definition(output, shown, alias, longest, self.more & MORE_ABOUT_COLUMNS != 0));
        }
        if !self.without_eof {
            let [low, high] = (self.status | if output.table.is_some() { 0x20 } else { 0 }).to_le_bytes();
            self.push(&[0xfe, 0, 0, low, high]);
        }
    }
}

fn definition(output: &Output, shown: &Shown, alias: Option<&str>, longest: usize, more: bool) -> Vec<u8> {
    const NOT_NULL: u16 = 1;
    const KEY: u16 = 2;
    const BLOB: u16 = 0x10;
    const UNSIGNED: u16 = 0x20;
    const BINARY: u16 = 0x80;
    const NO_DEFAULT: u16 = 0x1000;
    const PART_OF_KEY: u16 = 0x4000;
    let column = shown.source.and_then(|at| output.table.as_ref()?.columns.get(at));
    let table = output.table.as_ref().filter(|_| column.is_some());
    let mut body = Vec::with_capacity(64);
    put(&mut body, b"def");
    put(&mut body, table.map_or("", |table| &table.schema).as_bytes());
    put(&mut body, table.map_or("", |table| alias.unwrap_or(&table.name)).as_bytes());
    put(&mut body, table.map_or("", |table| &table.name).as_bytes());
    put(&mut body, shown.name.as_bytes());
    put(&mut body, column.map_or("", |column| &column.name).as_bytes());
    let digits = longest.max(1) as u32;
    let (kind, size, mut flags, decimals) = match (shown.kind, column.is_some()) {
        (Kind::Serial, true) => (8, 20, 0x200 | UNSIGNED, 0),
        (Kind::Serial | Kind::Long, _) => (8, if column.is_some() { 20 } else { 21 }, 0, 0),
        (Kind::Wide, _) => (8, 21, UNSIGNED, 0),
        (Kind::Money, _) => (0xf6, if column.is_some() { 12 } else { digits }, 0, 2),
        (Kind::Flag, _) => (1, 1, 0, 0),
        (Kind::Time, _) => (0x0c, 19, BINARY, 0),
        (Kind::Null, _) => (6, 0, BINARY, 0),
        (Kind::Text, true) => (0xfc, 262_140, BLOB, 0),
        (Kind::Varchar(length), true) => (0xfd, u32::from(length) * 4, 0, 0),
        (Kind::Text | Kind::Varchar(_) | Kind::Name | Kind::Other(_), _) => (0xfd, digits * 4, 0, 39),
        _ => (3, if column.is_some() { 11 } else { digits }, 0, 0),
    };
    let is_text = matches!(kind, 0xfc | 0xfd);
    match column {
        Some(Column { nullable, key, kind, .. }) => {
            if !nullable { flags |= NOT_NULL | NO_DEFAULT; }
            if *key { flags |= KEY | PART_OF_KEY; }
            // A number that counts up needs no default.
            if *kind == Kind::Serial { flags &= !NO_DEFAULT; }
        }
        None if !is_text => flags |= BINARY | if output.rows.iter().all(|row| row.iter().all(Option::is_some)) { NOT_NULL } else { 0 },
        None => {}
    }
    // Nothing special about any of them.
    if more { body.push(0); }
    body.push(0x0c);
    body.extend_from_slice(&if is_text { 0x2du16 } else { 0x3f }.to_le_bytes());
    body.extend_from_slice(&size.to_le_bytes());
    body.push(kind);
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&[decimals, 0, 0]);
    body
}

/// What the client says about itself.
#[derive(Default)]
pub(crate) struct Client {
    pub(crate) user: String,
    pub(crate) proof: Vec<u8>,
    pub(crate) database: Option<String>,
    pub(crate) plugin: Option<String>,
    pub(crate) many_questions: bool,
    without_eof: bool,
    tracks: bool,
    more: u32,
}

impl Client {
    /// `None` for a client that wants TLS or says nothing that makes sense.
    pub(crate) fn read(body: &[u8], version: &str) -> Option<Self> {
        let flags = u32::from_le_bytes(body.get(..4)?.try_into().ok()?);
        if flags & CLIENT_SSL != 0 { return None; }
        let more = u32::from_le_bytes(body.get(28..32)?.try_into().ok()?);
        // Version 10.5 always sends the columns.
        let known = if version.starts_with("10.5.") { MORE_ABOUT_COLUMNS } else { MORE_ABOUT_COLUMNS | COLUMNS_ONCE };
        let more = if flags & CLIENT_NOT_MARIA == 0 { more & known } else { 0 };
        let mut rest = body.get(32..)?;
        let user = until_zero(&mut rest);
        let proof = if flags & (CLIENT_SECURE | CLIENT_LONG_AUTH) != 0 {
            let (&size, after) = rest.split_first()?;
            let (proof, after) = after.split_at_checked(usize::from(size))?;
            rest = after;
            proof.to_vec()
        } else {
            until_zero(&mut rest).into_bytes()
        };
        let database = (flags & CLIENT_WITH_DB != 0).then(|| until_zero(&mut rest)).filter(|name| !name.is_empty());
        let plugin = (flags & CLIENT_PLUGIN != 0).then(|| until_zero(&mut rest)).filter(|name| !name.is_empty());
        Some(Self { user, proof, database, plugin, many_questions: flags & CLIENT_MULTI != 0, without_eof: flags & CLIENT_NO_EOF != 0, tracks: flags & CLIENT_TRACKS != 0, more })
    }
}

fn until_zero(rest: &mut &[u8]) -> String {
    let end = rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len());
    let text = String::from_utf8_lossy(rest.get(..end).unwrap_or_default()).into_owned();
    *rest = rest.get(end + 1..).unwrap_or_default();
    text
}

/// Whether this is the proof that `mysql_native_password` asks for: SHA1(p) ^ SHA1(salt + SHA1(SHA1(p))).
pub(crate) fn proves(proof: &[u8], salt: &[u8; 20], password: &str) -> bool {
    if password.is_empty() || proof.is_empty() { return password.is_empty() && proof.is_empty(); }
    let once = Sha1::digest(password.as_bytes());
    let mask = Sha1::new().chain_update(salt).chain_update(Sha1::digest(once)).finalize();
    proof.len() == once.len() && proof.iter().zip(once.iter().zip(mask.iter())).all(|(sent, (once, mask))| *sent == once ^ mask)
}

/// The hash that stands in `mysql.user`.
pub(crate) fn stored(password: &str) -> String {
    if password.is_empty() { return String::new(); }
    format!("*{}", crate::sql_functions::hex(&Sha1::digest(Sha1::digest(password.as_bytes()))).to_uppercase())
}

/// The first packet, as versions 10.5 and 10.11 of Debian send it.
pub(crate) fn greeting(version: &str, connection: u32, salt: &[u8; 20]) -> Vec<u8> {
    let extended = if version.starts_with("10.5.") { 0x0f } else { 0x1d };
    let mut body = vec![0x0a];
    // Old clients want to see a version of MySQL in front.
    body.extend_from_slice(format!("5.5.5-{version}\0").as_bytes());
    body.extend_from_slice(&connection.to_le_bytes());
    body.extend_from_slice(&salt[..8]);
    body.extend_from_slice(&[0, 0xfe, 0xf7, 0x2d, 2, 0, 0xff, 0x81, 0x15, 0, 0, 0, 0, 0, 0, extended, 0, 0, 0]);
    body.extend_from_slice(&salt[8..]);
    body.push(0);
    body.extend_from_slice(NATIVE.as_bytes());
    body.push(0);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_proves_itself() {
        // `SELECT PASSWORD('password')`
        assert_eq!(stored("password"), "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
        let salt = [7u8; 20];
        assert!(proves(&[], &salt, "") && !proves(&[], &salt, "x") && !proves(&[1; 20], &salt, "x"));
    }
}
