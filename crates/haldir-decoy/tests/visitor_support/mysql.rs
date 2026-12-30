//! The client side of the MySQL protocol, with the password check of `mysql_native_password`.

use std::net::{Ipv4Addr, SocketAddr};

use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{PATIENCE, connect};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

impl Table {
    /// The first cell of each row.
    pub fn first(&self) -> Vec<String> {
        self.rows.iter().map(|row| row.first().cloned().flatten().unwrap_or_default()).collect()
    }

    /// All of it, with a line for each row.
    pub fn text(&self) -> String {
        let rows = self.rows.iter().map(|row| row.iter().map(|cell| cell.as_deref().unwrap_or("NULL")).collect::<Vec<_>>().join("\t"));
        std::iter::once(self.columns.join("\t")).chain(rows).collect::<Vec<_>>().join("\n") + "\n"
    }
}

pub struct Mysql {
    stream: TcpStream,
    pub version: String,
}

pub async fn read_packet(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let read = async {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.ok()?;
        let mut body = vec![0u8; usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16];
        stream.read_exact(&mut body).await.ok()?;
        Some((head[3], body))
    };
    tokio::time::timeout(PATIENCE, read).await.expect("the decoy answers in time")
}

pub async fn write_packet(stream: &mut TcpStream, seq: u8, body: &[u8]) {
    let mut packet = (body.len() as u32).to_le_bytes()[..3].to_vec();
    packet.push(seq);
    packet.extend_from_slice(body);
    stream.write_all(&packet).await.expect("send");
}

/// `SHA1(password) XOR SHA1(salt SHA1(SHA1(password)))`
pub fn scramble(password: &str, salt: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let once = Sha1::digest(password);
    let twice = Sha1::digest(once);
    let mask = Sha1::new().chain_update(salt).chain_update(twice).finalize();
    once.iter().zip(mask).map(|(a, b)| a ^ b).collect()
}

/// Number and text of an error packet.
fn error(packet: &[u8]) -> String {
    let code = u16::from_le_bytes([packet[1], packet[2]]);
    format!("{code} {}", String::from_utf8_lossy(&packet[3..]))
}

/// Version, and the twenty bytes of salt.
pub fn read_greeting(greeting: &[u8]) -> (String, Vec<u8>) {
    assert_eq!(greeting[0], 10, "protocol version");
    let end = 1 + greeting[1..].iter().position(|byte| *byte == 0).expect("end of the version");
    let version = String::from_utf8(greeting[1..end].to_vec()).expect("version");
    let salt = [&greeting[end + 5..end + 13], &greeting[end + 32..end + 44]].concat();
    (version, salt)
}

impl Mysql {
    pub async fn login(from: Ipv4Addr, to: SocketAddr, user: &str, password: &str) -> Result<Self, String> {
        Self::login_for(from, to, user, password, false).await
    }

    pub fn into_stream(self) -> TcpStream {
        self.stream
    }

    /// `many` asks for the right to send several questions in one packet.
    pub async fn login_for(from: Ipv4Addr, to: SocketAddr, user: &str, password: &str, many: bool) -> Result<Self, String> {
        let mut stream = connect(from, to).await;
        let (_, greeting) = read_packet(&mut stream).await.expect("greeting");
        let (version, salt) = read_greeting(&greeting);
        let proof = scramble(password, &salt);
        // LONG_PASSWORD, PROTOCOL_41, TRANSACTIONS, SECURE_CONNECTION, PLUGIN_AUTH
        let mut hello = (0x0008_a201u32 | u32::from(many) << 16).to_le_bytes().to_vec();
        hello.extend_from_slice(&[0, 0, 0, 1, 45]);
        hello.extend_from_slice(&[0; 23]);
        hello.extend_from_slice(user.as_bytes());
        hello.push(0);
        hello.push(proof.len() as u8);
        hello.extend_from_slice(&proof);
        hello.extend_from_slice(b"mysql_native_password\0");
        write_packet(&mut stream, 1, &hello).await;
        let (seq, answer) = read_packet(&mut stream).await.expect("answer to the login");
        assert_eq!(seq, 2);
        if answer[0] == 0xff { Err(error(&answer)) } else { Ok(Self { stream, version }) }
    }

    /// Closed connections count as an error too.
    pub async fn ask(&mut self, query: &str) -> Result<Table, String> {
        write_packet(&mut self.stream, 0, &[b"\x03", query.as_bytes()].concat()).await;
        let mut next = async || read_packet(&mut self.stream).await.map(|(_, packet)| packet).ok_or("closed".to_owned());
        let first = next().await?;
        match first[0] {
            0xff => return Err(error(&first)),
            0 => return Ok(Table { columns: Vec::new(), rows: Vec::new() }),
            _ => {}
        }
        let mut columns = Vec::new();
        for _ in 0..first[0] {
            // catalog, schema, table, original table, name
            columns.push(cells(&next().await?).nth(4).flatten().expect("name of the column"));
        }
        assert_eq!(next().await?[0], 0xfe, "end of the columns");
        let mut rows = Vec::new();
        loop {
            let packet = next().await?;
            match packet[0] {
                0xff => return Err(error(&packet)),
                0xfe if packet.len() <= 5 => return Ok(Table { columns, rows }),
                _ => rows.push(cells(&packet).collect()),
            }
        }
    }

    pub async fn must(&mut self, query: &str) -> Table {
        self.ask(query).await.unwrap_or_else(|err| panic!("{query}: {err}"))
    }
}

/// Strings with their length in front; `0xfb` is NULL.
fn cells(mut packet: &[u8]) -> impl Iterator<Item = Option<String>> {
    std::iter::from_fn(move || {
        let (size, skip) = match *packet.first()? {
            0xfb => {
                packet = &packet[1..];
                return Some(None);
            }
            0xfc => (usize::from(u16::from_le_bytes([*packet.get(1)?, *packet.get(2)?])), 3),
            size => (usize::from(size), 1),
        };
        let cell = packet.get(skip..skip + size)?;
        packet = &packet[skip + size..];
        Some(Some(String::from_utf8_lossy(cell).into_owned()))
    })
}
