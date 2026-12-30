//! The client side of the PostgreSQL protocol, with the `md5` login that versions before 14 ask for.

use std::net::{Ipv4Addr, SocketAddr};

use md5::{Digest, Md5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::mysql::Table;
use super::{PATIENCE, connect};

pub struct Postgres {
    pub stream: TcpStream,
    /// What the server says about itself after the login.
    pub settings: Vec<(String, String)>,
}

pub fn startup(user: &str, database: &str) -> Vec<u8> {
    let body = [&196_608u32.to_be_bytes()[..], format!("user\0{user}\0database\0{database}\0\0").as_bytes()].concat();
    [&(body.len() as u32 + 4).to_be_bytes()[..], &body].concat()
}

pub fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    [&[tag][..], &(body.len() as u32 + 4).to_be_bytes(), body].concat()
}

pub async fn read_message(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let read = async {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head).await.ok()?;
        let size = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut body = vec![0u8; size - 4];
        stream.read_exact(&mut body).await.ok()?;
        Some((head[0], body))
    };
    tokio::time::timeout(PATIENCE, read).await.expect("the decoy answers in time")
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `md5` and `MD5(MD5(password user) salt)`
pub fn proof(user: &str, password: &str, salt: &[u8]) -> String {
    let inner = hex(Md5::digest(format!("{password}{user}")));
    format!("md5{}", hex(Md5::new().chain_update(inner).chain_update(salt).finalize()))
}

/// All fields of an error, such as `C42P01 Mrelation "x" does not exist`.
pub fn error(body: &[u8]) -> String {
    let fields = body.split(|byte| *byte == 0).filter(|field| !field.is_empty());
    fields.map(|field| String::from_utf8_lossy(field).into_owned()).collect::<Vec<_>>().join(" ")
}

impl Postgres {
    pub async fn login(from: Ipv4Addr, to: SocketAddr, user: &str, password: &str, database: &str) -> Result<Self, String> {
        let mut stream = connect(from, to).await;
        stream.write_all(&startup(user, database)).await.expect("send");
        let mut settings = Vec::new();
        loop {
            let (tag, body) = read_message(&mut stream).await.ok_or("closed")?;
            match (tag, body.get(..4)) {
                (b'R', Some([0, 0, 0, 5])) => {
                    let answer = proof(user, password, &body[4..8]) + "\0";
                    stream.write_all(&message(b'p', answer.as_bytes())).await.expect("send");
                }
                (b'R', Some([0, 0, 0, 3])) => {
                    stream.write_all(&message(b'p', format!("{password}\0").as_bytes())).await.expect("send");
                }
                (b'S', _) => {
                    let text = String::from_utf8(body).expect("setting");
                    let (name, value) = text.trim_end_matches('\0').split_once('\0').unwrap_or((text.trim_end_matches('\0'), ""));
                    settings.push((name.to_owned(), value.to_owned()));
                }
                (b'E', _) => return Err(error(&body)),
                (b'Z', _) => return Ok(Self { stream, settings }),
                _ => {}
            }
        }
    }

    pub async fn ask(&mut self, query: &str) -> Result<Table, String> {
        self.stream.write_all(&message(b'Q', format!("{query}\0").as_bytes())).await.expect("send");
        self.answer().await
    }

    /// The same as a driver does it: prepare, fill in the values, describe, run.
    pub async fn ask_with(&mut self, query: &str, values: &[&str]) -> Result<Table, String> {
        let mut bind = [&b"\0\0"[..], &0u16.to_be_bytes(), &(values.len() as u16).to_be_bytes()].concat();
        for value in values {
            bind.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bind.extend_from_slice(value.as_bytes());
        }
        bind.extend_from_slice(&0u16.to_be_bytes());
        let all = [
            message(b'P', format!("\0{query}\0\0\0").as_bytes()), message(b'B', &bind), message(b'D', b"P\0"), message(b'E', b"\0\0\0\0\0"), message(b'S', b""),
        ];
        self.stream.write_all(&all.concat()).await.expect("send");
        self.answer().await
    }

    async fn answer(&mut self) -> Result<Table, String> {
        let (mut table, mut failed) = (Table { columns: Vec::new(), rows: Vec::new() }, None);
        loop {
            let (tag, body) = read_message(&mut self.stream).await.ok_or("closed")?;
            match tag {
                b'T' => table.columns = columns(&body),
                b'D' => table.rows.push(cells(&body)),
                // A line of `COPY ... TO STDOUT`.
                b'd' => table.rows.push(String::from_utf8_lossy(&body).trim_end().split('\t').map(|cell| Some(cell.to_owned())).collect()),
                b'E' => failed = Some(error(&body)),
                b'Z' => return failed.map_or(Ok(table), Err),
                _ => {}
            }
        }
    }

    pub async fn must(&mut self, query: &str) -> Table {
        self.ask(query).await.unwrap_or_else(|err| panic!("{query}: {err}"))
    }
}

fn columns(mut body: &[u8]) -> Vec<String> {
    let count = u16::from_be_bytes([body[0], body[1]]);
    body = &body[2..];
    (0..count).map(|_| {
        let end = body.iter().position(|byte| *byte == 0).expect("end of the name");
        let name = String::from_utf8(body[..end].to_vec()).expect("name");
        body = &body[end + 19..];
        name
    }).collect()
}

fn cells(mut body: &[u8]) -> Vec<Option<String>> {
    let count = u16::from_be_bytes([body[0], body[1]]);
    body = &body[2..];
    (0..count).map(|_| {
        let size = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        body = &body[4..];
        let size = usize::try_from(size).ok()?;
        let cell = String::from_utf8_lossy(&body[..size]).into_owned();
        body = &body[size..];
        Some(cell)
    }).collect()
}
