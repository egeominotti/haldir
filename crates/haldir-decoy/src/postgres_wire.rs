//! Messages of the protocol that PostgreSQL speaks.

use md5::{Digest as _, Md5};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::server::MAX_LINE_BYTES;
use crate::sql_functions::hex;
use crate::sql_run::Output;
use crate::sql_table::{Cell, Kind};

/// The first message has no letter in front.
pub(crate) async fn read_startup<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let size = reader.read_u32().await? as usize;
    if !(8..=MAX_LINE_BYTES).contains(&size) { return Ok(None); }
    let mut body = vec![0u8; size - 4];
    reader.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub(crate) async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let tag = reader.read_u8().await?;
    let size = reader.read_u32().await? as usize;
    if !(4..=MAX_LINE_BYTES).contains(&size) { return Ok(None); }
    let mut body = vec![0u8; size - 4];
    reader.read_exact(&mut body).await?;
    Ok(Some((tag, body)))
}

pub(crate) fn push(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
}

pub(crate) fn setting(out: &mut Vec<u8>, name: &str, value: &str) {
    push(out, b'S', format!("{name}\0{value}\0").as_bytes());
}

/// Text up to the first zero, and what follows.
pub(crate) fn split_text(body: &[u8]) -> (String, &[u8]) {
    let end = body.iter().position(|&byte| byte == 0).unwrap_or(body.len());
    (String::from_utf8_lossy(body.get(..end).unwrap_or_default()).into_owned(), body.get(end + 1..).unwrap_or_default())
}

/// `md5` and `MD5(MD5(password user) salt)`
pub(crate) fn proves(sent: &str, user: &str, salt: [u8; 4], password: &str) -> bool {
    let inner = stored(user, password);
    let Some(inner) = inner.strip_prefix("md5") else { return false };
    sent == format!("md5{}", hex(&Md5::new().chain_update(inner).chain_update(salt).finalize()))
}

/// What stands in `pg_shadow`.
pub(crate) fn stored(user: &str, password: &str) -> String {
    format!("md5{}", hex(&Md5::digest(format!("{password}{user}"))))
}

/// Number and size of a type, and the number that says how long a text may be.
fn type_of(kind: Kind, in_table: bool) -> (u32, i16, i32) {
    match kind {
        Kind::Serial | Kind::Long | Kind::Wide => (20, 8, -1),
        Kind::Int => (23, 4, -1),
        Kind::Money => (1700, -1, if in_table { 0x000a_0006 } else { -1 }),
        Kind::Flag => (16, 1, -1),
        Kind::Time => (1184, 8, -1),
        Kind::Text | Kind::Null => (25, -1, -1),
        Kind::Varchar(0) => (1043, -1, -1),
        Kind::Varchar(length) => (1043, -1, i32::from(length) + 4),
        Kind::Name => (19, 64, -1),
        Kind::Oid => (26, 4, -1),
        Kind::Other(oid) => (oid, match oid { 18 => 1, 21 => 2, 28 | 700 | 1082 | 2205 | 2278 => 4, 1114 | 3220 => 8, _ => -1 }, -1),
    }
}

pub(crate) fn oid_of(kind: Kind) -> u32 {
    type_of(kind, false).0
}

/// Whether column `at` goes out as text or in the binary form.
fn is_binary(formats: &[u16], at: usize) -> bool {
    match formats { [one] => *one == 1, many => many.get(at) == Some(&1) }
}

pub(crate) fn head(output: &Output, formats: &[u16]) -> Vec<u8> {
    let mut body = (output.columns.len() as u16).to_be_bytes().to_vec();
    for (at, shown) in output.columns.iter().enumerate() {
        let source = shown.source.and_then(|place| Some((output.table.as_ref()?.oid, place + 1)));
        let (kind, size, modifier) = type_of(shown.kind, source.is_some());
        body.extend_from_slice(shown.name.as_bytes());
        body.push(0);
        body.extend_from_slice(&source.map_or(0, |(oid, _)| oid).to_be_bytes());
        body.extend_from_slice(&(source.map_or(0, |(_, place)| place) as u16).to_be_bytes());
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(&modifier.to_be_bytes());
        body.extend_from_slice(&u16::from(is_binary(formats, at)).to_be_bytes());
    }
    body
}

/// Writes one row. `None` if a value has a binary form that is not known here.
pub(crate) fn push_row(out: &mut Vec<u8>, output: &Output, cells: &[Cell], formats: &[u16]) -> Option<()> {
    let from = out.len();
    out.extend_from_slice(&[b'D', 0, 0, 0, 0]);
    out.extend_from_slice(&(cells.len() as u16).to_be_bytes());
    for (at, cell) in cells.iter().enumerate() {
        let Some(text) = cell else {
            out.extend_from_slice(&(-1i32).to_be_bytes());
            continue;
        };
        let other = if is_binary(formats, at) { Some(binary(output.columns.get(at)?.kind, text)?) } else { None };
        let bytes = other.as_deref().unwrap_or(text.as_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let size = (out.len() - from - 1) as u32;
    out.get_mut(from + 1..from + 5)?.copy_from_slice(&size.to_be_bytes());
    Some(())
}

fn binary(kind: Kind, text: &str) -> Option<Vec<u8>> {
    Some(match kind {
        Kind::Serial | Kind::Long | Kind::Wide => text.parse::<i64>().ok()?.to_be_bytes().to_vec(),
        Kind::Int => text.parse::<i32>().ok()?.to_be_bytes().to_vec(),
        Kind::Oid => text.parse::<u32>().ok()?.to_be_bytes().to_vec(),
        Kind::Flag => vec![u8::from(text == "t")],
        Kind::Text | Kind::Varchar(_) | Kind::Name | Kind::Null => text.as_bytes().to_vec(),
        Kind::Time => micros(text)?.to_be_bytes().to_vec(),
        Kind::Money | Kind::Other(_) => return None,
    })
}

/// Microseconds from the year 2000 to `2026-12-30 19:53:57.99785+00`.
fn micros(text: &str) -> Option<i64> {
    let part = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    // Years that begin in March end with the day that is not always there.
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day - 1 - 730_425;
    let fraction = text.get(19..)?.strip_prefix('.').map_or("", |rest| rest.split('+').next().unwrap_or_default());
    let fraction: i64 = format!("{fraction:0<6}").parse().ok()?;
    Some((days * 86_400 + part(11, 13)? * 3_600 + part(14, 16)? * 60 + part(17, 19)?) * 1_000_000 + fraction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_counted_from_the_year_2000() {
        assert_eq!(micros("2000-01-01 00:00:00+00"), Some(0));
        assert_eq!(micros("2000-03-01 00:00:01.5+00"), Some((60 * 86_400 + 1) * 1_000_000 + 500_000));
        // `extract(epoch from ...)` of this is 1798660437, and that of the year 2000 is 946684800.
        assert_eq!(micros("2026-12-30 19:53:57+00"), Some((1_798_660_437 - 946_684_800) * 1_000_000));
    }
}
