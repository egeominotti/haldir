//! How MariaDB describes the columns of an answer.

use crate::mysql_wire::put;
use crate::sql_run::{Output, Shown};
use crate::sql_table::{Column, Kind};

/// What a column of the answer says about itself.
pub(crate) struct Content {
    longest: usize,
    /// The most digits after a point.
    decimals: usize,
    has_null: bool,
}

impl Content {
    pub(crate) fn of(output: &Output, at: usize) -> Self {
        let mut content = Self { longest: 0, decimals: 0, has_null: false };
        for cell in output.rows.iter().filter_map(|row| row.get(at)) {
            let Some(text) = cell else {
                content.has_null = true;
                continue;
            };
            content.longest = content.longest.max(text.chars().count());
            content.decimals = content.decimals.max(text.split_once('.').map_or(0, |(_, digits)| digits.len()));
        }
        content
    }
}

pub(crate) fn definition(output: &Output, shown: &Shown, alias: Option<&str>, content: Content, more: bool) -> Vec<u8> {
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
    let digits = content.longest.max(1) as u32;
    let (kind, size, mut flags, decimals) = match (shown.kind, column.is_some()) {
        (Kind::Serial, true) => (8, 20, 0x200 | UNSIGNED, 0),
        (Kind::Serial | Kind::Long, _) => (8, if column.is_some() { 20 } else { 21 }, 0, 0),
        (Kind::Wide, _) => (8, 21, UNSIGNED, 0),
        (Kind::Money, true) => (0xf6, 12, 0, 2),
        (Kind::Money, false) => (0xf6, digits, 0, content.decimals.min(30) as u8),
        (Kind::DOUBLE, _) => (5, 23, 0, 31),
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
        None if !is_text => flags |= BINARY | if content.has_null { 0 } else { NOT_NULL },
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
