//! Functions of texts and numbers that both databases have.

use md5::Digest as _;

use crate::sql_parse::Fault;
use crate::sql_run::{Value, computed, number};
use crate::sql_table::Kind;

/// No text grows beyond this.
pub(crate) const MAX_TEXT: usize = 16 * 1024;

/// A list of all functions of a program. Behind some stands the only release that has them.
pub(crate) fn is_there(list: &str, name: &str, release: &str) -> bool {
    list.lines().any(|line| {
        let (known, only) = line.split_once(' ').unwrap_or((line, release));
        known == name && only == release
    })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]).filter_map(|digit| DIGITS.get(usize::from(digit)).map(|c| char::from(*c))).collect()
}

/// `None` if the text would become too long.
pub(crate) fn replaced(whole: &str, old: &str, new: &str) -> Option<String> {
    if old.is_empty() { return Some(whole.to_owned()); }
    let more = if new.len() > old.len() { whole.matches(old).count().saturating_mul(new.len() - old.len()) } else { 0 };
    (whole.len().saturating_add(more) <= MAX_TEXT).then(|| whole.replace(old, new))
}

/// `None` for a function that is not among them.
pub(crate) fn common(name: &str, args: &[Value], maria: bool) -> Option<Result<Value, Fault>> {
    let text = |at: usize| args.get(at).and_then(|value| value.text.clone());
    let int = |at: usize| text(at).map(|text| number(&text) as i64);
    let give = |found: Option<String>| Some(Ok(found.map_or(Value::null(Kind::Text), |found| Value::new(found, Kind::Text))));
    let count = |found: Option<usize>| Some(Ok(found.map_or(Value::null(Kind::Int), |found| Value::new(found, Kind::Int))));
    let size: usize = args.iter().map(|arg| arg.text.as_ref().map_or(0, String::len)).sum();
    match (name, args.len()) {
        ("lower" | "lcase", 1) => give(text(0).map(|text| text.to_lowercase())),
        ("upper" | "ucase", 1) => give(text(0).map(|text| text.to_uppercase())),
        ("trim" | "btrim", 1) => give(text(0).map(|text| text.trim_matches(' ').to_owned())),
        ("reverse", 1) => give(text(0).map(|text| text.chars().rev().collect())),
        ("length", 1) if maria => count(text(0).map(|text| text.len())),
        ("octet_length", 1) => count(text(0).map(|text| text.len())),
        ("length" | "char_length" | "character_length", 1) => count(text(0).map(|text| text.chars().count())),
        ("ascii" | "ord", 1) => count(text(0).map(|text| text.chars().next().map_or(0, |c| u32::from(c) as usize))),
        ("char" | "chr", 1) => give(int(0).and_then(|code| u32::try_from(code).ok().and_then(char::from_u32)).map(String::from)),
        ("md5", 1) => give(text(0).map(|text| hex(&md5::Md5::digest(text.as_bytes())))),
        ("sha1" | "sha", 1) if maria => give(text(0).map(|text| hex(&sha1::Sha1::digest(text.as_bytes())))),
        ("hex", 1) if maria => give(text(0).map(|text| hex(text.as_bytes()).to_uppercase())),
        ("concat", 1..) => {
            // PostgreSQL passes over NULL, MariaDB answers NULL.
            if maria && args.iter().any(|arg| arg.text.is_none()) { return give(None); }
            if size > MAX_TEXT { return Some(Err(Fault::TooHard)); }
            give(Some(args.iter().filter_map(|arg| arg.text.as_deref()).collect()))
        }
        ("concat_ws", 2..) if size.saturating_add(text(0).map_or(0, |sign| sign.len()).saturating_mul(args.len())) > MAX_TEXT => Some(Err(Fault::TooHard)),
        ("concat_ws", 2..) => give(text(0).map(|sign| args.iter().skip(1).filter_map(|arg| arg.text.clone()).collect::<Vec<_>>().join(&sign))),
        ("substring" | "substr" | "mid", 2 | 3) => {
            let (Some(text), Some(from)) = (text(0), int(1)) else { return give(None) };
            let size = if args.len() == 3 { int(2)? } else { i64::MAX };
            let length = i64::try_from(text.chars().count()).unwrap_or(i64::MAX);
            // Places count from 1, and in MariaDB from the end if they are negative.
            let start = if maria && from < 0 { length + from } else { from.saturating_sub(1) };
            if maria && (from == 0 || start < 0) { return give(Some(String::new())); }
            let end = start.saturating_add(size.max(0));
            give(Some(text.chars().skip(usize::try_from(start).unwrap_or(0)).take(usize::try_from(end.saturating_sub(start.max(0))).unwrap_or(0)).collect()))
        }
        ("left", 2) => give(text(0).zip(int(1)).map(|(text, size)| text.chars().take(usize::try_from(size).unwrap_or(0)).collect())),
        ("right", 2) => give(text(0).zip(int(1)).map(|(text, size)| {
            let skip = text.chars().count().saturating_sub(usize::try_from(size).unwrap_or(0));
            text.chars().skip(skip).collect()
        })),
        ("replace", 3) => {
            let (Some(whole), Some(old), Some(new)) = (text(0), text(1), text(2)) else { return give(None) };
            replaced(&whole, &old, &new).map_or(Some(Err(Fault::TooHard)), |text| give(Some(text)))
        }
        ("mod", 2) => Some(computed("%", args.first()?, args.get(1)?, maria)),
        ("coalesce", 1..) | ("ifnull", 2) => Some(Ok(args.iter().find(|arg| arg.text.is_some()).or(args.first())?.clone())),
        ("nullif", 2) => Some(Ok(if args.first() == args.get(1) { Value::null(args.first()?.kind) } else { args.first()?.clone() })),
        ("if", 3) if maria => {
            let on = text(0).is_some_and(|text| number(&text) != 0.0);
            Some(Ok(args.get(if on { 1 } else { 2 })?.clone()))
        }
        ("abs", 1) => Some(Ok(match text(0).map(|text| text.parse::<i64>()) {
            Some(Ok(number)) => Value::new(number.unsigned_abs(), Kind::Long),
            Some(Err(_)) => return Some(Err(Fault::TooHard)),
            None => Value::null(Kind::Long),
        })),
        _ => None,
    }
}
