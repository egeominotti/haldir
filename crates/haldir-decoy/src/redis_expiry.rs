//! When an entry of the cache runs out. Versions 6.0 and 7.0 read odd times differently.

use crate::redis_data::Entry;
use crate::redis_reply::{Asked, NO_INTEGER, wrong_number};
use crate::redis_store::Session;
use crate::redis_wire::Reply;

/// The time in milliseconds at which `EX 10` and the like end. `None` if that is over already.
pub(crate) fn end_of(asked: &Asked<'_>, command: &str, unit: &str, time: &str) -> Result<Option<u64>, Reply> {
    let command = command.to_ascii_lowercase();
    let time: i64 = time.parse().map_err(|_| Reply::err(NO_INTEGER))?;
    let invalid = || Reply::err(if asked.is_old() { format!("invalid expire time in {command}") } else { format!("invalid expire time in '{command}' command") });
    // Only `EXPIRE` takes a time in the past.
    if time <= 0 && !command.ends_with("expire") { return Err(invalid()); }
    let factor = if unit.starts_with('P') { 1 } else { 1_000 };
    let from = if unit.ends_with("AT") { 0 } else { asked.now_ms as i64 };
    let end = match asked.is_old() {
        // It does not notice that a number gets too large.
        true => time.wrapping_mul(factor).wrapping_add(from),
        false => time.checked_mul(factor).and_then(|time| time.checked_add(from)).ok_or_else(invalid)?,
    };
    Ok(u64::try_from(end).ok().filter(|end| *end > asked.now_ms))
}

/// `EXPIRE` and `PEXPIRE`
pub(crate) fn expire(asked: &Asked<'_>, session: &mut Session, name: &str, args: &[String], found: Option<&Entry>) -> Reply {
    if asked.is_old() && args.len() > 3 { return wrong_number(name); }
    let mut flags = Vec::new();
    for option in args.iter().skip(3) {
        let flag = option.to_ascii_uppercase();
        if !["NX", "XX", "GT", "LT"].contains(&flag.as_str()) { return Reply::err(format!("Unsupported option {option:.128}")); }
        flags.push(flag);
    }
    let has = |flag: &str| flags.iter().any(|known| known == flag);
    if has("NX") && (has("XX") || has("GT") || has("LT")) { return Reply::err("NX and XX, GT or LT options at the same time are not compatible"); }
    if has("GT") && has("LT") { return Reply::err("GT and LT options at the same time are not compatible"); }
    let end = match end_of(asked, name, if name == "PEXPIRE" { "PX" } else { "EX" }, args.get(2).map_or("", String::as_str)) {
        Ok(end) => end,
        Err(refused) => return refused,
    };
    let Some(entry) = found else { return Reply::Int(0) };
    let left = end.map_or(0, |end| end - asked.now_ms);
    let stays = has("NX") && entry.ttl.is_some() || has("XX") && entry.ttl.is_none()
        || has("GT") && entry.ttl.is_none_or(|before| left <= before) || has("LT") && entry.ttl.is_some_and(|before| left >= before);
    if stays { return Reply::Int(0); }
    session.write(asked, &entry.name, entry.value.clone(), Some(end));
    Reply::Int(1)
}
