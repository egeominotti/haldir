//! What the fake cache holds for one visitor, and the commands that read and change it.

use crate::redis_data::{Entry, Stored};
use crate::redis_expiry::{end_of, expire};
use crate::redis_reply::{Asked, NO_INTEGER, Queue, unknown_subcommand, wrong_number};
use crate::redis_wire::Reply;
use crate::words::fits;

/// What a visitor may write in one session. It is forgotten with the connection.
const MAX_OWN: usize = 8;
const MAX_VALUE: usize = 1024;

const WRONG_TYPE: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";

#[derive(Default)]
pub(crate) struct Session {
    pub(crate) resp3: bool,
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) address: String,
    pub(crate) began: u64,
    pub(crate) db: u8,
    /// Settings that this visitor changed.
    pub(crate) changed: Vec<(String, String)>,
    /// What this visitor wrote, and when it runs out.
    own: Vec<(Entry, Option<u64>)>,
    /// Names of the entries of the company that this visitor deleted.
    gone: Vec<String>,
    all_gone: bool,
    pub(crate) queue: Option<Queue>,
}

impl Session {
    pub(crate) fn new(id: u64, address: String, began: u64) -> Self {
        Self { id, address, began, ..Self::default() }
    }

    /// What this visitor finds now, with what they wrote and without what they deleted.
    pub(crate) fn entries(&self, asked: &Asked<'_>) -> Vec<Entry> {
        if self.db != 0 { return Vec::new(); }
        let own = |name: &str| self.own.iter().any(|(entry, _)| entry.name == name);
        let kept = asked.entries.iter().filter(|entry| !self.all_gone && !self.gone.contains(&entry.name) && !own(&entry.name)).cloned();
        let own = self.own.iter().filter(|(_, end)| end.is_none_or(|end| end > asked.now_ms));
        kept.chain(own.map(|(entry, end)| Entry { ttl: end.map(|end| end - asked.now_ms), ..entry.clone() })).collect()
    }

    fn remove(&mut self, asked: &Asked<'_>, name: &str) {
        self.own.retain(|(entry, _)| entry.name != name);
        if asked.entries.iter().any(|entry| entry.name == name) && !self.gone.iter().any(|gone| gone == name) { self.gone.push(name.to_owned()); }
    }

    /// Longer values, and more than some, are lost at once, as if the memory of the cache were full.
    /// `end` is `Some(None)` for a value that has run out already.
    pub(crate) fn write(&mut self, asked: &Asked<'_>, name: &str, value: Stored, end: Option<Option<u64>>) {
        self.remove(asked, name);
        let size = name.len() + match &value {
            Stored::Text(text) => text.len(),
            Stored::Hash(fields) => fields.iter().map(|(name, value)| name.len() + value.len()).sum(),
        };
        if size > MAX_VALUE || end == Some(None) { return; }
        if self.own.len() == MAX_OWN { self.own.remove(0); }
        self.own.push((Entry { name: name.to_owned(), value, ttl: None }, end.flatten()));
    }

    pub(crate) fn flush(&mut self) {
        self.own.clear();
        self.all_gone = true;
    }
}

type Fields = [(String, String)];

pub(crate) fn data(asked: &Asked<'_>, session: &mut Session, name: &str, args: &[String]) -> Reply {
    let entries = session.entries(asked);
    let key = args.get(1).map_or("", String::as_str);
    let found = entries.iter().find(|entry| entry.name == key);
    let hash = |answer: &dyn Fn(&Fields) -> Reply| match found.map(|entry| &entry.value) {
        Some(Stored::Hash(fields)) => answer(fields),
        Some(Stored::Text(_)) => Reply::Error(WRONG_TYPE.to_owned()),
        None => answer(&[]),
    };
    let text = match found.map(|entry| &entry.value) {
        Some(Stored::Text(text)) => Ok(Some(text.as_str())),
        Some(Stored::Hash(_)) => Err(Reply::Error(WRONG_TYPE.to_owned())),
        None => Ok(None),
    };
    let or_nil = |text: Option<&str>| text.map_or(Reply::Nil, Reply::bulk);
    match name {
        "GET" => text.map_or_else(|wrong| wrong, or_nil),
        "STRLEN" => text.map_or_else(|wrong| wrong, |text| Reply::Int(text.map_or(0, str::len) as i64)),
        "MGET" => Reply::Array(args[1..].iter().map(|key| entries.iter().find(|entry| entry.name == *key).map_or(Reply::Nil, |entry| match &entry.value {
            Stored::Text(text) => Reply::bulk(text),
            Stored::Hash(_) => Reply::Nil,
        })).collect()),
        "HGETALL" => hash(&|fields| Reply::Map(fields.iter().map(|(name, value)| (Reply::bulk(name), Reply::bulk(value))).collect())),
        "HKEYS" => hash(&|fields| Reply::list(fields.iter().map(|(name, _)| name.clone()))),
        "HVALS" => hash(&|fields| Reply::list(fields.iter().map(|(_, value)| value.clone()))),
        "HLEN" => hash(&|fields| Reply::Int(fields.len() as i64)),
        "HGET" | "HMGET" | "HEXISTS" => hash(&|fields| {
            let mut found = args[2..].iter().map(|wanted| fields.iter().find(|(name, _)| name == wanted).map(|(_, value)| value.as_str()));
            match name {
                "HMGET" => Reply::Array(found.map(or_nil).collect()),
                "HGET" => or_nil(found.next().flatten()),
                _ => Reply::Int(i64::from(found.next().flatten().is_some())),
            }
        }),
        "LRANGE" | "SMEMBERS" | "ZRANGE" | "LLEN" | "SCARD" | "ZCARD" | "XLEN" => match found {
            Some(_) => Reply::Error(WRONG_TYPE.to_owned()),
            None if name.ends_with("LEN") || name.ends_with("CARD") => Reply::Int(0),
            None => Reply::Array(Vec::new()),
        },
        // Each field needs a value.
        "HSET" | "HMSET" if args.len() % 2 == 1 => wrong_number(name),
        "HSET" | "HMSET" | "HDEL" if matches!(text, Ok(Some(_))) => Reply::Error(WRONG_TYPE.to_owned()),
        "HMSET" => Reply::ok(),
        "HSET" => Reply::Int(args.len() as i64 / 2 - 1),
        "LPUSH" | "RPUSH" | "SADD" | "ZADD" | "LPOP" | "RPOP" | "SPOP" | "SREM" | "ZREM" | "ZSCORE" if found.is_some() => Reply::Error(WRONG_TYPE.to_owned()),
        "ZADD" => Reply::Int(args.len() as i64 / 2 - 1),
        "LPUSH" | "RPUSH" | "SADD" => Reply::Int(args.len() as i64 - 2),
        "HDEL" | "SREM" | "ZREM" => Reply::Int(0),
        "LPOP" | "RPOP" | "SPOP" | "ZSCORE" => Reply::Nil,
        "KEYS" => Reply::list(entries.iter().filter(|entry| fits(key, &entry.name)).map(|entry| entry.name.clone())),
        "SCAN" => scan(&entries, args),
        "DBSIZE" => Reply::Int(entries.len() as i64),
        "RANDOMKEY" => entries.get(asked.now_ms as usize % entries.len().max(1)).map_or(Reply::Nil, |entry| Reply::bulk(&entry.name)),
        "EXISTS" => Reply::Int(args[1..].iter().filter(|key| entries.iter().any(|entry| entry.name == **key)).count() as i64),
        "TYPE" => Reply::simple(match found.map(|entry| &entry.value) {
            Some(Stored::Text(_)) => "string",
            Some(Stored::Hash(_)) => "hash",
            None => "none",
        }),
        "TTL" | "PTTL" => Reply::Int(match found {
            Some(Entry { ttl: Some(left), .. }) => (if name == "TTL" { (left + 500) / 1_000 } else { *left }) as i64,
            Some(_) => -1,
            None => -2,
        }),
        "OBJECT" => object(asked, &entries, args),
        "DUMP" => Reply::Nil,
        "DEL" | "UNLINK" => {
            let mut deleted = 0;
            for key in &args[1..] {
                if session.entries(asked).iter().any(|entry| entry.name == *key) {
                    session.remove(asked, key);
                    deleted += 1;
                }
            }
            Reply::Int(deleted)
        }
        "EXPIRE" | "PEXPIRE" => expire(asked, session, name, args, found),
        "PERSIST" => match found {
            Some(entry) if entry.ttl.is_some() => {
                session.write(asked, key, entry.value.clone(), None);
                Reply::Int(1)
            }
            _ => Reply::Int(0),
        },
        _ => write(asked, session, name, args, found, text),
    }
}

/// `SET` with its options, of which version 7.0 knows more.
fn set(asked: &Asked<'_>, session: &mut Session, args: &[String], found: Option<&Entry>, old: Result<Option<&str>, Reply>) -> Result<Reply, Reply> {
    let syntax = || Reply::err("syntax error");
    let mut options = args.iter().skip(3);
    let (mut time, mut keeps, mut only, mut gets) = (None, false, None, false);
    while let Some(option) = options.next() {
        let option = option.to_ascii_uppercase();
        match option.as_str() {
            "NX" | "XX" if only.as_ref().is_none_or(|known| *known == option) => only = Some(option),
            "KEEPTTL" if time.is_none() => keeps = true,
            "GET" if !asked.is_old() => gets = true,
            "EX" | "PX" | "EXAT" | "PXAT" if time.is_none() && !keeps && !(asked.is_old() && option.ends_with("AT")) => {
                time = Some((option, options.next().ok_or_else(syntax)?));
            }
            _ => return Err(syntax()),
        }
    }
    let end = match time {
        Some((unit, time)) => Some(end_of(asked, "set", &unit, time)?),
        None => found.filter(|_| keeps).and_then(|entry| entry.ttl).map(|left| Some(asked.now_ms + left)),
    };
    let before = if gets { Some(old?.map_or(Reply::Nil, Reply::bulk)) } else { None };
    if only.is_some_and(|only| (only == "NX") == found.is_some()) { return Ok(before.unwrap_or(Reply::Nil)); }
    session.write(asked, &args[1], Stored::Text(args[2].clone()), end);
    Ok(before.unwrap_or_else(Reply::ok))
}

fn write(asked: &Asked<'_>, session: &mut Session, name: &str, args: &[String], found: Option<&Entry>, old: Result<Option<&str>, Reply>) -> Reply {
    let key = &args[1];
    match name {
        "SET" => set(asked, session, args, found, old).unwrap_or_else(|refused| refused),
        "SETEX" | "PSETEX" => match end_of(asked, name, if name == "SETEX" { "EX" } else { "PX" }, &args[2]) {
            Err(refused) => refused,
            Ok(end) => {
                session.write(asked, key, Stored::Text(args[3].clone()), Some(end));
                Reply::ok()
            }
        },
        "SETNX" if found.is_some() => Reply::Int(0),
        "SETNX" => {
            session.write(asked, key, Stored::Text(args[2].clone()), None);
            Reply::Int(1)
        }
        _ => {
            let old = match old {
                Ok(old) => old.unwrap_or_default().to_owned(),
                Err(wrong) => return wrong,
            };
            let step = if name == "INCR" { 1 } else { -1 };
            let (new, reply) = match name {
                "GETSET" => (args[2].clone(), if found.is_some() { Reply::Bulk(old) } else { Reply::Nil }),
                "APPEND" => {
                    let new = old + &args[2];
                    let size = new.len() as i64;
                    (new, Reply::Int(size))
                }
                _ => match (if old.is_empty() { Ok(0) } else { old.parse::<i64>() }).ok().and_then(|number| number.checked_add(step)) {
                    Some(number) => (number.to_string(), Reply::Int(number)),
                    None => return Reply::err(NO_INTEGER),
                },
            };
            // `GETSET` forgets the time, the others keep it.
            let left = found.filter(|_| name != "GETSET").and_then(|entry| entry.ttl);
            session.write(asked, key, Stored::Text(new), left.map(|left| Some(asked.now_ms + left)));
            reply
        }
    }
}

fn scan(entries: &[Entry], args: &[String]) -> Reply {
    if args[1].parse::<u64>().is_err() { return Reply::err("invalid cursor"); }
    let (mut pattern, mut kind) = ("*", None);
    for option in args[2..].chunks(2) {
        match (option[0].to_ascii_uppercase().as_str(), option.get(1)) {
            ("MATCH", Some(value)) => pattern = value,
            ("TYPE", Some(value)) => kind = Some(value.to_ascii_lowercase()),
            ("COUNT", Some(value)) => match value.parse::<i64>() {
                Err(_) => return Reply::err(NO_INTEGER),
                Ok(..=0) => return Reply::err("syntax error"),
                Ok(_) => {}
            },
            _ => return Reply::err("syntax error"),
        }
    }
    let is_kind = |entry: &Entry| kind.as_deref().is_none_or(|kind| kind == if matches!(entry.value, Stored::Text(_)) { "string" } else { "hash" });
    let names = entries.iter().filter(|entry| fits(pattern, &entry.name) && is_kind(entry)).map(|entry| entry.name.clone());
    Reply::Array(vec![Reply::bulk("0"), Reply::list(names)])
}

fn object(asked: &Asked<'_>, entries: &[Entry], args: &[String]) -> Reply {
    let found = args.get(2).and_then(|key| entries.iter().find(|entry| entry.name == *key));
    match (args[1].to_ascii_uppercase().as_str(), found) {
        ("ENCODING" | "IDLETIME" | "REFCOUNT" | "FREQ", None) if args.len() == 3 => Reply::Nil,
        ("ENCODING", Some(entry)) => Reply::bulk(match &entry.value {
            Stored::Hash(fields) if fields.iter().any(|(_, value)| value.len() > 64) => "hashtable",
            Stored::Hash(_) => if asked.is_old() { "ziplist" } else { "listpack" },
            Stored::Text(text) if text.parse::<i64>().is_ok() => "int",
            Stored::Text(text) => if text.len() <= 44 { "embstr" } else { "raw" },
        }),
        ("IDLETIME", Some(entry)) => Reply::Int(asked.state.company.number(&entry.name, 3, 900) as i64),
        ("REFCOUNT", Some(_)) => Reply::Int(1),
        _ => unknown_subcommand(asked, "OBJECT", &args[1]),
    }
}
