//! What the fake cache holds for one visitor, and the commands that read and change it.

use crate::redis_data::{Entry, Stored};
use crate::redis_reply::{Asked, NO_INTEGER, unknown_subcommand};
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
    own: Vec<Entry>,
    /// Names of the entries that this visitor deleted.
    gone: Vec<String>,
    all_gone: bool,
    /// Commands between `MULTI` and `EXEC`.
    pub(crate) queue: Option<Vec<Vec<String>>>,
}

impl Session {
    pub(crate) fn new(id: u64, address: String, began: u64) -> Self {
        Self { id, address, began, ..Self::default() }
    }

    /// What this visitor finds now, with what they wrote and without what they deleted.
    pub(crate) fn entries(&self, asked: &Asked<'_>) -> Vec<Entry> {
        if self.db != 0 { return Vec::new(); }
        let own = |name: &str| self.own.iter().any(|entry| entry.name == name);
        let kept = asked.entries.iter().filter(|entry| !self.all_gone && !self.gone.contains(&entry.name) && !own(&entry.name));
        kept.chain(&self.own).cloned().collect()
    }

    fn remove(&mut self, name: &str) {
        self.own.retain(|entry| entry.name != name);
        if self.gone.len() < 4 * MAX_OWN { self.gone.push(name.to_owned()); }
    }

    /// Longer values, and more than some, are lost at once, as if the memory of the cache were full.
    fn write(&mut self, name: &str, value: &str, ttl: Option<u64>) {
        self.own.retain(|entry| entry.name != name);
        if name.len() + value.len() > MAX_VALUE { return self.remove(name); }
        if self.own.len() == MAX_OWN { self.own.remove(0); }
        self.own.push(Entry { name: name.to_owned(), value: Stored::Text(value.to_owned()), ttl });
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
        "RANDOMKEY" => entries.get(asked.now as usize % entries.len().max(1)).map_or(Reply::Nil, |entry| Reply::bulk(&entry.name)),
        "EXISTS" => Reply::Int(args[1..].iter().filter(|key| entries.iter().any(|entry| entry.name == **key)).count() as i64),
        "TYPE" => Reply::simple(match found.map(|entry| &entry.value) {
            Some(Stored::Text(_)) => "string",
            Some(Stored::Hash(_)) => "hash",
            None => "none",
        }),
        "TTL" | "PTTL" => Reply::Int(match found {
            Some(Entry { ttl: Some(left), .. }) => *left as i64 * if name == "TTL" { 1 } else { 1_000 },
            Some(_) => -1,
            None => -2,
        }),
        "OBJECT" => object(asked, &entries, args),
        "DUMP" => Reply::Nil,
        "DEL" | "UNLINK" => {
            let mut deleted = 0;
            for key in &args[1..] {
                if session.entries(asked).iter().any(|entry| entry.name == *key) {
                    session.remove(key);
                    deleted += 1;
                }
            }
            Reply::Int(deleted)
        }
        "EXPIRE" | "PERSIST" => match (found, args.get(2).map(|secs| secs.parse::<i64>())) {
            (_, Some(Err(_))) => Reply::err(NO_INTEGER),
            (None, _) => Reply::Int(0),
            (Some(entry), None) if entry.ttl.is_none() => Reply::Int(0),
            (Some(entry), secs) => {
                if let Stored::Text(text) = &entry.value {
                    session.write(key, text, secs.and_then(Result::ok).and_then(|secs| u64::try_from(secs).ok()));
                }
                Reply::Int(1)
            }
        },
        _ => write(session, name, args, found, text),
    }
}

fn write(session: &mut Session, name: &str, args: &[String], found: Option<&Entry>, old: Result<Option<&str>, Reply>) -> Reply {
    let key = &args[1];
    match name {
        "SET" => {
            let mut options = args[3..].iter().map(|option| option.to_ascii_uppercase());
            let (mut ttl, mut skip) = (None, false);
            while let Some(option) = options.next() {
                match option.as_str() {
                    "NX" => skip |= found.is_some(),
                    "XX" => skip |= found.is_none(),
                    "KEEPTTL" => ttl = found.and_then(|entry| entry.ttl),
                    "EX" | "PX" => match options.next().map(|time| time.parse::<u64>()) {
                        Some(Ok(time)) => ttl = Some(if option == "EX" { time } else { time.div_ceil(1_000) }),
                        Some(Err(_)) => return Reply::err(NO_INTEGER),
                        None => return Reply::err("syntax error"),
                    },
                    _ => return Reply::err("syntax error"),
                }
            }
            if skip { return Reply::Nil; }
            session.write(key, &args[2], ttl);
            Reply::ok()
        }
        "SETEX" => match args[2].parse::<i64>() {
            Err(_) => Reply::err(NO_INTEGER),
            Ok(secs) => {
                session.write(key, &args[3], u64::try_from(secs).ok());
                Reply::ok()
            }
        },
        "SETNX" if found.is_some() => Reply::Int(0),
        "SETNX" => {
            session.write(key, &args[2], None);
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
            session.write(key, &new, found.and_then(|entry| entry.ttl));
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
