//! What Redis answers. Texts of errors are those of the version that the node names.

use sha1::{Digest, Sha1};

use crate::persist::DecoyState;
use crate::redis_data::Entry;
use crate::redis_info::{info, last_save, version};
use crate::redis_server::{client, config, hello, server};
use crate::redis_store::{Session, data};
use crate::redis_wire::Reply;

pub(crate) const NO_INTEGER: &str = "value is not an integer or out of range";

/// Names of commands with the fewest and the most arguments, the name counts as one.
const COMMANDS: &[(&str, usize, usize)] = &[
    ("ACL", 2, 99), ("APPEND", 3, 3), ("AUTH", 2, 99), ("BGREWRITEAOF", 1, 1), ("BGSAVE", 1, 99), ("CLIENT", 2, 99), ("CLUSTER", 2, 99),
    ("COMMAND", 1, 99), ("CONFIG", 2, 99), ("DBSIZE", 1, 1), ("DEBUG", 2, 99), ("DECR", 2, 2), ("DEL", 2, 99), ("DISCARD", 1, 1), ("DUMP", 2, 2),
    ("ECHO", 2, 2), ("EVAL", 3, 99), ("EXEC", 1, 1), ("EXISTS", 2, 99), ("EXPIRE", 3, 99), ("FLUSHALL", 1, 99), ("FLUSHDB", 1, 99), ("GET", 2, 2),
    ("GETSET", 3, 3), ("HELLO", 1, 99), ("HEXISTS", 3, 3), ("HGET", 3, 3), ("HGETALL", 2, 2), ("HKEYS", 2, 2), ("HLEN", 2, 2),
    ("HMGET", 3, 99), ("HVALS", 2, 2), ("INCR", 2, 2), ("INFO", 1, 99), ("KEYS", 2, 2), ("LASTSAVE", 1, 1), ("LATENCY", 2, 99), ("LLEN", 2, 2),
    ("LRANGE", 4, 4), ("MEMORY", 2, 99), ("MGET", 2, 99), ("MODULE", 2, 99), ("MONITOR", 1, 1), ("MULTI", 1, 1), ("OBJECT", 2, 99),
    ("PERSIST", 2, 2), ("PING", 1, 2), ("PSUBSCRIBE", 2, 99), ("PTTL", 2, 2), ("PUBLISH", 3, 3), ("QUIT", 1, 99), ("RANDOMKEY", 1, 1),
    ("READONLY", 1, 1), ("REPLICAOF", 3, 3), ("RESTORE", 4, 99), ("ROLE", 1, 1), ("SAVE", 1, 1), ("SCAN", 2, 99), ("SCARD", 2, 2),
    ("SCRIPT", 2, 99), ("SELECT", 2, 2), ("SET", 3, 99), ("SETEX", 4, 4), ("SETNX", 3, 3), ("SLAVEOF", 3, 3), ("SLOWLOG", 2, 99),
    ("SMEMBERS", 2, 2), ("STRLEN", 2, 2), ("SUBSCRIBE", 2, 99), ("TIME", 1, 1), ("TTL", 2, 2), ("TYPE", 2, 2), ("UNLINK", 2, 99),
    ("WAIT", 3, 3), ("WATCH", 2, 99), ("XLEN", 2, 2), ("ZCARD", 2, 2), ("ZRANGE", 4, 99), ("RESET", 1, 1), ("SHUTDOWN", 1, 3),
    // What they write is lost, as if the memory of the cache were full.
    ("HDEL", 3, 99), ("HMSET", 4, 99), ("HSET", 4, 99), ("LPOP", 2, 3), ("LPUSH", 3, 99), ("RPOP", 2, 3), ("RPUSH", 3, 99), ("SADD", 3, 99),
    ("SPOP", 2, 3), ("SREM", 3, 99), ("ZADD", 4, 99), ("ZREM", 3, 99), ("ZSCORE", 3, 3),
];

pub(crate) struct Asked<'a> {
    pub(crate) state: &'a DecoyState,
    pub(crate) entries: Vec<Entry>,
    pub(crate) now: u64,
}

impl Asked<'_> {
    pub(crate) fn is_old(&self) -> bool {
        version(&self.state.company).is_old
    }
}

pub(crate) fn wrong_number(name: &str) -> Reply {
    Reply::err(format!("wrong number of arguments for '{}' command", name.to_ascii_lowercase()))
}

pub(crate) fn unknown_subcommand(asked: &Asked<'_>, command: &str, sub: &str) -> Reply {
    if !asked.is_old() { return Reply::err(format!("unknown subcommand '{sub:.128}'. Try {command} HELP.")); }
    let end = if command == "CLIENT" { "" } else { "." };
    Reply::err(format!("Unknown subcommand or wrong number of arguments for '{sub:.128}'. Try {command} HELP{end}"))
}

fn unknown_command(asked: &Asked<'_>, args: &[String]) -> Reply {
    let (open, close, between) = if asked.is_old() { ('`', '`', ", ") } else { ('\'', '\'', " ") };
    let mut shown = String::new();
    for arg in args.iter().skip(1) {
        let room = 128usize.saturating_sub(shown.len());
        if room == 0 { break; }
        shown.push_str(&format!("{open}{arg:.room$}{close}{between}"));
    }
    Reply::err(format!("unknown command {open}{:.128}{close}, with args beginning with: {shown}", args[0]))
}

/// The answer, and whether the connection ends after it.
pub(crate) fn answer(asked: &Asked<'_>, session: &mut Session, args: &[String]) -> (Reply, bool) {
    let name = args[0].to_ascii_uppercase();
    let is_known = |known: &str| known == name && !(known == "RESET" && asked.is_old());
    let Some((_, fewest, most)) = COMMANDS.iter().find(|(known, ..)| is_known(known)) else {
        return (unknown_command(asked, args), false);
    };
    if args.len() < *fewest || args.len() > *most { return (wrong_number(&name), false); }
    if let Some(queue) = &mut session.queue && !matches!(name.as_str(), "EXEC" | "DISCARD" | "MULTI" | "QUIT") {
        queue.push(args.to_vec());
        return (Reply::simple("QUEUED"), false);
    }
    let reply = match name.as_str() {
        "QUIT" => return (Reply::ok(), true),
        "MULTI" if session.queue.is_some() => Reply::err("MULTI calls can not be nested"),
        "MULTI" => {
            session.queue = Some(Vec::new());
            Reply::ok()
        }
        "EXEC" => match session.queue.take() {
            Some(queue) => Reply::Array(queue.iter().map(|args| answer(asked, session, args).0).collect()),
            None => Reply::err("EXEC without MULTI"),
        },
        "DISCARD" => if session.queue.take().is_some() { Reply::ok() } else { Reply::err("DISCARD without MULTI") },
        "HELLO" => hello(asked, session, &args[1..]),
        "CONFIG" => config(asked, session, args),
        "CLIENT" => client(asked, session, args),
        "INFO" => {
            if asked.is_old() && args.len() > 2 { return (Reply::err("syntax error"), false); }
            Reply::Verbatim(info(asked.state, &args[1..], &session.entries(asked)))
        }
        _ => server(asked, session, &name, args).unwrap_or_else(|| data(asked, session, &name, args)),
    };
    (reply, false)
}

/// `EVAL`, whose sandbox attackers try to leave: the libraries for that are not there.
pub(crate) fn eval(asked: &Asked<'_>, script: &str) -> Reply {
    let digest: String = Sha1::digest(script).iter().map(|byte| format!("{byte:02x}")).collect();
    let missing = ["package", "io", "os", "require", "dofile", "loadfile"].into_iter()
        .filter_map(|name| script.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').position(|word| word == name).map(|at| (at, name))).min();
    if let Some((_, name)) = missing {
        let text = format!("Script attempted to access nonexistent global variable '{name}'");
        return Reply::err(if asked.is_old() {
            format!("Error running script (call to f_{digest}): @enable_strict_lua:15: user_script:1: {text}")
        } else {
            format!("user_script:1: {text} script: {digest}, on @user_script:1.")
        });
    }
    let value = script.trim().trim_end_matches(';').strip_prefix("return ").map(str::trim).unwrap_or_default();
    let quoted = |sign: char| value.strip_prefix(sign).and_then(|rest| rest.strip_suffix(sign)).filter(|text| !text.contains(sign));
    match (value.parse::<i64>(), quoted('\'').or(quoted('"'))) {
        (Ok(number), _) => Reply::Int(number),
        (_, Some(text)) => Reply::bulk(text),
        _ => Reply::Nil,
    }
}

pub(crate) fn saved_at(asked: &Asked<'_>) -> Reply {
    Reply::Int(last_save(&asked.state.company, asked.now) as i64)
}
