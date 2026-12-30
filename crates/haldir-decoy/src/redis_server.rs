//! Commands about the server and the connection.

use crate::persist::now_unix_us;
use crate::persist::sanitize_decoy_text;
use crate::redis_info::{settings, version};
use crate::redis_reply::{Asked, NO_INTEGER, eval, saved_at, unknown_subcommand, wrong_number};
use crate::redis_store::Session;
use crate::redis_wire::Reply;
use crate::words::Pattern;

const NO_PASSWORD: &str = "AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?";
const PROTECTED: [&str; 3] = ["dir", "dbfilename", "logfile"];
/// Folders of Debian that the user `redis` may enter, those where it may write come first.
const FOLDERS: [&str; 20] = [
    "/var/lib/redis", "/tmp", "/var/tmp", "/dev/shm", "/", "/etc", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/redis",
    "/home", "/opt", "/run", "/usr", "/usr/bin", "/var", "/var/lib", "/var/log", "/var/spool", "/var/spool/cron",
];
const WRITABLE: usize = 4;

fn not_allowed(command: &str) -> Reply {
    let option = command.to_ascii_lowercase();
    Reply::err(format!("{command} command not allowed. If the enable-{option}-command option is set to \"local\", you can run it from a local connection, otherwise you need to set this option in the configuration file, and then restart the server."))
}

/// `None` for commands about data.
pub(crate) fn server(asked: &Asked<'_>, session: &mut Session, name: &str, args: &[String]) -> Option<Reply> {
    let old = asked.is_old();
    let sub = args.get(1).map(|sub| sub.to_ascii_uppercase()).unwrap_or_default();
    let unknown = || unknown_subcommand(asked, name, &args[1]);
    Some(match name {
        "PING" => args.get(1).map_or_else(|| Reply::simple("PONG"), Reply::bulk),
        "ECHO" => Reply::bulk(&args[1]),
        "AUTH" => auth(asked, &args[1..]),
        "SELECT" => match args[1].parse::<i64>() {
            Ok(db) if (0..16).contains(&db) => {
                session.db = db as u8;
                Reply::ok()
            }
            Ok(_) => Reply::err("DB index is out of range"),
            Err(_) => Reply::err(if old { "invalid DB index" } else { NO_INTEGER }),
        },
        "FLUSHALL" | "FLUSHDB" => {
            if args.len() > 2 || !matches!(sub.as_str(), "" | "ASYNC" | "SYNC") { return Some(Reply::err("syntax error")); }
            session.flush();
            Reply::ok()
        }
        "SAVE" => {
            let dir = session.settings(asked).find(|(name, _)| *name == "dir").map(|(_, value)| value).unwrap_or_default();
            // The error has no text in this version either.
            if FOLDERS.iter().position(|known| *known == dir).is_some_and(|at| at >= WRITABLE) { Reply::Error("ERR".to_owned()) } else { Reply::ok() }
        }
        "BGSAVE" if args.len() > 2 || !matches!(sub.as_str(), "" | "SCHEDULE") => Reply::err("syntax error"),
        "BGSAVE" => Reply::simple("Background saving started"),
        "BGREWRITEAOF" => Reply::simple("Background append only file rewriting started"),
        "LASTSAVE" => saved_at(asked),
        "TIME" => {
            let now = now_unix_us();
            Reply::list([(now / 1_000_000).to_string(), (now % 1_000_000).to_string()])
        }
        "SLAVEOF" | "REPLICAOF" => match args[2].parse::<i64>() {
            _ if sub == "NO" && args[2].eq_ignore_ascii_case("one") => Reply::ok(),
            Ok(_) => Reply::ok(),
            Err(_) => Reply::err(if old { NO_INTEGER } else { "Invalid master port" }),
        },
        "ROLE" => Reply::Array(vec![Reply::bulk("master"), Reply::Int(0), Reply::Array(Vec::new())]),
        "COMMAND" => match sub.as_str() {
            "COUNT" => Reply::Int(if old { 205 } else { 240 }),
            "" | "DOCS" | "INFO" | "LIST" if !old || sub != "DOCS" => Reply::Array(Vec::new()),
            _ => unknown(),
        },
        "MODULE" => match sub.as_str() {
            "LIST" => Reply::Array(Vec::new()),
            "LOAD" | "UNLOAD" if !old => not_allowed("MODULE"),
            "LOAD" => Reply::err("Error loading the extension. Please check the server logs."),
            "UNLOAD" => Reply::err("Error unloading module: no such module with that name"),
            _ => unknown(),
        },
        "DEBUG" if !old => not_allowed("DEBUG"),
        "DEBUG" => match sub.as_str() {
            "OBJECT" => Reply::err("no such key"),
            "SLEEP" | "JMAP" => Reply::ok(),
            _ => unknown(),
        },
        "EVAL" => match args[2].parse::<i64>() {
            Ok(_) => eval(asked, &args[1]),
            Err(_) => Reply::err(NO_INTEGER),
        },
        "SCRIPT" => match sub.as_str() {
            "FLUSH" => Reply::ok(),
            "KILL" => Reply::Error("NOTBUSY No scripts in execution right now.".to_owned()),
            "EXISTS" => Reply::Array(args[2..].iter().map(|_| Reply::Int(0)).collect()),
            _ => unknown(),
        },
        "SLOWLOG" => match sub.as_str() {
            "GET" => Reply::Array(Vec::new()),
            "LEN" => Reply::Int(0),
            "RESET" => Reply::ok(),
            _ => unknown(),
        },
        "LATENCY" if matches!(sub.as_str(), "LATEST" | "HISTORY") => Reply::Array(Vec::new()),
        "MEMORY" if sub == "USAGE" && args.len() == 3 => {
            session.entries(asked).iter().find(|entry| entry.name == args[2]).map_or(Reply::Nil, |entry| Reply::Int(56 + entry.name.len() as i64))
        }
        "CLUSTER" if old || matches!(sub.as_str(), "INFO" | "NODES" | "SLOTS" | "SHARDS" | "MYID" | "MEET" | "KEYSLOT") => {
            Reply::err("This instance has cluster support disabled")
        }
        "READONLY" => Reply::err("This instance has cluster support disabled"),
        "ACL" => match sub.as_str() {
            "WHOAMI" => Reply::bulk("default"),
            "USERS" => Reply::list(["default".to_owned()]),
            "LIST" => Reply::list([if old { "user default on nopass ~* +@all" } else { "user default on nopass ~* &* +@all" }.to_owned()]),
            _ => unknown(),
        },
        "LATENCY" | "MEMORY" | "CLUSTER" => unknown(),
        "RESET" => Reply::simple("RESET"),
        "SHUTDOWN" => Reply::err("Errors trying to SHUTDOWN. Check logs."),
        "MONITOR" | "WATCH" => Reply::ok(),
        "PUBLISH" | "WAIT" => Reply::Int(0),
        "SUBSCRIBE" | "PSUBSCRIBE" => Reply::Array(vec![Reply::bulk(name.to_ascii_lowercase()), Reply::bulk(&args[1]), Reply::Int(1)]),
        "RESTORE" => Reply::err("DUMP payload version or checksum are wrong"),
        _ => return None,
    })
}

fn auth(asked: &Asked<'_>, args: &[String]) -> Reply {
    match args {
        [_] => Reply::err(NO_PASSWORD),
        [user, _] if user == "default" => Reply::ok(),
        [_, _] if asked.is_old() => Reply::Error("WRONGPASS invalid username-password pair".to_owned()),
        [_, _] => Reply::Error("WRONGPASS invalid username-password pair or user is disabled.".to_owned()),
        _ => Reply::err("syntax error"),
    }
}

pub(crate) fn hello(asked: &Asked<'_>, session: &mut Session, args: &[String]) -> Reply {
    let old = asked.is_old();
    match args.first().map(|version| version.parse::<i64>()) {
        None if old => return wrong_number("HELLO"),
        None => {}
        Some(Ok(version @ 2..=3)) => session.resp3 = version == 3,
        Some(Err(_)) if !old => return Reply::err("Protocol version is not an integer or out of range"),
        Some(_) => return Reply::Error("NOPROTO unsupported protocol version".to_owned()),
    }
    let mut rest = args.get(1..).unwrap_or_default();
    while let Some((option, values)) = rest.split_first() {
        let used = match (option.to_ascii_uppercase().as_str(), values) {
            ("AUTH", [user, password, ..]) => {
                let reply = auth(asked, &[user.clone(), password.clone()]);
                if matches!(reply, Reply::Error(_)) { return reply; }
                2
            }
            ("SETNAME", [name, ..]) => {
                if let Some(refused) = session.rename(name) { return refused; }
                1
            }
            _ => return Reply::err(format!("Syntax error in HELLO option '{option:.128}'")),
        };
        rest = values.get(used..).unwrap_or_default();
    }
    let field = |name: &str, value| (Reply::bulk(name), value);
    Reply::Map(vec![
        field("server", Reply::bulk("redis")), field("version", Reply::bulk(version(&asked.state.company).number)),
        field("proto", Reply::Int(if session.resp3 { 3 } else { 2 })), field("id", Reply::Int(session.id as i64)),
        field("mode", Reply::bulk("standalone")), field("role", Reply::bulk("master")), field("modules", Reply::Array(Vec::new())),
    ])
}

impl Session {
    /// All settings, with what this visitor changed.
    fn settings<'s>(&'s self, asked: &Asked<'s>) -> impl Iterator<Item = (&'static str, String)> + 's {
        settings(&asked.state.company).map(|(name, value)| {
            let changed = self.changed.iter().rev().find(|(known, _)| known == name).map(|(_, value)| value.clone());
            (name, changed.unwrap_or(value))
        })
    }

    /// Gives the connection a name, or says why not.
    fn rename(&mut self, name: &str) -> Option<Reply> {
        if name.contains(|c: char| !('!'..='~').contains(&c)) { return Some(Reply::err("Client names cannot contain spaces, newlines or special characters.")); }
        self.name = name.chars().take(64).collect();
        None
    }
}

pub(crate) fn config(asked: &Asked<'_>, session: &mut Session, args: &[String]) -> Reply {
    let old = asked.is_old();
    let sub = args[1].to_ascii_uppercase();
    match (sub.as_str(), &args[2..]) {
        ("GET", patterns) if patterns.len() == 1 || (!old && !patterns.is_empty()) => {
            let patterns: Vec<Pattern> = patterns.iter().map(|pattern| Pattern::of(&pattern.to_ascii_lowercase())).collect();
            let found = session.settings(asked).filter(|(name, _)| patterns.iter().any(|pattern| pattern.fits(name)));
            Reply::Map(found.map(|(name, value)| (Reply::bulk(name), Reply::bulk(value))).collect())
        }
        ("SET", [name, value]) => set(asked, session, &name.to_ascii_lowercase(), value),
        ("GET" | "SET", _) if !old => Reply::err(format!("wrong number of arguments for 'config|{}' command", sub.to_ascii_lowercase())),
        ("RESETSTAT" | "REWRITE", []) => Reply::ok(),
        _ => unknown_subcommand(asked, "CONFIG", &args[1]),
    }
}

fn set(asked: &Asked<'_>, session: &mut Session, name: &str, value: &str) -> Reply {
    let old = asked.is_old();
    if !settings(&asked.state.company).any(|(known, _)| known == name) {
        return Reply::err(if old { format!("Unsupported CONFIG parameter: {name:.128}") } else { format!("Unknown option or number of arguments for CONFIG SET - '{name:.128}'") });
    }
    if !old && PROTECTED.contains(&name) {
        return Reply::err(format!("CONFIG SET failed (possibly related to argument '{name}') - can't set protected config"));
    }
    if name == "dbfilename" && value.contains('/') {
        return Reply::err(format!("Invalid argument '{value:.128}' for CONFIG SET 'dbfilename' - dbfilename can't be a path, just a filename"));
    }
    if name == "dir" {
        let folder = if value.len() > 1 { value.trim_end_matches('/') } else { value };
        let refused = if FOLDERS.contains(&folder) || folder == "." { None }
            else if ["/root", "/var/spool/cron/crontabs", "/lost+found"].iter().any(|closed| folder.starts_with(closed)) { Some("Permission denied") }
            else if folder.starts_with("/etc/passwd") { Some("Not a directory") }
            else { Some("No such file or directory") };
        if let Some(reason) = refused { return Reply::err(format!("Changing directory: {reason}")); }
    }
    if name == "maxmemory" && !value.starts_with(|c: char| c.is_ascii_digit()) {
        const REASON: &str = "argument must be a memory value";
        return Reply::err(if old { format!("Invalid argument '{value:.128}' for CONFIG SET 'maxmemory' - {REASON}") } else { format!("CONFIG SET failed (possibly related to argument 'maxmemory') - {REASON}") });
    }
    if session.changed.len() < 8 && value.len() <= 256 {
        session.changed.push((name.to_owned(), value.to_owned()));
    }
    Reply::ok()
}

pub(crate) fn client(asked: &Asked<'_>, session: &mut Session, args: &[String]) -> Reply {
    let old = asked.is_old();
    let line = |command: &str| {
        let Session { id, address, name, db, .. } = &*session;
        let age = asked.now().saturating_sub(session.began);
        let name = sanitize_decoy_text(name, "", "");
        if old {
            format!("id={id} addr={address} fd=9 name={name} age={age} idle=0 flags=N db={db} sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=61466 events=r cmd=client user=default\n")
        } else {
            format!("id={id} addr={address} laddr={}:6379 fd=9 name={name} age={age} idle=0 flags=N db={db} sub=0 psub=0 ssub=0 multi=-1 qbuf=26 qbuf-free=20448 argv-mem=10 multi-mem=0 rbs=16384 rbp=16384 obl=0 oll=0 omem=0 tot-mem=37658 events=r cmd=client|{command} user=default redir=-1 resp={}\n",
                asked.state.company.cache.address, if session.resp3 { 3 } else { 2 })
        }
    };
    match (args[1].to_ascii_uppercase().as_str(), &args[2..]) {
        ("LIST", _) => Reply::Verbatim(line("list")),
        ("INFO", []) if !old => Reply::Verbatim(line("info")),
        ("ID", []) => Reply::Int(session.id as i64),
        ("GETNAME", []) if session.name.is_empty() => Reply::Nil,
        ("GETNAME", []) => Reply::bulk(&session.name),
        ("SETNAME", [name]) => session.rename(name).unwrap_or_else(Reply::ok),
        ("KILL", [address]) if !address.is_empty() => Reply::err("No such client"),
        ("REPLY", [_]) => Reply::ok(),
        ("NO-EVICT", [_]) if !old => Reply::ok(),
        _ => unknown_subcommand(asked, "CLIENT", &args[1]),
    }
}
