//! A message of 4 KB may cost this program little time and little memory, whatever stands in it.
#![cfg(target_os = "linux")]

mod visitor_support;

use std::io::{Read as _, Write as _};
use std::time::{Duration, Instant};

use haldir_decoy::fuzz_api::{fuzz_parse_elastic_bytes, fuzz_parse_mysql_bytes, fuzz_parse_postgres_bytes, fuzz_parse_redis_bytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use visitor_support::mysql::{Mysql, read_packet, write_packet};
use visitor_support::postgres::{Postgres, message, read_message};
use visitor_support::{ANNA, BEN, Node, connect};

/// For one message, while other programs run too. A build for debugging is about fifteen times slower.
const LONGEST: Duration = Duration::from_millis(if cfg!(debug_assertions) { 1_500 } else { 100 });
/// For all of eight clients together, in MB.
const MOST_MEMORY: u64 = 16;

/// Memory and time belong to the whole program, so these tests run one after another.
async fn alone() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

/// `VmRSS` is the memory in use, `VmHWM` the most since the last [`forget_peak`]. In KB.
fn memory(field: &str) -> u64 {
    let all = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = all.lines().find(|line| line.starts_with(field)).expect("field");
    line.split_whitespace().nth(1).expect("number").parse().expect("number")
}

fn forget_peak() {
    std::fs::write("/proc/self/clear_refs", "5").expect("peak");
}

fn mysql(question: &str) -> Vec<u8> {
    let mut packet = (question.len() as u32 + 1).to_le_bytes()[..3].to_vec();
    packet.extend_from_slice(&[0, 3]);
    packet.extend_from_slice(question.as_bytes());
    packet
}

fn postgres(question: &str) -> Vec<u8> {
    message(b'Q', format!("{question}\0").as_bytes())
}

fn redis(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn elastic(target: &str, body: &str) -> Vec<u8> {
    format!("POST {target} HTTP/1.1\r\nHost: es\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// Computing time of one message, the better of two, and the size of its answer.
fn computed(answer: fn(&[u8]) -> usize, message: &[u8]) -> (Duration, usize) {
    let once = || {
        let began = Instant::now();
        let size = answer(message);
        (began.elapsed(), size)
    };
    once().min(once())
}

/// 16 KB out of a question that is much shorter.
fn long(inner: &str) -> String {
    format!("replace('{}','A','{}')", "A".repeat(127), inner.repeat(128 / inner.len()))
}

/// As many copies of `item` as a message has room for behind `head`.
fn list(head: &str, item: &str, end: &str) -> String {
    let room = 4_050 - head.len() - end.len();
    format!("{head}{}{end}", vec![item; room / (item.len() + 1)].join(","))
}

#[tokio::test]
async fn no_question_computes_for_long() {
    let _alone = alone().await;
    let settings = "FROM information_schema.global_variables";
    let mut slow = Vec::new();
    let mut check = |name: &str, answer: fn(&[u8]) -> usize, message: &[u8]| {
        let (time, size) = computed(answer, message);
        println!("COST {name:44} {time:?}, {size} bytes");
        if time > LONGEST { slow.push(format!("{name}: {time:?}")); }
    };
    // A first question builds the node.
    check("nothing", fuzz_parse_mysql_bytes, &mysql("SELECT 1"));
    for (letters, inner) in [("ascii", "B"), ("other letters", "\u{130}"), ("digits", "7")] {
        let text = long(inner);
        for (item, items) in [("1", "numbers"), ("'a'", "texts"), ("1.5", "fractions")] {
            let maria = list(&format!("SELECT count(*) {settings} WHERE {text} IN ("), item, ")");
            check(&format!("maria IN, {letters} and {items}"), fuzz_parse_mysql_bytes, &mysql(&maria));
            let pg = list(&format!("SELECT count(*) FROM pg_settings WHERE {text} IN ("), item, ")");
            check(&format!("postgres IN, {letters} and {items}"), fuzz_parse_postgres_bytes, &postgres(&pg));
        }
        let branches = "WHEN 'a' THEN 1 ".repeat(200);
        for (name, answer, make, table) in [
            ("maria", fuzz_parse_mysql_bytes as fn(&[u8]) -> usize, mysql as fn(&str) -> Vec<u8>, "information_schema.global_variables"),
            ("postgres", fuzz_parse_postgres_bytes, postgres, "pg_settings"),
        ] {
            for (what, question) in [
                ("CASE", format!("SELECT count(CASE {text} {branches} END) FROM {table}")),
                ("ORDER BY", format!("SELECT 1 FROM {table} ORDER BY {text}")),
                ("max", format!("SELECT max({text}) FROM {table}")),
                ("DISTINCT", format!("SELECT DISTINCT {text} FROM {table}")),
                ("comparisons", format!("SELECT count(*) FROM {table} WHERE {}", vec![format!("{text} = 'a'"); 9].join(" OR "))),
                ("LIKE", format!("SELECT count(*) FROM {table} WHERE {text} LIKE '{}'", "%a".repeat(100))),
                ("BETWEEN", format!("SELECT count(*) FROM {table} WHERE {text} BETWEEN {text} AND {text}")),
                ("many questions", vec![format!("SELECT {text} FROM {table} LIMIT 200"); 8].join(";")),
            ] {
                check(&format!("{name} {what}, {letters}"), answer, &make(&question));
            }
        }
    }
    for (name, table) in [("settings", "pg_settings"), ("classes", "pg_class"), ("shadow", "pg_shadow")] {
        check(&format!("postgres twelve times {name}"), fuzz_parse_postgres_bytes, &postgres(&vec![format!("SELECT * FROM {table}"); 12].join(";")));
    }
    for table in ["global_variables", "tables", "columns", "processlist"] {
        check(&format!("maria eight times {table}"), fuzz_parse_mysql_bytes, &mysql(&vec![format!("SELECT * FROM information_schema.{table}"); 8].join(";")));
    }
    for call in ["has_table_privilege('customers','select')", "to_regclass('pg_class')", "current_setting('work_mem')", "pg_database_size('postgres')", "'pg_class'::regclass", "pg_get_userbyid(10)"] {
        check(&format!("postgres {call}"), fuzz_parse_postgres_bytes, &postgres(&list("SELECT ", call, " FROM pg_class LIMIT 200")));
    }
    check("maria variables", fuzz_parse_mysql_bytes, &mysql(&list("SELECT ", "@@wsrep_on", &format!(" {settings}"))));
    check("maria variables in one place", fuzz_parse_mysql_bytes, &mysql(&list("SELECT concat(", "@@port", ")")));

    let patterns = [("stars and letters", "*a".repeat(2_048)), ("question marks", "?".repeat(4_096)), ("everything", "*".to_owned()), ("classes", "[a-z]".repeat(819))];
    for (name, pattern) in &patterns {
        let mut args: Vec<&[u8]> = vec![b"CONFIG", b"GET"];
        args.extend(std::iter::repeat_n(pattern.as_bytes(), 14));
        check(&format!("redis CONFIG GET with 14 times {name}"), fuzz_parse_redis_bytes, &redis(&args));
        let all = [redis(&[b"MULTI"]), redis(&args).repeat(60), redis(&[b"EXEC"])].concat();
        check(&format!("redis the same 60 times in EXEC, {name}"), fuzz_parse_redis_bytes, &all);
        check(&format!("redis KEYS {name}"), fuzz_parse_redis_bytes, &redis(&[b"KEYS", pattern.as_bytes()]));
    }
    for count in [64, 2_000] {
        let words: Vec<String> = (0..count).map(|number| format!("{{\"match\":{{\"message\":\"error{number}\"}}}}")).collect();
        let body = format!("{{\"query\":{{\"bool\":{{\"should\":[{}]}}}}}}", words.join(","));
        check(&format!("elastic {count} words"), fuzz_parse_elastic_bytes, &elastic("/_search?size=200", &body));
    }
    check("elastic sorted", fuzz_parse_elastic_bytes, &elastic("/_search?size=200&sort=message:desc", "{}"));
    check("elastic deep", fuzz_parse_elastic_bytes, &elastic("/_search", &format!("{{\"query\":{}", "[".repeat(60_000))));
    assert!(slow.is_empty(), "too slow: {slow:#?}");
}

/// Every function that either database knows, with the longest texts that a question can make, one in another.
#[tokio::test]
async fn no_function_takes_much_time_or_memory() {
    let _alone = alone().await;
    let texts = [
        long("B"), long("\u{130}"), long("7"), long(","), long("\\'"), long("\""), long("%"), format!("'{}'", "x".repeat(1_500)), "1".to_owned(), "-1".to_owned(), "9223372036854775807".to_owned(), "NULL".to_owned(),
    ];
    let functions = [
        "lower", "upper", "trim", "reverse", "length", "char_length", "octet_length", "ascii", "chr", "char", "md5", "sha1", "hex", "concat", "concat_ws", "substr", "left", "right", "replace", "coalesce", "ifnull", "nullif",
        "if", "abs", "password", "extractvalue", "updatexml", "benchmark", "array_to_string", "array_length", "quote_ident", "quote_literal", "pg_size_pretty", "to_regclass", "current_setting", "set_config", "has_table_privilege",
        "pg_read_file", "pg_ls_dir", "pg_database_size", "pg_get_userbyid", "no_such_function",
    ];
    let mut state = 7u64;
    let mut pick = |most: usize| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % most
    };
    // The first question of each builds the node.
    fuzz_parse_mysql_bytes(&mysql("SELECT 1"));
    fuzz_parse_postgres_bytes(&postgres("SELECT 1"));
    let (mut slow, mut worst, mut tried) = (Vec::new(), (Duration::ZERO, String::new()), 0);
    forget_peak();
    let before = memory("VmRSS");
    for round in 0..if cfg!(debug_assertions) { 6 } else { 40 } {
        for outer in functions {
            let inner = functions[pick(functions.len())];
            let mut args = |room: usize| {
                let mut all: Vec<String> = Vec::new();
                for _ in 0..pick(4) {
                    let text = &texts[pick(texts.len())];
                    if all.iter().map(String::len).sum::<usize>() + text.len() < room { all.push(text.clone()); }
                }
                all.join(",")
            };
            let nested = if round % 2 == 0 { format!("{outer}({inner}({}){})", args(1_700), match args(1_700) { more if more.is_empty() => more, more => format!(",{more}") }) } else { format!("{outer}({})", args(3_700)) };
            for (answer, message) in [
                (fuzz_parse_mysql_bytes as fn(&[u8]) -> usize, mysql(&format!("SELECT {nested} FROM information_schema.global_variables"))),
                (fuzz_parse_postgres_bytes, postgres(&format!("SELECT {nested} FROM pg_settings"))),
            ] {
                let (time, _) = computed(answer, &message);
                tried += 1;
                if time > worst.0 { worst = (time, nested.chars().take(300).collect()); }
                if time > LONGEST { slow.push(format!("{time:?} {}", nested.chars().take(200).collect::<String>())); }
            }
        }
    }
    let peak = (memory("VmHWM").saturating_sub(before)) / 1024;
    println!("COST {tried} questions with functions, the longest {:?} for {}; peak {peak} MB more", worst.0, worst.1);
    assert!(slow.is_empty(), "too slow: {slow:#?}");
    assert!(peak <= MOST_MEMORY, "{peak} MB for one question");
}

/// 574 bytes made 519 MB.
#[tokio::test]
async fn a_short_question_takes_little_memory() {
    let _alone = alone().await;
    let (commas, letters) = (long(","), long("b"));
    fuzz_parse_postgres_bytes(&postgres("SELECT 1"));
    let mut large = Vec::new();
    for question in [
        format!("SELECT array_to_string({commas}, {letters})"),
        format!("SELECT quote_literal({})", long("''")),
        format!("SELECT concat({commas}, {commas}, {letters}, {letters}, {letters})"),
        format!("SELECT concat_ws({letters}{})", ",''".repeat(1_100)),
        format!("SELECT {}", vec!["1"; 1_900].join(",")),
    ] {
        for (answer, message) in [(fuzz_parse_postgres_bytes as fn(&[u8]) -> usize, postgres(&question)), (fuzz_parse_mysql_bytes, mysql(&question))] {
            forget_peak();
            let before = memory("VmRSS");
            answer(&message);
            let peak = memory("VmHWM").saturating_sub(before) / 1024;
            println!("COST {:60} {peak} MB more", question.chars().take(60).collect::<String>());
            if peak > 8 { large.push(format!("{peak} MB for {}", question.chars().take(60).collect::<String>())); }
        }
    }
    assert!(large.is_empty(), "{large:#?}");
}

/// Memory that eight clients of one address hold together after they have asked and read nothing.
async fn held(name: &str, clients: Vec<TcpStream>, before: u64) {
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (now, peak) = (memory("VmRSS").saturating_sub(before) / 1024, memory("VmHWM").saturating_sub(before) / 1024);
    println!("COST eight clients of {name} that read nothing: {now} MB, at most {peak} MB");
    assert!(peak <= MOST_MEMORY, "{name}: {now} MB, at most {peak} MB");
    drop(clients);
}

/// So many letters for each row of a table, as often as a message has room for. Few make the longest answers now, with
/// more even the first one is refused.
fn wide(table: &str, letters: usize) -> String {
    let one = format!("SELECT replace('{}','a','{}') FROM {table}", "a".repeat(100), "b".repeat(letters));
    vec![one; 12].join(";")
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_of_postgres_that_read_nothing_hold_little() {
    let _alone = alone().await;
    let node = Node::number(141);
    let mut all = Vec::new();
    for _ in 0..8 { all.push(Postgres::login(BEN, node.postgres, "postgres", "postgres", "postgres").await.expect("login").stream); }
    let before = memory("VmRSS");
    forget_peak();
    for client in &mut all { client.write_all(&postgres(&wide("pg_settings", 5))).await.expect("send"); }
    held("PostgreSQL", all, before).await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_of_mysql_that_read_nothing_hold_little() {
    let _alone = alone().await;
    let node = Node::number(142);
    let mut all = Vec::new();
    for _ in 0..8 { all.push(Mysql::login_for(BEN, node.mysql, "root", "", true).await.expect("login").into_stream()); }
    let before = memory("VmRSS");
    forget_peak();
    for client in &mut all { write_packet(client, 0, &[&b"\x03"[..], wide("information_schema.global_variables", 5).as_bytes()].concat()).await; }
    held("MySQL", all, before).await;
    node.stop().await;
}

/// What waits for `EXEC` lies in the memory of the decoy.
#[tokio::test(flavor = "multi_thread")]
async fn clients_of_redis_that_never_run_their_commands_hold_little() {
    let _alone = alone().await;
    let node = Node::number(143);
    let junk = vec![0xffu8; 4_096];
    let mut args: Vec<&[u8]> = vec![b"MGET"];
    args.extend(std::iter::repeat_n(junk.as_slice(), 15));
    let command = redis(&args);
    let before = memory("VmRSS");
    forget_peak();
    let mut all = Vec::new();
    for _ in 0..8 {
        let mut client = connect(ANNA, node.redis).await;
        client.write_all(&redis(&[b"MULTI"])).await.expect("send");
        for _ in 0..80 { client.write_all(&command).await.expect("send"); }
        all.push(client);
    }
    held("Redis with MULTI", all, before).await;
    node.stop().await;
}

/// The part of the protocol of PostgreSQL that remembers questions and their values.
#[tokio::test(flavor = "multi_thread")]
async fn clients_of_postgres_that_prepare_much_hold_little() {
    let _alone = alone().await;
    let node = Node::number(144);
    let mut all = Vec::new();
    for _ in 0..8 { all.push(Postgres::login(BEN, node.postgres, "postgres", "postgres", "postgres").await.expect("login").stream); }
    let before = memory("VmRSS");
    forget_peak();
    for client in &mut all {
        for number in 0..32 {
            let question = format!("{number}{}\0SELECT {}\0\0\0", "n".repeat(1_900), vec!["$1"; 600].join(","));
            client.write_all(&message(b'P', question.as_bytes())).await.expect("send");
            let bind = [format!("p{number}{}\0{number}{}\0", "n".repeat(1_900), "n".repeat(1_900)).as_bytes(), b"\0\0\0\x01\0\0\0\x14aaaaaaaaaaaaaaaaaaaa\0\0"].concat();
            client.write_all(&message(b'B', &bind)).await.expect("send");
        }
    }
    held("PostgreSQL with prepared questions", all, before).await;
    node.stop().await;
}

/// The websites behind this program use the same threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn others_are_served_while_somebody_asks_what_is_hard() {
    let _alone = alone().await;
    let node = Node::number(142);
    // The one that took longest before there was a limit, and the one that takes longest now.
    let questions = [
        list(&format!("SELECT count(*) FROM information_schema.global_variables WHERE {} IN (", long("\u{130}")), "'a'", ")"),
        list("SELECT concat(", "@@port", ") FROM information_schema.global_variables"),
    ];
    let mut busy = Vec::new();
    for _ in 0..6 { busy.push(Mysql::login(ANNA, node.mysql, "root", "").await.expect("login")); }
    // In a thread of its own, so that only the decoys use the runtime.
    let redis = node.redis;
    let other = std::thread::spawn(move || {
        let (start, mut worst) = (Instant::now(), Duration::ZERO);
        while start.elapsed() < Duration::from_secs(4) {
            let began = Instant::now();
            let mut stream = std::net::TcpStream::connect(redis).expect("connect");
            stream.write_all(b"PING\r\n").expect("send");
            stream.read_exact(&mut [0u8; 7]).expect("answer");
            worst = worst.max(began.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        worst
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = busy.into_iter().map(|mut maria| {
        let questions = questions.clone();
        tokio::spawn(async move { for question in questions { let _ = tokio::time::timeout(Duration::from_secs(60), maria.ask(&question)).await; } })
    }).collect::<Vec<_>>();
    // The timer of the runtime itself, which a website would wait for.
    let (start, mut late) = (Instant::now(), Duration::ZERO);
    while start.elapsed() < Duration::from_secs(3) {
        let began = Instant::now();
        tokio::spawn(tokio::time::sleep(Duration::from_millis(5))).await.expect("timer");
        late = late.max(began.elapsed());
    }
    for task in asked { task.await.expect("questions"); }
    let worst = other.join().expect("other");
    println!("COST a PING of somebody else waited up to {worst:?}, a timer of the runtime {late:?}");
    assert!(late < LONGEST && worst < LONGEST * 8, "a PING waited {worst:?}, a timer {late:?}");
    node.stop().await;
}

/// One message of a client may not make an answer that fills the memory either.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_longer_than_half_a_megabyte() {
    let _alone = alone().await;
    let node = Node::number(142);
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
    let mut sizes = Vec::new();
    for letters in [90, 5] {
        pg.stream.write_all(&postgres(&wide("pg_settings", letters))).await.expect("send");
        let (mut size, mut buffer) = (0, vec![0u8; 65_536]);
        while let Ok(Ok(read @ 1..)) = tokio::time::timeout(Duration::from_secs(2), pg.stream.read(&mut buffer)).await { size += read; }
        sizes.push(size);
    }
    println!("COST one message made {sizes:?} bytes");
    assert!(sizes.iter().all(|size| *size <= 600_000), "{sizes:?} bytes");
    assert!(sizes[1] > 100_000, "the first questions are answered: {sizes:?} bytes");
    node.stop().await;
}

/// Here everything runs in one thread. If the question ran there too, no clock would tick until it is answered.
#[tokio::test]
async fn questions_are_not_computed_where_everybody_is_served() {
    let _alone = alone().await;
    let node = Node::number(145);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    // The hardest one that is answered. After a refusal there is a second of silence, as after a real one.
    let mut question = String::new();
    for items in (1..=14).rev().map(|step| step * 40) {
        question = format!("SELECT count(*) FROM information_schema.global_variables WHERE variable_value IN ({})", vec!["'\u{130}'"; items].join(","));
        if maria.ask(&question).await.is_ok() { break; }
    }
    let mut tries = Vec::new();
    for _ in 0..6 {
        let began = Instant::now();
        let mut longest = Duration::ZERO;
        let took = {
            let asking = maria.must(&question);
            tokio::pin!(asking);
            loop {
                let before = Instant::now();
                tokio::select! {
                    biased;
                    _ = &mut asking => { longest = longest.max(before.elapsed()); break began.elapsed(); }
                    () = tokio::time::sleep(Duration::from_millis(1)) => longest = longest.max(before.elapsed()),
                }
            }
        };
        tries.push((longest, took));
    }
    // The clock ticks every two milliseconds. One try is enough: the machine may have had something else to do in the others.
    println!("COST longest silence and time for one question: {tries:?}");
    assert!(tries.iter().any(|(longest, took)| *longest * 5 < *took * 4), "{tries:?}");
    node.stop().await;
}

/// Each of these twice in one message, so that there is room for what somebody else asks.
#[tokio::test(flavor = "multi_thread")]
async fn usual_questions_stay_far_from_the_limit() {
    let _alone = alone().await;
    for number in [142, 143, 144] {
        let node = Node::number(number);
        let mut maria = Mysql::login_for(ANNA, node.mysql, "root", "", true).await.expect("login").into_stream();
        let database = &node.company.database;
        for question in [
            "SELECT * FROM information_schema.columns", "SELECT table_schema, table_name, table_rows FROM information_schema.tables", "SELECT * FROM information_schema.global_variables", "SHOW VARIABLES", "SHOW GLOBAL STATUS LIKE 'Uptime%'",
            "SELECT * FROM information_schema.schemata", "SELECT user, host FROM mysql.user", "SHOW TABLE STATUS", "SELECT table_schema, table_name, column_name FROM information_schema.columns WHERE table_schema NOT IN ('mysql','information_schema') ORDER BY table_name",
        ] {
            let both = format!("USE {database};{question};{question}");
            write_packet(&mut maria, 0, &[b"\x03", both.as_bytes()].concat()).await;
            // The last answer has an end of its columns and an end of its rows that promise no more.
            let mut ends = 0;
            while ends < 2 {
                let (_, packet) = read_packet(&mut maria).await.expect("answer");
                assert!(packet[0] != 0xff, "{number} {question}: {}", String::from_utf8_lossy(&packet));
                ends += u8::from(packet[0] == 0xfe && packet.len() == 5 && packet[3] & 8 == 0);
            }
        }
        let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", database).await.expect("login").stream;
        for question in [
            "SELECT name, setting FROM pg_settings", "SHOW work_mem", "SELECT oid, relname, relkind FROM pg_class ORDER BY relname", "SELECT * FROM pg_tables", "SELECT table_schema, table_name FROM information_schema.tables", "SELECT table_name, column_name FROM information_schema.columns", "SELECT * FROM pg_shadow", "SELECT pid, usename, query FROM pg_stat_activity",
            "SELECT datname, pg_get_userbyid(datdba) FROM pg_database", "SELECT name || ' = ' || setting FROM pg_settings WHERE name LIKE '%log%' ORDER BY name",
        ] {
            pg.write_all(&postgres(&format!("{question};{question}"))).await.expect("send");
            loop {
                let (tag, body) = read_message(&mut pg).await.expect("answer");
                assert!(tag != b'E', "{number} {question}: {}", String::from_utf8_lossy(&body));
                if tag == b'Z' { break; }
            }
        }
        node.stop().await;
    }
}
