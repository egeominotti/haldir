//! Who is banned for what they send, and what the database says they were given.

mod visitor_support;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use haldir_core::{CanaryId, reader_key_ids};
use tokio::io::AsyncWriteExt;
use visitor_support::mysql::{Mysql, read_packet, write_packet};
use visitor_support::postgres::{Postgres, message};
use visitor_support::{ANNA, BEN, Node, connect, http, redis, send};

fn visitor(number: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, number)
}

const BROWSER: &str = "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nReferer: https://forum.example/\r\n";

/// `docs/SECURITY.md` promises this. A page can name the address of a node in a picture, a form or a script.
#[tokio::test(flavor = "multi_thread")]
async fn a_web_page_cannot_have_its_visitor_banned() {
    let node = Node::that_bans(60);
    let request = |line: &str, more: &str, body: &str| format!("{line} HTTP/1.1\r\nHost: db.example\r\n{BROWSER}{more}\r\n{body}").into_bytes();
    let mut tls = vec![0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3];
    tls.extend_from_slice(&[7; 506]);
    let long = "a".repeat(5_000);
    let cookies = |size: usize| request("GET /", &format!("Cookie: {}\r\n", "c".repeat(size)), "");
    let sent = [
        ("a picture", request("GET /x.png", "", "")), ("https", tls), ("a form", request("POST /x", "Content-Type: text/plain\r\nContent-Length: 6\r\n", "PING\r\n")),
        ("a long address", request(&format!("GET /{long}"), "", "")), ("a form with a long address", request(&format!("POST /{long}"), "Content-Type: text/plain\r\nContent-Length: 6\r\n", "PING\r\n")),
        ("cookies", cookies(4_200)), ("many cookies", cookies(8_300)), ("too many cookies", cookies(20_000)),
    ];
    let mut number = 10;
    for (service, addr) in [("redis", node.redis), ("mysql", node.mysql), ("postgres", node.postgres), ("elasticsearch", node.elastic)] {
        for (what, bytes) in &sent {
            number += 1;
            let _ = send(visitor(number), addr, bytes).await;
            // PostgreSQL reads a length first and hangs up at once.
            if service != "postgres" { node.events_after(visitor(number), 1).await; }
            assert!(!node.is_banned(visitor(number)), "{service}: {what}");
        }
    }
    node.stop().await;
}

/// The same requests from a program that no page can make somebody start.
#[tokio::test(flavor = "multi_thread")]
async fn a_scanner_is_banned_however_long_its_request_is() {
    let node = Node::that_bans(61);
    let request = |line: &str, more: &str| format!("{line} HTTP/1.1\r\nHost: db.example\r\n{more}User-Agent: python-requests/2.31\r\n\r\n").into_bytes();
    let long = "a".repeat(5_000);
    for (at, bytes) in [request("GET /", ""), request(&format!("GET /{long}"), ""), request("GET /", &format!("Cookie: {long}{long}{long}{long}\r\n")), request(&format!("PUT /{long}"), "")].iter().enumerate() {
        let from = visitor(10 + at as u8);
        let _ = send(from, node.elastic, bytes).await;
        node.events_after(from, 1).await;
        assert!(node.is_banned(from), "request {at} of a scanner");
    }
    // What nmap sends to every port. It is neither HTTP nor TLS.
    let smb = b"\0\0\0\xa4\xffSMBr\0\0\0\0\x08\x01@\0\0\0\0";
    let _ = send(visitor(20), node.mysql, smb).await;
    node.events_after(visitor(20), 1).await;
    assert!(node.is_banned(visitor(20)), "a scanner at the port of MySQL");
    node.stop().await;
}

/// `mysql` of version 8 begins with this plugin, is asked for another, and may leave then.
#[tokio::test(flavor = "multi_thread")]
async fn whoever_leaves_after_the_question_for_another_plugin_has_tried_a_password() {
    let node = Node::that_bans(62);
    let mut stream = connect(BEN, node.mysql).await;
    read_packet(&mut stream).await.expect("greeting");
    let mut hello = 0x0008_a201u32.to_le_bytes().to_vec();
    hello.extend_from_slice(&[0, 0, 0, 1, 45]);
    hello.extend_from_slice(&[0; 23]);
    hello.extend_from_slice(b"root\0\x20");
    hello.extend_from_slice(&[9; 32]);
    hello.extend_from_slice(b"caching_sha2_password\0");
    write_packet(&mut stream, 1, &hello).await;
    let (_, answer) = read_packet(&mut stream).await.expect("question for another plugin");
    assert_eq!(answer[0], 0xfe);
    drop(stream);
    let events = node.events_after(BEN, 1).await;
    assert_eq!(events, [("decoy_service:mysql:handshake".to_owned(), Vec::new())]);
    assert!(node.is_banned(BEN));
    node.stop().await;
}

/// The numbers of the keys that stand in a text, as they are, in hexadecimal digits or backwards.
fn keys_in(node: &Node, from: Ipv4Addr, text: &str) -> Vec<CanaryId> {
    let keys = node.keys_of(from);
    let [aws, bearer, api] = reader_key_ids(&node.secret, IpAddr::V4(from));
    let plain = text.to_lowercase();
    let is_there = |key: &str| {
        let hex: String = key.bytes().map(|byte| format!("{byte:02x}")).collect();
        text.contains(key) || plain.contains(&hex) || text.contains(&key.chars().rev().collect::<String>())
    };
    [(is_there(&keys.aws_key_id) || is_there(&keys.aws_secret), aws), (is_there(&keys.bearer), bearer), (is_there(&keys.api_key), api)]
        .into_iter().filter_map(|(is_there, id)| is_there.then_some(id)).collect()
}

/// Asks, waits for the event of the question, and compares it with what the answer shows.
async fn compare(node: &Node, from: Ipv4Addr, before: &mut usize, question: &str, answer: &str) -> usize {
    *before += 1;
    let events = node.events_after(from, *before).await;
    let shown = keys_in(node, from, answer);
    assert_eq!(events[0].1, shown, "{question}: {events:?} for {answer}");
    shown.len()
}

/// Each service and each table has its own visitor, because the store hands out only so many events at a time.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_names_the_keys_that_were_shown_and_no_others() {
    for number in [63, 64, 65] {
        let node = Node::number(number);
        let database = &node.company.database;
        let mut shown = [0; 4];
        let mut next = 9;
        let mut somebody = || {
            next += 1;
            visitor(next)
        };

        let names = redis(BEN, node.redis, "KEYS *").await;
        for name in names.lines().filter(|line| !line.starts_with(['*', '$'])) {
            let from = somebody();
            for (at, command) in [format!("GET {name}"), format!("HGETALL {name}"), format!("STRLEN {name}")].iter().enumerate() {
                let answer = redis(from, node.redis, command).await;
                // `QUIT` leaves an event too.
                let events = node.events_after(from, 2 * at + 2).await;
                assert_eq!(events[1].1, keys_in(&node, from, &answer), "{number} {command}: {answer} {events:?}");
                shown[0] += events[1].1.len();
            }
        }

        let mut maria = Mysql::login(BEN, node.mysql, "root", "").await.expect("login");
        maria.must(&format!("USE {database}")).await;
        for table in maria.must("SHOW TABLES").await.first() {
            let from = somebody();
            let mut maria = Mysql::login(from, node.mysql, "root", "").await.expect("login");
            maria.must(&format!("USE {database}")).await;
            let columns = maria.must(&format!("DESCRIBE {table}")).await.first();
            let mut count = 3;
            let mut questions = vec![format!("SELECT * FROM {table}"), format!("SELECT count(*) FROM {table}"), format!("SELECT *, 'https://evil.example/x' FROM {table}")];
            questions.extend((0..5).map(|row| format!("SELECT * FROM {table} LIMIT 1 OFFSET {row}")));
            for column in &columns {
                questions.extend([format!("SELECT hex({column}) FROM {table}"), format!("SELECT concat('x', reverse({column})) FROM {table}"), format!("SELECT length({column}), md5({column}) FROM {table}")]);
            }
            for question in &questions {
                let answer = maria.ask(question).await.map_or_else(|error| error, |table| table.text());
                shown[1] += compare(&node, from, &mut count, question, &answer).await;
            }
        }

        let mut pg = Postgres::login(BEN, node.postgres, "postgres", "postgres", database).await.expect("login");
        for table in pg.must("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").await.first() {
            let from = somebody();
            let mut pg = Postgres::login(from, node.postgres, "postgres", "postgres", database).await.expect("login");
            let columns = pg.must(&format!("SELECT * FROM {table} LIMIT 0")).await.columns;
            let mut count = 2;
            let mut questions = vec![
                format!("SELECT * FROM {table}"), format!("SELECT count(*) FROM {table}"), format!("SELECT *, 'https://evil.example/x' FROM {table}"), format!("TABLE {table}"), format!("COPY {table} TO STDOUT"),
            ];
            questions.extend((0..5).map(|row| format!("SELECT * FROM {table} LIMIT 1 OFFSET {row}")));
            for column in &columns {
                // The error of the last one repeats the value that is no number.
                questions.extend([format!("SELECT reverse({column}::text) FROM {table}"), format!("SELECT length({column}::text), md5({column}::text) FROM {table}"), format!("SELECT {column}::text::int FROM {table}")]);
            }
            for question in &questions {
                let answer = pg.ask(question).await.map_or_else(|error| error, |table| table.text());
                shown[2] += compare(&node, from, &mut count, question, &answer).await;
            }
        }

        let (from, mut count) = (somebody(), 0);
        for at in 0..60 {
            let (_, answer) = http(from, node.elastic, "GET", &format!("/_search?size=1&from={at}"), "").await;
            shown[3] += compare(&node, from, &mut count, "_search", &answer).await;
        }
        let (_, answer) = http(from, node.elastic, "GET", "/_search?size=500", "").await;
        shown[3] += compare(&node, from, &mut count, "_search", &answer).await;
        println!("{number}: {shown:?}");
        assert!(shown.iter().all(|shown| *shown > 0), "{number}: {shown:?}");
        node.stop().await;
    }
}

/// Parts of a key are enough to know it by.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_read_in_pieces_is_recorded() {
    let node = Node::number(66);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    maria.must(&format!("USE {}", node.company.database)).await;
    let (mut table, mut column) = (String::new(), String::new());
    for name in maria.must("SHOW TABLES").await.first() {
        let all = maria.must(&format!("SELECT * FROM {name}")).await;
        let place = all.rows.iter().find_map(|row| row.iter().position(|cell| cell.as_deref().is_some_and(|cell| cell.contains("AKIA"))));
        if let Some(place) = place { (table, column) = (name, all.columns[place].clone()); }
    }
    let given = async || node.events(ANNA).await.into_iter().filter(|(_, keys)| !keys.is_empty()).count();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut before = given().await;
    for part in [format!("substr({column},1,8)"), format!("left({column}, 9)"), format!("concat(substr({column},1,3),'-',substr({column},4))"), format!("if(1=1,{column},'')"), format!("coalesce({column},'x')"), format!("CASE WHEN 1=1 THEN {column} END")] {
        maria.must(&format!("SELECT {part} FROM {table}")).await;
        before += 1;
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        while given().await < before { assert!(tokio::time::Instant::now() < end, "{part} is not recorded"); tokio::time::sleep(Duration::from_millis(20)).await; }
    }
    node.stop().await;
}

/// Only some events of one client are saved in an hour. That must not hide what it was given.
#[tokio::test(flavor = "multi_thread")]
async fn a_noisy_visitor_does_not_hide_what_it_was_given() {
    for node in [Node::number(67), Node::that_bans(67)] {
        let noise = "PING\r\n".repeat(80) + "QUIT\r\n";
        for _ in 0..5 { let _ = send(ANNA, node.redis, noise.as_bytes()).await; }
        let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
        maria.must(&format!("USE {}", node.company.database)).await;
        let mut shown = Vec::new();
        for table in maria.must("SHOW TABLES").await.first() {
            let text = maria.must(&format!("SELECT * FROM {table}")).await.text();
            shown.extend(keys_in(&node, ANNA, &text));
            // Again and again: what is known already is no news.
            if text.contains("AKIA") { for _ in 0..30 { maria.must(&format!("SELECT * FROM {table}")).await; } }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let events = node.events(ANNA).await;
        assert!(!shown.is_empty());
        for id in &shown { assert!(events.iter().any(|(_, keys)| keys.contains(id)), "{id:?} is not recorded among {}", events.len()); }
        assert!(events.len() < 300, "{} events of one visitor", events.len());
        node.stop().await;
    }
}

/// The answer waits a second here. Whoever hangs up before it has got nothing.
#[tokio::test(flavor = "multi_thread")]
async fn whoever_hangs_up_before_the_answer_was_given_no_key() {
    let node = Node::number(68);
    let mut pg = Postgres::login(BEN, node.postgres, "postgres", "postgres", &node.company.database).await.expect("login");
    let mut secret = String::new();
    for table in pg.must("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").await.first() {
        if !keys_in(&node, BEN, &pg.must(&format!("SELECT * FROM {table}")).await.text()).is_empty() { secret = table; }
    }
    for hangs_up in [true, false] {
        let from = if hangs_up { ANNA } else { visitor(3) };
        let mut pg = Postgres::login(from, node.postgres, "postgres", "postgres", &node.company.database).await.expect("login");
        node.events_after(from, 1).await;
        pg.stream.write_all(&message(b'Q', format!("SELECT pg_sleep(1); SELECT * FROM {secret}\0").as_bytes())).await.expect("send");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(node.events(from).await.len(), 1, "nothing was given yet: {:?}", node.events(from).await);
        if hangs_up { socket2::SockRef::from(&pg.stream).set_linger(Some(Duration::ZERO)).expect("reset"); }
        let stays = (!hangs_up).then_some(pg);
        let events = node.events_after(from, 2).await;
        assert_eq!(events[0].1.is_empty(), hangs_up, "hangs up: {hangs_up}, {events:?}");
        drop(stays);
    }
    node.stop().await;
}
